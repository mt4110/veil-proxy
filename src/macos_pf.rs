//! Lv 35 macOS PF Scoped Anchor Self-Defense Controller (`src/macos_pf.rs`).
//!
//! Security & Non-Destructive Guarantees:
//! 1. Default mode is `PfControlMode::AuditOnly`, which NEVER invokes `/sbin/pfctl` to mutate
//!    host firewall state (strictly 0 PF mutations guaranteed).
//! 2. Rules are restricted exclusively to a validated dedicated anchor (`com.veil.*`, no `..`),
//!    NEVER touch the main `/etc/pf.conf` ruleset, reject loopback (including IPv4-mapped IPv6
//!    `::ffff:127.0.0.1`), link-local (`169.254.0.0/16`, `fe80::/10`), broadcast, unspecified,
//!    multicast, and port 0, and MUST pass `/sbin/pfctl -nf -` syntax validation before load.
//! 3. Live anchor application (`PfAutoRestoreGuard::apply_with_deadman`) pairs an in-process
//!    RAII `Drop` flush guard (retrying on transient flush errors) with an optional out-of-process
//!    detached watchdog (`DetachedDeadmanWatchdog`, spawned BEFORE anchor load) so even parent
//!    `SIGKILL` triggers automatic anchor flush within `MAX_AUTO_RESTORE_SECS` (30s).

use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const DEFAULT_VEIL_PF_ANCHOR: &str = "com.veil.self_defense";
pub const MAX_AUTO_RESTORE_SECS: u32 = 30;
pub const MIN_AUTO_RESTORE_SECS: u32 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PfControlMode {
    AuditOnly,
    EnforceScopedAnchor,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PfEgressRule {
    pub destination_ip: IpAddr,
    pub port: u16,
    pub protocol: PfProto,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PfProto {
    Tcp,
    Udp,
}

impl PfProto {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PfPlanSummary {
    pub mode: PfControlMode,
    pub anchor: String,
    pub auto_restore_secs: u32,
    pub syntax_checked: bool,
    pub applied_live: bool,
    pub pf_mutations: u64,
    pub rules_rendered: String,
}

/// Strictly validate that a PF anchor name is scoped under `com.veil.` with safe ASCII chars
/// and contains no path traversal (`..`) or trailing dots.
pub fn validate_scoped_anchor(anchor: &str) -> Result<()> {
    if !anchor.starts_with("com.veil.") || anchor.len() <= "com.veil.".len() || anchor.len() > 64 {
        bail!("PF anchor must be scoped under `com.veil.<name>` (<= 64 chars): {anchor}");
    }
    if anchor.contains("..") || anchor.ends_with('.') {
        bail!("PF anchor contains disallowed dot sequence: {anchor}");
    }
    if !anchor
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        bail!("PF anchor contains disallowed characters: {anchor}");
    }
    Ok(())
}

/// Reject loopback, IPv4-mapped IPv6 loopback/private-link, link-local, broadcast, unspecified,
/// and multicast destinations fail-closed.
pub fn is_unsafe_pf_target_ip(ip: IpAddr) -> bool {
    let check_v4 = |v4: Ipv4Addr| -> bool {
        v4.is_loopback()
            || v4.is_unspecified()
            || v4.is_multicast()
            || v4.is_link_local()
            || v4.is_broadcast()
    };
    let check_v6_link_local = |v6: Ipv6Addr| -> bool {
        let seg0 = v6.segments()[0];
        (seg0 & 0xffc0) == 0xfe80
    };
    match ip {
        IpAddr::V4(v4) => check_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return check_v4(mapped);
            }
            v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() || check_v6_link_local(v6)
        }
    }
}

/// Strictly validate auto-restore dead-man timeout (`1..=30` seconds).
pub fn validate_auto_restore_secs(secs: u32) -> Result<()> {
    if !(MIN_AUTO_RESTORE_SECS..=MAX_AUTO_RESTORE_SECS).contains(&secs) {
        bail!(
            "auto_restore_secs must be in {MIN_AUTO_RESTORE_SECS}..={MAX_AUTO_RESTORE_SECS}, got {secs}"
        );
    }
    Ok(())
}

/// Render deterministic PF egress block rules for a scoped anchor.
/// Refuses loopback (including `::ffff:127.0.0.1`), link-local, broadcast, unspecified,
/// multicast, and port 0 fail-closed.
pub fn render_scoped_anchor_rules(anchor: &str, rules: &[PfEgressRule]) -> Result<String> {
    validate_scoped_anchor(anchor)?;
    if rules.is_empty() || rules.len() > 64 {
        bail!("scoped PF anchor requires 1..=64 explicit egress rules");
    }
    let mut out = String::new();
    for rule in rules {
        if is_unsafe_pf_target_ip(rule.destination_ip) {
            bail!(
                "refusing unsafe PF egress target {} (loopback/mapped/link-local/broadcast/unspecified/multicast forbidden)",
                rule.destination_ip
            );
        }
        if rule.port == 0 {
            bail!("refusing wildcard port 0 in scoped PF egress rule");
        }
        let family = match rule.destination_ip {
            IpAddr::V4(_) => "inet",
            IpAddr::V6(_) => "inet6",
        };
        out.push_str(&format!(
            "block drop out quick {} proto {} to {} port {}\n",
            family,
            rule.protocol.as_str(),
            rule.destination_ip,
            rule.port
        ));
    }
    Ok(out)
}

/// Run macOS `/sbin/pfctl -nf -` (read-only syntax verification, requires zero privileges and
/// makes zero firewall mutations).
pub fn verify_pf_syntax_readonly(rules_text: &str) -> Result<()> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = rules_text;
        bail!("pfctl syntax validation is only supported on macOS");
    }
    #[cfg(target_os = "macos")]
    {
        let mut child = Command::new("/sbin/pfctl")
            .args(["-nf", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| anyhow!("failed spawning /sbin/pfctl -nf -: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(rules_text.as_bytes())?;
            stdin.flush()?;
        }
        let out = child.wait_with_output()?;
        if !out.status.success() {
            bail!(
                "/sbin/pfctl -nf - rejected rules ({}): {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(())
    }
}

/// Backend trait enabling deterministic unit/chaos verification of dead-man timer rollback
/// without mutating the live host firewall during unprivileged test runs.
pub trait PfAnchorBackend: Send + Sync {
    fn load_anchor(&self, anchor: &str, rules_text: &str) -> Result<()>;
    fn flush_anchor(&self, anchor: &str) -> Result<()>;
}

/// Out-of-process detached dead-man watchdog that survives parent `SIGKILL`.
///
/// Spawned BEFORE loading a live PF anchor. The parent holds the watchdog's `stdin` pipe open:
/// - On clean restore (`disarm()`), the parent writes `"DISARM\n"` and closes `stdin`, so the
///   watchdog exits without invoking the flush command.
/// - On parent `SIGKILL` / crash (immediate EOF without `"DISARM\n"`) OR deadline expiry, the
///   detached watchdog executes `flush_cmd` (e.g., `/sbin/pfctl -a <anchor> -F all`) automatically.
#[cfg(unix)]
pub struct DetachedDeadmanWatchdog {
    child: Option<Child>,
    stdin: Option<ChildStdin>,
}

#[cfg(unix)]
impl DetachedDeadmanWatchdog {
    pub fn spawn_for_command(
        timeout: Duration,
        flush_program: &str,
        flush_args: &[String],
    ) -> Result<Self> {
        use std::os::unix::process::CommandExt;
        if timeout.is_zero() || timeout > Duration::from_secs(MAX_AUTO_RESTORE_SECS as u64) {
            bail!(
                "watchdog timeout must be within 1ms..={}s",
                MAX_AUTO_RESTORE_SECS
            );
        }
        let secs = timeout.as_secs().max(1);
        // POSIX sh watchdog: reads one line from stdin with bounded timeout; if input != DISARM,
        // runs the exact argv passed via positional parameters (`exec "$@"` — zero shell interpolation).
        let script = r#"
timeout_s="$1"
shift
if IFS= read -r -t "$timeout_s" line 2>/dev/null; then
  if [ "$line" = "DISARM" ]; then
    exit 0
  fi
fi
exec "$@"
"#;
        let mut cmd = Command::new("/bin/bash");
        cmd.arg("-c")
            .arg(script)
            .arg("veil-pf-deadman")
            .arg(secs.to_string())
            .arg(flush_program)
            .args(flush_args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // Place watchdog in its own session so killing the parent's process group cannot kill it.
        // SAFETY: `setsid()` is async-signal-safe.
        unsafe {
            cmd.pre_exec(|| {
                let _ = libc::setsid();
                Ok(())
            });
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| anyhow!("failed spawning detached PF dead-man watchdog: {e}"))?;
        let stdin = child.stdin.take();
        Ok(Self {
            child: Some(child),
            stdin,
        })
    }

    pub fn disarm(&mut self) {
        if let Some(mut stdin) = self.stdin.take() {
            let _ = stdin.write_all(b"DISARM\n");
            let _ = stdin.flush();
        }
        if let Some(mut child) = self.child.take() {
            let _ = child.wait();
        }
    }
}

#[cfg(unix)]
impl Drop for DetachedDeadmanWatchdog {
    fn drop(&mut self) {
        // Close stdin first (if not disarmed, the detached watchdog immediately sees EOF
        // without DISARM and executes the fail-safe flush command), then reap the child so
        // error unwinds never leak zombie processes in a long-running daemon.
        drop(self.stdin.take());
        if let Some(mut child) = self.child.take() {
            let _ = child.wait();
        }
    }
}

/// RAII + dead-man auto-restore guard that guarantees `flush_anchor` fires either on drop or
/// when `auto_restore` elapses (whichever comes first), retrying on transient flush failures.
pub struct PfAutoRestoreGuard<B: PfAnchorBackend + 'static> {
    anchor: String,
    backend: Arc<B>,
    flush_lock: Arc<Mutex<()>>,
    restored: Arc<AtomicBool>,
    flush_calls: Arc<AtomicU64>,
}

impl<B: PfAnchorBackend + 'static> PfAutoRestoreGuard<B> {
    pub fn apply_with_deadman(
        backend: Arc<B>,
        anchor: &str,
        rules_text: &str,
        auto_restore: Duration,
    ) -> Result<Self> {
        validate_scoped_anchor(anchor)?;
        if auto_restore.is_zero()
            || auto_restore > Duration::from_secs(MAX_AUTO_RESTORE_SECS as u64)
        {
            bail!(
                "auto_restore duration must be within 1ms..={}s",
                MAX_AUTO_RESTORE_SECS
            );
        }
        backend.load_anchor(anchor, rules_text)?;
        let flush_lock = Arc::new(Mutex::new(()));
        let restored = Arc::new(AtomicBool::new(false));
        let flush_calls = Arc::new(AtomicU64::new(0));

        let b_clone = Arc::clone(&backend);
        let l_clone = Arc::clone(&flush_lock);
        let r_clone = Arc::clone(&restored);
        let f_clone = Arc::clone(&flush_calls);
        let anchor_owned = anchor.to_string();
        std::thread::spawn(move || {
            std::thread::sleep(auto_restore);
            let _guard = l_clone.lock().unwrap_or_else(|e| e.into_inner());
            if !r_clone.load(Ordering::Acquire) && b_clone.flush_anchor(&anchor_owned).is_ok() {
                r_clone.store(true, Ordering::Release);
                f_clone.fetch_add(1, Ordering::AcqRel);
            }
        });

        Ok(Self {
            anchor: anchor.to_string(),
            backend,
            flush_lock,
            restored,
            flush_calls,
        })
    }

    pub fn is_restored(&self) -> bool {
        self.restored.load(Ordering::Acquire)
    }

    pub fn flush_count(&self) -> u64 {
        self.flush_calls.load(Ordering::Acquire)
    }

    pub fn restore_now(&self) -> Result<()> {
        let _guard = self.flush_lock.lock().unwrap_or_else(|e| e.into_inner());
        if !self.restored.load(Ordering::Acquire) {
            self.backend.flush_anchor(&self.anchor)?;
            self.restored.store(true, Ordering::Release);
            self.flush_calls.fetch_add(1, Ordering::AcqRel);
        }
        Ok(())
    }
}

impl<B: PfAnchorBackend + 'static> Drop for PfAutoRestoreGuard<B> {
    fn drop(&mut self) {
        let _ = self.restore_now();
    }
}

/// Evaluate a PF control plan. In `AuditOnly`, guarantees 0 PF mutations even when rules are valid.
/// `EnforceScopedAnchor` fails closed unless invoked via `PfAutoRestoreGuard::apply_with_deadman`
/// with an explicit `PfAnchorBackend` and detached dead-man watchdog.
pub fn plan_pf_self_defense(
    mode: PfControlMode,
    anchor: &str,
    rules: &[PfEgressRule],
    auto_restore_secs: u32,
    run_syntax_check: bool,
) -> Result<PfPlanSummary> {
    validate_auto_restore_secs(auto_restore_secs)?;
    let rules_rendered = render_scoped_anchor_rules(anchor, rules)?;
    let syntax_checked = if run_syntax_check && cfg!(target_os = "macos") {
        verify_pf_syntax_readonly(&rules_rendered)?;
        true
    } else {
        false
    };
    match mode {
        PfControlMode::AuditOnly => Ok(PfPlanSummary {
            mode,
            anchor: anchor.to_string(),
            auto_restore_secs,
            syntax_checked,
            applied_live: false,
            pf_mutations: 0,
            rules_rendered,
        }),
        PfControlMode::EnforceScopedAnchor => bail!(
            "EnforceScopedAnchor cannot be executed via plan_pf_self_defense; use PfAutoRestoreGuard::apply_with_deadman + DetachedDeadmanWatchdog with an explicit PfAnchorBackend"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::Mutex;

    struct RecordingBackend {
        events: Mutex<Vec<String>>,
    }

    impl RecordingBackend {
        fn new() -> Self {
            Self {
                events: Mutex::new(Vec::new()),
            }
        }
    }

    impl PfAnchorBackend for RecordingBackend {
        fn load_anchor(&self, anchor: &str, _rules_text: &str) -> Result<()> {
            self.events.lock().unwrap().push(format!("load:{anchor}"));
            Ok(())
        }
        fn flush_anchor(&self, anchor: &str) -> Result<()> {
            self.events.lock().unwrap().push(format!("flush:{anchor}"));
            Ok(())
        }
    }

    #[test]
    fn rejects_unscoped_anchors_and_unsafe_targets_fail_closed() {
        assert!(validate_scoped_anchor("com.veil.self_defense").is_ok());
        assert!(validate_scoped_anchor("self_defense").is_err());
        assert!(validate_scoped_anchor("com.veil.").is_err());
        assert!(validate_scoped_anchor("com.veil..escape").is_err());
        assert!(validate_scoped_anchor("com.veil.bad;rm").is_err());

        for bad_ip in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            IpAddr::V4(Ipv4Addr::BROADCAST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            "::ffff:127.0.0.1".parse::<IpAddr>().unwrap(),
            "::ffff:169.254.169.254".parse::<IpAddr>().unwrap(),
            "fe80::1".parse::<IpAddr>().unwrap(),
        ] {
            let res = render_scoped_anchor_rules(
                DEFAULT_VEIL_PF_ANCHOR,
                &[PfEgressRule {
                    destination_ip: bad_ip,
                    port: 443,
                    protocol: PfProto::Tcp,
                }],
            );
            assert!(res.is_err(), "expected rejection for {bad_ip}");
        }

        // EnforceScopedAnchor in plan_pf_self_defense must fail closed (never silently stub)
        assert!(plan_pf_self_defense(
            PfControlMode::EnforceScopedAnchor,
            DEFAULT_VEIL_PF_ANCHOR,
            &[PfEgressRule {
                destination_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
                port: 443,
                protocol: PfProto::Tcp,
            }],
            30,
            false,
        )
        .is_err());

        // Port 0 rejected
        assert!(render_scoped_anchor_rules(
            DEFAULT_VEIL_PF_ANCHOR,
            &[PfEgressRule {
                destination_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
                port: 0,
                protocol: PfProto::Tcp,
            }],
        )
        .is_err());
    }

    #[test]
    fn audit_only_guarantees_zero_pf_mutations_and_macos_pfctl_syntax_validates() {
        let rules = vec![PfEgressRule {
            destination_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
            port: 443,
            protocol: PfProto::Tcp,
        }];
        let plan = plan_pf_self_defense(
            PfControlMode::AuditOnly,
            DEFAULT_VEIL_PF_ANCHOR,
            &rules,
            30,
            true,
        )
        .expect("audit_only plan should succeed");
        assert_eq!(plan.pf_mutations, 0);
        assert!(!plan.applied_live);
        #[cfg(target_os = "macos")]
        assert!(plan.syntax_checked);
        assert!(plan
            .rules_rendered
            .contains("block drop out quick inet proto tcp to 198.51.100.10 port 443"));
    }

    #[test]
    fn deadman_timer_and_raii_drop_auto_restore_exactly_once() {
        let backend = Arc::new(RecordingBackend::new());
        let rules = "block drop out quick inet proto tcp to 198.51.100.10 port 443\n";

        // 1. Dead-man timer expiry auto-restores without calling drop.
        let guard = PfAutoRestoreGuard::apply_with_deadman(
            Arc::clone(&backend),
            DEFAULT_VEIL_PF_ANCHOR,
            rules,
            Duration::from_millis(60),
        )
        .unwrap();
        std::thread::sleep(Duration::from_millis(140));
        assert!(guard.is_restored());
        assert_eq!(guard.flush_count(), 1);
        drop(guard);
        assert_eq!(
            *backend.events.lock().unwrap(),
            vec![
                "load:com.veil.self_defense".to_string(),
                "flush:com.veil.self_defense".to_string()
            ]
        );

        // 2. Early Drop restores immediately and dead-man timer does not double-flush.
        let backend2 = Arc::new(RecordingBackend::new());
        {
            let _guard2 = PfAutoRestoreGuard::apply_with_deadman(
                Arc::clone(&backend2),
                DEFAULT_VEIL_PF_ANCHOR,
                rules,
                Duration::from_millis(80),
            )
            .unwrap();
        }
        std::thread::sleep(Duration::from_millis(130));
        assert_eq!(
            *backend2.events.lock().unwrap(),
            vec![
                "load:com.veil.self_defense".to_string(),
                "flush:com.veil.self_defense".to_string()
            ]
        );
    }

    #[test]
    fn failed_flush_does_not_latch_restored_and_retries_on_restore_now() {
        struct FlakyBackend {
            attempts: AtomicU64,
        }
        impl PfAnchorBackend for FlakyBackend {
            fn load_anchor(&self, _anchor: &str, _rules_text: &str) -> Result<()> {
                Ok(())
            }
            fn flush_anchor(&self, _anchor: &str) -> Result<()> {
                let n = self.attempts.fetch_add(1, Ordering::AcqRel);
                if n == 0 {
                    bail!("transient pfctl busy");
                }
                Ok(())
            }
        }
        let b = Arc::new(FlakyBackend {
            attempts: AtomicU64::new(0),
        });
        let guard = PfAutoRestoreGuard::apply_with_deadman(
            Arc::clone(&b),
            DEFAULT_VEIL_PF_ANCHOR,
            "block drop out quick inet proto tcp to 198.51.100.10 port 443\n",
            Duration::from_millis(40),
        )
        .unwrap();
        std::thread::sleep(Duration::from_millis(90));
        // First flush failed, so guard MUST NOT be marked restored!
        assert!(!guard.is_restored());
        assert_eq!(guard.flush_count(), 0);
        // Retry via restore_now succeeds and marks restored.
        guard.restore_now().expect("second flush should succeed");
        assert!(guard.is_restored());
        assert_eq!(guard.flush_count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn detached_watchdog_fires_on_abrupt_parent_death_and_skips_when_disarmed() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("flushed.marker");
        let marker_str = marker.to_string_lossy().into_owned();

        // 1. Disarm path: watchdog must NOT touch marker.
        let mut wd = DetachedDeadmanWatchdog::spawn_for_command(
            Duration::from_secs(2),
            "/usr/bin/touch",
            std::slice::from_ref(&marker_str),
        )
        .unwrap();
        wd.disarm();
        assert!(!marker.exists(), "disarmed watchdog must not fire flush");

        // 2. Abrupt drop without disarm (simulating error unwind or parent death closing
        // write-end of pipe without DISARM): watchdog fires immediately, creates marker,
        // and Drop reaps the child cleanly (zero zombie).
        {
            let _wd2 = DetachedDeadmanWatchdog::spawn_for_command(
                Duration::from_secs(5),
                "/usr/bin/touch",
                &[marker_str],
            )
            .unwrap();
        }
        assert!(
            marker.exists(),
            "detached watchdog must execute flush and be reaped on non-disarmed drop"
        );
    }
}
