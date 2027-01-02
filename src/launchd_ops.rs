//! macOS `launchd` LaunchAgent & least-privilege System `LaunchDaemon` lifecycle management,
//! XML-safe plist rendering/validation, Spotlight/Time Machine log-directory hygiene, and
//! bounded log rotation (`Lv 43` / `Lv 55`).
//!
//! Security boundaries:
//! - Strictly separates non-root `LaunchAgent` (`~/Library/LaunchAgents/<label>.plist`, `Hub`/`Agent`)
//!   from pre-login least-privilege `LaunchDaemon` (`/Library/LaunchDaemons/<label>.plist`, `SystemDaemon`).
//! - Enforces strict `com.veil.` label allowlisting (`[A-Za-z0-9._-]+`, no path traversal).
//! - Rejects privileged daemon principals (`root`, `0`, `wheel`, `admin`) fail-closed and requires
//!   explicit non-root `UserName` (plus optional non-privileged `GroupName`) for `SystemDaemon`.
//! - Rejects non-loopback socket activation bindings fail-closed via structural plist parsing.
//! - Uses `O_NOFOLLOW`, bounded single-FD reads, and `create_new` + `rename` atomic writes.
//! - Mutations (`install`, `uninstall`) default to dry-run and require explicit `--apply`
//!   (and `SystemDaemon --apply` additionally refuses non-root execution).

use anyhow::{anyhow, Context, Result};
use ring::digest::{digest, SHA256};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

pub const MAX_PLIST_BYTES: u64 = 256 * 1024;
const MAX_XML_DEPTH: usize = 32;

static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LaunchdDomain {
    /// Per-user non-root LaunchAgent (`~/Library/LaunchAgents/<label>.plist`)
    #[default]
    LaunchAgent,
    /// Pre-login least-privilege System LaunchDaemon (`/Library/LaunchDaemons/<label>.plist`)
    SystemDaemon,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LaunchdRole {
    /// Mac mini always-on hub (user LaunchAgent: socket activation + L2 UDS + BFT audit rotation)
    Hub,
    /// MacBook mobile workstation agent gateway (least-privilege user LaunchAgent)
    Agent,
    /// Mac mini pre-login least-privilege System LaunchDaemon (`/Library/LaunchDaemons`)
    SystemDaemon,
}

impl LaunchdRole {
    pub fn domain(self) -> LaunchdDomain {
        match self {
            Self::Hub | Self::Agent => LaunchdDomain::LaunchAgent,
            Self::SystemDaemon => LaunchdDomain::SystemDaemon,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LaunchdProfileSpec {
    pub role: LaunchdRole,
    pub label: String,
    pub binary_path: PathBuf,
    pub config_path: PathBuf,
    pub state_dir: PathBuf,
    pub log_dir: PathBuf,
    pub listen_addr: SocketAddr,
    pub handoff_socket: PathBuf,
    pub l2_alert_uds: Option<PathBuf>,
    pub throttle_interval_secs: u32,
    #[serde(default)]
    pub run_as_user: Option<String>,
    #[serde(default)]
    pub run_as_group: Option<String>,
    #[serde(default)]
    pub startup_retry_attempts: Option<u32>,
    #[serde(default)]
    pub startup_retry_backoff_ms: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LaunchdValidationReport {
    pub domain: LaunchdDomain,
    pub label: String,
    pub plist_path: String,
    pub plutil_checked: bool,
    pub plutil_ok: bool,
    pub checks_passed: Vec<String>,
    pub errors: Vec<String>,
    pub valid: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LogRotationReport {
    pub log_dir: String,
    pub rotated_files: Vec<String>,
    pub skipped_files: Vec<String>,
    pub max_bytes: u64,
    pub keep_generations: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LaunchdActionReport {
    pub action: String,
    pub label: String,
    pub applied: bool,
    pub plist_path: String,
    pub commands: Vec<String>,
    pub detail: String,
}

pub fn validate_veil_label(label: &str) -> Result<()> {
    if !label.starts_with("com.veil.") || label.len() > 96 || label.contains("..") {
        return Err(anyhow!(
            "launchd label must start with `com.veil.`, be <= 96 chars, and contain no `..`: {label}"
        ));
    }
    if !label
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(anyhow!(
            "launchd label contains invalid characters: {label}"
        ));
    }
    Ok(())
}

fn contains_control_chars(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f) || s.chars().any(|c| c.is_control())
}

fn validate_safe_absolute_path(name: &str, path: &Path) -> Result<()> {
    let s = path
        .to_str()
        .ok_or_else(|| anyhow!("{name} must be valid UTF-8"))?;
    if !path.is_absolute() || !s.starts_with('/') {
        return Err(anyhow!(
            "{name} must be an absolute path starting with `/`: {}",
            path.display()
        ));
    }
    if contains_control_chars(s) {
        return Err(anyhow!("{name} contains forbidden control characters"));
    }
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(anyhow!(
            "{name} must not contain `..` path traversal components: {}",
            path.display()
        ));
    }
    Ok(())
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

const FORBIDDEN_DAEMON_USERS: &[&str] = &["root", "0", "wheel", "admin"];
const FORBIDDEN_DAEMON_GROUPS: &[&str] = &["root", "0", "wheel", "admin"];

fn validate_daemon_principal(field: &str, value: &str, forbidden: &[&str]) -> Result<()> {
    if value.is_empty() {
        return Err(anyhow!("{field} must not be empty"));
    }
    if contains_control_chars(value) {
        return Err(anyhow!("{field} contains forbidden control characters"));
    }
    let lowered = value.to_ascii_lowercase();
    if forbidden.contains(&lowered.as_str()) {
        return Err(anyhow!(
            "refusing privileged {field} `{value}` for least-privilege SystemDaemon"
        ));
    }
    let bytes = value.as_bytes();
    if bytes.len() > 32 {
        return Err(anyhow!(
            "{field} exceeds maximum length of 32 ASCII characters: {value}"
        ));
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first == b'_') {
        return Err(anyhow!(
            "{field} must match ASCII [a-z_][a-z0-9._-]{{0,31}}: {value}"
        ));
    }
    if !bytes[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(anyhow!(
            "{field} must match ASCII [a-z_][a-z0-9._-]{{0,31}}: {value}"
        ));
    }
    Ok(())
}

pub fn validate_daemon_user(user: &str) -> Result<()> {
    validate_daemon_principal("UserName", user, FORBIDDEN_DAEMON_USERS)
}

pub fn validate_daemon_group(group: &str) -> Result<()> {
    validate_daemon_principal("GroupName", group, FORBIDDEN_DAEMON_GROUPS)
}

pub fn validate_spec(spec: &LaunchdProfileSpec) -> Result<()> {
    validate_veil_label(&spec.label)?;
    if !spec.listen_addr.ip().is_loopback() {
        return Err(anyhow!(
            "refusing non-loopback launchd socket activation address {}",
            spec.listen_addr
        ));
    }
    if spec.listen_addr.port() == 0 {
        return Err(anyhow!(
            "launchd socket activation requires an explicit non-zero port"
        ));
    }
    if spec.throttle_interval_secs == 0 || spec.throttle_interval_secs > 300 {
        return Err(anyhow!("throttle_interval_secs must be in 1..=300"));
    }
    if let Some(attempts) = spec.startup_retry_attempts {
        if !(1..=60).contains(&attempts) {
            return Err(anyhow!("startup_retry_attempts must be in 1..=60"));
        }
    }
    if let Some(backoff_ms) = spec.startup_retry_backoff_ms {
        if !(100..=30_000).contains(&backoff_ms) {
            return Err(anyhow!("startup_retry_backoff_ms must be in 100..=30000"));
        }
    }
    for (name, path) in [
        ("binary_path", &spec.binary_path),
        ("config_path", &spec.config_path),
        ("state_dir", &spec.state_dir),
        ("log_dir", &spec.log_dir),
        ("handoff_socket", &spec.handoff_socket),
    ] {
        validate_safe_absolute_path(name, path)?;
    }
    if let Some(uds) = &spec.l2_alert_uds {
        validate_safe_absolute_path("l2_alert_uds", uds)?;
    }
    match spec.role {
        LaunchdRole::Hub | LaunchdRole::Agent => {
            if spec.run_as_user.is_some() || spec.run_as_group.is_some() {
                return Err(anyhow!(
                    "LaunchAgent roles (hub/agent) must not set run_as_user or run_as_group"
                ));
            }
        }
        LaunchdRole::SystemDaemon => {
            let user = spec.run_as_user.as_deref().ok_or_else(|| {
                anyhow!("SystemDaemon role requires explicit non-root run_as_user")
            })?;
            validate_daemon_user(user)?;
            if let Some(group) = spec.run_as_group.as_deref() {
                validate_daemon_group(group)?;
            }
        }
    }
    Ok(())
}

/// Render a hardened, XML-escaped macOS LaunchAgent or pre-login System LaunchDaemon plist.
///
/// Key hardening properties:
/// - `KeepAlive -> SuccessfulExit = false` (auto-recovers on crash / `SIGKILL`, respects clean stop)
/// - `Umask = 63` (`0o077`, owner-only files by default)
/// - `Sockets.veil_proxy_http` bound strictly to loopback (`127.0.0.1` / `::1`)
/// - For `Hub` / `Agent` (`LaunchAgent`): sets `LimitLoadToSessionType` and omits `UserName`/`GroupName`.
/// - For `SystemDaemon` (`/Library/LaunchDaemons`): omits `LimitLoadToSessionType` (enabling
///   pre-login auto-start after reboot/power outage) and emits explicit non-root `UserName`
///   (and optional `GroupName`) so `launchd` drops privileges before exec.
pub fn render_launchd_plist(spec: &LaunchdProfileSpec) -> Result<String> {
    validate_spec(spec)?;
    let sock_family = if spec.listen_addr.is_ipv6() {
        "IPv6"
    } else {
        "IPv4"
    };
    let sock_node = spec.listen_addr.ip().to_string();
    let stdout_log = spec.log_dir.join(format!("{}.stdout.log", spec.label));
    let stderr_log = spec.log_dir.join(format!("{}.stderr.log", spec.label));

    let mut args = vec![
        spec.binary_path.to_string_lossy().into_owned(),
        "serve".to_owned(),
        "--config".to_owned(),
        spec.config_path.to_string_lossy().into_owned(),
        "--handoff-socket".to_owned(),
        spec.handoff_socket.to_string_lossy().into_owned(),
    ];
    if let Some(uds) = &spec.l2_alert_uds {
        args.push("--l2-alert-uds".to_owned());
        args.push(uds.to_string_lossy().into_owned());
    }
    if let Some(attempts) = spec.startup_retry_attempts {
        args.push("--startup-retry-attempts".to_owned());
        args.push(attempts.to_string());
    }
    if let Some(backoff_ms) = spec.startup_retry_backoff_ms {
        args.push("--startup-retry-backoff-ms".to_owned());
        args.push(backoff_ms.to_string());
    }
    let args_xml: String = args
        .iter()
        .map(|a| format!("    <string>{}</string>\n", xml_escape(a)))
        .collect();

    let scope_header_xml = match spec.role {
        LaunchdRole::Hub => concat!(
            "  <key>LimitLoadToSessionType</key>\n",
            "  <array>\n",
            "    <string>Aqua</string>\n",
            "    <string>Background</string>\n",
            "  </array>\n"
        )
        .to_owned(),
        LaunchdRole::Agent => {
            "  <key>LimitLoadToSessionType</key><string>Aqua</string>\n".to_owned()
        }
        LaunchdRole::SystemDaemon => {
            let user = spec
                .run_as_user
                .as_deref()
                .ok_or_else(|| anyhow!("SystemDaemon requires run_as_user"))?;
            let mut s = format!(
                "  <key>UserName</key><string>{}</string>\n",
                xml_escape(user)
            );
            if let Some(group) = spec.run_as_group.as_deref() {
                s.push_str(&format!(
                    "  <key>GroupName</key><string>{}</string>\n",
                    xml_escape(group)
                ));
            }
            s
        }
    };

    Ok(format!(
        concat!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
            "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n",
            "<plist version=\"1.0\">\n",
            "<dict>\n",
            "  <key>Label</key><string>{label}</string>\n",
            "{scope_header_xml}",
            "  <key>ProgramArguments</key>\n",
            "  <array>\n",
            "{args_xml}",
            "  </array>\n",
            "  <key>WorkingDirectory</key><string>{state_dir}</string>\n",
            "  <key>StandardOutPath</key><string>{stdout_log}</string>\n",
            "  <key>StandardErrorPath</key><string>{stderr_log}</string>\n",
            "  <key>Umask</key><integer>63</integer>\n",
            "  <key>RunAtLoad</key><true/>\n",
            "  <key>KeepAlive</key>\n",
            "  <dict>\n",
            "    <key>SuccessfulExit</key><false/>\n",
            "  </dict>\n",
            "  <key>ThrottleInterval</key><integer>{throttle}</integer>\n",
            "  <key>ProcessType</key><string>Standard</string>\n",
            "  <key>Sockets</key>\n",
            "  <dict>\n",
            "    <key>veil_proxy_http</key>\n",
            "    <dict>\n",
            "      <key>SockType</key><string>stream</string>\n",
            "      <key>SockFamily</key><string>{sock_family}</string>\n",
            "      <key>SockNodeName</key><string>{sock_node}</string>\n",
            "      <key>SockServiceName</key><string>{port}</string>\n",
            "    </dict>\n",
            "  </dict>\n",
            "</dict>\n",
            "</plist>\n"
        ),
        label = xml_escape(&spec.label),
        scope_header_xml = scope_header_xml,
        args_xml = args_xml,
        state_dir = xml_escape(&spec.state_dir.to_string_lossy()),
        stdout_log = xml_escape(&stdout_log.to_string_lossy()),
        stderr_log = xml_escape(&stderr_log.to_string_lossy()),
        throttle = spec.throttle_interval_secs,
        sock_family = sock_family,
        sock_node = xml_escape(&sock_node),
        port = spec.listen_addr.port(),
    ))
}

fn unique_tmp_suffix() -> String {
    let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut rnd = [0u8; 8];
    let rng = SystemRandom::new();
    if rng.fill(&mut rnd).is_err() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        rnd = nanos.to_le_bytes();
    }
    format!("{}.{}.{}", std::process::id(), seq, hex::encode(rnd))
}

/// Read a regular non-symlink file from a single `O_NOFOLLOW` descriptor with a strict byte cap.
fn read_regular_file_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let meta =
        fs::symlink_metadata(path).with_context(|| format!("stat file {}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(anyhow!(
            "refusing symlink or non-regular file {}",
            path.display()
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = opts
        .open(path)
        .with_context(|| format!("open file {}", path.display()))?;
    let fmeta = file.metadata()?;
    if !fmeta.is_file() {
        return Err(anyhow!("refusing non-regular file {}", path.display()));
    }
    if fmeta.len() > max_bytes {
        return Err(anyhow!(
            "file {} exceeds {max_bytes} byte limit",
            path.display()
        ));
    }
    let mut buf = Vec::with_capacity(fmeta.len().min(max_bytes) as usize);
    file.take(max_bytes + 1)
        .read_to_end(&mut buf)
        .with_context(|| format!("read file {}", path.display()))?;
    if buf.len() as u64 > max_bytes {
        return Err(anyhow!(
            "file {} exceeds {max_bytes} byte limit",
            path.display()
        ));
    }
    Ok(buf)
}

/// Atomically write a plist file (`0644`) using `create_new` + `O_NOFOLLOW` + `sync_all` + `rename`,
/// refusing symlink parent directories or symlink destination paths.
pub fn write_plist_atomic(dst: &Path, bytes: &[u8]) -> Result<()> {
    write_plist_atomic_with_owner(dst, bytes, None)
}

fn write_plist_atomic_with_owner(
    dst: &Path,
    bytes: &[u8],
    owner: Option<(u32, u32)>,
) -> Result<()> {
    #[cfg(not(unix))]
    let _ = owner;

    let parent = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    match fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(anyhow!(
                    "refusing symlink or non-directory parent {}",
                    parent.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(parent)?;
        }
        Err(e) => return Err(e.into()),
    }
    let parent_meta = fs::symlink_metadata(parent)?;
    if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
        return Err(anyhow!(
            "refusing symlink or non-directory parent {}",
            parent.display()
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(dst) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(anyhow!(
                "refusing to overwrite symlink or non-regular plist {}",
                dst.display()
            ));
        }
    }
    let name = dst
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("invalid plist filename {}", dst.display()))?;
    let tmp = parent.join(format!(".{name}.{}.tmp", unique_tmp_suffix()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o644)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut file = opts
        .open(&tmp)
        .with_context(|| format!("create temp plist {}", tmp.display()))?;
    let write_res = (|| -> Result<()> {
        #[cfg(unix)]
        if let Some((uid, gid)) = owner {
            std::os::unix::fs::fchown(&file, Some(uid), Some(gid))
                .with_context(|| format!("fchown {uid}:{gid} on temp plist {}", tmp.display()))?;
        }
        #[cfg(unix)]
        file.set_permissions(fs::Permissions::from_mode(0o644))?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, dst) {
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    Ok(())
}

/// Ensure a state/log directory is owner-only (`0700`), not a symlink, excluded from Spotlight
/// (`.metadata_never_index`), and excluded from Time Machine on macOS (`tmutil addexclusion`).
pub fn harden_service_dir(dir: &Path) -> Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(anyhow!(
                    "refusing symlink or non-directory service dir {}",
                    dir.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            #[cfg(unix)]
            {
                let mut b = fs::DirBuilder::new();
                b.recursive(true).mode(0o700);
                b.create(dir)?;
            }
            #[cfg(not(unix))]
            fs::create_dir_all(dir)?;
        }
        Err(e) => return Err(e.into()),
    }
    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(anyhow!(
            "refusing symlink or non-directory service dir {}",
            dir.display()
        ));
    }
    #[cfg(unix)]
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;

    let no_index = dir.join(".metadata_never_index");
    if let Ok(m) = fs::symlink_metadata(&no_index) {
        if m.file_type().is_symlink() || !m.is_file() {
            return Err(anyhow!(
                "refusing symlink .metadata_never_index at {}",
                no_index.display()
            ));
        }
    } else {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        let f = opts.open(&no_index)?;
        #[cfg(unix)]
        f.set_permissions(fs::Permissions::from_mode(0o600))?;
    }

    #[cfg(target_os = "macos")]
    {
        if Path::new("/usr/bin/tmutil").exists() {
            let _ = Command::new("/usr/bin/tmutil")
                .arg("addexclusion")
                .arg("--")
                .arg(dir)
                .output();
        }
    }
    Ok(())
}

/// Strip XML `<!-- ... -->` comments strictly (rejecting unclosed comments).
fn strip_xml_comments(input: &str) -> Result<String> {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);
        let after_open = &rest[start + 4..];
        let Some(end) = after_open.find("-->") else {
            return Err(anyhow!("unclosed XML comment in plist"));
        };
        rest = &after_open[end + 3..];
    }
    out.push_str(rest);
    Ok(out)
}

fn unescape_xml(s: &str) -> Result<String> {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let Some(semi) = after.find(';') else {
            return Err(anyhow!("unterminated XML entity in plist"));
        };
        let ent = &after[..semi];
        match ent {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                let cp = u32::from_str_radix(&ent[2..], 16)
                    .map_err(|_| anyhow!("invalid hex XML entity &{ent};"))?;
                let ch = char::from_u32(cp)
                    .ok_or_else(|| anyhow!("invalid Unicode scalar in &{ent};"))?;
                out.push(ch);
            }
            _ if ent.starts_with('#') => {
                let cp = ent[1..]
                    .parse::<u32>()
                    .map_err(|_| anyhow!("invalid decimal XML entity &{ent};"))?;
                let ch = char::from_u32(cp)
                    .ok_or_else(|| anyhow!("invalid Unicode scalar in &{ent};"))?;
                out.push(ch);
            }
            _ => return Err(anyhow!("unsupported XML entity &{ent};")),
        }
        rest = &after[semi + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

struct XmlPlistParser<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> XmlPlistParser<'a> {
    fn new(src: &'a str) -> Self {
        Self { src, pos: 0 }
    }

    fn rem(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn skip_ws(&mut self) {
        let bytes = self.src.as_bytes();
        while self.pos < bytes.len() && bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn skip_prolog(&mut self) -> Result<()> {
        loop {
            self.skip_ws();
            let rem = self.rem();
            if rem.starts_with("<?") {
                let end = rem
                    .find("?>")
                    .ok_or_else(|| anyhow!("unclosed XML processing instruction"))?;
                self.pos += end + 2;
            } else if rem.starts_with("<!DOCTYPE") {
                let end = rem
                    .find('>')
                    .ok_or_else(|| anyhow!("unclosed DOCTYPE declaration"))?;
                let inner = &rem["<!DOCTYPE".len()..end];
                if inner.contains('[')
                    || inner.contains('<')
                    || inner.to_ascii_uppercase().contains("<!ENTITY")
                {
                    return Err(anyhow!(
                        "XML DOCTYPE internal DTD subset or ENTITY declaration is rejected"
                    ));
                }
                self.pos += end + 1;
            } else {
                break;
            }
        }
        Ok(())
    }

    fn read_tag(&mut self) -> Result<(String, bool, bool)> {
        self.skip_ws();
        let rem = self.rem();
        if !rem.starts_with('<') {
            return Err(anyhow!("expected XML tag at byte offset {}", self.pos));
        }
        let end = rem
            .find('>')
            .ok_or_else(|| anyhow!("unclosed XML tag at byte offset {}", self.pos))?;
        let inner = rem[1..end].trim();
        self.pos += end + 1;
        if let Some(closing) = inner.strip_prefix('/') {
            let name = closing.trim().to_owned();
            return Ok((name, true, false));
        }
        let self_closing = inner.ends_with('/');
        let body = if self_closing {
            inner[..inner.len() - 1].trim()
        } else {
            inner
        };
        let name = body
            .split_whitespace()
            .next()
            .ok_or_else(|| anyhow!("empty XML tag"))?
            .to_owned();
        Ok((name, false, self_closing))
    }

    fn read_text_until_close(&mut self, expected_tag: &str) -> Result<String> {
        let rem = self.rem();
        let close_needle = format!("</{expected_tag}>");
        let end = rem
            .find(&close_needle)
            .ok_or_else(|| anyhow!("missing closing </{expected_tag}> tag"))?;
        let raw_text = &rem[..end];
        if raw_text.contains('<') {
            return Err(anyhow!("unexpected nested tag inside <{expected_tag}>"));
        }
        self.pos += end + close_needle.len();
        unescape_xml(raw_text)
    }

    fn parse_value(&mut self, depth: usize) -> Result<Value> {
        if depth > MAX_XML_DEPTH {
            return Err(anyhow!("plist XML nesting exceeds max depth"));
        }
        let (tag, is_close, self_closing) = self.read_tag()?;
        if is_close {
            return Err(anyhow!("unexpected closing tag </{tag}>"));
        }
        match tag.as_str() {
            "true" => {
                if !self_closing {
                    let text = self.read_text_until_close("true")?;
                    if !text.trim().is_empty() {
                        return Err(anyhow!("<true> must be empty"));
                    }
                }
                Ok(Value::Bool(true))
            }
            "false" => {
                if !self_closing {
                    let text = self.read_text_until_close("false")?;
                    if !text.trim().is_empty() {
                        return Err(anyhow!("<false> must be empty"));
                    }
                }
                Ok(Value::Bool(false))
            }
            "string" => {
                if self_closing {
                    Ok(Value::String(String::new()))
                } else {
                    Ok(Value::String(self.read_text_until_close("string")?))
                }
            }
            "integer" => {
                if self_closing {
                    return Err(anyhow!("empty <integer/> element"));
                }
                let text = self.read_text_until_close("integer")?;
                let n: i64 = text
                    .trim()
                    .parse()
                    .map_err(|_| anyhow!("invalid <integer> value: {}", text.trim()))?;
                Ok(Value::Number(Number::from(n)))
            }
            "real" => {
                if self_closing {
                    return Err(anyhow!("empty <real/> element"));
                }
                let text = self.read_text_until_close("real")?;
                let f: f64 = text
                    .trim()
                    .parse()
                    .map_err(|_| anyhow!("invalid <real> value: {}", text.trim()))?;
                let num = Number::from_f64(f)
                    .ok_or_else(|| anyhow!("non-finite <real> value in plist"))?;
                Ok(Value::Number(num))
            }
            "array" => {
                if self_closing {
                    return Ok(Value::Array(Vec::new()));
                }
                let mut items = Vec::new();
                loop {
                    self.skip_ws();
                    if self.rem().starts_with("</array>") {
                        self.pos += "</array>".len();
                        break;
                    }
                    items.push(self.parse_value(depth + 1)?);
                }
                Ok(Value::Array(items))
            }
            "dict" => {
                if self_closing {
                    return Ok(Value::Object(Map::new()));
                }
                let mut map = Map::new();
                loop {
                    self.skip_ws();
                    if self.rem().starts_with("</dict>") {
                        self.pos += "</dict>".len();
                        break;
                    }
                    let (ktag, kclose, kself) = self.read_tag()?;
                    if kclose || kself || ktag != "key" {
                        return Err(anyhow!("expected <key> in <dict>, found <{ktag}>"));
                    }
                    let key = self.read_text_until_close("key")?;
                    if map.contains_key(&key) {
                        return Err(anyhow!("duplicate plist <dict> key: {key}"));
                    }
                    let val = self.parse_value(depth + 1)?;
                    map.insert(key, val);
                }
                Ok(Value::Object(map))
            }
            other => Err(anyhow!("unsupported plist XML element <{other}>")),
        }
    }
}

/// Pure-Rust strict XML plist parser (strips XML comments and validates tag structure).
fn parse_xml_plist_to_json(xml: &str) -> Result<Value> {
    let cleaned = strip_xml_comments(xml)?;
    let mut parser = XmlPlistParser::new(&cleaned);
    parser.skip_prolog()?;
    let (root_tag, is_close, self_closing) = parser.read_tag()?;
    if is_close || self_closing || root_tag != "plist" {
        return Err(anyhow!("expected root <plist> element"));
    }
    let val = parser.parse_value(0)?;
    let (end_tag, end_close, _) = parser.read_tag()?;
    if !end_close || end_tag != "plist" {
        return Err(anyhow!("expected closing </plist> tag"));
    }
    parser.skip_ws();
    if !parser.rem().is_empty() {
        return Err(anyhow!("unexpected trailing content after </plist>"));
    }
    Ok(val)
}

#[cfg(target_os = "macos")]
fn lint_plist_bytes_via_plutil(bytes: &[u8]) -> Result<()> {
    let mut child = Command::new("/usr/bin/plutil")
        .args(["-lint", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("execute /usr/bin/plutil -lint -")?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| anyhow!("failed to open stdin for plutil -lint"))?;
    let output = std::thread::scope(|s| -> Result<std::process::Output> {
        let writer = s.spawn(move || -> std::io::Result<()> {
            stdin.write_all(bytes)?;
            stdin.flush()?;
            drop(stdin);
            Ok(())
        });
        let out = child
            .wait_with_output()
            .context("wait for /usr/bin/plutil -lint")?;
        let _ = writer.join();
        Ok(out)
    })?;
    if !output.status.success() {
        let msg = String::from_utf8_lossy(&output.stdout);
        let err = String::from_utf8_lossy(&output.stderr);
        let detail = if !err.trim().is_empty() {
            err.trim().to_owned()
        } else {
            msg.trim().to_owned()
        };
        return Err(anyhow!("plutil -lint failed: {detail}"));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn convert_plist_bytes_via_plutil(bytes: &[u8]) -> Result<Value> {
    let mut child = Command::new("/usr/bin/plutil")
        .args(["-convert", "json", "-o", "-", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("execute /usr/bin/plutil -convert json -o - -")?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| anyhow!("failed to open stdin for plutil"))?;
    let output = std::thread::scope(|s| -> Result<std::process::Output> {
        let writer = s.spawn(move || -> std::io::Result<()> {
            stdin.write_all(bytes)?;
            stdin.flush()?;
            drop(stdin);
            Ok(())
        });
        let out = child
            .wait_with_output()
            .context("wait for /usr/bin/plutil")?;
        let _ = writer.join();
        Ok(out)
    })?;
    if !output.status.success() {
        let msg = String::from_utf8_lossy(&output.stdout);
        let err = String::from_utf8_lossy(&output.stderr);
        let detail = if !err.trim().is_empty() {
            err.trim().to_owned()
        } else {
            msg.trim().to_owned()
        };
        return Err(anyhow!("plutil -convert json failed: {detail}"));
    }
    let val: Value =
        serde_json::from_slice(&output.stdout).context("parse JSON emitted by plutil")?;
    Ok(val)
}

const ALLOWED_SOCKET_KEYS: &[&str] = &["SockType", "SockFamily", "SockNodeName", "SockServiceName"];

const ALLOWED_PROCESS_TYPES: &[&str] = &["Background", "Standard", "Adaptive", "Interactive"];

fn validate_socket_entry(
    sock_name: &str,
    entry: &Value,
    loopback_nodes: &mut Vec<String>,
    errors: &mut Vec<String>,
) {
    let Some(obj) = entry.as_object() else {
        errors.push(format!(
            "Sockets.{sock_name} must be a dictionary of socket options"
        ));
        return;
    };
    for key in obj.keys() {
        if !ALLOWED_SOCKET_KEYS.contains(&key.as_str()) {
            if key == "SockPathName" {
                errors.push(format!(
                    "Sockets.{sock_name} uses disallowed key SockPathName instead of loopback SockNodeName"
                ));
            } else {
                errors.push(format!(
                    "disallowed socket key rejected in Sockets.{sock_name}: {key}"
                ));
            }
        }
    }
    if let Some(sock_type) = obj.get("SockType") {
        if sock_type.as_str() != Some("stream") {
            errors.push(format!(
                "invalid SockType in Sockets.{sock_name}: expected \"stream\""
            ));
        }
    }
    let node_family = match obj.get("SockNodeName").and_then(Value::as_str) {
        Some("127.0.0.1") => {
            loopback_nodes.push(format!("{sock_name}=127.0.0.1"));
            Some("IPv4")
        }
        Some("::1") => {
            loopback_nodes.push(format!("{sock_name}=::1"));
            Some("IPv6")
        }
        Some(node) => {
            errors.push(format!(
                "non-loopback SockNodeName rejected in Sockets.{sock_name}: {node}"
            ));
            None
        }
        None => {
            errors.push(format!(
                "missing SockNodeName in Sockets.{sock_name} stanza"
            ));
            None
        }
    };
    if let Some(sock_family) = obj.get("SockFamily") {
        match sock_family.as_str() {
            Some(family @ ("IPv4" | "IPv6")) => {
                if let Some(expected_family) = node_family {
                    if family != expected_family {
                        errors.push(format!(
                            "SockFamily mismatch in Sockets.{sock_name}: SockFamily={family} does not match SockNodeName family {expected_family}"
                        ));
                    }
                }
            }
            _ => {
                errors.push(format!(
                    "invalid SockFamily in Sockets.{sock_name}: expected \"IPv4\" or \"IPv6\""
                ));
            }
        }
    }
    match obj.get("SockServiceName").and_then(Value::as_str) {
        Some(port_str) => match port_str.parse::<u16>() {
            Ok(port) if port >= 1 && port_str == port.to_string() => {}
            _ => {
                errors.push(format!(
                    "invalid SockServiceName in Sockets.{sock_name}: expected port string in 1..=65535, got {port_str:?}"
                ));
            }
        },
        None => {
            errors.push(format!(
                "missing string SockServiceName in Sockets.{sock_name} stanza"
            ));
        }
    }
}

const ALLOWED_TOP_LEVEL_KEYS: &[&str] = &[
    "Label",
    "LimitLoadToSessionType",
    "ProgramArguments",
    "WorkingDirectory",
    "StandardOutPath",
    "StandardErrorPath",
    "Umask",
    "RunAtLoad",
    "KeepAlive",
    "ThrottleInterval",
    "ProcessType",
    "Sockets",
];

const ALLOWED_DAEMON_TOP_LEVEL_KEYS: &[&str] = &[
    "Label",
    "UserName",
    "GroupName",
    "ProgramArguments",
    "WorkingDirectory",
    "StandardOutPath",
    "StandardErrorPath",
    "Umask",
    "RunAtLoad",
    "KeepAlive",
    "ThrottleInterval",
    "ProcessType",
    "Sockets",
];

fn validate_plist_value(
    root: &Value,
    plist_path: &Path,
    domain: LaunchdDomain,
    plutil_checked: bool,
    plutil_ok: bool,
    mut checks_passed: Vec<String>,
    mut errors: Vec<String>,
) -> LaunchdValidationReport {
    let mut label = String::new();
    let Some(dict) = root.as_object() else {
        errors.push("plist root must be a dictionary".to_owned());
        return LaunchdValidationReport {
            domain,
            label,
            plist_path: plist_path.display().to_string(),
            plutil_checked,
            plutil_ok,
            checks_passed,
            valid: false,
            errors,
        };
    };

    // 0. Strict domain-specific top-level key allowlist (rejects Program, EnvironmentVariables,
    // RootDirectory, InetdCompatibility, StartCalendarInterval, StartInterval, WatchPaths,
    // QueueDirectories, and any unapproved launchd directives fail-closed; LaunchAgent also
    // rejects UserName/GroupName, while SystemDaemon explicitly rejects LimitLoadToSessionType).
    let allowlist = match domain {
        LaunchdDomain::LaunchAgent => ALLOWED_TOP_LEVEL_KEYS,
        LaunchdDomain::SystemDaemon => ALLOWED_DAEMON_TOP_LEVEL_KEYS,
    };
    for key in dict.keys() {
        if !allowlist.contains(&key.as_str()) {
            if domain == LaunchdDomain::SystemDaemon && key == "LimitLoadToSessionType" {
                errors.push(
                    "disallowed top-level plist key rejected: LimitLoadToSessionType (forbidden in SystemDaemon plist; blocks pre-login boot startup)".to_owned(),
                );
            } else {
                errors.push(format!("disallowed top-level plist key rejected: {key}"));
            }
        }
    }

    // 1. Label
    match dict.get("Label").and_then(Value::as_str) {
        Some(l) => {
            label = l.to_owned();
            if let Err(err) = validate_veil_label(l) {
                errors.push(err.to_string());
            } else {
                checks_passed.push(format!("label_allowed:{l}"));
            }
        }
        None => errors.push("missing string Label".to_owned()),
    }

    // 1b. SystemDaemon least-privilege principal & pre-login invariants
    if domain == LaunchdDomain::SystemDaemon {
        if !dict.contains_key("LimitLoadToSessionType") {
            checks_passed.push("pre_login_no_session_type_limit".to_owned());
        }
        match dict.get("UserName") {
            Some(Value::String(user)) => match validate_daemon_user(user) {
                Ok(()) => checks_passed.push(format!("non_root_user:{user}")),
                Err(err) => errors.push(err.to_string()),
            },
            Some(_) => errors.push("SystemDaemon UserName must be a string".to_owned()),
            None => errors.push("SystemDaemon requires non-root string UserName".to_owned()),
        }
        if let Some(group_val) = dict.get("GroupName") {
            match group_val.as_str() {
                Some(group) => match validate_daemon_group(group) {
                    Ok(()) => checks_passed.push(format!("non_privileged_group:{group}")),
                    Err(err) => errors.push(err.to_string()),
                },
                None => errors.push("SystemDaemon GroupName must be a string".to_owned()),
            }
        }
        if dict.get("RunAtLoad").and_then(Value::as_bool) == Some(true) {
            checks_passed.push("run_at_load_enabled".to_owned());
        } else {
            errors
                .push("SystemDaemon requires RunAtLoad=true for pre-login boot startup".to_owned());
        }
    }

    // 2. Sockets.*.SockNodeName (every socket entry must be strictly loopback)
    match dict.get("Sockets").and_then(Value::as_object) {
        Some(sockets) if !sockets.is_empty() => {
            let mut loopback_nodes = Vec::new();
            let err_before = errors.len();
            for (sock_name, sock_val) in sockets {
                if let Some(arr) = sock_val.as_array() {
                    if arr.is_empty() {
                        errors.push(format!("Sockets.{sock_name} array must not be empty"));
                    }
                    for item in arr {
                        validate_socket_entry(sock_name, item, &mut loopback_nodes, &mut errors);
                    }
                } else {
                    validate_socket_entry(sock_name, sock_val, &mut loopback_nodes, &mut errors);
                }
            }
            if errors.len() == err_before && !loopback_nodes.is_empty() {
                checks_passed.push(format!(
                    "loopback_socket_activation:{}",
                    loopback_nodes.join(",")
                ));
            }
        }
        _ => errors.push("missing or empty Sockets dictionary".to_owned()),
    }

    // 3. Umask == 63 (0o077)
    if dict.get("Umask").and_then(Value::as_i64) == Some(63) {
        checks_passed.push("umask_077_enforced".to_owned());
    } else {
        errors.push("missing hardened Umask=63 (0o077)".to_owned());
    }

    // 4. KeepAlive (strict inner key allowlist: SuccessfulExit=false only)
    match dict.get("KeepAlive").and_then(Value::as_object) {
        Some(ka) => {
            let mut ka_ok = true;
            for k in ka.keys() {
                if k != "SuccessfulExit" {
                    errors.push(format!("disallowed KeepAlive key rejected: {k}"));
                    ka_ok = false;
                }
            }
            if ka.get("SuccessfulExit").and_then(Value::as_bool) != Some(false) {
                errors.push("missing KeepAlive SuccessfulExit=false".to_owned());
                ka_ok = false;
            }
            if ka_ok {
                checks_passed.push("crash_only_keepalive".to_owned());
            }
        }
        None => {
            errors.push("missing KeepAlive SuccessfulExit=false".to_owned());
        }
    }

    // 5. ProgramArguments (non-empty string array, safe absolute argv[0], no control chars)
    match dict.get("ProgramArguments").and_then(Value::as_array) {
        Some(args) if !args.is_empty() => {
            let mut args_ok = true;
            for (idx, item) in args.iter().enumerate() {
                match item.as_str() {
                    Some(s) if !s.is_empty() && !contains_control_chars(s) => {
                        if idx == 0 {
                            if let Err(err) =
                                validate_safe_absolute_path("ProgramArguments[0]", Path::new(s))
                            {
                                errors.push(err.to_string());
                                args_ok = false;
                            }
                        }
                    }
                    _ => {
                        errors.push(format!(
                            "ProgramArguments[{idx}] must be a non-empty string without control chars"
                        ));
                        args_ok = false;
                    }
                }
            }
            if args_ok {
                checks_passed.push("program_arguments_valid".to_owned());
            }
        }
        _ => errors.push("missing or empty ProgramArguments array".to_owned()),
    }

    // 6. StandardOutPath, StandardErrorPath, WorkingDirectory (if present: absolute safe paths)
    for path_key in ["WorkingDirectory", "StandardOutPath", "StandardErrorPath"] {
        if let Some(val) = dict.get(path_key) {
            match val.as_str() {
                Some(path_str) => {
                    if let Err(err) = validate_safe_absolute_path(path_key, Path::new(path_str)) {
                        errors.push(err.to_string());
                    } else {
                        checks_passed.push(format!("{path_key}_valid"));
                    }
                }
                None => {
                    errors.push(format!("{path_key} must be a string absolute path"));
                }
            }
        }
    }

    // 7. ThrottleInterval (if present: integer in 1..=300)
    if let Some(val) = dict.get("ThrottleInterval") {
        match val.as_i64() {
            Some(n) if (1..=300).contains(&n) => {
                checks_passed.push(format!("throttle_interval_valid:{n}"));
            }
            _ => {
                errors.push("ThrottleInterval must be an integer in 1..=300".to_owned());
            }
        }
    }

    // 8. ProcessType (if present: Background / Standard / Adaptive / Interactive)
    if let Some(val) = dict.get("ProcessType") {
        match val.as_str() {
            Some(pt) if ALLOWED_PROCESS_TYPES.contains(&pt) => {
                checks_passed.push(format!("process_type_valid:{pt}"));
            }
            _ => {
                errors.push(
                    "ProcessType must be one of Background, Standard, Adaptive, Interactive"
                        .to_owned(),
                );
            }
        }
    }

    LaunchdValidationReport {
        domain,
        label,
        plist_path: plist_path.display().to_string(),
        plutil_checked,
        plutil_ok,
        checks_passed,
        valid: errors.is_empty() && plutil_ok,
        errors,
    }
}

pub fn validate_plist_bytes_for_domain(
    bytes: &[u8],
    plist_path: &Path,
    domain: LaunchdDomain,
) -> Result<LaunchdValidationReport> {
    let mut checks_passed = Vec::new();
    let mut errors = Vec::new();

    if bytes.starts_with(b"bplist") {
        errors
            .push("binary plist format (bplist) is rejected; UTF-8 XML plist required".to_owned());
        return Ok(LaunchdValidationReport {
            domain,
            label: String::new(),
            plist_path: plist_path.display().to_string(),
            plutil_checked: false,
            plutil_ok: false,
            checks_passed,
            valid: false,
            errors,
        });
    }

    let xml_parsed = match std::str::from_utf8(bytes)
        .map_err(|e| anyhow!("plist is not valid UTF-8: {e}"))
        .and_then(parse_xml_plist_to_json)
    {
        Ok(v) => {
            checks_passed.push("strict_xml_plist_ok".to_owned());
            v
        }
        Err(err) => {
            errors.push(err.to_string());
            return Ok(LaunchdValidationReport {
                domain,
                label: String::new(),
                plist_path: plist_path.display().to_string(),
                plutil_checked: false,
                plutil_ok: false,
                checks_passed,
                valid: false,
                errors,
            });
        }
    };

    #[cfg(target_os = "macos")]
    let (plutil_checked, plutil_ok) = if Path::new("/usr/bin/plutil").exists() {
        let mut ok = true;
        match lint_plist_bytes_via_plutil(bytes) {
            Ok(()) => checks_passed.push("plutil_lint_ok".to_owned()),
            Err(err) => {
                errors.push(err.to_string());
                ok = false;
            }
        }
        match convert_plist_bytes_via_plutil(bytes) {
            Ok(plutil_val) if plutil_val == xml_parsed => {
                checks_passed.push("plutil_json_ok".to_owned());
            }
            Ok(_) => {
                errors.push(
                    "plutil JSON conversion diverged from strict XML plist parser".to_owned(),
                );
                ok = false;
            }
            Err(err) => {
                errors.push(err.to_string());
                ok = false;
            }
        }
        (true, ok)
    } else {
        (false, true)
    };

    #[cfg(not(target_os = "macos"))]
    let (plutil_checked, plutil_ok) = (false, true);

    Ok(validate_plist_value(
        &xml_parsed,
        plist_path,
        domain,
        plutil_checked,
        plutil_ok,
        checks_passed,
        errors,
    ))
}

pub fn validate_plist_bytes(bytes: &[u8], plist_path: &Path) -> Result<LaunchdValidationReport> {
    validate_plist_bytes_for_domain(bytes, plist_path, LaunchdDomain::LaunchAgent)
}

pub fn validate_daemon_plist_bytes(
    bytes: &[u8],
    plist_path: &Path,
) -> Result<LaunchdValidationReport> {
    validate_plist_bytes_for_domain(bytes, plist_path, LaunchdDomain::SystemDaemon)
}

/// Validate an existing launchd plist file against a specific domain using a single bounded
/// `O_NOFOLLOW` read and structural plist parsing (`/usr/bin/plutil -lint` + `-convert json`
/// on macOS, strict XML parser with comment stripping elsewhere).
pub fn validate_plist_file_for_domain(
    plist_path: &Path,
    domain: LaunchdDomain,
) -> Result<LaunchdValidationReport> {
    let bytes = read_regular_file_bounded(plist_path, MAX_PLIST_BYTES)?;
    validate_plist_bytes_for_domain(&bytes, plist_path, domain)
}

/// Validate an existing non-root LaunchAgent plist file.
pub fn validate_plist_file(plist_path: &Path) -> Result<LaunchdValidationReport> {
    validate_plist_file_for_domain(plist_path, LaunchdDomain::LaunchAgent)
}

/// Validate an existing least-privilege System LaunchDaemon plist file.
pub fn validate_daemon_plist_file(plist_path: &Path) -> Result<LaunchdValidationReport> {
    validate_plist_file_for_domain(plist_path, LaunchdDomain::SystemDaemon)
}

fn ensure_absent_or_regular_file(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(anyhow!(
                    "refusing symlink or non-regular file during log rotation: {}",
                    path.display()
                ));
            }
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

fn parse_backup_generation(file_name: &str) -> Option<(&str, usize)> {
    let (base, suffix) = file_name.rsplit_once('.')?;
    if !(base.ends_with(".log") || base.ends_with(".jsonl")) {
        return None;
    }
    if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let gen: usize = suffix.parse().ok()?;
    (gen >= 1).then_some((base, gen))
}

fn recreate_or_harden_rotated_log(path: &Path) -> Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    match opts.open(path) {
        Ok(mut fresh) => {
            #[cfg(unix)]
            fresh.set_permissions(fs::Permissions::from_mode(0o600))?;
            fresh.flush()?;
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            let mut existing_opts = OpenOptions::new();
            existing_opts.read(true);
            #[cfg(unix)]
            existing_opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
            let existing = existing_opts.open(path).with_context(|| {
                format!("open concurrently recreated log file {}", path.display())
            })?;
            let emeta = existing.metadata()?;
            if !emeta.is_file() {
                return Err(anyhow!(
                    "recreated log path is not a regular file: {}",
                    path.display()
                ));
            }
            #[cfg(unix)]
            if (emeta.permissions().mode() & 0o777) != 0o600 {
                existing.set_permissions(fs::Permissions::from_mode(0o600))?;
            }
            Ok(())
        }
        Err(err) => Err(err.into()),
    }
}

/// Rotate regular `.log` / `.jsonl` files exceeding `max_bytes`, keeping `keep_generations`
/// numbered backups (`.1` .. `.N`), pruning any stale backups beyond `keep_generations`,
/// enforcing `0600` on rotated `.1` and recreated log files, and rejecting symlinks/directories.
pub fn rotate_logs(
    log_dir: &Path,
    max_bytes: u64,
    keep_generations: usize,
) -> Result<LogRotationReport> {
    if max_bytes < 1024 {
        return Err(anyhow!("max_bytes must be >= 1024"));
    }
    if !(1..=20).contains(&keep_generations) {
        return Err(anyhow!("keep_generations must be in 1..=20"));
    }
    let dir_meta = fs::symlink_metadata(log_dir)?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err(anyhow!("refusing symlink log_dir {}", log_dir.display()));
    }

    let mut log_candidates: Vec<(PathBuf, String, u64)> = Vec::new();
    let mut excess_backups: Vec<PathBuf> = Vec::new();

    for entry in fs::read_dir(log_dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };

        if let Some((_, gen)) = parse_backup_generation(name) {
            if gen > keep_generations {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(anyhow!(
                        "refusing symlink or non-regular excess backup {}",
                        path.display()
                    ));
                }
                excess_backups.push(path);
            }
            continue;
        }

        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        if name.ends_with(".log") || name.ends_with(".jsonl") {
            let owned_name = name.to_owned();
            log_candidates.push((path, owned_name, meta.len()));
        }
    }

    let mut rotated_files = Vec::new();
    let mut skipped_files = Vec::new();

    for (path, name, len) in log_candidates {
        if len <= max_bytes {
            skipped_files.push(name);
            continue;
        }

        // Shift generations backwards: .(N-1) -> .N with non-symlink/non-dir checks and error propagation.
        for gen in (1..keep_generations).rev() {
            let src = log_dir.join(format!("{name}.{gen}"));
            let dst = log_dir.join(format!("{name}.{}", gen + 1));
            if ensure_absent_or_regular_file(&src)? {
                let _ = ensure_absent_or_regular_file(&dst)?;
                fs::rename(&src, &dst).with_context(|| {
                    format!(
                        "rename log generation {} -> {}",
                        src.display(),
                        dst.display()
                    )
                })?;
            }
        }

        let first = log_dir.join(format!("{name}.1"));
        let _ = ensure_absent_or_regular_file(&first)?;
        fs::rename(&path, &first)
            .with_context(|| format!("rotate {} -> {}", path.display(), first.display()))?;

        // Enforce 0600 on rotated .1 via O_NOFOLLOW | O_NONBLOCK + fchmod.
        #[cfg(unix)]
        {
            let mut ropts = OpenOptions::new();
            ropts
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
            let rotated_fd = ropts
                .open(&first)
                .with_context(|| format!("open rotated log {}", first.display()))?;
            let rmeta = rotated_fd.metadata()?;
            if !rmeta.is_file() {
                return Err(anyhow!(
                    "rotated path is not a regular file: {}",
                    first.display()
                ));
            }
            if (rmeta.permissions().mode() & 0o777) != 0o600 {
                rotated_fd.set_permissions(fs::Permissions::from_mode(0o600))?;
            }
        }

        // Recreate fresh owner-only log file (or harden an already-recreated regular file on race).
        recreate_or_harden_rotated_log(&path)?;
        rotated_files.push(name);
    }

    // Remove all existing backups beyond keep_generations (e.g. .4, .5, ...).
    for stale in excess_backups {
        if ensure_absent_or_regular_file(&stale)? {
            fs::remove_file(&stale)
                .with_context(|| format!("remove excess backup {}", stale.display()))?;
        }
    }

    Ok(LogRotationReport {
        log_dir: log_dir.display().to_string(),
        rotated_files,
        skipped_files,
        max_bytes,
        keep_generations,
    })
}

pub fn user_launch_agent_path(label: &str) -> Result<PathBuf> {
    validate_veil_label(label)?;
    let home = std::env::var_os("HOME").ok_or_else(|| anyhow!("HOME is not set"))?;
    Ok(PathBuf::from(home)
        .join("Library")
        .join("LaunchAgents")
        .join(format!("{label}.plist")))
}

pub fn system_launch_daemon_path(label: &str) -> Result<PathBuf> {
    validate_veil_label(label)?;
    Ok(PathBuf::from("/Library")
        .join("LaunchDaemons")
        .join(format!("{label}.plist")))
}

/// Install or dry-run a least-privilege pre-login System LaunchDaemon
/// (`/Library/LaunchDaemons/<label>.plist`, `launchctl bootstrap system`).
///
/// Defaults to dry-run (`apply = false`). Even when `apply = true`, refuses non-root execution
/// fail-closed so tests and unprivileged callers never touch `/Library/LaunchDaemons` or the
/// macOS `system` launchd domain.
pub fn install_launch_daemon(source_plist: &Path, apply: bool) -> Result<LaunchdActionReport> {
    let source_str = source_plist
        .to_str()
        .ok_or_else(|| anyhow!("source_plist must be valid UTF-8"))?;
    if contains_control_chars(source_str) {
        return Err(anyhow!(
            "source_plist contains forbidden control characters"
        ));
    }
    let bytes = read_regular_file_bounded(source_plist, MAX_PLIST_BYTES)?;
    let validation = validate_daemon_plist_bytes(&bytes, source_plist)?;
    if !validation.valid {
        return Err(anyhow!(
            "refusing to install invalid SystemDaemon plist: {}",
            validation.errors.join("; ")
        ));
    }
    let dst = system_launch_daemon_path(&validation.label)?;
    let dst_str = dst
        .to_str()
        .ok_or_else(|| anyhow!("LaunchDaemon destination path must be valid UTF-8"))?;
    let src_q = shell_single_quote(source_str);
    let dst_q = shell_single_quote(dst_str);
    let commands = vec![
        format!("sudo install -o root -g wheel -m 0644 {src_q} {dst_q}"),
        format!("sudo /bin/launchctl bootstrap system {dst_q}"),
    ];
    if !apply {
        return Ok(LaunchdActionReport {
            action: "install_system_daemon".to_owned(),
            label: validation.label,
            applied: false,
            plist_path: dst.display().to_string(),
            commands,
            detail: "dry-run only (pass --apply as root on target macOS host to install and bootstrap SystemDaemon)"
                .to_owned(),
        });
    }
    #[cfg(not(target_os = "macos"))]
    {
        Err(anyhow!(
            "launchctl bootstrap system is only supported on macOS"
        ))
    }
    #[cfg(target_os = "macos")]
    {
        if current_uid() != 0 {
            return Err(anyhow!(
                "refusing SystemDaemon --apply without root privileges (uid=0); run dry-run without --apply"
            ));
        }
        let daemons_dir = dst
            .parent()
            .ok_or_else(|| anyhow!("LaunchDaemon destination has no parent directory"))?;
        let dir_meta = fs::symlink_metadata(daemons_dir)
            .with_context(|| format!("stat LaunchDaemons directory {}", daemons_dir.display()))?;
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
            return Err(anyhow!(
                "refusing symlink or non-directory {}",
                daemons_dir.display()
            ));
        }
        if let Ok(meta) = fs::symlink_metadata(&dst) {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(anyhow!(
                    "refusing symlink or non-regular LaunchDaemon destination {}",
                    dst.display()
                ));
            }
        }
        write_plist_atomic_with_owner(&dst, &bytes, Some((0, 0)))?;
        let out = Command::new("/bin/launchctl")
            .args(["bootstrap", "system", &dst.to_string_lossy()])
            .output()
            .context("execute /bin/launchctl bootstrap system")?;
        if !out.status.success() {
            return Err(anyhow!(
                "launchctl bootstrap system failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(LaunchdActionReport {
            action: "install_system_daemon".to_owned(),
            label: validation.label,
            applied: true,
            plist_path: dst.display().to_string(),
            commands,
            detail: "SystemDaemon installed and bootstrapped in system domain".to_owned(),
        })
    }
}

/// Uninstall or dry-run a System LaunchDaemon (`launchctl bootout system/<label>` + plist removal).
/// Defaults to dry-run (`apply = false`) and refuses non-root `--apply` fail-closed.
pub fn uninstall_launch_daemon(label: &str, apply: bool) -> Result<LaunchdActionReport> {
    validate_veil_label(label)?;
    let dst = system_launch_daemon_path(label)?;
    let target = format!("system/{label}");
    let commands = vec![
        format!("sudo /bin/launchctl bootout {target}"),
        format!("sudo rm -f {}", dst.display()),
    ];
    if !apply {
        return Ok(LaunchdActionReport {
            action: "uninstall_system_daemon".to_owned(),
            label: label.to_owned(),
            applied: false,
            plist_path: dst.display().to_string(),
            commands,
            detail: "dry-run only (pass --apply as root on target macOS host to bootout and remove SystemDaemon)"
                .to_owned(),
        });
    }
    #[cfg(not(target_os = "macos"))]
    {
        Err(anyhow!(
            "launchctl bootout system is only supported on macOS"
        ))
    }
    #[cfg(target_os = "macos")]
    {
        if current_uid() != 0 {
            return Err(anyhow!(
                "refusing SystemDaemon uninstall --apply without root privileges (uid=0); run dry-run without --apply"
            ));
        }
        if let Some(daemons_dir) = dst.parent() {
            if let Ok(meta) = fs::symlink_metadata(daemons_dir) {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(anyhow!(
                        "refusing symlink LaunchDaemons directory {}",
                        daemons_dir.display()
                    ));
                }
            }
        }
        let _ = Command::new("/bin/launchctl")
            .args(["bootout", &target])
            .output();
        if let Ok(meta) = fs::symlink_metadata(&dst) {
            if !meta.file_type().is_symlink() && meta.is_file() {
                fs::remove_file(&dst)?;
            }
        }
        Ok(LaunchdActionReport {
            action: "uninstall_system_daemon".to_owned(),
            label: label.to_owned(),
            applied: true,
            plist_path: dst.display().to_string(),
            commands,
            detail: "SystemDaemon booted out and plist removed".to_owned(),
        })
    }
}

#[cfg(unix)]
fn current_uid() -> u32 {
    unsafe { libc::geteuid() }
}

/// Install or dry-run a non-root macOS LaunchAgent (`launchctl bootstrap gui/<uid>`).
/// Reads and validates the source plist from a single bounded `O_NOFOLLOW` descriptor before
/// atomically installing the exact validated bytes.
pub fn install_launch_agent(source_plist: &Path, apply: bool) -> Result<LaunchdActionReport> {
    let source_str = source_plist
        .to_str()
        .ok_or_else(|| anyhow!("source_plist must be valid UTF-8"))?;
    if contains_control_chars(source_str) {
        return Err(anyhow!(
            "source_plist contains forbidden control characters"
        ));
    }
    let bytes = read_regular_file_bounded(source_plist, MAX_PLIST_BYTES)?;
    let validation = validate_plist_bytes(&bytes, source_plist)?;
    if !validation.valid {
        return Err(anyhow!(
            "refusing to install invalid plist: {}",
            validation.errors.join("; ")
        ));
    }
    let dst = user_launch_agent_path(&validation.label)?;
    let dst_str = dst
        .to_str()
        .ok_or_else(|| anyhow!("LaunchAgent destination path must be valid UTF-8"))?;
    if contains_control_chars(dst_str) {
        return Err(anyhow!(
            "LaunchAgent destination path contains forbidden control characters"
        ));
    }
    #[cfg(unix)]
    let domain = format!("gui/{}", current_uid());
    #[cfg(not(unix))]
    let domain = "gui/0".to_owned();

    let src_q = shell_single_quote(source_str);
    let dst_q = shell_single_quote(dst_str);
    let commands = vec![
        format!("install -m 0644 {src_q} {dst_q}"),
        format!("/bin/launchctl bootstrap {domain} {dst_q}"),
    ];
    if !apply {
        return Ok(LaunchdActionReport {
            action: "install".to_owned(),
            label: validation.label,
            applied: false,
            plist_path: dst.display().to_string(),
            commands,
            detail: "dry-run only (pass --apply to install and bootstrap LaunchAgent)".to_owned(),
        });
    }
    #[cfg(not(target_os = "macos"))]
    {
        Err(anyhow!("launchctl bootstrap is only supported on macOS"))
    }
    #[cfg(target_os = "macos")]
    {
        let agents_dir = dst
            .parent()
            .ok_or_else(|| anyhow!("LaunchAgent destination has no parent directory"))?;
        if let Some(lib_dir) = agents_dir.parent() {
            if let Ok(lib_meta) = fs::symlink_metadata(lib_dir) {
                if lib_meta.file_type().is_symlink() || !lib_meta.is_dir() {
                    return Err(anyhow!(
                        "refusing symlink Library directory {}",
                        lib_dir.display()
                    ));
                }
            }
        }
        match fs::symlink_metadata(agents_dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(anyhow!(
                        "refusing symlink LaunchAgents directory {}",
                        agents_dir.display()
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir_all(agents_dir)?;
            }
            Err(e) => return Err(e.into()),
        }
        if let Ok(meta) = fs::symlink_metadata(&dst) {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(anyhow!(
                    "refusing symlink or non-regular LaunchAgent destination {}",
                    dst.display()
                ));
            }
        }
        write_plist_atomic(&dst, &bytes)?;
        let out = Command::new("/bin/launchctl")
            .args(["bootstrap", &domain, &dst.to_string_lossy()])
            .output()
            .context("execute /bin/launchctl bootstrap")?;
        if !out.status.success() {
            return Err(anyhow!(
                "launchctl bootstrap failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(LaunchdActionReport {
            action: "install".to_owned(),
            label: validation.label,
            applied: true,
            plist_path: dst.display().to_string(),
            commands,
            detail: "LaunchAgent installed and bootstrapped".to_owned(),
        })
    }
}

/// Uninstall or dry-run a non-root macOS LaunchAgent (`launchctl bootout` + plist removal).
pub fn uninstall_launch_agent(label: &str, apply: bool) -> Result<LaunchdActionReport> {
    validate_veil_label(label)?;
    let dst = user_launch_agent_path(label)?;
    #[cfg(unix)]
    let target = format!("gui/{}/{label}", current_uid());
    #[cfg(not(unix))]
    let target = format!("gui/0/{label}");

    let commands = vec![
        format!("/bin/launchctl bootout {target}"),
        format!("rm -f {}", dst.display()),
    ];
    if !apply {
        return Ok(LaunchdActionReport {
            action: "uninstall".to_owned(),
            label: label.to_owned(),
            applied: false,
            plist_path: dst.display().to_string(),
            commands,
            detail: "dry-run only (pass --apply to bootout and remove LaunchAgent)".to_owned(),
        });
    }
    #[cfg(not(target_os = "macos"))]
    {
        Err(anyhow!("launchctl bootout is only supported on macOS"))
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(agents_dir) = dst.parent() {
            if let Ok(meta) = fs::symlink_metadata(agents_dir) {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(anyhow!(
                        "refusing symlink LaunchAgents directory {}",
                        agents_dir.display()
                    ));
                }
            }
        }
        let _ = Command::new("/bin/launchctl")
            .args(["bootout", &target])
            .output();
        if let Ok(meta) = fs::symlink_metadata(&dst) {
            if !meta.file_type().is_symlink() && meta.is_file() {
                fs::remove_file(&dst)?;
            }
        }
        Ok(LaunchdActionReport {
            action: "uninstall".to_owned(),
            label: label.to_owned(),
            applied: true,
            plist_path: dst.display().to_string(),
            commands,
            detail: "LaunchAgent booted out and plist removed".to_owned(),
        })
    }
}

pub const SYSTEM_DAEMON_PACK_SCHEMA_VERSION: &str = "veil-systemdaemon-pack.v1";
pub const SYSTEM_DAEMON_MANIFEST_FILE: &str = "migration-manifest.json";
pub const SYSTEM_DAEMON_SHA256SUMS_FILE: &str = "SHA256SUMS";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SystemDaemonPackSpec {
    pub label: String,
    pub binary_path: PathBuf,
    pub config_path: PathBuf,
    pub state_dir: PathBuf,
    pub log_dir: PathBuf,
    pub listen_addr: SocketAddr,
    pub handoff_socket: PathBuf,
    pub l2_alert_uds: Option<PathBuf>,
    pub throttle_interval_secs: u32,
    pub run_as_user: String,
    pub run_as_group: String,
    pub service_uid: u32,
    pub service_gid: u32,
    pub startup_retry_attempts: u32,
    pub startup_retry_backoff_ms: u64,
    pub fallback_launch_agent_label: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemDaemonPrincipalSpec {
    pub user: String,
    pub group: String,
    pub uid: u32,
    pub gid: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemDaemonSocketSpec {
    pub socket_name: String,
    pub listen_addr: String,
    pub loopback_only: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemDaemonIsolatedPathsSpec {
    pub binary_path: String,
    pub config_path: String,
    pub state_dir: String,
    pub state_dir_mode: String,
    pub log_dir: String,
    pub log_dir_mode: String,
    pub handoff_socket: String,
    pub l2_alert_uds: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemDaemonAccountProvisioningSpec {
    pub instructions: Vec<String>,
    pub uid_gid_collision_precheck_commands: Vec<String>,
    pub create_group_commands: Vec<String>,
    pub create_user_commands: Vec<String>,
    pub verify_account_commands: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemDaemonPreflightInstallSpec {
    pub ordered_commands: Vec<String>,
    pub readiness_probe_url: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemDaemonBootNetworkRetrySpec {
    pub throttle_interval_secs: u32,
    pub startup_retry_attempts: u32,
    pub startup_retry_backoff_ms: u64,
    pub run_at_load: bool,
    pub keep_alive_successful_exit: bool,
    pub loopback_socket_activation: bool,
    pub specification: String,
    pub verification_steps: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemDaemonRollbackSpec {
    pub fallback_launch_agent_label: String,
    pub atomic_uninstall_commands: Vec<String>,
    pub zero_remnant_verification_commands: Vec<String>,
    pub launch_agent_fallback_recovery_commands: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemDaemonMigrationManifest {
    pub schema_version: String,
    pub label: String,
    pub plist_file: String,
    pub target_install_path: String,
    pub principal: SystemDaemonPrincipalSpec,
    pub network_socket: SystemDaemonSocketSpec,
    pub isolated_paths: SystemDaemonIsolatedPathsSpec,
    pub account_provisioning: SystemDaemonAccountProvisioningSpec,
    pub preflight_and_install: SystemDaemonPreflightInstallSpec,
    pub boot_network_retry_spec: SystemDaemonBootNetworkRetrySpec,
    pub uninstall_and_rollback: SystemDaemonRollbackSpec,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SystemDaemonPackBuildReport {
    pub schema_version: String,
    pub out_dir: String,
    pub label: String,
    pub plist_file: String,
    pub manifest_file: String,
    pub sha256sums_file: String,
    pub files_sha256: Map<String, Value>,
    pub validation: SystemDaemonPackValidationReport,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SystemDaemonPackValidationReport {
    pub schema_version: String,
    pub pack_dir: String,
    pub label: String,
    pub plist_valid: bool,
    pub plutil_checked: bool,
    pub plutil_ok: bool,
    pub sha256sums_verified: bool,
    pub checks_passed: Vec<String>,
    pub errors: Vec<String>,
    pub valid: bool,
}

fn sha256_hex_bytes(bytes: &[u8]) -> String {
    hex::encode(digest(&SHA256, bytes).as_ref())
}

fn validate_daemon_service_uid_gid(uid: u32, gid: u32) -> Result<()> {
    if !(200..=65533).contains(&uid) {
        return Err(anyhow!(
            "service_uid must be a dedicated non-root UID in 200..=65533 (got {uid})"
        ));
    }
    if !(200..=65533).contains(&gid) {
        return Err(anyhow!(
            "service_gid must be a dedicated non-privileged GID in 200..=65533 (got {gid})"
        ));
    }
    Ok(())
}

fn contains_shell_metachar_or_whitespace(s: &str) -> bool {
    s.chars().any(|c| {
        c.is_whitespace()
            || matches!(
                c,
                ';' | '&'
                    | '|'
                    | '$'
                    | '`'
                    | '\''
                    | '"'
                    | '\\'
                    | '<'
                    | '>'
                    | '('
                    | ')'
                    | '*'
                    | '?'
                    | '['
                    | ']'
                    | '{'
                    | '}'
                    | '#'
                    | '~'
                    | '!'
            )
    })
}

fn validate_safe_pack_path(name: &str, path: &Path) -> Result<()> {
    validate_safe_absolute_path(name, path)?;
    let s = path
        .to_str()
        .ok_or_else(|| anyhow!("{name} must be valid UTF-8"))?;
    if contains_shell_metachar_or_whitespace(s) {
        return Err(anyhow!(
            "{name} contains forbidden whitespace or shell metacharacters: {}",
            path.display()
        ));
    }
    Ok(())
}

fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn is_forbidden_system_pack_path(path: &Path) -> bool {
    // ASCII-lowercased prefix check defends against case-insensitive APFS volumes
    // (e.g. `/LIBRARY/LAUNCHDAEMONS`, `/library/launchagents`, `/SYSTEM`, `/PRIVATE/ETC`).
    const FORBIDDEN_PREFIXES_LOWER: &[&str] = &[
        "/library/launchdaemons",
        "/library/launchagents",
        "/system",
        "/private/etc",
        "/etc",
    ];
    let lowered = PathBuf::from(path.to_string_lossy().to_ascii_lowercase());
    FORBIDDEN_PREFIXES_LOWER
        .iter()
        .any(|prefix| lowered == Path::new(prefix) || lowered.starts_with(prefix))
}

fn verify_pack_dir_not_under_protected_system_paths(dir: &Path) -> Result<()> {
    if is_forbidden_system_pack_path(dir) {
        return Err(anyhow!(
            "refusing SystemDaemon migration pack under protected system path {}",
            dir.display()
        ));
    }
    let abs_dir = if dir.is_absolute() {
        dir.to_path_buf()
    } else {
        std::env::current_dir()
            .context("resolve current_dir for migration pack path")?
            .join(dir)
    };
    if is_forbidden_system_pack_path(&abs_dir) {
        return Err(anyhow!(
            "refusing SystemDaemon migration pack under protected system path {}",
            abs_dir.display()
        ));
    }

    // Walk upward to the deepest existing ancestor (before create_dir_all) so symlinks
    // (including dangling symlinks pointing at /Library/LaunchDaemons, /System, or /private/etc)
    // are caught before creating any directory.
    let mut cur: &Path = &abs_dir;
    let mut missing_components = Vec::new();
    let existing_ancestor = loop {
        match fs::symlink_metadata(cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    let target = fs::read_link(cur)
                        .with_context(|| format!("read symlink {}", cur.display()))?;
                    let resolved_link = if target.is_absolute() {
                        target
                    } else {
                        cur.parent().unwrap_or_else(|| Path::new("/")).join(target)
                    };
                    if is_forbidden_system_pack_path(&resolved_link) {
                        return Err(anyhow!(
                            "refusing symlink ancestor {} pointing into protected system path {}",
                            cur.display(),
                            resolved_link.display()
                        ));
                    }
                }
                break cur;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Some(name) = cur.file_name() {
                    missing_components.push(name.to_os_string());
                }
                let Some(parent) = cur.parent() else {
                    return Err(anyhow!(
                        "no existing filesystem ancestor found for {}",
                        abs_dir.display()
                    ));
                };
                cur = parent;
            }
            Err(e) => return Err(e.into()),
        }
    };

    // Inspect all symlink ancestors above `existing_ancestor` as well (catches dangling or
    // multi-hop symlinks to protected paths even on non-macOS test hosts).
    let mut walk_anc = Some(existing_ancestor);
    while let Some(anc) = walk_anc {
        if let Ok(meta) = fs::symlink_metadata(anc) {
            if meta.file_type().is_symlink() {
                let target = fs::read_link(anc)
                    .with_context(|| format!("read symlink ancestor {}", anc.display()))?;
                let resolved_link = if target.is_absolute() {
                    target
                } else {
                    anc.parent().unwrap_or_else(|| Path::new("/")).join(target)
                };
                if is_forbidden_system_pack_path(&resolved_link) {
                    return Err(anyhow!(
                        "refusing symlink ancestor {} pointing into protected system path {}",
                        anc.display(),
                        resolved_link.display()
                    ));
                }
            }
        }
        walk_anc = anc.parent();
    }

    let canon_ancestor = fs::canonicalize(existing_ancestor).with_context(|| {
        format!(
            "canonicalize migration pack ancestor {}",
            existing_ancestor.display()
        )
    })?;
    let mut prospective = canon_ancestor.clone();
    for comp in missing_components.iter().rev() {
        prospective.push(comp);
    }
    if is_forbidden_system_pack_path(&canon_ancestor) || is_forbidden_system_pack_path(&prospective)
    {
        return Err(anyhow!(
            "refusing to use protected system path {} (resolved to {}) for SystemDaemon migration pack",
            dir.display(),
            prospective.display()
        ));
    }
    Ok(())
}

fn ensure_safe_pack_out_dir(out_dir: &Path) -> Result<PathBuf> {
    let s = out_dir
        .to_str()
        .ok_or_else(|| anyhow!("pack directory must be valid UTF-8"))?;
    if contains_control_chars(s) {
        return Err(anyhow!(
            "pack directory contains forbidden control characters"
        ));
    }
    if out_dir
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(anyhow!(
            "pack directory must not contain `..` traversal components: {}",
            out_dir.display()
        ));
    }
    verify_pack_dir_not_under_protected_system_paths(out_dir)?;
    match fs::symlink_metadata(out_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(anyhow!(
                    "refusing symlink or non-directory pack dir {}",
                    out_dir.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            #[cfg(unix)]
            {
                let mut b = fs::DirBuilder::new();
                b.recursive(true).mode(0o755);
                b.create(out_dir)?;
            }
            #[cfg(not(unix))]
            fs::create_dir_all(out_dir)?;
        }
        Err(e) => return Err(e.into()),
    }
    let meta = fs::symlink_metadata(out_dir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(anyhow!(
            "refusing symlink or non-directory pack dir {}",
            out_dir.display()
        ));
    }
    let canon_out = fs::canonicalize(out_dir)
        .with_context(|| format!("canonicalize pack dir {}", out_dir.display()))?;
    if is_forbidden_system_pack_path(&canon_out) {
        return Err(anyhow!(
            "refusing SystemDaemon migration pack resolved to protected system path {}",
            canon_out.display()
        ));
    }
    Ok(canon_out)
}

/// Pre-production `SystemDaemon` migration pack builder and offline dry-run validator (`Lv 62`).
///
/// Generates a self-contained, auditable deployment bundle (`<label>.plist`,
/// `migration-manifest.json`, and `SHA256SUMS`) into a caller-specified directory with ZERO
/// mutations to `/Library/LaunchDaemons`, `launchctl`, or host user/group databases.
pub struct SystemDaemonMigrationPack;

impl SystemDaemonMigrationPack {
    pub fn build(
        spec: &SystemDaemonPackSpec,
        out_dir: &Path,
    ) -> Result<SystemDaemonPackBuildReport> {
        build_system_daemon_migration_pack(spec, out_dir)
    }

    pub fn validate(dir: &Path) -> Result<SystemDaemonPackValidationReport> {
        validate_system_daemon_migration_pack(dir)
    }
}

pub fn build_system_daemon_migration_pack(
    spec: &SystemDaemonPackSpec,
    out_dir: &Path,
) -> Result<SystemDaemonPackBuildReport> {
    for (name, path) in [
        ("binary_path", &spec.binary_path),
        ("config_path", &spec.config_path),
        ("state_dir", &spec.state_dir),
        ("log_dir", &spec.log_dir),
        ("handoff_socket", &spec.handoff_socket),
    ] {
        validate_safe_pack_path(name, path)?;
    }
    if let Some(ref uds) = spec.l2_alert_uds {
        validate_safe_pack_path("l2_alert_uds", uds)?;
    }
    let canon_out_dir = ensure_safe_pack_out_dir(out_dir)?;
    validate_daemon_user(&spec.run_as_user)?;
    validate_daemon_group(&spec.run_as_group)?;
    validate_daemon_service_uid_gid(spec.service_uid, spec.service_gid)?;
    if spec.state_dir == spec.log_dir {
        return Err(anyhow!(
            "SystemDaemon migration pack requires isolated distinct state_dir and log_dir"
        ));
    }
    if !(1..=60).contains(&spec.startup_retry_attempts) {
        return Err(anyhow!("startup_retry_attempts must be in 1..=60"));
    }
    if !(100..=30_000).contains(&spec.startup_retry_backoff_ms) {
        return Err(anyhow!("startup_retry_backoff_ms must be in 100..=30000"));
    }

    let fallback_label = spec
        .fallback_launch_agent_label
        .clone()
        .unwrap_or_else(|| "com.veil.proxy.hub".to_owned());
    validate_veil_label(&fallback_label)?;

    let plist_spec = LaunchdProfileSpec {
        role: LaunchdRole::SystemDaemon,
        label: spec.label.clone(),
        binary_path: spec.binary_path.clone(),
        config_path: spec.config_path.clone(),
        state_dir: spec.state_dir.clone(),
        log_dir: spec.log_dir.clone(),
        listen_addr: spec.listen_addr,
        handoff_socket: spec.handoff_socket.clone(),
        l2_alert_uds: spec.l2_alert_uds.clone(),
        throttle_interval_secs: spec.throttle_interval_secs,
        run_as_user: Some(spec.run_as_user.clone()),
        run_as_group: Some(spec.run_as_group.clone()),
        startup_retry_attempts: Some(spec.startup_retry_attempts),
        startup_retry_backoff_ms: Some(spec.startup_retry_backoff_ms),
    };

    let plist_xml = render_launchd_plist(&plist_spec)?;
    let plist_file = format!("{}.plist", spec.label);
    let plist_out_path = canon_out_dir.join(&plist_file);
    let pre_validation = validate_daemon_plist_bytes(plist_xml.as_bytes(), &plist_out_path)?;
    if !pre_validation.valid {
        return Err(anyhow!(
            "generated SystemDaemon plist failed preflight validation: {}",
            pre_validation.errors.join("; ")
        ));
    }

    let target_install_path = system_launch_daemon_path(&spec.label)?
        .display()
        .to_string();
    let user = &spec.run_as_user;
    let group = &spec.run_as_group;
    let uid = spec.service_uid;
    let gid = spec.service_gid;
    let state_dir_s = spec.state_dir.display().to_string();
    let log_dir_s = spec.log_dir.display().to_string();
    let bin_s = spec.binary_path.display().to_string();
    let cfg_s = spec.config_path.display().to_string();
    let handoff_s = spec.handoff_socket.display().to_string();
    let l2_uds_s = spec.l2_alert_uds.as_ref().map(|p| p.display().to_string());
    let listen_s = spec.listen_addr.to_string();
    let health_url = format!("http://{listen_s}/healthz");

    let target_q = shell_single_quote(&target_install_path);
    let plist_file_q = shell_single_quote(&plist_file);
    let state_dir_q = shell_single_quote(&state_dir_s);
    let log_dir_q = shell_single_quote(&log_dir_s);
    let state_no_idx_q = shell_single_quote(&format!("{state_dir_s}/.metadata_never_index"));
    let log_no_idx_q = shell_single_quote(&format!("{log_dir_s}/.metadata_never_index"));
    let bin_q = shell_single_quote(&bin_s);
    let handoff_q = shell_single_quote(&handoff_s);
    let user_q = shell_single_quote(user);
    let group_q = shell_single_quote(group);
    let sys_target_q = shell_single_quote(&format!("system/{}", spec.label));
    let health_url_q = shell_single_quote(&health_url);

    let mut zero_remnant_cmds = vec![
        format!("! /bin/launchctl print {sys_target_q} >/dev/null 2>&1"),
        format!("test ! -e {target_q}"),
        format!("sudo /bin/rm -f {handoff_q}"),
        format!("test ! -S {handoff_q}"),
    ];
    if let Some(ref uds) = l2_uds_s {
        let uds_q = shell_single_quote(uds);
        zero_remnant_cmds.push(format!("sudo /bin/rm -f {uds_q}"));
        zero_remnant_cmds.push(format!("test ! -S {uds_q}"));
    }
    zero_remnant_cmds.push(format!(
        "! /usr/bin/pgrep -u {user_q} -f {bin_q} >/dev/null 2>&1"
    ));

    let manifest = SystemDaemonMigrationManifest {
        schema_version: SYSTEM_DAEMON_PACK_SCHEMA_VERSION.to_owned(),
        label: spec.label.clone(),
        plist_file: plist_file.clone(),
        target_install_path: target_install_path.clone(),
        principal: SystemDaemonPrincipalSpec {
            user: user.clone(),
            group: group.clone(),
            uid,
            gid,
        },
        network_socket: SystemDaemonSocketSpec {
            socket_name: "veil_proxy_http".to_owned(),
            listen_addr: listen_s.clone(),
            loopback_only: true,
        },
        isolated_paths: SystemDaemonIsolatedPathsSpec {
            binary_path: bin_s.clone(),
            config_path: cfg_s,
            state_dir: state_dir_s.clone(),
            state_dir_mode: "0700".to_owned(),
            log_dir: log_dir_s.clone(),
            log_dir_mode: "0700".to_owned(),
            handoff_socket: handoff_s,
            l2_alert_uds: l2_uds_s,
        },
        account_provisioning: SystemDaemonAccountProvisioningSpec {
            instructions: vec![
                format!(
                    "Provision a non-login system daemon principal `{user}:{group}` ({uid}:{gid}) via `dscl` with `/usr/bin/false` shell and `/var/empty` home."
                ),
                "Do NOT use `sysadminctl -addUser` with an interactive login home or `admin` group membership; verify non-interactive status via `dscl` and `sysadminctl -secureTokenStatus`.".to_owned(),
            ],
            uid_gid_collision_precheck_commands: vec![
                format!("! /usr/bin/dscl . -read /Users/{user} >/dev/null 2>&1"),
                format!("! /usr/bin/dscl . -read /Groups/{group} >/dev/null 2>&1"),
                format!(
                    "! /usr/bin/dscl . -list /Users UniqueID | /usr/bin/awk '{{print $2}}' | /usr/bin/grep -qx '{uid}'"
                ),
                format!(
                    "! /usr/bin/dscl . -list /Groups PrimaryGroupID | /usr/bin/awk '{{print $2}}' | /usr/bin/grep -qx '{gid}'"
                ),
            ],
            create_group_commands: vec![
                format!("sudo /usr/bin/dscl . -create /Groups/{group}"),
                format!("sudo /usr/bin/dscl . -create /Groups/{group} PrimaryGroupID {gid}"),
                format!("sudo /usr/bin/dscl . -create /Groups/{group} Password '*'"),
                format!("sudo /usr/bin/dscl . -create /Groups/{group} RealName 'Veil Proxy Daemon Group'"),
            ],
            create_user_commands: vec![
                format!("sudo /usr/bin/dscl . -create /Users/{user}"),
                format!("sudo /usr/bin/dscl . -create /Users/{user} UniqueID {uid}"),
                format!("sudo /usr/bin/dscl . -create /Users/{user} PrimaryGroupID {gid}"),
                format!("sudo /usr/bin/dscl . -create /Users/{user} UserShell /usr/bin/false"),
                format!("sudo /usr/bin/dscl . -create /Users/{user} NFSHomeDirectory /var/empty"),
                format!("sudo /usr/bin/dscl . -create /Users/{user} Password '*'"),
                format!("sudo /usr/bin/dscl . -create /Users/{user} IsHidden 1"),
                format!("sudo /usr/bin/dscl . -create /Users/{user} RealName 'Veil Proxy SystemDaemon'"),
            ],
            verify_account_commands: vec![
                format!("/usr/bin/id {user}"),
                format!(
                    "/usr/bin/dscl . -read /Users/{user} UniqueID PrimaryGroupID UserShell NFSHomeDirectory"
                ),
                format!("/usr/sbin/sysadminctl -secureTokenStatus {user} 2>&1 || true"),
            ],
        },
        preflight_and_install: SystemDaemonPreflightInstallSpec {
            ordered_commands: vec![
                format!("sudo /usr/bin/install -d -o {user_q} -g {group_q} -m 0700 {state_dir_q}"),
                format!("sudo /usr/bin/install -d -o {user_q} -g {group_q} -m 0700 {log_dir_q}"),
                format!("sudo /usr/bin/touch {state_no_idx_q} {log_no_idx_q}"),
                format!("/usr/bin/plutil -lint {plist_file_q}"),
                format!("sudo /bin/cp {plist_file_q} {target_q}"),
                format!("sudo /usr/sbin/chown root:wheel {target_q}"),
                format!("sudo /bin/chmod 0644 {target_q}"),
                format!("sudo /bin/launchctl bootstrap system {target_q}"),
                format!("sudo /bin/launchctl enable {sys_target_q}"),
                format!("/usr/bin/curl -fsS --max-time 5 {health_url_q}"),
            ],
            readiness_probe_url: health_url.clone(),
        },
        boot_network_retry_spec: SystemDaemonBootNetworkRetrySpec {
            throttle_interval_secs: spec.throttle_interval_secs,
            startup_retry_attempts: spec.startup_retry_attempts,
            startup_retry_backoff_ms: spec.startup_retry_backoff_ms,
            run_at_load: true,
            keep_alive_successful_exit: false,
            loopback_socket_activation: true,
            specification: format!(
                "Two-tier pre-login boot resilience: (1) launchd binds loopback socket `veil_proxy_http` ({listen_s}) prior to user login; (2) `veil-proxy serve` retries transient early-boot startup errors up to {} attempts ({} ms backoff), backed by launchd `KeepAlive.SuccessfulExit=false` with `ThrottleInterval={}`s.",
                spec.startup_retry_attempts,
                spec.startup_retry_backoff_ms,
                spec.throttle_interval_secs
            ),
            verification_steps: vec![
                format!("/bin/launchctl print {sys_target_q} | /usr/bin/grep -E 'state =|runs ='"),
                format!("sudo /bin/launchctl kickstart -kp {sys_target_q}"),
                format!("/usr/bin/curl -fsS --max-time 5 {health_url_q}"),
            ],
        },
        uninstall_and_rollback: SystemDaemonRollbackSpec {
            fallback_launch_agent_label: fallback_label.clone(),
            atomic_uninstall_commands: vec![
                format!("sudo /bin/launchctl bootout system/{}", spec.label),
                format!("sudo /bin/rm -f {target_q}"),
            ],
            zero_remnant_verification_commands: zero_remnant_cmds,
            launch_agent_fallback_recovery_commands: vec![
                format!(
                    "/bin/launchctl bootstrap gui/$(/usr/bin/id -u) \"$HOME/Library/LaunchAgents/{fallback_label}.plist\""
                ),
                format!(
                    "/bin/launchctl kickstart -kp gui/$(/usr/bin/id -u)/{fallback_label}"
                ),
                format!("/usr/bin/curl -fsS --max-time 5 {health_url_q}"),
            ],
        },
    };

    let mut manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
    manifest_bytes.push(b'\n');

    let plist_bytes = plist_xml.as_bytes();
    let mut entries = vec![
        (plist_file.clone(), sha256_hex_bytes(plist_bytes)),
        (
            SYSTEM_DAEMON_MANIFEST_FILE.to_owned(),
            sha256_hex_bytes(&manifest_bytes),
        ),
    ];
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut sha256sums_content = String::new();
    let mut files_sha256 = Map::new();
    for (fname, digest_hex) in &entries {
        sha256sums_content.push_str(&format!("{digest_hex}  {fname}\n"));
        files_sha256.insert(fname.clone(), Value::String(digest_hex.clone()));
    }

    write_plist_atomic(&plist_out_path, plist_bytes)?;
    write_plist_atomic(
        &canon_out_dir.join(SYSTEM_DAEMON_MANIFEST_FILE),
        &manifest_bytes,
    )?;
    write_plist_atomic(
        &canon_out_dir.join(SYSTEM_DAEMON_SHA256SUMS_FILE),
        sha256sums_content.as_bytes(),
    )?;

    let validation = validate_system_daemon_migration_pack(&canon_out_dir)?;
    if !validation.valid {
        return Err(anyhow!(
            "SystemDaemon migration pack self-validation failed: {}",
            validation.errors.join("; ")
        ));
    }

    Ok(SystemDaemonPackBuildReport {
        schema_version: SYSTEM_DAEMON_PACK_SCHEMA_VERSION.to_owned(),
        out_dir: canon_out_dir.display().to_string(),
        label: spec.label.clone(),
        plist_file,
        manifest_file: SYSTEM_DAEMON_MANIFEST_FILE.to_owned(),
        sha256sums_file: SYSTEM_DAEMON_SHA256SUMS_FILE.to_owned(),
        files_sha256,
        validation,
    })
}

fn check_no_control_or_traversal_str(field: &str, val: &str, errors: &mut Vec<String>) {
    if contains_control_chars(val) {
        errors.push(format!("{field} contains forbidden control characters"));
    }
    if val.contains("..") {
        errors.push(format!("{field} contains forbidden `..` sequence: {val}"));
    }
}

/// Validate an existing pre-production `SystemDaemon` migration pack directory offline.
pub fn validate_system_daemon_migration_pack(
    dir: &Path,
) -> Result<SystemDaemonPackValidationReport> {
    let meta = fs::symlink_metadata(dir)
        .with_context(|| format!("stat migration pack directory {}", dir.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(anyhow!(
            "refusing symlink or non-directory migration pack path {}",
            dir.display()
        ));
    }
    verify_pack_dir_not_under_protected_system_paths(dir)?;
    let canon_dir = fs::canonicalize(dir)
        .with_context(|| format!("canonicalize migration pack directory {}", dir.display()))?;
    if is_forbidden_system_pack_path(&canon_dir) {
        return Err(anyhow!(
            "refusing protected system path {} as pre-production migration pack directory",
            canon_dir.display()
        ));
    }

    let mut checks_passed = Vec::new();
    let mut errors = Vec::new();
    let mut label = String::new();
    let mut plist_valid = false;
    let mut plutil_checked = false;
    let mut plutil_ok = false;
    let mut sha256sums_verified = false;

    // 1. Inspect directory entries (reject symlinks/subdirectories/hidden tmp files)
    let mut actual_files = std::collections::BTreeSet::new();
    for entry in fs::read_dir(&canon_dir)? {
        let entry = entry?;
        let path = entry.path();
        let emeta = fs::symlink_metadata(&path)?;
        let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
            errors.push("pack directory contains non-UTF8 filename".to_owned());
            continue;
        };
        if emeta.file_type().is_symlink() || !emeta.is_file() {
            return Err(anyhow!(
                "refusing symlink or non-regular entry in migration pack: {}",
                path.display()
            ));
        }
        if fname != SYSTEM_DAEMON_SHA256SUMS_FILE {
            actual_files.insert(fname.to_owned());
        }
    }

    // 2. Verify SHA256SUMS and retain the exact verified in-memory bytes for every file so
    //    subsequent manifest & plist validation never re-reads from disk (zero TOCTOU).
    let sums_path = canon_dir.join(SYSTEM_DAEMON_SHA256SUMS_FILE);
    let mut expected_hashes = std::collections::BTreeMap::new();
    let mut verified_files: std::collections::BTreeMap<String, Vec<u8>> =
        std::collections::BTreeMap::new();
    match read_regular_file_bounded(&sums_path, MAX_PLIST_BYTES) {
        Ok(raw_sums) => match std::str::from_utf8(&raw_sums) {
            Ok(sums_text) => {
                let mut format_ok = true;
                for (idx, line) in sums_text.lines().enumerate() {
                    if line.is_empty() {
                        continue;
                    }
                    if contains_control_chars(line) {
                        errors.push(format!(
                            "SHA256SUMS line {} contains control chars",
                            idx + 1
                        ));
                        format_ok = false;
                        continue;
                    }
                    let Some((hash_hex, fname)) = line.split_once("  ") else {
                        errors.push(format!(
                            "malformed SHA256SUMS line {} (expected `<sha256>  <file>`)",
                            idx + 1
                        ));
                        format_ok = false;
                        continue;
                    };
                    if hash_hex.len() != 64
                        || !hash_hex
                            .bytes()
                            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
                    {
                        errors.push(format!(
                            "invalid lowercase SHA-256 hex digest in SHA256SUMS line {}",
                            idx + 1
                        ));
                        format_ok = false;
                        continue;
                    }
                    if fname.is_empty()
                        || fname.contains('/')
                        || fname.contains('\\')
                        || fname.contains("..")
                        || fname == SYSTEM_DAEMON_SHA256SUMS_FILE
                    {
                        errors.push(format!(
                            "invalid filename `{fname}` in SHA256SUMS line {}",
                            idx + 1
                        ));
                        format_ok = false;
                        continue;
                    }
                    if expected_hashes
                        .insert(fname.to_owned(), hash_hex.to_owned())
                        .is_some()
                    {
                        errors.push(format!("duplicate filename `{fname}` in SHA256SUMS"));
                        format_ok = false;
                    }
                }
                if expected_hashes.is_empty() {
                    errors.push("SHA256SUMS contains zero file entries".to_owned());
                    format_ok = false;
                }
                let listed_files: std::collections::BTreeSet<String> =
                    expected_hashes.keys().cloned().collect();
                for extra in actual_files.difference(&listed_files) {
                    errors.push(format!(
                        "unverified extra file present in migration pack: {extra}"
                    ));
                    format_ok = false;
                }
                for (fname, expected_hex) in &expected_hashes {
                    let fpath = canon_dir.join(fname);
                    match read_regular_file_bounded(&fpath, MAX_PLIST_BYTES) {
                        Ok(fbytes) => {
                            let actual_hex = sha256_hex_bytes(&fbytes);
                            if &actual_hex != expected_hex {
                                errors.push(format!(
                                    "SHA-256 mismatch for `{fname}`: expected {expected_hex}, got {actual_hex}"
                                ));
                                format_ok = false;
                            } else {
                                verified_files.insert(fname.clone(), fbytes);
                            }
                        }
                        Err(e) => {
                            errors
                                .push(format!("missing or unreadable hashed file `{fname}`: {e}"));
                            format_ok = false;
                        }
                    }
                }
                if format_ok {
                    sha256sums_verified = true;
                    checks_passed.push("sha256sums_integrity_ok".to_owned());
                }
            }
            Err(e) => errors.push(format!("SHA256SUMS is not valid UTF-8: {e}")),
        },
        Err(e) => errors.push(format!("missing or invalid SHA256SUMS: {e}")),
    }

    // 3. Parse & validate migration-manifest.json strictly from SHA-256-verified in-memory bytes.
    let manifest_opt: Option<SystemDaemonMigrationManifest> =
        match verified_files.get(SYSTEM_DAEMON_MANIFEST_FILE) {
            Some(bytes) => match serde_json::from_slice(bytes) {
                Ok(m) => Some(m),
                Err(e) => {
                    errors.push(format!("invalid migration-manifest.json: {e}"));
                    None
                }
            },
            None => {
                errors.push(
                    "migration-manifest.json missing or failed SHA256SUMS verification".to_owned(),
                );
                None
            }
        };

    if let Some(ref m) = manifest_opt {
        if m.schema_version == SYSTEM_DAEMON_PACK_SCHEMA_VERSION {
            checks_passed.push(format!("manifest_schema_ok:{}", m.schema_version));
        } else {
            errors.push(format!(
                "unsupported manifest schema_version `{}` (expected `{SYSTEM_DAEMON_PACK_SCHEMA_VERSION}`)",
                m.schema_version
            ));
        }

        label = m.label.clone();
        if let Err(e) = validate_veil_label(&m.label) {
            errors.push(e.to_string());
        } else {
            checks_passed.push(format!("manifest_label_ok:{}", m.label));
        }

        let expected_plist_file = format!("{}.plist", m.label);
        if m.plist_file != expected_plist_file {
            errors.push(format!(
                "manifest plist_file `{}` does not match `{expected_plist_file}`",
                m.plist_file
            ));
        }
        let expected_target = format!("/Library/LaunchDaemons/{}.plist", m.label);
        if m.target_install_path != expected_target {
            errors.push(format!(
                "manifest target_install_path `{}` does not match `{expected_target}`",
                m.target_install_path
            ));
        }

        if !expected_hashes.contains_key(SYSTEM_DAEMON_MANIFEST_FILE)
            || !expected_hashes.contains_key(&m.plist_file)
        {
            errors.push(
                "SHA256SUMS must cover both migration-manifest.json and <label>.plist".to_owned(),
            );
            sha256sums_verified = false;
        }

        // Principal validation
        if let Err(e) = validate_daemon_user(&m.principal.user) {
            errors.push(e.to_string());
        }
        if let Err(e) = validate_daemon_group(&m.principal.group) {
            errors.push(e.to_string());
        }
        if let Err(e) = validate_daemon_service_uid_gid(m.principal.uid, m.principal.gid) {
            errors.push(e.to_string());
        } else {
            checks_passed.push(format!(
                "principal_least_privilege:{}:{}:{}:{}",
                m.principal.user, m.principal.group, m.principal.uid, m.principal.gid
            ));
        }

        // Socket validation
        match m.network_socket.listen_addr.parse::<SocketAddr>() {
            Ok(addr)
                if addr.ip().is_loopback()
                    && addr.port() != 0
                    && m.network_socket.loopback_only =>
            {
                checks_passed.push(format!("manifest_loopback_socket:{addr}"));
            }
            _ => errors.push(format!(
                "manifest network_socket must be loopback-only with non-zero port (got `{}`)",
                m.network_socket.listen_addr
            )),
        }

        // Isolated paths validation (rejects whitespace & shell metacharacters)
        for (pname, pstr) in [
            ("binary_path", m.isolated_paths.binary_path.as_str()),
            ("config_path", m.isolated_paths.config_path.as_str()),
            ("state_dir", m.isolated_paths.state_dir.as_str()),
            ("log_dir", m.isolated_paths.log_dir.as_str()),
            ("handoff_socket", m.isolated_paths.handoff_socket.as_str()),
        ] {
            if let Err(e) = validate_safe_pack_path(pname, Path::new(pstr)) {
                errors.push(e.to_string());
            }
        }
        if let Some(ref uds) = m.isolated_paths.l2_alert_uds {
            if let Err(e) = validate_safe_pack_path("l2_alert_uds", Path::new(uds)) {
                errors.push(e.to_string());
            }
        }
        if m.isolated_paths.state_dir == m.isolated_paths.log_dir {
            errors.push("isolated_paths.state_dir and log_dir must be distinct".to_owned());
        }
        if m.isolated_paths.state_dir_mode != "0700" || m.isolated_paths.log_dir_mode != "0700" {
            errors.push(
                "isolated_paths state_dir_mode and log_dir_mode must both be `0700`".to_owned(),
            );
        } else {
            checks_passed.push("isolated_0700_dirs_ok".to_owned());
        }

        // Zero `..` or control chars across all commands & instructions
        for (section, list) in [
            ("account.instructions", &m.account_provisioning.instructions),
            (
                "account.precheck",
                &m.account_provisioning.uid_gid_collision_precheck_commands,
            ),
            (
                "account.create_group",
                &m.account_provisioning.create_group_commands,
            ),
            (
                "account.create_user",
                &m.account_provisioning.create_user_commands,
            ),
            (
                "account.verify",
                &m.account_provisioning.verify_account_commands,
            ),
            (
                "preflight_and_install",
                &m.preflight_and_install.ordered_commands,
            ),
            (
                "boot_retry.verification",
                &m.boot_network_retry_spec.verification_steps,
            ),
            (
                "rollback.uninstall",
                &m.uninstall_and_rollback.atomic_uninstall_commands,
            ),
            (
                "rollback.zero_remnant",
                &m.uninstall_and_rollback.zero_remnant_verification_commands,
            ),
            (
                "rollback.fallback",
                &m.uninstall_and_rollback
                    .launch_agent_fallback_recovery_commands,
            ),
        ] {
            if list.is_empty() {
                errors.push(format!("manifest section `{section}` must not be empty"));
            }
            for item in list {
                check_no_control_or_traversal_str(section, item, &mut errors);
            }
        }
        check_no_control_or_traversal_str(
            "boot_retry.specification",
            &m.boot_network_retry_spec.specification,
            &mut errors,
        );
        check_no_control_or_traversal_str(
            "preflight.readiness_probe_url",
            &m.preflight_and_install.readiness_probe_url,
            &mut errors,
        );

        // Account provisioning checks (`dscl` + UID/GID collision precheck + `sysadminctl` guidance)
        let has_uid_precheck = m
            .account_provisioning
            .uid_gid_collision_precheck_commands
            .iter()
            .any(|c| c.contains("UniqueID") && c.contains(&m.principal.uid.to_string()));
        let has_gid_precheck = m
            .account_provisioning
            .uid_gid_collision_precheck_commands
            .iter()
            .any(|c| c.contains("PrimaryGroupID") && c.contains(&m.principal.gid.to_string()));
        let has_dscl_user = m
            .account_provisioning
            .create_user_commands
            .iter()
            .any(|c| c.contains("dscl") && c.contains(&format!("/Users/{}", m.principal.user)));
        let has_sysadminctl_ref = m
            .account_provisioning
            .instructions
            .iter()
            .chain(m.account_provisioning.verify_account_commands.iter())
            .any(|c| c.contains("sysadminctl"));
        if has_uid_precheck && has_gid_precheck && has_dscl_user && has_sysadminctl_ref {
            checks_passed.push("account_provisioning_dry_run_ok".to_owned());
        } else {
            errors.push(
                "account_provisioning missing dscl creation, sysadminctl guidance, or UID/GID collision precheck"
                    .to_owned(),
            );
        }

        // Ordered preflight & install checks
        let cmds = &m.preflight_and_install.ordered_commands;
        let idx_plutil = cmds.iter().position(|c| c.contains("plutil -lint"));
        let idx_chown = cmds.iter().position(|c| c.contains("chown root:wheel"));
        let idx_chmod = cmds.iter().position(|c| c.contains("chmod 0644"));
        let idx_bootstrap = cmds
            .iter()
            .position(|c| c.contains("launchctl bootstrap system") && c.contains(&expected_target));
        let idx_probe = cmds.iter().position(|c| c.contains("/healthz"));
        match (idx_plutil, idx_chown, idx_chmod, idx_bootstrap, idx_probe) {
            (Some(a), Some(b), Some(c), Some(d), Some(e)) if a < b && b < c && c < d && d < e => {
                checks_passed.push("ordered_preflight_and_install_ok".to_owned());
            }
            _ => errors.push(
                "preflight_and_install.ordered_commands must run `plutil -lint` -> `chown root:wheel` -> `chmod 0644` -> `launchctl bootstrap system` -> `/healthz` probe in order"
                    .to_owned(),
            ),
        }

        // Boot network retry spec checks
        let br = &m.boot_network_retry_spec;
        if (1..=300).contains(&br.throttle_interval_secs)
            && (1..=60).contains(&br.startup_retry_attempts)
            && (100..=30_000).contains(&br.startup_retry_backoff_ms)
            && br.run_at_load
            && !br.keep_alive_successful_exit
            && br.loopback_socket_activation
        {
            checks_passed.push("boot_network_retry_spec_ok".to_owned());
        } else {
            errors.push("invalid boot_network_retry_spec bounds or flags".to_owned());
        }

        // Rollback & bootout verification checks
        if let Err(e) = validate_veil_label(&m.uninstall_and_rollback.fallback_launch_agent_label) {
            errors.push(format!("invalid fallback_launch_agent_label: {e}"));
        }
        let expected_bootout = format!("launchctl bootout system/{}", m.label);
        let has_bootout = m
            .uninstall_and_rollback
            .atomic_uninstall_commands
            .iter()
            .any(|c| c.contains(&expected_bootout));
        let has_plist_rm = m
            .uninstall_and_rollback
            .atomic_uninstall_commands
            .iter()
            .any(|c| c.contains("rm -f") && c.contains(&expected_target));
        let has_sock_remnant_check = m
            .uninstall_and_rollback
            .zero_remnant_verification_commands
            .iter()
            .any(|c| c.contains(&m.isolated_paths.handoff_socket));
        let has_pid_remnant_check = m
            .uninstall_and_rollback
            .zero_remnant_verification_commands
            .iter()
            .any(|c| c.contains("pgrep") && c.contains(&m.principal.user));
        let has_agent_fallback = m
            .uninstall_and_rollback
            .launch_agent_fallback_recovery_commands
            .iter()
            .any(|c| {
                c.contains("launchctl bootstrap gui/")
                    && c.contains(&m.uninstall_and_rollback.fallback_launch_agent_label)
            });
        if has_bootout
            && has_plist_rm
            && has_sock_remnant_check
            && has_pid_remnant_check
            && has_agent_fallback
        {
            checks_passed.push("atomic_bootout_and_rollback_ok".to_owned());
        } else {
            errors.push(
                "uninstall_and_rollback missing `launchctl bootout system/<label>`, plist removal, socket/PID zero-remnant check, or LaunchAgent fallback recovery"
                    .to_owned(),
            );
        }

        // 4. Validate `<label>.plist` strictly from the SHA-256-verified in-memory bytes
        //    (pipes bytes to `plutil -lint -` / `-convert json -o - -` via stdin on macOS so
        //    there are ZERO disk re-reads / zero TOCTOU windows) + cross-check with manifest.
        let plist_path = canon_dir.join(&m.plist_file);
        match verified_files.get(&m.plist_file) {
            Some(pbytes) => match validate_daemon_plist_bytes(pbytes, &plist_path) {
                Ok(prep) => {
                    plist_valid = prep.valid;
                    plutil_checked = prep.plutil_checked;
                    plutil_ok = prep.plutil_ok;
                    if !prep.valid {
                        for perr in prep.errors {
                            errors.push(format!("plist: {perr}"));
                        }
                    } else {
                        checks_passed.push("daemon_plist_strict_valid".to_owned());
                    }
                    if prep.label != m.label {
                        errors.push(format!(
                            "plist Label `{}` does not match manifest label `{}`",
                            prep.label, m.label
                        ));
                        plist_valid = false;
                    }
                    if let Ok(ptext) = std::str::from_utf8(pbytes) {
                        if let Ok(pval) = parse_xml_plist_to_json(ptext) {
                            if let Some(dict) = pval.as_object() {
                                if dict.get("UserName").and_then(Value::as_str)
                                    != Some(m.principal.user.as_str())
                                {
                                    errors.push(
                                        "plist UserName does not match manifest principal.user"
                                            .to_owned(),
                                    );
                                    plist_valid = false;
                                }
                                if dict.get("GroupName").and_then(Value::as_str)
                                    != Some(m.principal.group.as_str())
                                {
                                    errors.push(
                                        "plist GroupName does not match manifest principal.group"
                                            .to_owned(),
                                    );
                                    plist_valid = false;
                                }
                                if dict.get("WorkingDirectory").and_then(Value::as_str)
                                    != Some(m.isolated_paths.state_dir.as_str())
                                {
                                    errors.push(
                                        "plist WorkingDirectory does not match manifest isolated_paths.state_dir"
                                            .to_owned(),
                                    );
                                    plist_valid = false;
                                }
                                if dict.get("ThrottleInterval").and_then(Value::as_i64)
                                    != Some(i64::from(
                                        m.boot_network_retry_spec.throttle_interval_secs,
                                    ))
                                {
                                    errors.push(
                                        "plist ThrottleInterval does not match manifest boot_network_retry_spec"
                                            .to_owned(),
                                    );
                                    plist_valid = false;
                                }
                                let args: Vec<&str> = dict
                                    .get("ProgramArguments")
                                    .and_then(Value::as_array)
                                    .map(|arr| arr.iter().filter_map(Value::as_str).collect())
                                    .unwrap_or_default();
                                let expected_attempts =
                                    m.boot_network_retry_spec.startup_retry_attempts.to_string();
                                let expected_backoff = m
                                    .boot_network_retry_spec
                                    .startup_retry_backoff_ms
                                    .to_string();
                                let has_retry_args = args.windows(2).any(|w| {
                                    w[0] == "--startup-retry-attempts" && w[1] == expected_attempts
                                }) && args.windows(2).any(|w| {
                                    w[0] == "--startup-retry-backoff-ms" && w[1] == expected_backoff
                                });
                                if !has_retry_args {
                                    errors.push(
                                        "plist ProgramArguments missing matching `--startup-retry-attempts` / `--startup-retry-backoff-ms`"
                                            .to_owned(),
                                    );
                                    plist_valid = false;
                                } else {
                                    checks_passed.push("plist_boot_retry_args_matched".to_owned());
                                }
                            }
                        }
                    }
                }
                Err(e) => errors.push(format!("failed to validate plist `{}`: {e}", m.plist_file)),
            },
            None => errors.push(format!(
                "plist `{}` missing or failed SHA256SUMS verification",
                m.plist_file
            )),
        }
    }

    let valid = errors.is_empty() && sha256sums_verified && plist_valid;
    Ok(SystemDaemonPackValidationReport {
        schema_version: SYSTEM_DAEMON_PACK_SCHEMA_VERSION.to_owned(),
        pack_dir: canon_dir.display().to_string(),
        label,
        plist_valid,
        plutil_checked,
        plutil_ok,
        sha256sums_verified,
        checks_passed,
        errors,
        valid,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_spec(root: &Path) -> LaunchdProfileSpec {
        LaunchdProfileSpec {
            role: LaunchdRole::Hub,
            label: "com.veil.proxy.hub".to_owned(),
            binary_path: PathBuf::from("/Users/test/.local/bin/veil-proxy"),
            config_path: root.join("a&b").join("veil-proxy.toml"),
            state_dir: root.join("state"),
            log_dir: root.join("logs"),
            listen_addr: "127.0.0.1:18080".parse().unwrap(),
            handoff_socket: root.join("state/handoff.sock"),
            l2_alert_uds: Some(root.join("state/l2-alerts.sock")),
            throttle_interval_secs: 2,
            run_as_user: None,
            run_as_group: None,
            startup_retry_attempts: None,
            startup_retry_backoff_ms: None,
        }
    }

    fn sample_daemon_spec(root: &Path) -> LaunchdProfileSpec {
        LaunchdProfileSpec {
            role: LaunchdRole::SystemDaemon,
            label: "com.veil.proxy.daemon".to_owned(),
            binary_path: PathBuf::from("/usr/local/bin/veil-proxy"),
            config_path: root.join("etc").join("veil-proxy.toml"),
            state_dir: root.join("state"),
            log_dir: root.join("logs"),
            listen_addr: "127.0.0.1:18080".parse().unwrap(),
            handoff_socket: root.join("state/handoff.sock"),
            l2_alert_uds: Some(root.join("state/l2-alerts.sock")),
            throttle_interval_secs: 2,
            run_as_user: Some("_veilproxy".to_owned()),
            run_as_group: Some("_veilproxy".to_owned()),
            startup_retry_attempts: None,
            startup_retry_backoff_ms: None,
        }
    }

    #[test]
    fn renders_and_validates_xml_escaped_launchd_plist_and_rejects_bad_labels_or_non_loopback() {
        let tmp = tempfile::tempdir().unwrap();
        let spec = sample_spec(tmp.path());
        let xml = render_launchd_plist(&spec).unwrap();
        assert!(xml.contains("a&amp;b/veil-proxy.toml"));
        assert!(xml.contains("--l2-alert-uds"));
        assert!(xml.contains("<key>Umask</key><integer>63</integer>"));

        let plist_path = tmp.path().join("com.veil.proxy.hub.plist");
        write_plist_atomic(&plist_path, xml.as_bytes()).unwrap();
        #[cfg(unix)]
        assert_eq!(
            fs::symlink_metadata(&plist_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644
        );
        let report = validate_plist_file(&plist_path).unwrap();
        assert!(report.valid, "validation errors: {:?}", report.errors);

        // Also validate via fallback XML parser directly.
        let parsed = parse_xml_plist_to_json(&xml).unwrap();
        let fallback_rep = validate_plist_value(
            &parsed,
            &plist_path,
            LaunchdDomain::LaunchAgent,
            false,
            true,
            Vec::new(),
            Vec::new(),
        );
        assert!(fallback_rep.valid, "{:?}", fallback_rep.errors);

        // Non-veil label must fail closed.
        let mut bad_label = spec.clone();
        bad_label.label = "com.apple.evil".to_owned();
        assert!(render_launchd_plist(&bad_label).is_err());

        // Non-loopback bind must fail closed.
        let mut bad_addr = spec.clone();
        bad_addr.listen_addr = "0.0.0.0:18080".parse().unwrap();
        assert!(render_launchd_plist(&bad_addr).is_err());

        // Control chars (\n, \r, \0) in spec paths must fail closed.
        let mut bad_ctrl = spec.clone();
        bad_ctrl.config_path = PathBuf::from("/tmp/evil\nconfig.toml");
        assert!(validate_spec(&bad_ctrl).is_err());
        let mut bad_cr = spec.clone();
        bad_cr.state_dir = PathBuf::from("/tmp/evil\rstate");
        assert!(validate_spec(&bad_cr).is_err());
        let mut bad_nul = spec.clone();
        bad_nul.log_dir = PathBuf::from("/tmp/evil\0logs");
        assert!(validate_spec(&bad_nul).is_err());

        // Dry-run install/uninstall must never mutate host.
        let dry_install = install_launch_agent(&plist_path, false).unwrap();
        assert!(!dry_install.applied);
        let dry_uninstall = uninstall_launch_agent("com.veil.proxy.hub", false).unwrap();
        assert!(!dry_uninstall.applied);
    }

    #[test]
    fn rejects_xml_comment_spoofing_and_accepts_multiline_formatted_plist() {
        let tmp = tempfile::tempdir().unwrap();

        // XML comment spoofing attack: puts fake hardened invariants in XML comments while
        // real values are insecure (Umask=0, SockNodeName=0.0.0.0, SuccessfulExit=true).
        let spoofed_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <!--
  <key>Label</key><string>com.veil.proxy.hub</string>
  <key>Umask</key><integer>63</integer>
  <key>SuccessfulExit</key><false/>
  <key>SockNodeName</key><string>127.0.0.1</string>
  -->
  <key>Label</key><string>com.veil.proxy.hub</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/veil-proxy</string>
  </array>
  <key>Umask</key><integer>0</integer>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key><true/>
  </dict>
  <key>Sockets</key>
  <dict>
    <key>veil_proxy_http</key>
    <dict>
      <key>SockNodeName</key><string>0.0.0.0</string>
    </dict>
  </dict>
</dict>
</plist>
"#;
        let spoofed_path = tmp.path().join("spoofed.plist");
        fs::write(&spoofed_path, spoofed_xml).unwrap();
        let rep = validate_plist_file(&spoofed_path).unwrap();
        assert!(
            !rep.valid,
            "XML comment spoofing must be rejected: {:?}",
            rep.checks_passed
        );
        assert!(rep.errors.iter().any(|e| e.contains("non-loopback")));
        assert!(rep.errors.iter().any(|e| e.contains("Umask=63")));
        assert!(rep
            .errors
            .iter()
            .any(|e| e.contains("SuccessfulExit=false")));

        // Verify fallback XML parser also rejects XML comment spoofing.
        let parsed_spoof = parse_xml_plist_to_json(spoofed_xml).unwrap();
        let fallback_rep = validate_plist_value(
            &parsed_spoof,
            &spoofed_path,
            LaunchdDomain::LaunchAgent,
            false,
            true,
            Vec::new(),
            Vec::new(),
        );
        assert!(!fallback_rep.valid);

        // Multi-line formatted valid plist (newlines between <key> and value tags) must pass.
        let multiline_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.veil.proxy.hub</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/veil-proxy</string>
    <string>serve</string>
  </array>
  <key>Umask</key>
  <integer>63</integer>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key>
    <false/>
  </dict>
  <key>Sockets</key>
  <dict>
    <key>veil_proxy_http</key>
    <dict>
      <key>SockNodeName</key>
      <string>127.0.0.1</string>
      <key>SockServiceName</key>
      <string>18080</string>
    </dict>
  </dict>
</dict>
</plist>
"#;
        let multi_path = tmp.path().join("multiline.plist");
        fs::write(&multi_path, multiline_xml).unwrap();
        let multi_rep = validate_plist_file(&multi_path).unwrap();
        assert!(
            multi_rep.valid,
            "multiline plist should pass: {:?}",
            multi_rep.errors
        );

        // Second socket with non-loopback SockNodeName must also be rejected.
        let dual_sock_xml = multiline_xml.replace(
            "</dict>\n  </dict>\n</dict>",
            "</dict>\n    <key>sneaky</key><dict><key>SockNodeName</key><string>0.0.0.0</string><key>SockServiceName</key><string>18081</string></dict>\n  </dict>\n</dict>",
        );
        let dual_path = tmp.path().join("dual.plist");
        fs::write(&dual_path, dual_sock_xml).unwrap();
        let dual_rep = validate_plist_file(&dual_path).unwrap();
        assert!(!dual_rep.valid);
    }

    #[test]
    fn rejects_dangerous_top_level_keys_duplicate_keys_binary_plist_and_invalid_port() {
        let tmp = tempfile::tempdir().unwrap();
        let spec = sample_spec(tmp.path());
        let base_xml = render_launchd_plist(&spec).unwrap();

        // 1. Disallowed top-level keys (Program, EnvironmentVariables, UserName, WatchPaths, etc.)
        for (key, snippet) in [
            ("Program", "  <key>Program</key><string>/bin/sh</string>\n"),
            (
                "EnvironmentVariables",
                "  <key>EnvironmentVariables</key><dict><key>DYLD_INSERT_LIBRARIES</key><string>/tmp/evil.dylib</string></dict>\n",
            ),
            ("UserName", "  <key>UserName</key><string>root</string>\n"),
            (
                "WatchPaths",
                "  <key>WatchPaths</key><array><string>/tmp</string></array>\n",
            ),
        ] {
            let injected = base_xml.replacen("<dict>\n", &format!("<dict>\n{snippet}"), 1);
            let p = tmp.path().join(format!("bad_{key}.plist"));
            fs::write(&p, injected).unwrap();
            let rep = validate_plist_file(&p).unwrap();
            assert!(!rep.valid, "disallowed key {key} must be rejected");
            assert!(
                rep.errors.iter().any(|e| e.contains(key)),
                "expected error mentioning {key}, got {:?}",
                rep.errors
            );
        }

        // 2. Duplicate <key>Umask</key> must be rejected even on macOS (strict XML parser runs first).
        let dup_umask = base_xml.replacen(
            "<key>Umask</key><integer>63</integer>",
            "<key>Umask</key><integer>0</integer>\n  <key>Umask</key><integer>63</integer>",
            1,
        );
        let dup_path = tmp.path().join("dup_umask.plist");
        fs::write(&dup_path, dup_umask).unwrap();
        let dup_rep = validate_plist_file(&dup_path).unwrap();
        assert!(
            !dup_rep.valid,
            "duplicate <key>Umask</key> must be rejected"
        );
        assert!(
            dup_rep
                .errors
                .iter()
                .any(|e| e.contains("duplicate plist <dict> key: Umask")),
            "unexpected errors: {:?}",
            dup_rep.errors
        );

        // 3. Binary plist (bplist00) must be rejected fail-closed even on macOS.
        let bplist_path = tmp.path().join("binary.plist");
        fs::write(&bplist_path, b"bplist00\x00\x01\x02\x03").unwrap();
        let bin_rep = validate_plist_file(&bplist_path).unwrap();
        assert!(!bin_rep.valid, "binary plist must be rejected");
        assert!(
            bin_rep.errors.iter().any(|e| e.contains("bplist")),
            "unexpected errors: {:?}",
            bin_rep.errors
        );

        // 4. Invalid or missing SockServiceName must be rejected.
        for bad_port in ["0", "65536", "http", "018080", ""] {
            let bad_port_xml = base_xml.replacen(
                "<key>SockServiceName</key><string>18080</string>",
                &format!("<key>SockServiceName</key><string>{bad_port}</string>"),
                1,
            );
            let p = tmp.path().join(format!("bad_port_{bad_port}.plist"));
            fs::write(&p, bad_port_xml).unwrap();
            let rep = validate_plist_file(&p).unwrap();
            assert!(!rep.valid, "SockServiceName={bad_port:?} must be rejected");
        }
        let missing_port_xml =
            base_xml.replacen("<key>SockServiceName</key><string>18080</string>", "", 1);
        let mp = tmp.path().join("missing_port.plist");
        fs::write(&mp, missing_port_xml).unwrap();
        let mrep = validate_plist_file(&mp).unwrap();
        assert!(!mrep.valid, "missing SockServiceName must be rejected");
    }

    #[test]
    fn recreate_or_harden_handles_already_exists_race_and_rejects_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let existing = tmp.path().join("active.log");
        fs::write(&existing, b"concurrent-append\n").unwrap();
        #[cfg(unix)]
        fs::set_permissions(&existing, fs::Permissions::from_mode(0o644)).unwrap();

        recreate_or_harden_rotated_log(&existing).unwrap();
        assert_eq!(fs::read(&existing).unwrap(), b"concurrent-append\n");
        #[cfg(unix)]
        assert_eq!(
            fs::symlink_metadata(&existing)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        #[cfg(unix)]
        {
            let target = tmp.path().join("target.log");
            fs::write(&target, b"keep").unwrap();
            let link = tmp.path().join("link.log");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert!(recreate_or_harden_rotated_log(&link).is_err());
        }
    }

    #[test]
    fn hardens_service_dir_rotates_logs_prunes_excess_enforces_0600_and_rejects_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let log_dir = tmp.path().join("logs");
        harden_service_dir(&log_dir).unwrap();
        assert!(log_dir.join(".metadata_never_index").is_file());
        #[cfg(unix)]
        {
            let mode = fs::metadata(&log_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }

        let log_file = log_dir.join("com.veil.proxy.hub.stdout.log");
        fs::write(&log_file, vec![b'x'; 2048]).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&log_file, fs::Permissions::from_mode(0o644)).unwrap();

        // Pre-seed stale backups exceeding keep_generations (3): .4 and .5 must be pruned!
        fs::write(log_dir.join("com.veil.proxy.hub.stdout.log.4"), b"old4").unwrap();
        fs::write(log_dir.join("com.veil.proxy.hub.stdout.log.5"), b"old5").unwrap();

        let rot = rotate_logs(&log_dir, 1024, 3).unwrap();
        assert_eq!(rot.rotated_files, vec!["com.veil.proxy.hub.stdout.log"]);
        assert_eq!(fs::metadata(&log_file).unwrap().len(), 0);
        let gen1 = log_dir.join("com.veil.proxy.hub.stdout.log.1");
        assert_eq!(fs::metadata(&gen1).unwrap().len(), 2048);
        #[cfg(unix)]
        {
            assert_eq!(
                fs::symlink_metadata(&gen1).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                fs::symlink_metadata(&log_file)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        assert!(!log_dir.join("com.veil.proxy.hub.stdout.log.4").exists());
        assert!(!log_dir.join("com.veil.proxy.hub.stdout.log.5").exists());

        // Symlink or directory at a rotation destination (.2) must fail closed.
        fs::write(&log_file, vec![b'y'; 2048]).unwrap();
        let bad_dst = log_dir.join("com.veil.proxy.hub.stdout.log.2");
        fs::create_dir(&bad_dst).unwrap();
        assert!(rotate_logs(&log_dir, 1024, 3).is_err());
        fs::remove_dir(&bad_dst).unwrap();

        #[cfg(unix)]
        {
            let target = tmp.path().join("outside");
            fs::write(&target, b"keep").unwrap();
            std::os::unix::fs::symlink(&target, &bad_dst).unwrap();
            assert!(rotate_logs(&log_dir, 1024, 3).is_err());
            assert_eq!(fs::read(&target).unwrap(), b"keep");
        }
    }

    #[test]
    fn renders_and_validates_pre_login_system_daemon_plist_with_plutil_and_dry_run_install() {
        let tmp = tempfile::tempdir().unwrap();
        let spec = sample_daemon_spec(tmp.path());
        let xml = render_launchd_plist(&spec).unwrap();

        // SystemDaemon must omit LimitLoadToSessionType and include least-privilege UserName/GroupName.
        assert!(!xml.contains("LimitLoadToSessionType"));
        assert!(xml.contains("<key>UserName</key><string>_veilproxy</string>"));
        assert!(xml.contains("<key>GroupName</key><string>_veilproxy</string>"));
        assert!(xml.contains("<key>Umask</key><integer>63</integer>"));
        assert!(xml.contains("<key>RunAtLoad</key><true/>"));
        assert!(xml.contains("<key>SuccessfulExit</key><false/>"));

        let plist_path = tmp.path().join("com.veil.proxy.daemon.plist");
        write_plist_atomic(&plist_path, xml.as_bytes()).unwrap();

        let rep = validate_daemon_plist_file(&plist_path).unwrap();
        assert!(
            rep.valid,
            "SystemDaemon plist should validate: {:?}",
            rep.errors
        );
        assert_eq!(rep.domain, LaunchdDomain::SystemDaemon);
        assert!(rep
            .checks_passed
            .iter()
            .any(|c| c == "non_root_user:_veilproxy"));
        assert!(rep
            .checks_passed
            .iter()
            .any(|c| c == "non_privileged_group:_veilproxy"));
        assert!(rep
            .checks_passed
            .iter()
            .any(|c| c == "pre_login_no_session_type_limit"));
        #[cfg(target_os = "macos")]
        {
            assert!(rep.plutil_checked);
            assert!(rep.plutil_ok);
            assert!(rep.checks_passed.iter().any(|c| c == "plutil_lint_ok"));
            assert!(rep.checks_passed.iter().any(|c| c == "plutil_json_ok"));
        }

        // LaunchAgent validator MUST still reject UserName/GroupName (non-regression).
        let agent_rep = validate_plist_file(&plist_path).unwrap();
        assert!(
            !agent_rep.valid,
            "LaunchAgent validator must reject SystemDaemon plist with UserName/GroupName"
        );
        assert!(agent_rep.errors.iter().any(|e| e.contains("UserName")));
        assert!(agent_rep.errors.iter().any(|e| e.contains("GroupName")));

        // SystemDaemon without optional GroupName also validates cleanly.
        let mut no_group = spec.clone();
        no_group.run_as_group = None;
        let xml_no_group = render_launchd_plist(&no_group).unwrap();
        assert!(!xml_no_group.contains("GroupName"));
        let rep_no_group =
            validate_daemon_plist_bytes(xml_no_group.as_bytes(), &plist_path).unwrap();
        assert!(
            rep_no_group.valid,
            "SystemDaemon without GroupName should validate: {:?}",
            rep_no_group.errors
        );

        // Dry-run install/uninstall must never touch /Library/LaunchDaemons.
        let dry_install = install_launch_daemon(&plist_path, false).unwrap();
        assert!(!dry_install.applied);
        assert_eq!(
            dry_install.plist_path,
            "/Library/LaunchDaemons/com.veil.proxy.daemon.plist"
        );
        assert!(dry_install
            .commands
            .iter()
            .any(|c| c.contains("launchctl bootstrap system")));

        let dry_uninstall = uninstall_launch_daemon("com.veil.proxy.daemon", false).unwrap();
        assert!(!dry_uninstall.applied);
        assert_eq!(
            dry_uninstall.plist_path,
            "/Library/LaunchDaemons/com.veil.proxy.daemon.plist"
        );
        assert!(dry_uninstall
            .commands
            .iter()
            .any(|c| c.contains("launchctl bootout system/com.veil.proxy.daemon")));

        // Non-root --apply must fail closed without touching /Library/LaunchDaemons.
        #[cfg(unix)]
        if current_uid() != 0 {
            assert!(install_launch_daemon(&plist_path, true).is_err());
            assert!(uninstall_launch_daemon("com.veil.proxy.daemon", true).is_err());
        }
    }

    #[test]
    fn rejects_privileged_users_groups_session_limits_and_dangerous_keys_for_system_daemon() {
        let tmp = tempfile::tempdir().unwrap();
        let spec = sample_daemon_spec(tmp.path());

        // 1. Spec-level rejections for SystemDaemon
        let mut missing_user = spec.clone();
        missing_user.run_as_user = None;
        assert!(render_launchd_plist(&missing_user).is_err());

        let too_long = "a".repeat(33);
        for bad_user in [
            "root",
            "ROOT",
            "Root",
            "0",
            "wheel",
            "admin",
            "",
            "9svc",
            "-svc",
            "BadUpper",
            "_veil\nproxy",
            "_veil\0proxy",
            "_veil proxy",
            too_long.as_str(),
        ] {
            let mut s = spec.clone();
            s.run_as_user = Some(bad_user.to_owned());
            assert!(
                render_launchd_plist(&s).is_err(),
                "SystemDaemon user `{bad_user:?}` must be rejected"
            );
        }

        for bad_group in [
            "root",
            "0",
            "wheel",
            "WHEEL",
            "admin",
            "",
            "9grp",
            "_grp\rname",
            too_long.as_str(),
        ] {
            let mut s = spec.clone();
            s.run_as_group = Some(bad_group.to_owned());
            assert!(
                render_launchd_plist(&s).is_err(),
                "SystemDaemon group `{bad_group:?}` must be rejected"
            );
        }

        // LaunchAgent roles (Hub / Agent) must reject run_as_user / run_as_group.
        for role in [LaunchdRole::Hub, LaunchdRole::Agent] {
            let mut agent_with_user = sample_spec(tmp.path());
            agent_with_user.role = role;
            agent_with_user.run_as_user = Some("_veilproxy".to_owned());
            assert!(render_launchd_plist(&agent_with_user).is_err());

            let mut agent_with_group = sample_spec(tmp.path());
            agent_with_group.role = role;
            agent_with_group.run_as_group = Some("_veilproxy".to_owned());
            assert!(render_launchd_plist(&agent_with_group).is_err());
        }

        // 2. Validator-level rejections for SystemDaemon plist XML
        let base_xml = render_launchd_plist(&spec).unwrap();
        let dummy_path = tmp.path().join("daemon.plist");

        // Forbidden top-level keys in SystemDaemon mode
        for (key, snippet) in [
            (
                "LimitLoadToSessionType",
                "  <key>LimitLoadToSessionType</key><string>Aqua</string>\n",
            ),
            (
                "EnvironmentVariables",
                "  <key>EnvironmentVariables</key><dict><key>FOO</key><string>bar</string></dict>\n",
            ),
            ("Program", "  <key>Program</key><string>/bin/sh</string>\n"),
            (
                "WatchPaths",
                "  <key>WatchPaths</key><array><string>/tmp</string></array>\n",
            ),
            (
                "StartInterval",
                "  <key>StartInterval</key><integer>60</integer>\n",
            ),
        ] {
            let injected = base_xml.replacen("<dict>\n", &format!("<dict>\n{snippet}"), 1);
            let rep = validate_daemon_plist_bytes(injected.as_bytes(), &dummy_path).unwrap();
            assert!(!rep.valid, "SystemDaemon must reject `{key}`");
            assert!(
                rep.errors.iter().any(|e| e.contains(key)),
                "expected error mentioning `{key}`, got {:?}",
                rep.errors
            );
        }

        // Privileged UserName / GroupName directly in plist XML
        for bad_user in ["root", "0", "wheel", "admin"] {
            let mutated = base_xml.replacen(
                "<key>UserName</key><string>_veilproxy</string>",
                &format!("<key>UserName</key><string>{bad_user}</string>"),
                1,
            );
            let rep = validate_daemon_plist_bytes(mutated.as_bytes(), &dummy_path).unwrap();
            assert!(
                !rep.valid,
                "SystemDaemon validator must reject UserName={bad_user}"
            );
        }
        for bad_group in ["root", "0", "wheel", "admin"] {
            let mutated = base_xml.replacen(
                "<key>GroupName</key><string>_veilproxy</string>",
                &format!("<key>GroupName</key><string>{bad_group}</string>"),
                1,
            );
            let rep = validate_daemon_plist_bytes(mutated.as_bytes(), &dummy_path).unwrap();
            assert!(
                !rep.valid,
                "SystemDaemon validator must reject GroupName={bad_group}"
            );
        }

        // Missing UserName in SystemDaemon plist
        let no_user =
            base_xml.replacen("  <key>UserName</key><string>_veilproxy</string>\n", "", 1);
        let rep_no_user = validate_daemon_plist_bytes(no_user.as_bytes(), &dummy_path).unwrap();
        assert!(
            !rep_no_user.valid,
            "SystemDaemon without UserName must fail closed"
        );

        // RunAtLoad=false in SystemDaemon plist
        let no_run_at_load = base_xml.replacen(
            "<key>RunAtLoad</key><true/>",
            "<key>RunAtLoad</key><false/>",
            1,
        );
        let rep_ral = validate_daemon_plist_bytes(no_run_at_load.as_bytes(), &dummy_path).unwrap();
        assert!(
            !rep_ral.valid,
            "SystemDaemon with RunAtLoad=false must fail closed"
        );

        // Non-loopback socket in SystemDaemon plist
        let non_loopback = base_xml.replacen(
            "<key>SockNodeName</key><string>127.0.0.1</string>",
            "<key>SockNodeName</key><string>0.0.0.0</string>",
            1,
        );
        let rep_nl = validate_daemon_plist_bytes(non_loopback.as_bytes(), &dummy_path).unwrap();
        assert!(
            !rep_nl.valid,
            "SystemDaemon with non-loopback socket must fail closed"
        );

        // LaunchAgent plist (contains LimitLoadToSessionType and no UserName) must fail SystemDaemon validation
        let agent_xml = render_launchd_plist(&sample_spec(tmp.path())).unwrap();
        let cross_rep = validate_daemon_plist_bytes(agent_xml.as_bytes(), &dummy_path).unwrap();
        assert!(
            !cross_rep.valid,
            "LaunchAgent plist must fail SystemDaemon validation"
        );
    }

    #[test]
    fn validates_socket_allowlist_family_match_paths_throttle_process_type_and_keepalive() {
        let tmp = tempfile::tempdir().unwrap();
        let dummy_path = tmp.path().join("check.plist");

        let agent_xml = render_launchd_plist(&sample_spec(tmp.path())).unwrap();
        let daemon_xml = render_launchd_plist(&sample_daemon_spec(tmp.path())).unwrap();

        let domains = [
            (LaunchdDomain::LaunchAgent, agent_xml.as_str()),
            (LaunchdDomain::SystemDaemon, daemon_xml.as_str()),
        ];

        for (domain, base_xml) in domains {
            // 1. Disallowed inner socket keys: Bonjour, MulticastGroup, SockPassive, unknown key
            for (bad_key, snippet) in [
                ("Bonjour", "      <key>Bonjour</key><true/>\n"),
                (
                    "MulticastGroup",
                    "      <key>MulticastGroup</key><string>224.0.0.1</string>\n",
                ),
                ("SockPassive", "      <key>SockPassive</key><false/>\n"),
                (
                    "UnknownSockOpt",
                    "      <key>UnknownSockOpt</key><string>1</string>\n",
                ),
            ] {
                let mutated = base_xml.replacen(
                    "      <key>SockType</key><string>stream</string>\n",
                    &format!("      <key>SockType</key><string>stream</string>\n{snippet}"),
                    1,
                );
                let rep = validate_plist_bytes_for_domain(mutated.as_bytes(), &dummy_path, domain)
                    .unwrap();
                assert!(
                    !rep.valid,
                    "{domain:?}: socket key {bad_key} must be rejected"
                );
                assert!(
                    rep.errors.iter().any(|e| e.contains(bad_key)),
                    "{domain:?}: expected error mentioning {bad_key}, got {:?}",
                    rep.errors
                );
            }

            // 2. Mismatched SockFamily (IPv6 with 127.0.0.1, IPv4 with ::1) and invalid SockType
            let v6_on_v4 = base_xml.replacen(
                "<key>SockFamily</key><string>IPv4</string>",
                "<key>SockFamily</key><string>IPv6</string>",
                1,
            );
            let rep =
                validate_plist_bytes_for_domain(v6_on_v4.as_bytes(), &dummy_path, domain).unwrap();
            assert!(
                !rep.valid,
                "{domain:?}: SockFamily=IPv6 with 127.0.0.1 must be rejected"
            );
            assert!(rep.errors.iter().any(|e| e.contains("SockFamily")));

            let v4_on_v6 = base_xml.replacen(
                "<key>SockNodeName</key><string>127.0.0.1</string>",
                "<key>SockNodeName</key><string>::1</string>",
                1,
            );
            let rep =
                validate_plist_bytes_for_domain(v4_on_v6.as_bytes(), &dummy_path, domain).unwrap();
            assert!(
                !rep.valid,
                "{domain:?}: SockFamily=IPv4 with ::1 must be rejected"
            );

            let valid_v6 = v4_on_v6.replacen(
                "<key>SockFamily</key><string>IPv4</string>",
                "<key>SockFamily</key><string>IPv6</string>",
                1,
            );
            let rep =
                validate_plist_bytes_for_domain(valid_v6.as_bytes(), &dummy_path, domain).unwrap();
            assert!(
                rep.valid,
                "{domain:?}: matching SockFamily=IPv6 with ::1 must pass: {:?}",
                rep.errors
            );

            let bad_sock_type = base_xml.replacen(
                "<key>SockType</key><string>stream</string>",
                "<key>SockType</key><string>dgram</string>",
                1,
            );
            let rep =
                validate_plist_bytes_for_domain(bad_sock_type.as_bytes(), &dummy_path, domain)
                    .unwrap();
            assert!(!rep.valid, "{domain:?}: SockType=dgram must be rejected");

            // 3. Path traversal `..` and relative paths in StandardOutPath, StandardErrorPath, WorkingDirectory
            for key in ["StandardOutPath", "StandardErrorPath", "WorkingDirectory"] {
                let needle = format!("<key>{key}</key><string>");
                let start = base_xml.find(&needle).unwrap();
                let val_start = start + needle.len();
                let val_end = base_xml[val_start..].find("</string>").unwrap() + val_start;
                for bad_path in ["/var/log/veil/../../etc/passwd", "relative/path.log"] {
                    let mut mutated = String::new();
                    mutated.push_str(&base_xml[..val_start]);
                    mutated.push_str(bad_path);
                    mutated.push_str(&base_xml[val_end..]);
                    let rep =
                        validate_plist_bytes_for_domain(mutated.as_bytes(), &dummy_path, domain)
                            .unwrap();
                    assert!(
                        !rep.valid,
                        "{domain:?}: {key}={bad_path:?} must be rejected"
                    );
                }
            }

            // 4. Invalid ThrottleInterval (0, -1, 301, string)
            for bad_throttle in [
                "<integer>0</integer>",
                "<integer>-1</integer>",
                "<integer>301</integer>",
                "<string>10</string>",
            ] {
                let mutated = base_xml.replacen(
                    "<key>ThrottleInterval</key><integer>2</integer>",
                    &format!("<key>ThrottleInterval</key>{bad_throttle}"),
                    1,
                );
                let rep = validate_plist_bytes_for_domain(mutated.as_bytes(), &dummy_path, domain)
                    .unwrap();
                assert!(
                    !rep.valid,
                    "{domain:?}: ThrottleInterval={bad_throttle} must be rejected"
                );
            }

            // 5. Invalid ProcessType (rendered plist uses Standard to avoid Background QoS/IOPOL_THROTTLE stalls)
            assert!(
                base_xml.contains("<key>ProcessType</key><string>Standard</string>"),
                "{domain:?}: rendered plist must use ProcessType=Standard for inline proxy latency/WAL durability"
            );
            let bad_pt = base_xml.replacen(
                "<key>ProcessType</key><string>Standard</string>",
                "<key>ProcessType</key><string>Realtime</string>",
                1,
            );
            let rep =
                validate_plist_bytes_for_domain(bad_pt.as_bytes(), &dummy_path, domain).unwrap();
            assert!(
                !rep.valid,
                "{domain:?}: ProcessType=Realtime must be rejected"
            );

            // 6. Disallowed inner KeepAlive keys
            let bad_ka = base_xml.replacen(
                "    <key>SuccessfulExit</key><false/>\n",
                "    <key>SuccessfulExit</key><false/>\n    <key>NetworkState</key><true/>\n",
                1,
            );
            let rep =
                validate_plist_bytes_for_domain(bad_ka.as_bytes(), &dummy_path, domain).unwrap();
            assert!(
                !rep.valid,
                "{domain:?}: unknown KeepAlive key NetworkState must be rejected"
            );
            assert!(rep.errors.iter().any(|e| e.contains("NetworkState")));
        }

        // Spec-level path traversal check as well.
        let mut traversal_spec = sample_spec(tmp.path());
        traversal_spec.log_dir = PathBuf::from("/var/log/veil/../escape");
        assert!(validate_spec(&traversal_spec).is_err());
    }

    #[test]
    fn rejects_xml_doctype_internal_dtd_subset_and_entity_fail_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let dummy_path = tmp.path().join("xxe.plist");

        let xxe_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist [<!ENTITY xxe "evil">]>
<plist version="1.0">
<dict>
  <key>Label</key><string>com.veil.proxy.hub</string>
</dict>
</plist>
"#;
        assert!(
            parse_xml_plist_to_json(xxe_xml).is_err(),
            "XmlPlistParser must reject internal DTD subset with <!ENTITY"
        );
        let agent_rep = validate_plist_bytes(xxe_xml.as_bytes(), &dummy_path).unwrap();
        assert!(
            !agent_rep.valid,
            "LaunchAgent validator must reject XXE DOCTYPE"
        );
        let daemon_rep = validate_daemon_plist_bytes(xxe_xml.as_bytes(), &dummy_path).unwrap();
        assert!(
            !daemon_rep.valid,
            "SystemDaemon validator must reject XXE DOCTYPE"
        );

        let empty_subset_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist [ ]>
<plist version="1.0">
<dict>
  <key>Label</key><string>com.veil.proxy.hub</string>
</dict>
</plist>
"#;
        assert!(
            parse_xml_plist_to_json(empty_subset_xml).is_err(),
            "XmlPlistParser must reject empty internal DTD subset `[ ]`"
        );
    }

    #[cfg(unix)]
    #[test]
    fn write_plist_atomic_with_owner_sets_ownership_and_read_rejects_fifo() {
        use std::os::unix::fs::MetadataExt;

        let tmp = tempfile::tempdir().unwrap();
        let dst = tmp.path().join("com.veil.proxy.owner.plist");
        let uid = current_uid();
        let gid = unsafe { libc::getegid() };
        write_plist_atomic_with_owner(&dst, b"<plist/>", Some((uid, gid))).unwrap();
        let meta = fs::symlink_metadata(&dst).unwrap();
        assert_eq!(meta.uid(), uid);
        assert_eq!(meta.gid(), gid);
        assert_eq!(meta.permissions().mode() & 0o777, 0o644);

        // FIFO must be rejected fail-closed immediately without blocking.
        let fifo_path = tmp.path().join("evil.plist");
        let c_path = std::ffi::CString::new(fifo_path.to_str().unwrap()).unwrap();
        let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
        assert_eq!(rc, 0);
        assert!(read_regular_file_bounded(&fifo_path, MAX_PLIST_BYTES).is_err());
        assert!(validate_plist_file(&fifo_path).is_err());
    }

    fn sample_pack_spec(root: &Path) -> SystemDaemonPackSpec {
        SystemDaemonPackSpec {
            label: "com.veil.proxy.daemon".to_owned(),
            binary_path: PathBuf::from("/usr/local/bin/veil-proxy"),
            config_path: root.join("etc/veil-proxy.toml"),
            state_dir: root.join("var/lib/veil-proxy"),
            log_dir: root.join("var/log/veil-proxy"),
            listen_addr: "127.0.0.1:18080".parse().unwrap(),
            handoff_socket: root.join("var/lib/veil-proxy/handoff.sock"),
            l2_alert_uds: Some(root.join("var/lib/veil-proxy/l2-alerts.sock")),
            throttle_interval_secs: 5,
            run_as_user: "_veilproxy".to_owned(),
            run_as_group: "_veilproxy".to_owned(),
            service_uid: 397,
            service_gid: 397,
            startup_retry_attempts: 12,
            startup_retry_backoff_ms: 1000,
            fallback_launch_agent_label: Some("com.veil.proxy.hub".to_owned()),
        }
    }

    #[test]
    fn lv62_builds_and_validates_system_daemon_migration_pack_and_rejects_tampering() {
        let tmp = tempfile::tempdir().unwrap();
        let out_dir = tmp.path().join("migration-pack");
        let spec = sample_pack_spec(tmp.path());

        let report = SystemDaemonMigrationPack::build(&spec, &out_dir).unwrap();
        assert_eq!(report.schema_version, SYSTEM_DAEMON_PACK_SCHEMA_VERSION);
        assert!(report.validation.valid, "{:?}", report.validation.errors);
        assert!(report.validation.sha256sums_verified);
        assert!(report.validation.plist_valid);
        #[cfg(target_os = "macos")]
        {
            assert!(report.validation.plutil_checked);
            assert!(report.validation.plutil_ok);
        }

        // Verify exact generated bundle files exist with zero tmp remnants.
        let plist_path = out_dir.join("com.veil.proxy.daemon.plist");
        let manifest_path = out_dir.join(SYSTEM_DAEMON_MANIFEST_FILE);
        let sums_path = out_dir.join(SYSTEM_DAEMON_SHA256SUMS_FILE);
        assert!(plist_path.is_file());
        assert!(manifest_path.is_file());
        assert!(sums_path.is_file());

        // Standalone validator succeeds cleanly.
        let vrep = validate_system_daemon_migration_pack(&out_dir).unwrap();
        assert!(vrep.valid, "{:?}", vrep.errors);

        // 1. Privileged principals & protected output paths must be rejected at build time.
        let mut root_spec = spec.clone();
        root_spec.run_as_user = "root".to_owned();
        assert!(SystemDaemonMigrationPack::build(&root_spec, &tmp.path().join("p1")).is_err());

        let mut uid0_spec = spec.clone();
        uid0_spec.service_uid = 0;
        assert!(SystemDaemonMigrationPack::build(&uid0_spec, &tmp.path().join("p2")).is_err());

        let mut gid80_spec = spec.clone();
        gid80_spec.service_gid = 80;
        assert!(SystemDaemonMigrationPack::build(&gid80_spec, &tmp.path().join("p3")).is_err());

        assert!(
            SystemDaemonMigrationPack::build(&spec, Path::new("/Library/LaunchDaemons")).is_err()
        );

        // 2. Tampering with plist bytes without updating SHA256SUMS must fail validation.
        let orig_plist = fs::read_to_string(&plist_path).unwrap();
        let tampered_plist = orig_plist.replace(
            "<key>ThrottleInterval</key><integer>5</integer>",
            "<key>ThrottleInterval</key><integer>10</integer>",
        );
        fs::write(&plist_path, &tampered_plist).unwrap();
        let bad_hash_rep = validate_system_daemon_migration_pack(&out_dir).unwrap();
        assert!(!bad_hash_rep.valid);
        assert!(!bad_hash_rep.sha256sums_verified);
        fs::write(&plist_path, &orig_plist).unwrap();

        // 3. Injecting an unverified extra file into pack directory must fail validation.
        let rogue_file = out_dir.join("rogue.sh");
        fs::write(&rogue_file, b"echo evil\n").unwrap();
        let extra_rep = validate_system_daemon_migration_pack(&out_dir).unwrap();
        assert!(!extra_rep.valid);
        assert!(extra_rep
            .errors
            .iter()
            .any(|e| e.contains("unverified extra file")));
        fs::remove_file(&rogue_file).unwrap();

        // 4. Removing `bootout` rollback command (even with re-computed SHA256SUMS) must fail validation.
        let orig_manifest = fs::read(&manifest_path).unwrap();
        let mut m: SystemDaemonMigrationManifest = serde_json::from_slice(&orig_manifest).unwrap();
        m.uninstall_and_rollback.atomic_uninstall_commands =
            vec!["sudo /bin/rm -f /Library/LaunchDaemons/com.veil.proxy.daemon.plist".to_owned()];
        let mutated_manifest = serde_json::to_vec_pretty(&m).unwrap();
        fs::write(&manifest_path, &mutated_manifest).unwrap();
        let recomputed_sums = format!(
            "{}  com.veil.proxy.daemon.plist\n{}  migration-manifest.json\n",
            sha256_hex_bytes(orig_plist.as_bytes()),
            sha256_hex_bytes(&mutated_manifest),
        );
        fs::write(&sums_path, recomputed_sums).unwrap();
        let no_bootout_rep = validate_system_daemon_migration_pack(&out_dir).unwrap();
        assert!(!no_bootout_rep.valid);
        assert!(no_bootout_rep.errors.iter().any(|e| e.contains("bootout")));
    }

    #[test]
    fn r1_12_rejects_shell_metacharacters_whitespace_and_symlink_to_protected_system_ancestors() {
        let tmp = tempfile::tempdir().unwrap();
        let base_spec = sample_pack_spec(tmp.path());

        // 1. Every path field must reject whitespace and every shell metacharacter.
        let bad_fragments = [
            "space dir",
            "semi;id",
            "amp&id",
            "pipe|id",
            "dollar$HOME",
            "tick`id`",
            "squote'x",
            "dquote\"x",
            "bslash\\x",
            "lt<in",
            "gt>out",
            "lparen(x)",
            "glob*",
            "qmark?",
            "brack[0]",
            "brace{a}",
            "hash#comment",
            "tilde~user",
            "bang!hist",
        ];

        for frag in bad_fragments {
            let bad_p = PathBuf::from(format!("/opt/veil/{frag}/target"));
            for field_idx in 0..6usize {
                let mut s = base_spec.clone();
                match field_idx {
                    0 => s.binary_path = bad_p.clone(),
                    1 => s.config_path = bad_p.clone(),
                    2 => s.state_dir = bad_p.clone(),
                    3 => s.log_dir = bad_p.clone(),
                    4 => s.handoff_socket = bad_p.clone(),
                    _ => s.l2_alert_uds = Some(bad_p.clone()),
                }
                let out = tmp.path().join(format!("bad-{field_idx}"));
                assert!(
                    SystemDaemonMigrationPack::build(&s, &out).is_err(),
                    "field #{field_idx} with `{frag}` must be rejected"
                );
            }
        }

        // 2. Valid build single-quotes all paths in generated manifest commands.
        let good_dir = tmp.path().join("good-quoted-pack");
        SystemDaemonMigrationPack::build(&base_spec, &good_dir).unwrap();
        let manifest_bytes = fs::read(good_dir.join(SYSTEM_DAEMON_MANIFEST_FILE)).unwrap();
        let manifest: SystemDaemonMigrationManifest =
            serde_json::from_slice(&manifest_bytes).unwrap();
        assert!(manifest
            .preflight_and_install
            .ordered_commands
            .iter()
            .any(|c| c.contains(&format!("'{}'", base_spec.state_dir.display()))));
        assert!(manifest
            .preflight_and_install
            .ordered_commands
            .iter()
            .any(|c| c.contains("'/Library/LaunchDaemons/com.veil.proxy.daemon.plist'")));
        assert!(manifest
            .uninstall_and_rollback
            .zero_remnant_verification_commands
            .iter()
            .any(|c| c.contains(&format!("'{}'", base_spec.handoff_socket.display()))));

        // 3. Direct and symlinked ancestors resolving to /Library/LaunchDaemons, /System, or /private/etc
        //    must be rejected before creating any subdirectory.
        for protected in ["/Library/LaunchDaemons", "/System", "/private/etc", "/etc"] {
            assert!(
                SystemDaemonMigrationPack::build(&base_spec, Path::new(protected)).is_err(),
                "direct protected path `{protected}` must be rejected"
            );
            assert!(
                SystemDaemonMigrationPack::build(
                    &base_spec,
                    &Path::new(protected).join("veil-subpack")
                )
                .is_err(),
                "child of protected path `{protected}` must be rejected"
            );
        }

        #[cfg(unix)]
        for (idx, target) in ["/Library/LaunchDaemons", "/System", "/private/etc"]
            .iter()
            .enumerate()
        {
            let link_anc = tmp.path().join(format!("escape-link-{idx}"));
            std::os::unix::fs::symlink(target, &link_anc).unwrap();

            // Symlink itself as out_dir
            assert!(
                SystemDaemonMigrationPack::build(&base_spec, &link_anc).is_err(),
                "symlink `{}` -> `{target}` must be rejected",
                link_anc.display()
            );
            // Non-existent nested child beneath symlink ancestor -> must fail BEFORE create_dir_all
            let nested_under_link = link_anc.join("veil-nested-escape-pack").join("sub");
            assert!(
                SystemDaemonMigrationPack::build(&base_spec, &nested_under_link).is_err(),
                "nested out_dir under symlink ancestor -> `{target}` must be rejected"
            );
            assert!(
                validate_system_daemon_migration_pack(&link_anc).is_err(),
                "validator must reject symlink to `{target}`"
            );
        }
    }

    #[test]
    fn r2a_08_install_quoting_control_chars_case_insensitive_forbidden_and_canon_out() {
        let tmp = tempfile::tempdir().unwrap();

        // 1. Control chars in source_plist must be rejected by both install_launch_daemon & install_launch_agent.
        for bad in [
            PathBuf::from("/tmp/evil\n.plist"),
            PathBuf::from("/tmp/evil\r.plist"),
            PathBuf::from("/tmp/evil\0.plist"),
        ] {
            assert!(install_launch_daemon(&bad, false).is_err());
            assert!(install_launch_agent(&bad, false).is_err());
        }

        // 2. Dry-run install commands must single-quote BOTH source_plist and dst (safe with spaces & quotes).
        let tricky_dir = tmp.path().join("o'malley dir");
        fs::create_dir_all(&tricky_dir).unwrap();

        let daemon_spec = sample_daemon_spec(tmp.path());
        let daemon_xml = render_launchd_plist(&daemon_spec).unwrap();
        let daemon_plist = tricky_dir.join("com.veil.proxy.daemon.plist");
        write_plist_atomic(&daemon_plist, daemon_xml.as_bytes()).unwrap();
        let dry_daemon = install_launch_daemon(&daemon_plist, false).unwrap();
        let expected_daemon_src_q = shell_single_quote(daemon_plist.to_str().unwrap());
        let expected_daemon_dst_q =
            shell_single_quote("/Library/LaunchDaemons/com.veil.proxy.daemon.plist");
        assert_eq!(
            dry_daemon.commands[0],
            format!(
                "sudo install -o root -g wheel -m 0644 {expected_daemon_src_q} {expected_daemon_dst_q}"
            )
        );
        assert_eq!(
            dry_daemon.commands[1],
            format!("sudo /bin/launchctl bootstrap system {expected_daemon_dst_q}")
        );

        let agent_spec = sample_spec(tmp.path());
        let agent_xml = render_launchd_plist(&agent_spec).unwrap();
        let agent_plist = tricky_dir.join("com.veil.proxy.hub.plist");
        write_plist_atomic(&agent_plist, agent_xml.as_bytes()).unwrap();
        let dry_agent = install_launch_agent(&agent_plist, false).unwrap();
        let expected_agent_src_q = shell_single_quote(agent_plist.to_str().unwrap());
        let expected_agent_dst_q = shell_single_quote(
            user_launch_agent_path("com.veil.proxy.hub")
                .unwrap()
                .to_str()
                .unwrap(),
        );
        assert_eq!(
            dry_agent.commands[0],
            format!("install -m 0644 {expected_agent_src_q} {expected_agent_dst_q}")
        );
        assert!(dry_agent.commands[1].ends_with(&expected_agent_dst_q));

        // 3. Case-insensitive forbidden system pack paths + /Library/LaunchAgents.
        for forbidden in [
            "/Library/LaunchDaemons",
            "/LIBRARY/LAUNCHDAEMONS",
            "/library/launchdaemons/pack",
            "/Library/LaunchAgents",
            "/library/launchagents/pack",
            "/LIBRARY/LAUNCHAGENTS",
            "/SYSTEM/pack",
            "/private/ETC/pack",
            "/ETC/pack",
        ] {
            assert!(
                is_forbidden_system_pack_path(Path::new(forbidden)),
                "`{forbidden}` must be flagged as forbidden system pack path"
            );
        }

        // 4. ensure_safe_pack_out_dir returns canonicalized PathBuf and build writes into it.
        let out_dir = tmp.path().join("canon-pack");
        let canon = ensure_safe_pack_out_dir(&out_dir).unwrap();
        assert_eq!(canon, fs::canonicalize(&out_dir).unwrap());
        let pack_spec = sample_pack_spec(tmp.path());
        let build_rep = SystemDaemonMigrationPack::build(&pack_spec, &out_dir).unwrap();
        assert_eq!(build_rep.out_dir, canon.display().to_string());
        assert!(build_rep.validation.valid);
    }
}
