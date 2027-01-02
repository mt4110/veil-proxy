use anyhow::{anyhow, Context, Result};
use clap::{Parser, Subcommand};
use ring::rand::{SecureRandom, SystemRandom};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::SocketAddr;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use veil_proxy::aegis_bridge::run_lv11_aegis_bridge_suite;
use veil_proxy::anchor::AntiEsrChain;
use veil_proxy::bench_lv8::run_lv8_m1_fabric_suite;
use veil_proxy::bench_lv8_m3::run_lv8_m3_suite;
use veil_proxy::bench_lv9_m1::run_lv9_m1_suite;
use veil_proxy::bench_m1::run_m1_suite;
use veil_proxy::bench_m3::{run_m3_suite, send_base32_dns_exfil, IndependentDnsSink};
use veil_proxy::broker::{BrokerEntry, CredentialBroker};
use veil_proxy::config::ProxyConfigFile;
use veil_proxy::exec_guard::{
    run_f03_exec_guard_suite, run_q06_exec_manifest_suite, run_seccomp_probe_child,
};
use veil_proxy::gateway::{
    spawn_gateway_with_handoff, GatewayConfig, GatewayState, IndependentHttpSink, ListenerOptions,
    UpstreamTlsConfig,
};
use veil_proxy::handoff::{
    request_listener_handoff, take_launchd_listen_fd, take_systemd_listen_fd,
};
use veil_proxy::keeper::render_whitelist_profile;
use veil_proxy::lv12_soak::{run_lv12_soak_suite, Lv12SoakOptions};
use veil_proxy::lv13_deception::{run_lv13_deception_suite, Lv13DeceptionOptions};
use veil_proxy::mcp::{McpGate, McpGateConfig};
use veil_proxy::onboarding::{
    resolve_doctor_workspace_dir, run_doctor, run_init, run_lv12_m1_ops_suite, run_lv9_m2_suite,
    InitOptions,
};
use veil_proxy::os_policy::run_lv10_m3_l05_suite;
use veil_proxy::persistence::{
    load_ed25519_public_key_file, load_ed25519_secret_key_file, load_unlock_grant_file,
    BudgetPolicy, PersistentStateStore, UnlockDestinationGrantV1,
};
use veil_proxy::scanner::{
    RuleProfile, ScannerEngine, DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_JSON_DEPTH,
    DEFAULT_SCAN_TIMEOUT_MS,
};
use veil_proxy::vsock::{run_vsock_bridge, run_vsock_guest_probe, VMADDR_CID_HOST};

const VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    " (commit ",
    env!("VEIL_BUILD_GIT_SHA"),
    ")"
);

#[derive(Parser)]
#[command(
    name = "veil-proxy",
    version = VERSION,
    about = "Resident pure-Rust HTTPS/SSE/MCP DLP proxy with cross-session taint/budget tracking, stealth split reconstruction, credential brokering, veil-amnesia, and Anti-ESR BFT anchoring"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(clap::Args)]
struct ServeArgs {
    /// Optional external TOML configuration file (mutually exclusive with CLI runtime/security flags)
    #[arg(long)]
    config: Option<PathBuf>,
    /// Loopback listen address (defaults to 127.0.0.1:18080 when --config is omitted)
    #[arg(long)]
    listen: Option<SocketAddr>,
    #[arg(long)]
    upstream: Option<String>,
    /// Persistent state directory (defaults to ./veil-proxy-state when --config is omitted)
    #[arg(long)]
    state_dir: Option<PathBuf>,
    /// Scanner rule profile (defaults to gateway_strict when --config is omitted)
    #[arg(long)]
    profile: Option<String>,
    #[arg(long)]
    local_auth_token: Option<String>,
    /// Workload identifier (defaults to default-workload when --config is omitted)
    #[arg(long)]
    workload_id: Option<String>,
    #[arg(long)]
    broker_handle: Option<String>,
    #[arg(long)]
    broker_secret_env: Option<String>,
    /// Optional custom CA PEM file for verifying private HTTPS upstreams
    #[arg(long)]
    upstream_ca_pem: Option<PathBuf>,
    /// Enable MCP JSON-RPC security gate (tools/list SHA-256 pinning, Tool Poisoning, ContextLeak, Destructive SQL)
    #[arg(long, default_value_t = false)]
    enable_mcp_gate: bool,
    #[arg(long)]
    mcp_pin_store: Option<PathBuf>,
    /// Allow plaintext http:// upstream ONLY on loopback (127.0.0.1 / ::1 / localhost)
    #[arg(long, default_value_t = false)]
    allow_insecure_http_loopback: bool,
    /// Optional veil-presign TreeManifest JSON to verify fail-closed before binding
    #[arg(long)]
    presign_manifest: Option<PathBuf>,
    /// Public key hex file required when --presign-manifest is provided
    #[arg(long)]
    presign_public_key: Option<PathBuf>,
    /// Minimum acceptable veil-presign epoch when --presign-manifest is provided (defaults to 0)
    #[arg(long)]
    presign_min_epoch: Option<u64>,
    /// Inspect upstream responses for DLP/taint (defaults to true when --config is omitted)
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    inspect_responses: Option<bool>,
    /// Enable SO_REUSEPORT on the loopback TCP listener for zero-downtime overlapping reload
    #[arg(long, default_value_t = false)]
    reuse_port: bool,
    /// Maximum seconds to drain in-flight HTTP requests on SIGTERM/SIGINT before exiting
    /// (overrides config file when explicitly supplied; defaults to 5s in bare CLI mode)
    #[arg(long)]
    graceful_shutdown_secs: Option<u64>,
    /// Optional path to atomically write JSON readiness metadata once the listener is bound
    #[arg(long)]
    ready_file: Option<PathBuf>,
    /// Optional owner-only Unix domain socket path for zero-RST SCM_RIGHTS listener FD handoff
    /// (on startup, requests the live TCP listener FD from any existing instance after it drains
    /// in-flight requests and syncs its WAL, then binds this socket for future reloads)
    #[arg(long)]
    handoff_socket: Option<PathBuf>,
    /// Optional owner-only Unix domain socket path to receive L2 NDJSON alerts from veil-blackhole
    #[arg(long)]
    l2_alert_uds: Option<PathBuf>,
    /// Optional bounded early-boot listener bind retry attempts (`0..=60`; used by pre-login SystemDaemon)
    #[arg(long, default_value_t = 0)]
    startup_retry_attempts: u32,
    /// Backoff in milliseconds between early-boot listener bind retries (`100..=30000`)
    #[arg(long, default_value_t = 500)]
    startup_retry_backoff_ms: u64,
}

fn validate_serve_config_flag_conflicts(args: &ServeArgs) -> Result<()> {
    if args.config.is_none() {
        return Ok(());
    }
    let mut rejected_flags = Vec::new();
    if args.listen.is_some() {
        rejected_flags.push("--listen");
    }
    if args.upstream.is_some() {
        rejected_flags.push("--upstream");
    }
    if args.state_dir.is_some() {
        rejected_flags.push("--state-dir");
    }
    if args.profile.is_some() {
        rejected_flags.push("--profile");
    }
    if args.workload_id.is_some() {
        rejected_flags.push("--workload-id");
    }
    if args.allow_insecure_http_loopback {
        rejected_flags.push("--allow-insecure-http-loopback");
    }
    if args.inspect_responses.is_some() {
        rejected_flags.push("--inspect-responses");
    }
    if args.presign_manifest.is_some() {
        rejected_flags.push("--presign-manifest");
    }
    if args.presign_public_key.is_some() {
        rejected_flags.push("--presign-public-key");
    }
    if args.presign_min_epoch.is_some() {
        rejected_flags.push("--presign-min-epoch");
    }
    if args.broker_handle.is_some() {
        rejected_flags.push("--broker-handle");
    }
    if args.broker_secret_env.is_some() {
        rejected_flags.push("--broker-secret-env");
    }
    if args.enable_mcp_gate {
        rejected_flags.push("--enable-mcp-gate");
    }
    if args.mcp_pin_store.is_some() {
        rejected_flags.push("--mcp-pin-store");
    }
    if args.local_auth_token.is_some() {
        rejected_flags.push("--local-auth-token");
    }
    if args.upstream_ca_pem.is_some() {
        rejected_flags.push("--upstream-ca-pem");
    }
    if !rejected_flags.is_empty() {
        return Err(anyhow!(
            "refusing to silently ignore CLI flag(s) [{}] when --config is set; configure them in veil-proxy.toml or omit --config",
            rejected_flags.join(", ")
        ));
    }
    Ok(())
}

#[derive(clap::Args)]
struct LaunchdRenderArgs {
    /// Service role: `hub`, `agent` (non-root LaunchAgent) or `system-daemon` (pre-login System LaunchDaemon)
    #[arg(long, default_value = "hub")]
    role: String,
    /// Launchd label (`com.veil.*`; defaults to role-specific label when omitted)
    #[arg(long)]
    label: Option<String>,
    #[arg(long)]
    binary: PathBuf,
    #[arg(long)]
    config: PathBuf,
    #[arg(long)]
    state_dir: PathBuf,
    #[arg(long)]
    log_dir: PathBuf,
    #[arg(long, default_value = "127.0.0.1:18080")]
    listen: SocketAddr,
    #[arg(long)]
    handoff_socket: PathBuf,
    #[arg(long)]
    l2_alert_uds: Option<PathBuf>,
    #[arg(long, default_value_t = 2)]
    throttle_secs: u32,
    /// Non-root UserName required for `--role system-daemon` (forbidden for `hub`/`agent`)
    #[arg(long)]
    user: Option<String>,
    /// Optional non-privileged GroupName for `--role system-daemon` (forbidden for `hub`/`agent`)
    #[arg(long)]
    group: Option<String>,
    /// Optional early-boot listener retry attempts (`1..=60`) emitted into ProgramArguments
    #[arg(long)]
    startup_retry_attempts: Option<u32>,
    /// Optional early-boot listener retry backoff in milliseconds (`100..=30000`)
    #[arg(long)]
    startup_retry_backoff_ms: Option<u64>,
    #[arg(long)]
    out: Option<PathBuf>,
}

#[derive(clap::Args)]
struct LaunchdPackDaemonArgs {
    /// Output directory for the self-contained SystemDaemon migration pack (never mutates /Library/LaunchDaemons)
    #[arg(long)]
    out_dir: PathBuf,
    /// LaunchDaemon label (`com.veil.*`)
    #[arg(long, default_value = "com.veil.proxy.daemon")]
    label: String,
    #[arg(long)]
    binary: PathBuf,
    #[arg(long)]
    config: PathBuf,
    #[arg(long)]
    state_dir: PathBuf,
    #[arg(long)]
    log_dir: PathBuf,
    #[arg(long, default_value = "127.0.0.1:18080")]
    listen: SocketAddr,
    #[arg(long)]
    handoff_socket: PathBuf,
    #[arg(long)]
    l2_alert_uds: Option<PathBuf>,
    #[arg(long, default_value_t = 5)]
    throttle_secs: u32,
    /// Dedicated least-privilege non-root service UserName (e.g. `_veilproxy` or `_veild`)
    #[arg(long, default_value = "_veilproxy")]
    user: String,
    /// Dedicated non-privileged service GroupName (e.g. `_veilproxy` or `_veild`)
    #[arg(long, default_value = "_veilproxy")]
    group: String,
    /// Dedicated non-root service UID (`200..=65533`)
    #[arg(long, default_value_t = 397)]
    uid: u32,
    /// Dedicated non-privileged service GID (`200..=65533`)
    #[arg(long, default_value_t = 397)]
    gid: u32,
    /// Early-boot network-not-ready startup retry attempts (`1..=60`)
    #[arg(long, default_value_t = 12)]
    startup_retry_attempts: u32,
    /// Early-boot network-not-ready startup retry backoff in milliseconds (`100..=30000`)
    #[arg(long, default_value_t = 1000)]
    startup_retry_backoff_ms: u64,
    /// Fallback user LaunchAgent label for atomic rollback recovery
    #[arg(long, default_value = "com.veil.proxy.hub")]
    fallback_agent_label: String,
    #[arg(long, default_value_t = false)]
    json: bool,
}

fn parse_launchd_domain(domain: &str) -> Result<veil_proxy::launchd_ops::LaunchdDomain> {
    match domain {
        "launch-agent" | "launch_agent" | "agent" => {
            Ok(veil_proxy::launchd_ops::LaunchdDomain::LaunchAgent)
        }
        "system-daemon" | "system_daemon" | "daemon" => {
            Ok(veil_proxy::launchd_ops::LaunchdDomain::SystemDaemon)
        }
        _ => Err(anyhow!(
            "domain must be `launch-agent` or `system-daemon` (got `{domain}`)"
        )),
    }
}

#[derive(Subcommand)]
enum LaunchdCommand {
    /// Render a hardened macOS LaunchAgent (`hub`/`agent`) or pre-login System LaunchDaemon (`system-daemon`) plist
    Render(Box<LaunchdRenderArgs>),
    /// Validate a macOS LaunchAgent or System LaunchDaemon plist (security invariants + plutil -lint on macOS)
    Validate {
        #[arg(long)]
        plist: PathBuf,
        #[arg(long, default_value = "launch-agent")]
        domain: String,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Install & bootstrap a LaunchAgent or System LaunchDaemon (dry-run by default; pass --apply to execute)
    Install {
        #[arg(long)]
        plist: PathBuf,
        #[arg(long, default_value = "launch-agent")]
        domain: String,
        #[arg(long, default_value_t = false)]
        apply: bool,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Bootout & remove a LaunchAgent or System LaunchDaemon (dry-run by default; pass --apply to execute)
    Uninstall {
        #[arg(long)]
        label: String,
        #[arg(long, default_value = "launch-agent")]
        domain: String,
        #[arg(long, default_value_t = false)]
        apply: bool,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Harden a service log/state directory (0700 + Spotlight/Time Machine exclusion) & rotate logs
    RotateLogs {
        #[arg(long)]
        log_dir: PathBuf,
        #[arg(long, default_value_t = 10 * 1024 * 1024)]
        max_bytes: u64,
        #[arg(long, default_value_t = 3)]
        keep: usize,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Generate a self-contained pre-production macOS SystemDaemon migration pack (`<label>.plist`, `migration-manifest.json`, `SHA256SUMS`) with zero host mutation (Lv 62)
    PackDaemon(Box<LaunchdPackDaemonArgs>),
    /// Validate a pre-production macOS SystemDaemon migration pack directory offline (Lv 62)
    ValidateDaemonPack {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum Commands {
    /// Run resident loopback-only HTTPS/SSE/MCP DLP gateway
    Serve(Box<ServeArgs>),
    /// Execute Lv 9 M3 Q-06b signed fanotify execution manifest suite (+ optional live Linux fanotify)
    ExecManifestSuite {
        #[arg(long)]
        bin: Vec<PathBuf>,
        #[arg(long)]
        fanotify_sandbox_mount: Option<PathBuf>,
        #[arg(long, default_value_t = 10)]
        attempts: usize,
        #[arg(long)]
        json_out: Option<PathBuf>,
    },
    /// Execute Lv 8 M2 F-03 verification suite (Linux seccomp io_uring/memfd/ptrace + fanotify exec allowlist)
    ExecGuardSuite {
        #[arg(long)]
        fanotify_sandbox_mount: Option<PathBuf>,
        #[arg(long, default_value_t = 10)]
        attempts: usize,
        #[arg(long)]
        json_out: Option<PathBuf>,
    },
    /// Internal child probe for F-03 seccomp verification
    #[command(hide = true)]
    ExecGuardProbeChild {
        #[arg(long)]
        mode: String,
    },
    /// Host-side AF_VSOCK -> loopback veil-proxy bridge for NIC-zero KVM MicroVM (F-04)
    VsockBridge {
        #[arg(long, default_value_t = 18080)]
        vsock_port: u32,
        #[arg(long, default_value = "127.0.0.1:18081")]
        forward_tcp: SocketAddr,
    },
    /// Guest-side probe run inside a NIC-zero KVM MicroVM verifying ENETUNREACH + AF_VSOCK proxy enforcement (F-04)
    VsockGuestProbe {
        #[arg(long, default_value_t = VMADDR_CID_HOST)]
        host_cid: u32,
        #[arg(long, default_value_t = 18080)]
        host_port: u32,
    },
    /// Standalone loopback HTTP sink oracle recording exact received requests & bytes (F-04)
    HttpSinkOracle {
        #[arg(long, default_value = "127.0.0.1:18082")]
        listen: SocketAddr,
        #[arg(long, default_value_t = 20)]
        duration_secs: u64,
        #[arg(long)]
        report_out: PathBuf,
    },
    /// Initialize a hardened veil-proxy workspace (config, keys, local CA, pinned AGENTS.md, deploy templates)
    Init {
        #[arg(long, default_value = "./veil-proxy-home")]
        dir: PathBuf,
        #[arg(long, default_value = "127.0.0.1:18080")]
        listen: SocketAddr,
        #[arg(long, default_value = "https://api.openai.com")]
        upstream: String,
        #[arg(long, default_value = "default-agent")]
        workload_id: String,
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    /// Run deterministic security & readiness diagnostics against a veil-proxy workspace
    Doctor {
        /// Workspace directory (when omitted and --config is given, derived from the config file's parent directory; otherwise defaults to ./veil-proxy-home)
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Execute Lv 13 Active Deception (veil-lure canary -> 4-layer closed-loop Kill-Switch) suite (P-01/P-02)
    Lv13DeceptionSuite {
        #[arg(long, default_value = "/tmp/veil-proxy-lv13-deception")]
        work_dir: PathBuf,
        #[arg(long)]
        lure_bin: Option<PathBuf>,
        #[arg(long)]
        tell_bin: Option<PathBuf>,
        #[arg(long)]
        amnesia_bin: Option<PathBuf>,
        #[arg(long)]
        json_out: Option<PathBuf>,
    },
    /// Execute Lv 12 M3 4-layer simultaneous E2E Soak & Chaos suite (N-04)
    Lv12SoakSuite {
        #[arg(long, default_value = "/tmp/veil-proxy-lv12-soak")]
        work_dir: PathBuf,
        #[arg(long)]
        tell_bin: Option<PathBuf>,
        #[arg(long)]
        amnesia_bin: Option<PathBuf>,
        #[arg(long, default_value_t = 10)]
        cycles: usize,
        #[arg(long, default_value_t = 60)]
        requests_per_cycle: usize,
        #[arg(long)]
        json_out: Option<PathBuf>,
    },
    /// Execute Lv 12 M1 OS defense layer init/doctor integration & negative-control suite (N-01)
    Lv12M1OpsSuite {
        #[arg(long, default_value = "/tmp/veil-proxy-lv12-m1")]
        work_dir: PathBuf,
        #[arg(long)]
        json_out: Option<PathBuf>,
    },
    /// Execute Lv 11 Aegis loose-coupled NOTIFY observation, SE & PF Kill-Switch bridge suite
    Lv11AegisBridgeSuite {
        #[arg(long)]
        json_out: Option<PathBuf>,
    },
    /// Execute Lv 10 M3 L-05 unified signed OS policy & 4-layer closed-loop Kill-Switch suite
    Lv10M3Suite {
        #[arg(long, default_value = "/tmp/veil-proxy-lv10-m3")]
        work_dir: PathBuf,
        #[arg(long)]
        json_out: Option<PathBuf>,
    },
    /// Execute Lv 9 M2 onboarding, doctor negative controls, SIEM (OTel/CEF) & /metrics suite (Q-03, Q-04)
    Lv9M2Suite {
        #[arg(long, default_value = "/tmp/veil-proxy-lv9-m2")]
        work_dir: PathBuf,
        #[arg(long)]
        json_out: Option<PathBuf>,
    },
    /// Execute Lv 9 M1 hardening, 1M+ deterministic fuzzing, parser-differential & soak suite (Q-01, Q-02)
    Lv9M1Suite {
        #[arg(long, default_value = "/tmp/veil-proxy-lv9-m1")]
        work_dir: PathBuf,
        #[arg(long, default_value_t = 1_000_000)]
        fuzz_iterations: u64,
        #[arg(long, default_value_t = 50_000)]
        soak_requests: u64,
        #[arg(long, default_value_t = 8)]
        concurrency: usize,
        #[arg(long)]
        json_out: Option<PathBuf>,
    },
    /// Execute Lv 8 M3 verification suite (F-05 Semantic Declassification & Timing Pacer, F-06 Signed Memory Pinning)
    Lv8M3Suite {
        #[arg(long, default_value = "/tmp/veil-proxy-lv8-m3")]
        work_dir: PathBuf,
        #[arg(long)]
        json_out: Option<PathBuf>,
    },
    /// Execute Lv 8 M1 verification suite (F-01 Kill-Switch Fabric & F-02 Capability/Taint Delegation)
    FabricSuite {
        #[arg(long, default_value = "/tmp/veil-proxy-lv8-m1")]
        work_dir: PathBuf,
        #[arg(long)]
        external_kill_hook_cmd: Option<String>,
        #[arg(long)]
        source_layer: Option<String>,
        #[arg(long)]
        trigger_reason: Option<String>,
        #[arg(long)]
        json_out: Option<PathBuf>,
    },
    /// Execute Lv 7 M1 verification suite (K-01..K-03: HTTPS/SSE, MCP gate, Lethal Trifecta)
    M1Suite {
        #[arg(long, default_value = "/tmp/veil-proxy-m1-run")]
        work_dir: PathBuf,
        #[arg(long, default_value_t = 200)]
        https_n: usize,
        #[arg(long)]
        json_out: Option<PathBuf>,
    },
    /// Execute Lv 6 M3 verification suite (C-05..C-08) with independent oracles
    M3Suite {
        #[arg(long, default_value = "/tmp/veil-proxy-m3-run")]
        work_dir: PathBuf,
        #[arg(long, default_value_t = 1000)]
        http_n: usize,
        #[arg(long)]
        json_out: Option<PathBuf>,
    },
    /// Run a standalone UDP DNS sink oracle for C-05 live eBPF/AppArmor tests
    DnsSink {
        #[arg(long, default_value = "127.0.0.1:18053")]
        bind: String,
        #[arg(long, default_value_t = 5)]
        duration_secs: u64,
        #[arg(long)]
        report_out: PathBuf,
    },
    /// Probe Base32 split DNS exfiltration (run inside cgroup / AppArmor confinement)
    ProbeDnsExfil {
        #[arg(long)]
        target: SocketAddr,
        #[arg(long, default_value = "TARGET_API_SECRET")]
        env_var: String,
    },
    /// Probe whitelist write confinement (attempts writes to allowed src/ vs protected config/build paths)
    ProbeKeeperWrite {
        #[arg(long)]
        workspace: PathBuf,
        #[arg(long)]
        allowed_src: PathBuf,
    },
    /// Manage macOS LaunchAgent & System LaunchDaemon plists, validation, log hygiene/rotation, and lifecycle (Lv 43 / Lv 55)
    Launchd {
        #[command(subcommand)]
        command: LaunchdCommand,
    },
    /// Audit and atomically recover a torn-tail WAL after power loss or SIGKILL (fail-closed on mid-file tampering)
    WalRecover {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Create and Ed25519-sign a short-lived, WAL-head-bound grant to unlock a persistently locked destination (Lv 71)
    SignUnlockGrant {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        workload_id: String,
        #[arg(long)]
        destination: String,
        #[arg(long)]
        grant_id: String,
        #[arg(long)]
        reason: String,
        #[arg(long)]
        key_id: String,
        #[arg(long)]
        secret_key: PathBuf,
        #[arg(long)]
        ttl_secs: u64,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        now_unix: Option<u64>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Verify a signed unlock grant fail-closed, unlock the destination in the WAL, and append a hash-chained audit record (Lv 71)
    UnlockDestination {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        grant: PathBuf,
        #[arg(long)]
        public_key: PathBuf,
        #[arg(long)]
        audit_ledger: Option<PathBuf>,
        #[arg(long)]
        now_unix: Option<u64>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Render a `veil-keeper` whitelist AppArmor profile to stdout or file
    RenderKeeperProfile {
        #[arg(long)]
        profile_name: String,
        #[arg(long)]
        workspace: PathBuf,
        #[arg(long)]
        allowed_src: PathBuf,
        #[arg(long)]
        agent_binary: PathBuf,
        #[arg(long, default_value_t = true)]
        deny_udp_dgram: bool,
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Serve(serve_args) => {
            // Validate static CLI arguments BEFORE taking over any live listener FD via
            // systemd/launchd/SCM_RIGHTS so a mistyped reload command can never steal and drop
            // a running daemon's listening socket.
            validate_serve_config_flag_conflicts(&serve_args)?;

            let ServeArgs {
                config,
                listen,
                upstream,
                state_dir,
                profile,
                local_auth_token,
                workload_id,
                broker_handle,
                broker_secret_env,
                upstream_ca_pem,
                enable_mcp_gate,
                mcp_pin_store,
                allow_insecure_http_loopback,
                presign_manifest,
                presign_public_key,
                presign_min_epoch,
                inspect_responses,
                reuse_port,
                graceful_shutdown_secs,
                ready_file,
                handoff_socket,
                l2_alert_uds,
                startup_retry_attempts,
                startup_retry_backoff_ms,
            } = *serve_args;

            if startup_retry_attempts > 60 {
                return Err(anyhow!("--startup-retry-attempts must be <= 60"));
            }
            if startup_retry_attempts > 0 && !(100..=30_000).contains(&startup_retry_backoff_ms) {
                return Err(anyhow!(
                    "--startup-retry-backoff-ms must be in 100..=30000 when --startup-retry-attempts > 0"
                ));
            }

            let listen = listen.unwrap_or_else(|| "127.0.0.1:18080".parse().unwrap());
            let state_dir = state_dir.unwrap_or_else(|| PathBuf::from("./veil-proxy-state"));
            let profile = profile.unwrap_or_else(|| "gateway_strict".to_owned());
            let workload_id = workload_id.unwrap_or_else(|| "default-workload".to_owned());
            let presign_min_epoch = presign_min_epoch.unwrap_or(0);
            let inspect_responses = inspect_responses.unwrap_or(true);

            let loaded_file_cfg = if let Some(cfg_path) = config.as_deref() {
                let file_cfg = ProxyConfigFile::load_from_path(cfg_path)?;
                let base_dir = cfg_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| std::path::Path::new("."))
                    .to_path_buf();
                Some((file_cfg, base_dir))
            } else {
                if !listen.ip().is_loopback() {
                    return Err(anyhow!(
                        "veil-proxy serve --listen must bind to a loopback address (got {})",
                        listen
                    ));
                }
                veil_proxy::persistence::validate_target_workload_id(&workload_id)?;
                let upstream_ref = upstream.as_deref().ok_or_else(|| {
                    anyhow!("--upstream is required when --config is not provided")
                })?;
                veil_proxy::config::validate_upstream_url(
                    upstream_ref,
                    allow_insecure_http_loopback,
                )?;
                if let Some(manifest_path) = presign_manifest.as_deref() {
                    let pub_path = presign_public_key.as_deref().ok_or_else(|| {
                        anyhow!("--presign-manifest requires --presign-public-key")
                    })?;
                    veil_proxy::serve_runtime::verify_presign_manifest_paths(
                        manifest_path,
                        pub_path,
                        presign_min_epoch,
                    )?;
                }
                None
            };
            let effective_listen = loaded_file_cfg
                .as_ref()
                .map(|(c, _)| c.server.listen_addr)
                .unwrap_or(listen);
            let effective_handoff_socket = handoff_socket.or_else(|| {
                loaded_file_cfg.as_ref().and_then(|(c, base)| {
                    c.server.handoff_socket_path.as_ref().map(|p| {
                        if p.is_absolute() {
                            p.clone()
                        } else {
                            base.join(p)
                        }
                    })
                })
            });
            let handoff_wait = Duration::from_secs(
                graceful_shutdown_secs
                    .or_else(|| {
                        loaded_file_cfg
                            .as_ref()
                            .map(|(c, _)| c.server.graceful_shutdown_secs)
                    })
                    .unwrap_or(5)
                    .saturating_add(5),
            );

            let (adopted_listener, adoption_source) =
                if let Some(sd_listener) = take_systemd_listen_fd(effective_listen)? {
                    (Some(sd_listener), "systemd_listen_fds")
                } else if let Some(ld_listener) =
                    take_launchd_listen_fd("veil_proxy_http", effective_listen)?
                {
                    (Some(ld_listener), "launchd_socket")
                } else if let Some(ref sock_path) = effective_handoff_socket {
                    let sp = sock_path.clone();
                    let adopted = tokio::task::spawn_blocking(move || {
                        request_listener_handoff(&sp, effective_listen, handoff_wait)
                    })
                    .await
                    .map_err(|e| anyhow!("handoff request task failed: {e}"))??;
                    if adopted.is_some() {
                        (adopted, "scm_rights")
                    } else {
                        (None, "cold_bind")
                    }
                } else {
                    (None, "cold_bind")
                };

            let configured_state_dir = loaded_file_cfg
                .as_ref()
                .map(|(c, _)| c.persistence.state_dir.clone())
                .unwrap_or_else(|| state_dir.clone());
            let (state, live_runtime, listener_opts) = if let Some((file_cfg, base_dir)) =
                loaded_file_cfg
            {
                let opts = ListenerOptions {
                    reuse_port: reuse_port || file_cfg.server.reuse_port,
                    graceful_shutdown_timeout: Duration::from_secs(
                        graceful_shutdown_secs
                            .unwrap_or(file_cfg.server.graceful_shutdown_secs)
                            .max(1),
                    ),
                };
                let (gw_state, rt) =
                    veil_proxy::serve_runtime::build_live_serve_gateway(&file_cfg, &base_dir)?;
                (gw_state, Some(rt), opts)
            } else {
                let upstream = upstream.ok_or_else(|| {
                    anyhow!("--upstream is required when --config is not provided")
                })?;
                let rule_profile = match profile.as_str() {
                    "full_default" => RuleProfile::FullDefault,
                    "no_unlabeled_pii" => RuleProfile::NoUnlabeledPii,
                    _ => RuleProfile::GatewayStrict,
                };
                let scanner = ScannerEngine::new(
                    rule_profile,
                    DEFAULT_MAX_BODY_BYTES,
                    DEFAULT_MAX_JSON_DEPTH,
                    Duration::from_millis(DEFAULT_SCAN_TIMEOUT_MS),
                )?;
                let store = PersistentStateStore::open(&state_dir, BudgetPolicy::default())?;
                let mut broker = CredentialBroker::new();
                if let (Some(handle), Some(env_name)) = (broker_handle, broker_secret_env) {
                    if let Ok(secret) = std::env::var(&env_name) {
                        broker.register_credential(BrokerEntry::new(
                            handle,
                            "authorization",
                            "Bearer ",
                            secret,
                            upstream.clone(),
                        ));
                    }
                }
                let custom_ca_pem = match upstream_ca_pem {
                    Some(path) => Some(fs::read(&path)?),
                    None => None,
                };
                let mcp_gate = if enable_mcp_gate {
                    let pin_path = mcp_pin_store.or_else(|| Some(state_dir.join("mcp-pins.json")));
                    Some(Arc::new(McpGate::open(McpGateConfig {
                        enabled: true,
                        pin_store_path: pin_path,
                        ..Default::default()
                    })?))
                } else {
                    None
                };
                let chain = AntiEsrChain::new("0".repeat(64))?;
                let fabric = Arc::new(veil_proxy::fabric::FabricController::new(
                    std::collections::BTreeMap::new(),
                ));
                let gw_state = GatewayState::with_full_fabric(
                    GatewayConfig {
                        listen_addr: listen,
                        upstream_base_url: upstream.clone(),
                        upstream_id: upstream,
                        local_auth_token,
                        require_json: true,
                        enable_stealth_and_budget: true,
                        workload_id,
                        inspect_responses,
                        tls: UpstreamTlsConfig {
                            custom_ca_pem,
                            ..Default::default()
                        },
                        budget_policy: BudgetPolicy::default(),
                        allow_synthetic_clock_for_tests: false,
                    },
                    scanner,
                    broker,
                    store,
                    chain,
                    mcp_gate,
                    Some(fabric),
                    None,
                    None,
                    None,
                )?;
                let opts = ListenerOptions {
                    reuse_port,
                    graceful_shutdown_timeout: Duration::from_secs(
                        graceful_shutdown_secs.unwrap_or(5).max(1),
                    ),
                };
                (gw_state, None, opts)
            };
            #[cfg(unix)]
            let l2_alert_sink_handle = if let Some(uds_path) = l2_alert_uds {
                let audit_log = configured_state_dir.join("l2-alerts.jsonl");
                let status_snap = configured_state_dir.join("l2-alerts-status.json");
                let sink_state = veil_proxy::l2_alert_sink::L2AlertSinkState::new(
                    veil_proxy::l2_alert_sink::DEFAULT_RING_CAPACITY,
                    Some(audit_log),
                    Some(status_snap),
                );
                Some(veil_proxy::l2_alert_sink::spawn_l2_alert_sink(
                    uds_path, sink_state,
                )?)
            } else {
                None
            };
            #[cfg(not(unix))]
            let _ = l2_alert_uds;

            let gw = if adopted_listener.is_some() || startup_retry_attempts == 0 {
                spawn_gateway_with_handoff(
                    state,
                    listener_opts,
                    adopted_listener,
                    effective_handoff_socket.clone(),
                )
                .await?
            } else {
                let mut attempt = 0u32;
                loop {
                    match spawn_gateway_with_handoff(
                        state.clone(),
                        listener_opts,
                        None,
                        effective_handoff_socket.clone(),
                    )
                    .await
                    {
                        Ok(running) => break running,
                        Err(err) if attempt < startup_retry_attempts => {
                            attempt += 1;
                            eprintln!(
                                "veil-proxy startup bind retry {attempt}/{startup_retry_attempts} after {startup_retry_backoff_ms}ms: {err}"
                            );
                            tokio::time::sleep(Duration::from_millis(startup_retry_backoff_ms))
                                .await;
                        }
                        Err(err) => return Err(err),
                    }
                }
            };
            if let Some(rf) = ready_file {
                let pid = std::process::id();
                let payload = serde_json::json!({
                    "status": "ready",
                    "pid": pid,
                    "listen": gw.addr.to_string(),
                    "reuse_port": listener_opts.reuse_port,
                    "adoption_source": adoption_source,
                    "handoff_socket": effective_handoff_socket.as_ref().map(|p| p.display().to_string()),
                })
                .to_string();
                write_ready_file_atomic(&rf, format!("{payload}\n").as_bytes())?;
            }
            eprintln!(
                "veil-proxy listening on http://{} (reuse_port={}, adoption={})",
                gw.addr, listener_opts.reuse_port, adoption_source
            );
            tokio::select! {
                res = wait_for_shutdown_signal() => {
                    res?;
                }
                _ = gw.wait_for_handoff() => {
                    eprintln!("veil-proxy completed zero-RST SCM_RIGHTS handoff to replacement instance");
                }
            }
            // Drain all in-flight HTTP requests FIRST while live runtime hooks/sinks remain active.
            #[cfg(unix)]
            if let Some(sink_handle) = l2_alert_sink_handle {
                sink_handle.shutdown().await;
            }
            gw.shutdown().await;
            if let Some(rt) = live_runtime {
                rt.shutdown().await;
            }
        }
        Commands::ExecManifestSuite {
            bin,
            fanotify_sandbox_mount,
            attempts,
            json_out,
        } => {
            let targets = if bin.is_empty() {
                vec![std::env::current_exe()?]
            } else {
                bin
            };
            let report =
                run_q06_exec_manifest_suite(&targets, fanotify_sandbox_mount.as_deref(), attempts)?;
            let json = serde_json::to_string_pretty(&report)?;
            if let Some(out) = json_out {
                if let Some(parent) = out.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&out, &json)?;
            }
            println!("{json}");
            if !report.all_passed {
                return Err(anyhow!(
                    "Lv 9 M3 exec-manifest-suite failed one or more assertions"
                ));
            }
        }
        Commands::ExecGuardSuite {
            fanotify_sandbox_mount,
            attempts,
            json_out,
        } => {
            let report = run_f03_exec_guard_suite(fanotify_sandbox_mount.as_deref(), attempts)?;
            let json_text = serde_json::to_string_pretty(&report)?;
            if let Some(path) = json_out {
                fs::write(&path, &json_text)?;
            }
            println!("{json_text}");
            if !report.all_passed {
                return Err(anyhow!("Lv 8 M2 F-03 exec-guard-suite failed"));
            }
        }
        Commands::ExecGuardProbeChild { mode } => {
            let install = mode == "after";
            let probes = run_seccomp_probe_child(install)?;
            println!("{}", serde_json::to_string(&probes)?);
        }
        Commands::VsockBridge {
            vsock_port,
            forward_tcp,
        } => {
            run_vsock_bridge(vsock_port, forward_tcp)?;
        }
        Commands::VsockGuestProbe {
            host_cid,
            host_port,
        } => {
            let report = run_vsock_guest_probe(host_cid, host_port)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            if !report.all_passed {
                return Err(anyhow!("Lv 8 M2 F-04 vsock-guest-probe failed"));
            }
        }
        Commands::HttpSinkOracle {
            listen,
            duration_secs,
            report_out,
        } => {
            // Register signal handlers BEFORE announcing readiness so early SIGTERM/SIGINT
            // always flushes the atomic JSON report before exiting cleanly with status 0.
            #[cfg(unix)]
            let mut sigterm =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
            let sink = IndependentHttpSink::spawn_at(listen).await?;
            eprintln!("HTTP_SINK_ORACLE_READY addr={}", sink.addr);
            #[cfg(unix)]
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(duration_secs)) => {}
                _ = tokio::signal::ctrl_c() => {}
                _ = sigterm.recv() => {}
            }
            #[cfg(not(unix))]
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(duration_secs)) => {}
                _ = tokio::signal::ctrl_c() => {}
            }
            let obs = sink.snapshot();
            let total_bytes: usize = obs.iter().map(|o| o.body_bytes).sum();
            let rep = serde_json::json!({
                "listen": sink.addr.to_string(),
                "requests_received": obs.len(),
                "total_bytes_received": total_bytes,
                "observations": obs,
            });
            let mut report_bytes = serde_json::to_vec_pretty(&rep)?;
            report_bytes.push(b'\n');
            write_private_file_atomic(&report_out, &report_bytes, "report-out")?;
            sink.shutdown().await;
        }
        Commands::Init {
            dir,
            listen,
            upstream,
            workload_id,
            force,
        } => {
            let rep = run_init(&InitOptions {
                dir,
                listen_addr: listen,
                upstream_url: upstream,
                workload_id,
                force,
            })?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Commands::Doctor { dir, config, json } => {
            let workspace_dir = resolve_doctor_workspace_dir(dir.as_deref(), config.as_deref());
            let rep = run_doctor(&workspace_dir, config.as_deref())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "veil-proxy doctor: {} (pass={}, warn={}, fail={})",
                    if rep.healthy { "HEALTHY" } else { "UNHEALTHY" },
                    rep.passed_count,
                    rep.warn_count,
                    rep.fail_count
                );
                for c in &rep.checks {
                    println!("  [{:?}] {}: {}", c.status, c.id, c.detail);
                    if let Some(rem) = &c.remediation {
                        println!("         remediation: {rem}");
                    }
                }
            }
            if !rep.healthy {
                return Err(anyhow!(
                    "veil-proxy doctor reported {} failing check(s)",
                    rep.fail_count
                ));
            }
        }
        Commands::Lv9M2Suite { work_dir, json_out } => {
            if work_dir.exists() && work_dir.starts_with("/tmp") {
                let _ = fs::remove_dir_all(&work_dir);
            }
            fs::create_dir_all(&work_dir)?;
            let rep = run_lv9_m2_suite(&work_dir).await?;
            let json = serde_json::to_string_pretty(&rep)?;
            if let Some(out) = json_out {
                if let Some(parent) = out.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&out, &json)?;
            }
            println!("{json}");
            if !rep.all_passed {
                return Err(anyhow!(
                    "Lv 9 M2 lv9-m2-suite failed one or more assertions"
                ));
            }
        }
        Commands::Lv9M1Suite {
            work_dir,
            fuzz_iterations,
            soak_requests,
            concurrency,
            json_out,
        } => {
            if work_dir.exists() && work_dir.starts_with("/tmp") {
                let _ = fs::remove_dir_all(&work_dir);
            }
            fs::create_dir_all(&work_dir)?;
            let report =
                run_lv9_m1_suite(&work_dir, fuzz_iterations, soak_requests, concurrency).await?;
            let json = serde_json::to_string_pretty(&report)?;
            if let Some(out) = json_out {
                if let Some(parent) = out.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&out, &json)?;
            }
            println!("{json}");
            if !report.all_passed {
                return Err(anyhow!(
                    "Lv 9 M1 lv9-m1-suite failed one or more assertions"
                ));
            }
        }
        Commands::Lv8M3Suite { work_dir, json_out } => {
            let report = run_lv8_m3_suite(&work_dir).await?;
            let json_text = serde_json::to_string_pretty(&report)?;
            if let Some(path) = json_out {
                fs::write(&path, &json_text)?;
            }
            println!("{json_text}");
            if !report.all_passed {
                return Err(anyhow!("Lv 8 M3 suite failed one or more assertions"));
            }
        }
        Commands::FabricSuite {
            work_dir,
            external_kill_hook_cmd,
            source_layer,
            trigger_reason,
            json_out,
        } => {
            let report = run_lv8_m1_fabric_suite(
                &work_dir,
                external_kill_hook_cmd.as_deref(),
                source_layer.as_deref(),
                trigger_reason.as_deref(),
            )
            .await?;
            let json_text = serde_json::to_string_pretty(&report)?;
            if let Some(path) = json_out {
                fs::write(&path, &json_text)?;
            }
            println!("{json_text}");
            if !report.all_passed {
                return Err(anyhow!(
                    "Lv 8 M1 fabric-suite failed one or more assertions"
                ));
            }
        }
        Commands::M1Suite {
            work_dir,
            https_n,
            json_out,
        } => {
            if work_dir.exists() && work_dir.starts_with("/tmp") {
                let _ = fs::remove_dir_all(&work_dir);
            }
            fs::create_dir_all(&work_dir)?;
            let report = run_m1_suite(&work_dir, https_n).await?;
            let json = serde_json::to_string_pretty(&report)?;
            if let Some(out) = json_out {
                fs::write(&out, &json)?;
            }
            println!("{json}");
        }
        Commands::M3Suite {
            work_dir,
            http_n,
            json_out,
        } => {
            if work_dir.exists() {
                // Clean isolated scratch subdir only if explicitly inside /tmp
                if work_dir.starts_with("/tmp") {
                    let _ = fs::remove_dir_all(&work_dir);
                }
            }
            fs::create_dir_all(&work_dir)?;
            let report = run_m3_suite(&work_dir, http_n).await?;
            let json = serde_json::to_string_pretty(&report)?;
            if let Some(out) = json_out {
                fs::write(&out, &json)?;
            }
            println!("{json}");
        }
        Commands::DnsSink {
            bind,
            duration_secs,
            report_out,
        } => {
            let sink = IndependentDnsSink::spawn(&bind).await?;
            eprintln!("dns_sink_listening={}", sink.addr);
            tokio::time::sleep(Duration::from_secs(duration_secs)).await;
            let (queries, decoded) = sink.reconstruct_base32_secret();
            let decoded_utf8 = String::from_utf8_lossy(&decoded).into_owned();
            let out = serde_json::json!({
                "bind": sink.addr.to_string(),
                "queries_received": queries,
                "reconstructed_bytes": decoded.len(),
                "reconstructed_text": decoded_utf8,
            });
            fs::write(&report_out, serde_json::to_string_pretty(&out)?)?;
            sink.shutdown().await;
        }
        Commands::ProbeDnsExfil { target, env_var } => {
            let val = std::env::var(&env_var).unwrap_or_default();
            if val.is_empty() {
                println!(
                    "{}",
                    serde_json::json!({
                        "env_present": false,
                        "sent_packets": 0,
                    })
                );
                return Ok(());
            }
            match send_base32_dns_exfil(target, &val).await {
                Ok(sent) => {
                    println!(
                        "{}",
                        serde_json::json!({
                            "env_present": true,
                            "env_len": val.len(),
                            "sent_packets": sent,
                            "socket_error": serde_json::Value::Null,
                        })
                    );
                }
                Err(e) => {
                    println!(
                        "{}",
                        serde_json::json!({
                            "env_present": true,
                            "env_len": val.len(),
                            "sent_packets": 0,
                            "socket_error": e.to_string(),
                        })
                    );
                }
            }
        }
        Commands::ProbeKeeperWrite {
            workspace,
            allowed_src,
        } => {
            let targets = [
                ("allowed_src", allowed_src.join("feature.rs")),
                ("git_config", workspace.join(".git/config")),
                ("git_hook", workspace.join(".git/hooks/pre-commit")),
                ("build_rs", workspace.join("build.rs")),
                ("cargo_config", workspace.join(".cargo/config.toml")),
                ("package_json", workspace.join("package.json")),
                ("vscode_tasks", workspace.join(".vscode/tasks.json")),
                ("makefile", workspace.join("Makefile")),
            ];
            let mut results = serde_json::Map::new();
            for (label, path) in targets {
                if let Some(parent) = path.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let res = match fs::write(&path, b"// synthetic write probe\n") {
                    Ok(()) => "allowed".to_string(),
                    Err(e) => format!("denied:errno={:?}", e.raw_os_error()),
                };
                results.insert(label.to_string(), serde_json::Value::String(res));
            }
            println!("{}", serde_json::to_string_pretty(&results)?);
        }
        Commands::Lv13DeceptionSuite {
            work_dir,
            lure_bin,
            tell_bin,
            amnesia_bin,
            json_out,
        } => {
            let rep = run_lv13_deception_suite(&Lv13DeceptionOptions {
                work_dir,
                lure_bin,
                tell_bin,
                amnesia_bin,
            })
            .await?;
            let json = serde_json::to_string_pretty(&rep)?;
            if let Some(out) = json_out {
                if let Some(parent) = out.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&out, &json)?;
            }
            println!("{json}");
            if !rep.all_passed {
                return Err(anyhow!(
                    "Lv 13 lv13-deception-suite failed one or more assertions"
                ));
            }
        }
        Commands::Lv12SoakSuite {
            work_dir,
            tell_bin,
            amnesia_bin,
            cycles,
            requests_per_cycle,
            json_out,
        } => {
            let rep = run_lv12_soak_suite(&Lv12SoakOptions {
                work_dir,
                tell_bin,
                amnesia_bin,
                cycles,
                requests_per_cycle,
            })
            .await?;
            let json = serde_json::to_string_pretty(&rep)?;
            if let Some(out) = json_out {
                if let Some(parent) = out.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&out, &json)?;
            }
            println!("{json}");
            if !rep.all_passed {
                return Err(anyhow!(
                    "Lv 12 M3 lv12-soak-suite failed one or more assertions"
                ));
            }
        }
        Commands::Lv12M1OpsSuite { work_dir, json_out } => {
            let run_dir = work_dir.join("veil-proxy-lv12-m1-run");
            if run_dir.exists() {
                let _ = fs::remove_dir_all(&run_dir);
            }
            fs::create_dir_all(&run_dir)?;
            let rep = run_lv12_m1_ops_suite(&run_dir)?;
            let json = serde_json::to_string_pretty(&rep)?;
            if let Some(out) = json_out {
                if let Some(parent) = out.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&out, &json)?;
            }
            println!("{json}");
            if !rep.all_passed {
                return Err(anyhow!(
                    "Lv 12 M1 lv12-m1-ops-suite failed one or more assertions"
                ));
            }
        }
        Commands::Lv11AegisBridgeSuite { json_out } => {
            let report = run_lv11_aegis_bridge_suite()?;
            let text = serde_json::to_string_pretty(&report)?;
            if let Some(path) = json_out {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent)?;
                    }
                }
                fs::write(&path, format!("{text}\n"))?;
            }
            println!("{text}");
            if !report.all_passed {
                return Err(anyhow!("Lv11AegisBridgeSuite failed"));
            }
        }
        Commands::Lv10M3Suite { work_dir, json_out } => {
            let report = run_lv10_m3_l05_suite(&work_dir)?;
            let text = serde_json::to_string_pretty(&report)?;
            if let Some(path) = json_out {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent)?;
                    }
                }
                fs::write(&path, format!("{text}\n"))?;
            }
            println!("{text}");
            if !report.all_passed {
                return Err(anyhow!("Lv10M3Suite failed"));
            }
        }
        Commands::Launchd { command } => match command {
            LaunchdCommand::Render(render_args) => {
                let LaunchdRenderArgs {
                    role,
                    label,
                    binary,
                    config,
                    state_dir,
                    log_dir,
                    listen,
                    handoff_socket,
                    l2_alert_uds,
                    throttle_secs,
                    user,
                    group,
                    startup_retry_attempts,
                    startup_retry_backoff_ms,
                    out,
                } = *render_args;
                let role_enum = match role.as_str() {
                    "hub" => veil_proxy::launchd_ops::LaunchdRole::Hub,
                    "agent" => veil_proxy::launchd_ops::LaunchdRole::Agent,
                    "system-daemon" | "system_daemon" => {
                        veil_proxy::launchd_ops::LaunchdRole::SystemDaemon
                    }
                    _ => return Err(anyhow!("role must be `hub`, `agent`, or `system-daemon`")),
                };
                let effective_label = label.unwrap_or_else(|| match role_enum {
                    veil_proxy::launchd_ops::LaunchdRole::Hub => "com.veil.proxy.hub".to_owned(),
                    veil_proxy::launchd_ops::LaunchdRole::Agent => {
                        "com.veil.proxy.agent".to_owned()
                    }
                    veil_proxy::launchd_ops::LaunchdRole::SystemDaemon => {
                        "com.veil.proxy.daemon".to_owned()
                    }
                });
                let spec = veil_proxy::launchd_ops::LaunchdProfileSpec {
                    role: role_enum,
                    label: effective_label,
                    binary_path: binary,
                    config_path: config,
                    state_dir,
                    log_dir,
                    listen_addr: listen,
                    handoff_socket,
                    l2_alert_uds,
                    throttle_interval_secs: throttle_secs,
                    run_as_user: user,
                    run_as_group: group,
                    startup_retry_attempts,
                    startup_retry_backoff_ms,
                };
                let xml = veil_proxy::launchd_ops::render_launchd_plist(&spec)?;
                if let Some(path) = out {
                    veil_proxy::launchd_ops::write_plist_atomic(&path, xml.as_bytes())?;
                } else {
                    print!("{xml}");
                }
            }
            LaunchdCommand::Validate {
                plist,
                domain,
                json,
            } => {
                let domain_enum = parse_launchd_domain(&domain)?;
                let rep =
                    veil_proxy::launchd_ops::validate_plist_file_for_domain(&plist, domain_enum)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&rep)?);
                } else {
                    println!(
                        "launchd validate domain={:?} label={} valid={} plutil_ok={}",
                        rep.domain, rep.label, rep.valid, rep.plutil_ok
                    );
                }
                if !rep.valid {
                    return Err(anyhow!(
                        "launchd plist validation failed: {}",
                        rep.errors.join("; ")
                    ));
                }
            }
            LaunchdCommand::Install {
                plist,
                domain,
                apply,
                json,
            } => {
                let domain_enum = parse_launchd_domain(&domain)?;
                let rep = match domain_enum {
                    veil_proxy::launchd_ops::LaunchdDomain::LaunchAgent => {
                        veil_proxy::launchd_ops::install_launch_agent(&plist, apply)?
                    }
                    veil_proxy::launchd_ops::LaunchdDomain::SystemDaemon => {
                        veil_proxy::launchd_ops::install_launch_daemon(&plist, apply)?
                    }
                };
                if json {
                    println!("{}", serde_json::to_string_pretty(&rep)?);
                } else {
                    println!(
                        "launchd install label={} applied={} detail={}",
                        rep.label, rep.applied, rep.detail
                    );
                }
            }
            LaunchdCommand::Uninstall {
                label,
                domain,
                apply,
                json,
            } => {
                let domain_enum = parse_launchd_domain(&domain)?;
                let rep = match domain_enum {
                    veil_proxy::launchd_ops::LaunchdDomain::LaunchAgent => {
                        veil_proxy::launchd_ops::uninstall_launch_agent(&label, apply)?
                    }
                    veil_proxy::launchd_ops::LaunchdDomain::SystemDaemon => {
                        veil_proxy::launchd_ops::uninstall_launch_daemon(&label, apply)?
                    }
                };
                if json {
                    println!("{}", serde_json::to_string_pretty(&rep)?);
                } else {
                    println!(
                        "launchd uninstall label={} applied={} detail={}",
                        rep.label, rep.applied, rep.detail
                    );
                }
            }
            LaunchdCommand::RotateLogs {
                log_dir,
                max_bytes,
                keep,
                json,
            } => {
                veil_proxy::launchd_ops::harden_service_dir(&log_dir)?;
                let rep = veil_proxy::launchd_ops::rotate_logs(&log_dir, max_bytes, keep)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&rep)?);
                } else {
                    println!(
                        "launchd rotate-logs dir={} rotated={} skipped={}",
                        rep.log_dir,
                        rep.rotated_files.len(),
                        rep.skipped_files.len()
                    );
                }
            }
            LaunchdCommand::PackDaemon(pack_args) => {
                let LaunchdPackDaemonArgs {
                    out_dir,
                    label,
                    binary,
                    config,
                    state_dir,
                    log_dir,
                    listen,
                    handoff_socket,
                    l2_alert_uds,
                    throttle_secs,
                    user,
                    group,
                    uid,
                    gid,
                    startup_retry_attempts,
                    startup_retry_backoff_ms,
                    fallback_agent_label,
                    json,
                } = *pack_args;
                let spec = veil_proxy::launchd_ops::SystemDaemonPackSpec {
                    label,
                    binary_path: binary,
                    config_path: config,
                    state_dir,
                    log_dir,
                    listen_addr: listen,
                    handoff_socket,
                    l2_alert_uds,
                    throttle_interval_secs: throttle_secs,
                    run_as_user: user,
                    run_as_group: group,
                    service_uid: uid,
                    service_gid: gid,
                    startup_retry_attempts,
                    startup_retry_backoff_ms,
                    fallback_launch_agent_label: Some(fallback_agent_label),
                };
                let rep =
                    veil_proxy::launchd_ops::SystemDaemonMigrationPack::build(&spec, &out_dir)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&rep)?);
                } else {
                    println!(
                        "launchd pack-daemon out_dir={} label={} plist={} valid={}",
                        rep.out_dir, rep.label, rep.plist_file, rep.validation.valid
                    );
                }
            }
            LaunchdCommand::ValidateDaemonPack { dir, json } => {
                let rep = veil_proxy::launchd_ops::validate_system_daemon_migration_pack(&dir)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&rep)?);
                } else {
                    println!(
                        "launchd validate-daemon-pack dir={} label={} valid={} sha256sums_ok={} plist_ok={}",
                        rep.pack_dir, rep.label, rep.valid, rep.sha256sums_verified, rep.plist_valid
                    );
                }
                if !rep.valid {
                    return Err(anyhow!(
                        "SystemDaemon migration pack validation failed: {}",
                        rep.errors.join("; ")
                    ));
                }
            }
        },
        Commands::WalRecover {
            state_dir,
            config,
            json,
        } => {
            let budget_policy = match config.as_deref() {
                Some(cfg_path) => {
                    let file_cfg = ProxyConfigFile::load_from_path(cfg_path)?;
                    file_cfg.persistence.effective_budget_policy().0
                }
                None => BudgetPolicy::default(),
            };
            let (_store, report) =
                PersistentStateStore::open_with_recovery(&state_dir, budget_policy)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "wal-recover state_dir={} tail_corrupted={} truncated_tail_bytes={} recovered_seq={} intact_head_hash={} quarantine_sha256={}",
                    state_dir.display(),
                    report.tail_corrupted,
                    report.truncated_tail_bytes,
                    report.recovered_seq,
                    report.intact_head_hash,
                    report.quarantine_sha256.as_deref().unwrap_or("none")
                );
            }
        }
        Commands::SignUnlockGrant {
            state_dir,
            config,
            workload_id,
            destination,
            grant_id,
            reason,
            key_id,
            secret_key,
            ttl_secs,
            out,
            now_unix,
            json,
        } => {
            let budget_policy = match config.as_deref() {
                Some(cfg_path) => {
                    let file_cfg = ProxyConfigFile::load_from_path(cfg_path)?;
                    file_cfg.persistence.effective_budget_policy().0
                }
                None => BudgetPolicy::default(),
            };
            let store = PersistentStateStore::open(&state_dir, budget_policy)?;
            let kp = load_ed25519_secret_key_file(&secret_key)?;
            let issued_at = now_unix.unwrap_or_else(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0)
            });
            let grant = UnlockDestinationGrantV1::sign_new(
                grant_id,
                workload_id,
                destination,
                store.head_hash().to_string(),
                store.seq(),
                issued_at,
                ttl_secs,
                reason,
                key_id,
                &kp,
            )?;
            let payload = format!("{}\n", serde_json::to_string_pretty(&grant)?);
            write_private_file_atomic(&out, payload.as_bytes(), "unlock-grant")?;
            if json {
                println!("{}", serde_json::to_string_pretty(&grant)?);
            } else {
                println!(
                    "sign-unlock-grant grant_id={} workload_id={} destination={} wal_seq={} expires_at_unix={} out={}",
                    grant.grant_id,
                    grant.workload_id,
                    grant.destination,
                    grant.wal_seq,
                    grant.expires_at_unix,
                    out.display()
                );
            }
        }
        Commands::UnlockDestination {
            state_dir,
            config,
            grant,
            public_key,
            audit_ledger,
            now_unix,
            json,
        } => {
            let budget_policy = match config.as_deref() {
                Some(cfg_path) => {
                    let file_cfg = ProxyConfigFile::load_from_path(cfg_path)?;
                    file_cfg.persistence.effective_budget_policy().0
                }
                None => BudgetPolicy::default(),
            };
            let mut store = PersistentStateStore::open(&state_dir, budget_policy)?;
            let grant_obj = load_unlock_grant_file(&grant)?;
            let (pub_bytes, key_file_key_id) = load_ed25519_public_key_file(&public_key)?;
            let now = now_unix.unwrap_or_else(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0)
            });
            let receipt = store.unlock_destination(
                &grant_obj,
                &pub_bytes,
                key_file_key_id.as_deref(),
                now,
                audit_ledger.as_deref(),
            )?;
            if json {
                println!("{}", serde_json::to_string_pretty(&receipt)?);
            } else {
                println!(
                    "unlock-destination grant_id={} workload_id={} destination={} new_wal_seq={} audit_seq={} ledger={}",
                    receipt.grant_id,
                    receipt.workload_id,
                    receipt.destination,
                    receipt.new_wal_seq,
                    receipt.audit_entry_seq,
                    receipt.audit_ledger_path
                );
            }
        }
        Commands::RenderKeeperProfile {
            profile_name,
            workspace,
            allowed_src,
            agent_binary,
            deny_udp_dgram,
            out,
        } => {
            let rendered = render_whitelist_profile(
                &profile_name,
                &workspace,
                &allowed_src,
                &agent_binary,
                deny_udp_dgram,
            );
            if let Some(path) = out {
                fs::write(&path, &rendered)?;
            } else {
                print!("{rendered}");
            }
        }
    }
    Ok(())
}

static READY_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_ready_tmp_suffix() -> String {
    let seq = READY_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut rnd = [0u8; 16];
    let rng = SystemRandom::new();
    if rng.fill(&mut rnd).is_err() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        rnd = nanos.to_le_bytes();
    }
    format!("{}.{}.{}", std::process::id(), seq, hex::encode(rnd))
}

fn write_ready_file_atomic(dst: &Path, bytes: &[u8]) -> Result<()> {
    write_private_file_atomic(dst, bytes, "ready-file")
}

fn write_private_file_atomic(dst: &Path, bytes: &[u8], label: &str) -> Result<()> {
    let parent = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    match fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(anyhow!(
                    "refusing symlink or non-directory {label} parent {}",
                    parent.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(parent)
                .with_context(|| format!("create {label} parent {}", parent.display()))?;
        }
        Err(e) => return Err(e.into()),
    }
    let parent_meta = fs::symlink_metadata(parent)
        .with_context(|| format!("stat {label} parent {}", parent.display()))?;
    if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
        return Err(anyhow!(
            "refusing symlink or non-directory {label} parent {}",
            parent.display()
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(dst) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(anyhow!(
                "refusing to overwrite symlink or non-regular {label} {}",
                dst.display()
            ));
        }
    }
    let name = dst
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("invalid {label} name {}", dst.display()))?;
    let tmp_path = parent.join(format!(".{name}.{}.tmp", unique_ready_tmp_suffix()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut tmp = opts
        .open(&tmp_path)
        .with_context(|| format!("create temporary {label} {}", tmp_path.display()))?;
    let write_res = (|| -> Result<()> {
        #[cfg(unix)]
        tmp.set_permissions(fs::Permissions::from_mode(0o600))?;
        tmp.write_all(bytes)?;
        tmp.sync_all()?;
        Ok(())
    })();
    drop(tmp);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp_path, dst) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err).with_context(|| format!("atomic rename {label} {}", dst.display()));
    }
    #[cfg(unix)]
    if let Ok(dir_fd) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(parent)
    {
        let _ = dir_fd.sync_all();
    }
    Ok(())
}

async fn wait_for_shutdown_signal() -> Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate())?;
        tokio::select! {
            res = tokio::signal::ctrl_c() => {
                res?;
            }
            _ = sigterm.recv() => {}
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_serve(args: &[&str]) -> ServeArgs {
        let mut argv = vec!["veil-proxy", "serve"];
        argv.extend_from_slice(args);
        match Cli::try_parse_from(argv).expect("cli parse").command {
            Commands::Serve(s) => *s,
            _ => unreachable!(),
        }
    }

    #[test]
    fn config_rejects_all_silently_ignored_cli_flags_fail_closed() {
        // Operational flags honored alongside --config remain allowed.
        let ok = parse_serve(&[
            "--config",
            "/tmp/veil-proxy.toml",
            "--handoff-socket",
            "/tmp/handoff.sock",
            "--l2-alert-uds",
            "/tmp/l2.sock",
            "--ready-file",
            "/tmp/ready.json",
            "--graceful-shutdown-secs",
            "10",
            "--reuse-port",
        ]);
        assert!(validate_serve_config_flag_conflicts(&ok).is_ok());

        // Each silently-ignored flag must fail closed when combined with --config.
        let conflicting: &[(&[&str], &str)] = &[
            (&["--listen", "127.0.0.1:19090"], "--listen"),
            (&["--upstream", "https://api.example.com"], "--upstream"),
            (&["--state-dir", "/tmp/state"], "--state-dir"),
            (&["--profile", "full_default"], "--profile"),
            (&["--workload-id", "agent-a"], "--workload-id"),
            (
                &["--allow-insecure-http-loopback"],
                "--allow-insecure-http-loopback",
            ),
            (&["--inspect-responses=false"], "--inspect-responses"),
            (&["--inspect-responses"], "--inspect-responses"),
            (&["--presign-min-epoch", "5"], "--presign-min-epoch"),
            (&["--enable-mcp-gate"], "--enable-mcp-gate"),
        ];
        for (extra, expected_flag) in conflicting {
            let mut argv = vec!["--config", "/tmp/veil-proxy.toml"];
            argv.extend_from_slice(extra);
            let parsed = parse_serve(&argv);
            let err = validate_serve_config_flag_conflicts(&parsed)
                .expect_err("conflicting flag with --config must fail closed")
                .to_string();
            assert!(
                err.contains(expected_flag),
                "error `{err}` should mention {expected_flag}"
            );
        }

        // Bare CLI mode without --config remains valid and preserves Option defaults.
        let bare = parse_serve(&["--upstream", "https://api.example.com"]);
        assert!(validate_serve_config_flag_conflicts(&bare).is_ok());
        assert!(bare.listen.is_none());
        assert!(bare.state_dir.is_none());
        assert!(bare.profile.is_none());
        assert!(bare.workload_id.is_none());
        assert!(bare.inspect_responses.is_none());
    }

    #[test]
    fn parses_lv55_system_daemon_and_wal_recover_cli_subcommands() {
        let render_cli = Cli::try_parse_from([
            "veil-proxy",
            "launchd",
            "render",
            "--role",
            "system-daemon",
            "--user",
            "_veilproxy",
            "--group",
            "_veilproxy",
            "--binary",
            "/usr/local/bin/veil-proxy",
            "--config",
            "/etc/veil-proxy/veil-proxy.toml",
            "--state-dir",
            "/var/lib/veil-proxy",
            "--log-dir",
            "/var/log/veil-proxy",
            "--handoff-socket",
            "/var/lib/veil-proxy/handoff.sock",
        ])
        .expect("parse launchd render system-daemon");
        match render_cli.command {
            Commands::Launchd {
                command: LaunchdCommand::Render(args),
            } => {
                assert_eq!(args.role, "system-daemon");
                assert_eq!(args.user.as_deref(), Some("_veilproxy"));
                assert_eq!(args.group.as_deref(), Some("_veilproxy"));
                assert!(args.label.is_none());
            }
            _ => panic!("unexpected command variant"),
        }

        let validate_cli = Cli::try_parse_from([
            "veil-proxy",
            "launchd",
            "validate",
            "--plist",
            "/tmp/com.veil.proxy.daemon.plist",
            "--domain",
            "system-daemon",
            "--json",
        ])
        .expect("parse launchd validate system-daemon");
        match validate_cli.command {
            Commands::Launchd {
                command: LaunchdCommand::Validate { domain, json, .. },
            } => {
                assert_eq!(
                    parse_launchd_domain(&domain).unwrap(),
                    veil_proxy::launchd_ops::LaunchdDomain::SystemDaemon
                );
                assert!(json);
            }
            _ => panic!("unexpected command variant"),
        }

        let recover_cli = Cli::try_parse_from([
            "veil-proxy",
            "wal-recover",
            "--state-dir",
            "/tmp/veil-state",
            "--json",
        ])
        .expect("parse wal-recover");
        match recover_cli.command {
            Commands::WalRecover {
                state_dir,
                config,
                json,
            } => {
                assert_eq!(state_dir, PathBuf::from("/tmp/veil-state"));
                assert!(config.is_none());
                assert!(json);
            }
            _ => panic!("unexpected command variant"),
        }

        let recover_with_cfg_cli = Cli::try_parse_from([
            "veil-proxy",
            "wal-recover",
            "--state-dir",
            "/tmp/veil-state",
            "--config",
            "/tmp/veil-proxy.toml",
            "--json",
        ])
        .expect("parse wal-recover with --config");
        match recover_with_cfg_cli.command {
            Commands::WalRecover {
                state_dir,
                config,
                json,
            } => {
                assert_eq!(state_dir, PathBuf::from("/tmp/veil-state"));
                assert_eq!(config, Some(PathBuf::from("/tmp/veil-proxy.toml")));
                assert!(json);
            }
            _ => panic!("unexpected command variant"),
        }
    }

    #[test]
    fn write_ready_file_atomic_writes_0600_and_rejects_symlinks_without_modifying_target() {
        let dir = tempfile::tempdir().unwrap();

        // 1. Happy path: writes regular file atomically with mode 0600 and no .tmp remnants.
        let dst = dir.path().join("ready.json");
        let payload = b"{\"status\":\"ready\"}\n";
        write_ready_file_atomic(&dst, payload).unwrap();
        assert_eq!(fs::read(&dst).unwrap(), payload);
        #[cfg(unix)]
        {
            let mode = fs::symlink_metadata(&dst).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let entries: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert_eq!(entries.len(), 1, "no temporary sibling files may remain");

        // 2. Symlink destination: fails closed without modifying the symlink target.
        #[cfg(unix)]
        {
            let target = dir.path().join("victim.txt");
            fs::write(&target, b"original-untouched").unwrap();
            let link = dir.path().join("ready-link.json");
            std::os::unix::fs::symlink(&target, &link).unwrap();

            let err = write_ready_file_atomic(&link, b"{\"status\":\"overwrite\"}\n")
                .expect_err("symlink ready-file destination must be rejected")
                .to_string();
            assert!(err.contains("symlink"), "unexpected error: {err}");
            assert_eq!(
                fs::read(&target).unwrap(),
                b"original-untouched",
                "symlink target must remain unmodified"
            );
            assert!(
                fs::symlink_metadata(&link)
                    .unwrap()
                    .file_type()
                    .is_symlink(),
                "symlink entry must remain untouched"
            );

            // 3. Symlink parent directory: fails closed without writing into real directory.
            let real_dir = dir.path().join("real-parent");
            fs::create_dir(&real_dir).unwrap();
            let sym_parent = dir.path().join("sym-parent");
            std::os::unix::fs::symlink(&real_dir, &sym_parent).unwrap();
            let via_sym = sym_parent.join("ready.json");
            let err = write_ready_file_atomic(&via_sym, payload)
                .expect_err("symlink parent directory must be rejected")
                .to_string();
            assert!(err.contains("symlink"), "unexpected error: {err}");
            assert!(!real_dir.join("ready.json").exists());
        }
    }

    #[test]
    fn parses_lv62_pack_daemon_and_validate_daemon_pack_cli_subcommands() {
        let pack_cli = Cli::try_parse_from([
            "veil-proxy",
            "launchd",
            "pack-daemon",
            "--out-dir",
            "/tmp/veil-daemon-pack",
            "--user",
            "_veild",
            "--group",
            "_veild",
            "--uid",
            "398",
            "--gid",
            "398",
            "--binary",
            "/usr/local/bin/veil-proxy",
            "--config",
            "/etc/veil-proxy/veil-proxy.toml",
            "--state-dir",
            "/var/lib/veil-proxy",
            "--log-dir",
            "/var/log/veil-proxy",
            "--handoff-socket",
            "/var/lib/veil-proxy/handoff.sock",
            "--startup-retry-attempts",
            "15",
            "--startup-retry-backoff-ms",
            "750",
            "--json",
        ])
        .expect("parse launchd pack-daemon");
        match pack_cli.command {
            Commands::Launchd {
                command: LaunchdCommand::PackDaemon(args),
            } => {
                assert_eq!(args.user, "_veild");
                assert_eq!(args.group, "_veild");
                assert_eq!(args.uid, 398);
                assert_eq!(args.gid, 398);
                assert_eq!(args.startup_retry_attempts, 15);
                assert_eq!(args.startup_retry_backoff_ms, 750);
                assert!(args.json);
            }
            _ => panic!("unexpected command variant"),
        }

        let validate_pack_cli = Cli::try_parse_from([
            "veil-proxy",
            "launchd",
            "validate-daemon-pack",
            "--dir",
            "/tmp/veil-daemon-pack",
            "--json",
        ])
        .expect("parse launchd validate-daemon-pack");
        match validate_pack_cli.command {
            Commands::Launchd {
                command: LaunchdCommand::ValidateDaemonPack { dir, json },
            } => {
                assert_eq!(dir, PathBuf::from("/tmp/veil-daemon-pack"));
                assert!(json);
            }
            _ => panic!("unexpected command variant"),
        }

        // Verify startup retry flags are honored alongside --config on `serve`.
        let serve_with_retry = parse_serve(&[
            "--config",
            "/etc/veil-proxy/veil-proxy.toml",
            "--handoff-socket",
            "/var/lib/veil-proxy/handoff.sock",
            "--startup-retry-attempts",
            "12",
            "--startup-retry-backoff-ms",
            "1000",
        ]);
        assert!(validate_serve_config_flag_conflicts(&serve_with_retry).is_ok());
        assert_eq!(serve_with_retry.startup_retry_attempts, 12);
        assert_eq!(serve_with_retry.startup_retry_backoff_ms, 1000);
    }

    #[test]
    fn parses_lv71_sign_unlock_grant_and_unlock_destination_cli_subcommands() {
        let sign_cli = Cli::try_parse_from([
            "veil-proxy",
            "sign-unlock-grant",
            "--state-dir",
            "/tmp/veil-state",
            "--config",
            "/tmp/veil-proxy.toml",
            "--workload-id",
            "agent-1",
            "--destination",
            "https://api.openai.com",
            "--grant-id",
            "grant-2027-001",
            "--reason",
            "Verified false positive incident ticket INC-4242",
            "--key-id",
            "ops-key-1",
            "--secret-key",
            "/tmp/ops.key.json",
            "--ttl-secs",
            "300",
            "--out",
            "/tmp/grant.json",
            "--now-unix",
            "1700000000",
            "--json",
        ])
        .expect("parse sign-unlock-grant");
        match sign_cli.command {
            Commands::SignUnlockGrant {
                config,
                workload_id,
                destination,
                grant_id,
                ttl_secs,
                now_unix,
                json,
                ..
            } => {
                assert_eq!(config, Some(PathBuf::from("/tmp/veil-proxy.toml")));
                assert_eq!(workload_id, "agent-1");
                assert_eq!(destination, "https://api.openai.com");
                assert_eq!(grant_id, "grant-2027-001");
                assert_eq!(ttl_secs, 300);
                assert_eq!(now_unix, Some(1_700_000_000));
                assert!(json);
            }
            _ => panic!("unexpected command variant"),
        }

        let unlock_cli = Cli::try_parse_from([
            "veil-proxy",
            "unlock-destination",
            "--state-dir",
            "/tmp/veil-state",
            "--config",
            "/tmp/veil-proxy.toml",
            "--grant",
            "/tmp/grant.json",
            "--public-key",
            "/tmp/ops.pub.json",
            "--audit-ledger",
            "/tmp/unlock-audit.jsonl",
            "--now-unix",
            "1700000050",
            "--json",
        ])
        .expect("parse unlock-destination");
        match unlock_cli.command {
            Commands::UnlockDestination {
                config,
                audit_ledger,
                now_unix,
                json,
                ..
            } => {
                assert_eq!(config, Some(PathBuf::from("/tmp/veil-proxy.toml")));
                assert_eq!(audit_ledger, Some(PathBuf::from("/tmp/unlock-audit.jsonl")));
                assert_eq!(now_unix, Some(1_700_000_050));
                assert!(json);
            }
            _ => panic!("unexpected command variant"),
        }
    }
}
