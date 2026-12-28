use anyhow::{anyhow, Result};
use clap::{Parser, Subcommand};
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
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
use veil_proxy::persistence::{BudgetPolicy, PersistentStateStore};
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
    /// Optional external TOML configuration file (overrides CLI flags)
    #[arg(long)]
    config: Option<PathBuf>,
    #[arg(long, default_value = "127.0.0.1:18080")]
    listen: SocketAddr,
    #[arg(long)]
    upstream: Option<String>,
    #[arg(long, default_value = "./veil-proxy-state")]
    state_dir: PathBuf,
    #[arg(long, default_value = "gateway_strict")]
    profile: String,
    #[arg(long)]
    local_auth_token: Option<String>,
    #[arg(long, default_value = "default-workload")]
    workload_id: String,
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
    /// Minimum acceptable veil-presign epoch when --presign-manifest is provided
    #[arg(long, default_value_t = 0)]
    presign_min_epoch: u64,
    #[arg(long, default_value_t = true)]
    inspect_responses: bool,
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
            } = *serve_args;

            // Validate static CLI arguments BEFORE taking over any live listener FD via
            // systemd/launchd/SCM_RIGHTS so a mistyped reload command can never steal and drop
            // a running daemon's listening socket.
            let loaded_file_cfg = if let Some(cfg_path) = config.as_deref() {
                let mut rejected_flags = Vec::new();
                if presign_manifest.is_some() {
                    rejected_flags.push("--presign-manifest");
                }
                if presign_public_key.is_some() {
                    rejected_flags.push("--presign-public-key");
                }
                if broker_handle.is_some() {
                    rejected_flags.push("--broker-handle");
                }
                if broker_secret_env.is_some() {
                    rejected_flags.push("--broker-secret-env");
                }
                if enable_mcp_gate {
                    rejected_flags.push("--enable-mcp-gate");
                }
                if mcp_pin_store.is_some() {
                    rejected_flags.push("--mcp-pin-store");
                }
                if local_auth_token.is_some() {
                    rejected_flags.push("--local-auth-token");
                }
                if upstream_ca_pem.is_some() {
                    rejected_flags.push("--upstream-ca-pem");
                }
                if !rejected_flags.is_empty() {
                    return Err(anyhow!(
                        "refusing to silently ignore CLI security flag(s) [{}] when --config is set; configure them in veil-proxy.toml or omit --config",
                        rejected_flags.join(", ")
                    ));
                }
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
            let gw = spawn_gateway_with_handoff(
                state,
                listener_opts,
                adopted_listener,
                effective_handoff_socket.clone(),
            )
            .await?;
            if let Some(rf) = ready_file {
                if let Some(parent) = rf.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent)?;
                    }
                }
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
                let tmp = rf.with_extension(format!("pid{pid}.ready.tmp"));
                fs::write(&tmp, format!("{payload}\n"))?;
                fs::rename(&tmp, &rf)?;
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
            let sink = IndependentHttpSink::spawn_at(listen).await?;
            eprintln!("HTTP_SINK_ORACLE_READY addr={}", sink.addr);
            tokio::time::sleep(Duration::from_secs(duration_secs)).await;
            let obs = sink.snapshot();
            let total_bytes: usize = obs.iter().map(|o| o.body_bytes).sum();
            let rep = serde_json::json!({
                "listen": sink.addr.to_string(),
                "requests_received": obs.len(),
                "total_bytes_received": total_bytes,
                "observations": obs,
            });
            fs::write(&report_out, serde_json::to_string_pretty(&rep)?)?;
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
