use anyhow::Result;
use clap::{Parser, Subcommand};
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;
use veil_proxy::anchor::AntiEsrChain;
use veil_proxy::bench_m3::{run_m3_suite, send_base32_dns_exfil, IndependentDnsSink};
use veil_proxy::broker::{BrokerEntry, CredentialBroker};
use veil_proxy::gateway::{spawn_gateway, GatewayConfig, GatewayState};
use veil_proxy::keeper::render_whitelist_profile;
use veil_proxy::persistence::{BudgetPolicy, PersistentStateStore};
use veil_proxy::scanner::{
    RuleProfile, ScannerEngine, DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_JSON_DEPTH,
    DEFAULT_SCAN_TIMEOUT_MS,
};

#[derive(Parser)]
#[command(
    name = "veil-proxy",
    about = "Resident pure-Rust DLP proxy with cross-session taint/budget tracking, stealth split reconstruction, credential brokering, veil-amnesia, and Anti-ESR BFT anchoring"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run resident loopback-only HTTP/1.1 DLP gateway
    Serve {
        #[arg(long, default_value = "127.0.0.1:18080")]
        listen: SocketAddr,
        #[arg(long)]
        upstream: String,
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
    },
    /// Execute M3 verification suite (C-05..C-08) with independent oracles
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
        Commands::Serve {
            listen,
            upstream,
            state_dir,
            profile,
            local_auth_token,
            workload_id,
            broker_handle,
            broker_secret_env,
        } => {
            let rule_profile = match profile.as_str() {
                "full_default" => RuleProfile::FullDefault,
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
            let chain = AntiEsrChain::new("0".repeat(64))?;
            let state = GatewayState::new(
                GatewayConfig {
                    listen_addr: listen,
                    upstream_base_url: upstream.clone(),
                    upstream_id: upstream,
                    local_auth_token,
                    require_json: true,
                    enable_stealth_and_budget: true,
                    workload_id,
                },
                scanner,
                broker,
                store,
                chain,
            );
            let gw = spawn_gateway(state).await?;
            eprintln!("veil-proxy listening on http://{}", gw.addr);
            tokio::signal::ctrl_c().await?;
            gw.shutdown().await;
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
