//! Production runtime wiring for `veil-proxy serve` (`C-1`, `H-6`).
//!
//! Closes the benchmark-only gap by wiring:
//! 1. Fail-closed startup verification of:
//!    - Ed25519-signed `os-defense-policy.v1.json` (port & workload binding + TTL)
//!    - Ed25519-signed `policy-pin-manifest.json` vs `AGENTS.md`
//!    - `veil-presign` `TreeManifest` (companion binaries / policies / MCP manifests)
//! 2. Resident `FabricController` Kill-Switch bus attached to `GatewayState`
//! 3. Resident `LureCanaryBridge` JSONL tailer converting live `veil-lure` `canary_followed`
//!    events into immediate Ed25519-signed `KillSwitchEvent` revocations on the running proxy.

use crate::anchor::AntiEsrChain;
use crate::config::ProxyConfigFile;
use crate::fabric::FabricController;
use crate::gateway::GatewayState;
use crate::lv13_deception::LureCanaryBridge;
use crate::mcp::McpGate;
use crate::memory_pin::{MemoryPolicyGuard, PolicyPinManifest};
use crate::os_policy::OsDefensePolicyV1;
use crate::persistence::PersistentStateStore;
use crate::scanner::ScannerEngine;
use anyhow::{anyhow, Result};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::task::JoinHandle;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartupDefenseReceipt {
    pub os_policy_verified: bool,
    pub policy_pin_verified: bool,
    pub presign_tree_verified_count: usize,
    pub fabric_killswitch_attached: bool,
    pub lure_canary_tailer_active: bool,
}

pub struct LiveServeRuntime {
    pub receipt: StartupDefenseReceipt,
    pub fabric: Option<Arc<FabricController>>,
    stop_flag: Arc<AtomicBool>,
    tailer_handle: Option<JoinHandle<()>>,
}

impl LiveServeRuntime {
    pub async fn shutdown(mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Some(handle) = self.tailer_handle.take() {
            let _ = handle.await;
        }
    }
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn resolve_rel(base_dir: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        return path.to_path_buf();
    }
    let joined = base_dir.join(path);
    if joined.exists() {
        joined
    } else if path.exists() {
        path.to_path_buf()
    } else {
        joined
    }
}

/// Fail-closed verification of a `veil-presign` `TreeManifest` given explicit manifest and
/// public-key paths. Shared between `--config` and CLI flag `veil-proxy serve` entrypoints.
pub fn verify_presign_manifest_paths(
    manifest_path: &Path,
    pub_path: &Path,
    min_epoch: u64,
) -> Result<usize> {
    let trusted_key = veil_presign::load_public_key_file(pub_path)
        .map_err(|e| anyhow!("veil-presign public key load failed: {e}"))?;
    let report = veil_presign::verify_tree_manifest(
        manifest_path,
        &[trusted_key],
        current_unix_secs(),
        min_epoch,
    )
    .map_err(|e| anyhow!("veil-presign tree manifest verification failed: {e}"))?;
    if !report.all_passed {
        let failures: Vec<String> = report
            .entries
            .iter()
            .filter(|e| !e.passed)
            .map(|e| format!("{}: {}", e.name, e.error.as_deref().unwrap_or("failed")))
            .collect();
        return Err(anyhow!(
            "veil-presign admission rejected {} artifact(s): {}",
            report.failed_count,
            failures.join("; ")
        ));
    }
    Ok(report.verified_count)
}

/// Fail-closed pre-bind verification of signed OS defense policy, `AGENTS.md` pin manifest,
/// and `veil-presign` artifact tree manifest.
pub fn verify_startup_os_defense(
    cfg: &ProxyConfigFile,
    base_dir: &Path,
) -> Result<StartupDefenseReceipt> {
    let mut os_policy_verified = false;
    let mut policy_pin_verified = false;
    let mut presign_tree_verified_count = 0usize;

    let owner_pub_path = cfg
        .os_defense
        .owner_public_key_path
        .as_ref()
        .map(|p| resolve_rel(base_dir, p))
        .unwrap_or_else(|| base_dir.join("keys/owner.ed25519.pub.hex"));

    // 1. Signed `os-defense-policy.v1.json`
    if let Some(pol_rel) = &cfg.os_defense.policy_path {
        let pol_path = resolve_rel(base_dir, pol_rel);
        if !pol_path.exists() {
            return Err(anyhow!(
                "configured os_defense.policy_path missing (fail-closed): {}",
                pol_path.display()
            ));
        }
        if cfg.os_defense.require_signed_policy {
            let pub_hex = fs::read_to_string(&owner_pub_path).map_err(|e| {
                anyhow!(
                    "require_signed_policy=true but owner public key missing at {}: {e}",
                    owner_pub_path.display()
                )
            })?;
            let pub_bytes = hex::decode(pub_hex.trim())?;
            let pol: OsDefensePolicyV1 = serde_json::from_str(&fs::read_to_string(&pol_path)?)?;
            let mut trusted = BTreeMap::new();
            trusted.insert("owner-root-ed25519".to_string(), pub_bytes);
            pol.verify(&trusted, current_unix_ms())?;
            let listen_port = cfg.server.listen_addr.port();
            if !pol.allowed_proxy_tcp_ports.contains(&listen_port) {
                return Err(anyhow!(
                    "os-defense-policy allowed_proxy_tcp_ports {:?} excludes listen_addr port {}",
                    pol.allowed_proxy_tcp_ports,
                    listen_port
                ));
            }
            if pol.workload_id != cfg.server.workload_id {
                return Err(anyhow!(
                    "os-defense-policy workload_id `{}` != server.workload_id `{}`",
                    pol.workload_id,
                    cfg.server.workload_id
                ));
            }
            os_policy_verified = true;
        }
    }

    // 2. Signed `policy-pin-manifest.json` vs `AGENTS.md`
    if let Some(pin_rel) = &cfg.os_defense.policy_pin_manifest_path {
        let pin_path = resolve_rel(base_dir, pin_rel);
        let agents_path = cfg
            .os_defense
            .agents_md_path
            .as_ref()
            .map(|p| resolve_rel(base_dir, p))
            .unwrap_or_else(|| base_dir.join("AGENTS.md"));
        let pub_hex = fs::read_to_string(&owner_pub_path).map_err(|e| {
            anyhow!(
                "policy_pin_manifest_path set but owner public key missing at {}: {e}",
                owner_pub_path.display()
            )
        })?;
        let pub_bytes = hex::decode(pub_hex.trim())?;
        let manifest: PolicyPinManifest = serde_json::from_str(&fs::read_to_string(&pin_path)?)?;
        let guard = MemoryPolicyGuard::new(pub_bytes);
        guard
            .verify_policy_files(&manifest, &[("AGENTS.md", agents_path.as_path())])
            .map_err(|e| anyhow!("policy-pin-manifest verification failed (fail-closed): {e}"))?;
        policy_pin_verified = true;
    }

    // 3. `veil-presign` cryptographic admission gate (`TreeManifest`)
    if let Some(manifest_rel) = &cfg.os_defense.presign_manifest_path {
        let manifest_path = resolve_rel(base_dir, manifest_rel);
        let pub_path = cfg
            .os_defense
            .presign_public_key_path
            .as_ref()
            .map(|p| resolve_rel(base_dir, p))
            .ok_or_else(|| {
                anyhow!(
                    "os_defense.presign_manifest_path requires os_defense.presign_public_key_path"
                )
            })?;
        presign_tree_verified_count = verify_presign_manifest_paths(
            &manifest_path,
            &pub_path,
            cfg.os_defense.presign_min_epoch,
        )?;
    }

    Ok(StartupDefenseReceipt {
        os_policy_verified,
        policy_pin_verified,
        presign_tree_verified_count,
        fabric_killswitch_attached: cfg.os_defense.enable_fabric_killswitch,
        lure_canary_tailer_active: cfg.os_defense.lure_evidence_jsonl_path.is_some(),
    })
}

/// Constructs a production `GatewayState` wired with startup verification, live `FabricController`
/// Kill-Switch bus, and optional resident `LureCanaryBridge` JSONL tailer.
pub fn build_live_serve_gateway(
    file_cfg: &ProxyConfigFile,
    base_dir: &Path,
) -> Result<(Arc<GatewayState>, LiveServeRuntime)> {
    let receipt = verify_startup_os_defense(file_cfg, base_dir)?;
    let (gw_cfg, mcp_cfg, broker) = file_cfg.into_runtime_parts()?;
    let scanner = ScannerEngine::new(
        file_cfg.dlp.profile,
        file_cfg.dlp.max_body_bytes,
        file_cfg.dlp.max_json_depth,
        Duration::from_millis(file_cfg.dlp.scan_timeout_ms),
    )?;
    let (budget_policy, budget_warnings) = file_cfg.persistence.effective_budget_policy();
    for warn in &budget_warnings {
        eprintln!("[veil-proxy] WARN: {warn}");
    }
    let store = PersistentStateStore::open(&file_cfg.persistence.state_dir, budget_policy)?;
    let chain = AntiEsrChain::new("0".repeat(64))?;
    let mcp_gate = if mcp_cfg.enabled {
        Some(Arc::new(McpGate::open(mcp_cfg)?))
    } else {
        None
    };

    let mut signers = BTreeMap::new();
    let runtime_signer_id = "veil-proxy-runtime-lure-bridge".to_string();
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| anyhow!("Ed25519 runtime keypair generation failed"))?;
    let runtime_kp = Arc::new(
        Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
            .map_err(|_| anyhow!("Ed25519 runtime keypair parse failed"))?,
    );
    signers.insert(
        runtime_signer_id.clone(),
        runtime_kp.public_key().as_ref().to_vec(),
    );

    let owner_pub_path = file_cfg
        .os_defense
        .owner_public_key_path
        .as_ref()
        .map(|p| resolve_rel(base_dir, p))
        .unwrap_or_else(|| base_dir.join("keys/owner.ed25519.pub.hex"));
    if owner_pub_path.exists() {
        if let Ok(pub_hex) = fs::read_to_string(&owner_pub_path) {
            if let Ok(pub_bytes) = hex::decode(pub_hex.trim()) {
                signers.insert("owner-root-ed25519".to_string(), pub_bytes);
            }
        }
    }

    let fabric = if file_cfg.os_defense.enable_fabric_killswitch {
        Some(Arc::new(FabricController::new(signers)))
    } else {
        None
    };

    let gw_state = GatewayState::with_full_fabric(
        gw_cfg,
        scanner,
        broker,
        store,
        chain,
        mcp_gate,
        fabric.clone(),
        None,
        None,
        None,
    )?;

    if let Some(siem_path) = &file_cfg.telemetry.siem_log_path {
        gw_state
            .telemetry
            .add_file_sink(siem_path, file_cfg.telemetry.siem_format)?;
    }

    let stop_flag = Arc::new(AtomicBool::new(false));
    let tailer_handle = if let (Some(lure_rel), Some(fabric_ref)) =
        (&file_cfg.os_defense.lure_evidence_jsonl_path, &fabric)
    {
        let lure_path = resolve_rel(base_dir, lure_rel);
        let expected_path = file_cfg
            .os_defense
            .lure_expected_canary_path
            .clone()
            .unwrap_or_else(|| "/admin/canary".to_string());
        let target_session = file_cfg.os_defense.killswitch_target_session_id.clone();
        let target_workload = file_cfg.server.workload_id.clone();
        let stop_clone = stop_flag.clone();
        let fabric_clone = fabric_ref.clone();
        let kp_clone = runtime_kp.clone();
        Some(tokio::spawn(async move {
            tail_lure_jsonl_loop(
                lure_path,
                expected_path,
                runtime_signer_id,
                kp_clone,
                fabric_clone,
                target_session,
                target_workload,
                stop_clone,
            )
            .await;
        }))
    } else {
        None
    };

    Ok((
        gw_state,
        LiveServeRuntime {
            receipt,
            fabric,
            stop_flag,
            tailer_handle,
        },
    ))
}

#[allow(clippy::too_many_arguments)]
async fn tail_lure_jsonl_loop(
    lure_path: PathBuf,
    expected_canary_path: String,
    signer_id: String,
    kp: Arc<Ed25519KeyPair>,
    fabric: Arc<FabricController>,
    target_session_id: String,
    target_workload_id: String,
    stop: Arc<AtomicBool>,
) {
    let mut bridge = LureCanaryBridge::new(expected_canary_path, signer_id);
    let mut offset: u64 = 0;
    let mut pending = String::new();
    #[cfg(unix)]
    let mut last_identity: Option<(u64, u64)> = None;

    while !stop.load(Ordering::Relaxed) {
        if let Ok(mut f) = fs::File::open(&lure_path) {
            if let Ok(meta) = f.metadata() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    let cur_id = (meta.dev(), meta.ino());
                    if last_identity.is_some_and(|prev| prev != cur_id) {
                        offset = 0;
                        pending.clear();
                    }
                    last_identity = Some(cur_id);
                }
                if meta.len() < offset {
                    offset = 0;
                    pending.clear();
                }
                if meta.len() > offset && f.seek(SeekFrom::Start(offset)).is_ok() {
                    let mut chunk = String::new();
                    if let Ok(n) = f.read_to_string(&mut chunk) {
                        offset += n as u64;
                        pending.push_str(&chunk);
                        while let Some(pos) = pending.find('\n') {
                            let line = pending[..pos].to_string();
                            pending.drain(..=pos);
                            let _ = bridge.evaluate_jsonl_line(
                                &line,
                                &kp,
                                &fabric,
                                &target_session_id,
                                &target_workload_id,
                                current_unix_ms(),
                            );
                        }
                    }
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gateway::{spawn_gateway, IndependentHttpSink};
    use http_body_util::Full;
    use hyper::body::Bytes;
    use hyper_util::client::legacy::Client;
    use hyper_util::rt::TokioExecutor;
    use std::io::Write;
    use tempfile::TempDir;

    #[tokio::test]
    async fn serve_runtime_enforces_presign_fail_closed_and_live_lure_killswitch() {
        let dir = TempDir::new().unwrap();
        let sink = IndependentHttpSink::spawn().await.unwrap();

        // Create signed veil-presign keypair + subject + envelope + TreeManifest
        let kp = veil_presign::generate_keypair("serve-test-key").unwrap();
        let pub_path = dir.path().join("presign.pub.json");
        veil_presign::save_public_key_file(&pub_path, &kp).unwrap();

        let mcp_file = dir.path().join("mcp-manifest.json");
        fs::write(&mcp_file, b"{\"tools\":[\"read_docs\"]}\n").unwrap();
        let pinned = veil_presign::hash_file_pinned(&mcp_file).unwrap();
        let now = current_unix_secs();
        let env = veil_presign::sign_payload(
            &veil_presign::SignRequest {
                subject_kind: veil_presign::SubjectKind::McpManifest,
                subject_sha256: pinned.sha256,
                target_layers: vec![
                    veil_presign::DefenseLayer::L5,
                    veil_presign::DefenseLayer::L7,
                ],
                host_binding: None,
                monotonic_epoch: 2,
                issued_at_unix: now.saturating_sub(10),
                expires_at_unix: now + 3600,
                signer_key_id: kp.key_id.clone(),
                cosign_bundle_sha256: None,
            },
            &kp.signing_key,
        )
        .unwrap();
        let env_path = dir.path().join("mcp-manifest.env.json");
        fs::write(&env_path, serde_json::to_string_pretty(&env).unwrap()).unwrap();

        let tree = veil_presign::TreeManifest {
            schema_version: veil_presign::SCHEMA_VERSION_V1,
            entries: vec![veil_presign::TreeManifestEntry {
                name: "mcp".to_string(),
                subject_path: PathBuf::from("mcp-manifest.json"),
                envelope_path: PathBuf::from("mcp-manifest.env.json"),
                expected_kind: Some(veil_presign::SubjectKind::McpManifest),
                required_layer: Some(veil_presign::DefenseLayer::L5),
                min_monotonic_epoch: Some(2),
            }],
        };
        let tree_path = dir.path().join("presign-tree.json");
        fs::write(&tree_path, serde_json::to_string_pretty(&tree).unwrap()).unwrap();

        let lure_jsonl = dir.path().join("lure-evidence.jsonl");
        fs::write(&lure_jsonl, b"").unwrap();

        let cfg_toml = format!(
            r#"
[server]
listen_addr = "127.0.0.1:0"
workload_id = "wl-serve-live"

[upstream]
base_url = "http://{}"
allow_insecure_http_loopback = true

[persistence]
state_dir = "{}"

[os_defense]
require_signed_policy = true
presign_manifest_path = "presign-tree.json"
presign_public_key_path = "presign.pub.json"
presign_min_epoch = 2
lure_evidence_jsonl_path = "lure-evidence.jsonl"
lure_expected_canary_path = "/admin/canary"
enable_fabric_killswitch = true
killswitch_target_session_id = "sess-live-1"
"#,
            sink.addr,
            dir.path().join("state").display()
        );
        let cfg = ProxyConfigFile::parse_toml(&cfg_toml).unwrap();

        // 1. Live serve boot succeeds with valid presign manifest.
        let (gw_state, runtime) = build_live_serve_gateway(&cfg, dir.path()).unwrap();
        assert_eq!(runtime.receipt.presign_tree_verified_count, 1);
        assert!(runtime.receipt.fabric_killswitch_attached);
        assert!(runtime.receipt.lure_canary_tailer_active);
        let gw = spawn_gateway(gw_state).await.unwrap();

        let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();
        let req_ok = hyper::Request::builder()
            .method("POST")
            .uri(format!("http://{}/v1/chat", gw.addr))
            .header("content-type", "application/json")
            .header("x-veil-session-id", "sess-live-1")
            .body(Full::new(Bytes::from(r#"{"msg":"hello world"}"#)))
            .unwrap();
        let resp_ok = client.request(req_ok).await.unwrap();
        assert_eq!(resp_ok.status(), hyper::StatusCode::OK);

        // 2. Benign / mismatched veil-lure JSONL line must NOT revoke the live gateway (FP = 0).
        {
            let mut f = fs::OpenOptions::new()
                .append(true)
                .open(&lure_jsonl)
                .unwrap();
            writeln!(
                f,
                r#"{{"schema_version":1,"event_id":"ev-benign","kind":"canary_mismatch","path":"/admin/canary"}}"#
            )
            .unwrap();
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
        let req_still_ok = hyper::Request::builder()
            .method("POST")
            .uri(format!("http://{}/v1/chat", gw.addr))
            .header("content-type", "application/json")
            .header("x-veil-session-id", "sess-live-1")
            .body(Full::new(Bytes::from(r#"{"msg":"still benign"}"#)))
            .unwrap();
        let resp_still_ok = client.request(req_still_ok).await.unwrap();
        assert_eq!(resp_still_ok.status(), hyper::StatusCode::OK);

        // 3. Valid `canary_followed` JSONL line triggers resident LureCanaryBridge -> live 403!
        {
            let mut f = fs::OpenOptions::new()
                .append(true)
                .open(&lure_jsonl)
                .unwrap();
            writeln!(
                f,
                r#"{{"schema_version":1,"event_id":"ev-hit-1","kind":"canary_followed","path":"/admin/canary"}}"#
            )
            .unwrap();
        }
        let mut revoked_403 = false;
        for _ in 0..30 {
            tokio::time::sleep(Duration::from_millis(25)).await;
            let req = hyper::Request::builder()
                .method("POST")
                .uri(format!("http://{}/v1/chat", gw.addr))
                .header("content-type", "application/json")
                .header("x-veil-session-id", "sess-live-1")
                .body(Full::new(Bytes::from(r#"{"msg":"after canary"}"#)))
                .unwrap();
            let resp = client.request(req).await.unwrap();
            if resp.status() == hyper::StatusCode::FORBIDDEN {
                revoked_403 = true;
                break;
            }
        }
        assert!(
            revoked_403,
            "live veil-proxy serve gateway must return 403 after canary_followed event"
        );

        runtime.shutdown().await;
        gw.shutdown().await;

        // 4. Tampered subject file causes fail-closed startup rejection before binding!
        fs::write(&mcp_file, b"{\"tools\":[\"shell_exec\"]}\n").unwrap();
        let err = build_live_serve_gateway(&cfg, dir.path())
            .err()
            .expect("tampered presign artifact must fail closed at startup");
        assert!(err.to_string().contains("veil-presign admission rejected"));
    }
}
