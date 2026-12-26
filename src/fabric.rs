//! Cross-Layer Kill-Switch Bus & Closed-Loop Containment Fabric (`F-01`, `INV-8.1`).
//!
//! Connects previously independent defense layers (`veil-db-guard`, `veil-lure`, `veil-proxy`,
//! `veil-amnesia`, and kernel cgroup v2 `nftables` / `veil-warden`) into a single signed
//! closed-loop revocation fabric:
//! - External layers sign a `KillSwitchEvent` with their pinned Ed25519 key over domain
//!   `veil-kill-switch-v1\0`. Unauthenticated or forged-signature events are rejected fail-closed.
//! - Upon receiving a verified `KillSwitchEvent`, `FabricController::trigger_kill_switch`:
//!   1. Atomically revokes `session_id` & `workload_id` inside `veil-proxy` (immediate `403`).
//!   2. Invokes registered `veil-amnesia` revocation hooks (in-process key zeroization and/or
//!      external FUSE supervisor teardown).
//!   3. Invokes optional kernel network containment hooks (e.g. cgroup v2 `nftables` drop).
//!   4. Records exact real monotonic convergence latency (`convergence_ms`) and returns a
//!      `KillSwitchReceipt` ready to be sealed into the 3/4 BFT Quorum Anchor.

use anyhow::{anyhow, Result};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Instant;

pub const KILL_SWITCH_DOMAIN: &[u8] = b"veil-kill-switch-v1\0";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillSwitchEvent {
    pub event_id: String,
    pub session_id: String,
    pub workload_id: String,
    pub source_layer: String,
    pub reason: String,
    pub triggered_at_ms: u64,
    pub signer_id: String,
    pub signature_hex: String,
}

impl KillSwitchEvent {
    pub fn canonical_payload(
        event_id: &str,
        session_id: &str,
        workload_id: &str,
        source_layer: &str,
        reason: &str,
        triggered_at_ms: u64,
        signer_id: &str,
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(KILL_SWITCH_DOMAIN);
        push_lp(&mut out, event_id.as_bytes());
        push_lp(&mut out, session_id.as_bytes());
        push_lp(&mut out, workload_id.as_bytes());
        push_lp(&mut out, source_layer.as_bytes());
        push_lp(&mut out, reason.as_bytes());
        out.extend_from_slice(&triggered_at_ms.to_le_bytes());
        push_lp(&mut out, signer_id.as_bytes());
        out
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        kp: &Ed25519KeyPair,
        event_id: impl Into<String>,
        session_id: impl Into<String>,
        workload_id: impl Into<String>,
        source_layer: impl Into<String>,
        reason: impl Into<String>,
        triggered_at_ms: u64,
        signer_id: impl Into<String>,
    ) -> Self {
        let event_id = event_id.into();
        let session_id = session_id.into();
        let workload_id = workload_id.into();
        let source_layer = source_layer.into();
        let reason = reason.into();
        let signer_id = signer_id.into();
        let payload = Self::canonical_payload(
            &event_id,
            &session_id,
            &workload_id,
            &source_layer,
            &reason,
            triggered_at_ms,
            &signer_id,
        );
        let sig = kp.sign(&payload);
        Self {
            event_id,
            session_id,
            workload_id,
            source_layer,
            reason,
            triggered_at_ms,
            signer_id,
            signature_hex: hex_encode(sig.as_ref()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookExecutionResult {
    pub hook_name: String,
    pub ok: bool,
    pub detail: String,
    pub elapsed_us: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct KillSwitchReceipt {
    pub event_id: String,
    pub session_id: String,
    pub workload_id: String,
    pub source_layer: String,
    pub reason: String,
    pub proxy_session_revoked: bool,
    pub hook_results: Vec<HookExecutionResult>,
    pub convergence_us: u64,
    pub convergence_ms: f64,
    pub all_layers_converged: bool,
}

pub type ContainmentHook = Arc<dyn Fn(&KillSwitchEvent) -> Result<String> + Send + Sync>;

/// Thread-safe cross-layer containment & taint controller attached to `GatewayState`.
pub struct FabricController {
    trusted_signers: BTreeMap<String, Vec<u8>>,
    revoked_sessions: Mutex<BTreeSet<String>>,
    revoked_workloads: Mutex<BTreeSet<String>>,
    tainted_sessions: Mutex<BTreeMap<String, Vec<String>>>,
    events_log: Mutex<Vec<KillSwitchReceipt>>,
    hooks: Mutex<Vec<(String, ContainmentHook)>>,
}

impl FabricController {
    pub fn new(trusted_signers: BTreeMap<String, Vec<u8>>) -> Self {
        Self {
            trusted_signers,
            revoked_sessions: Mutex::new(BTreeSet::new()),
            revoked_workloads: Mutex::new(BTreeSet::new()),
            tainted_sessions: Mutex::new(BTreeMap::new()),
            events_log: Mutex::new(Vec::new()),
            hooks: Mutex::new(Vec::new()),
        }
    }

    pub fn register_hook(&self, name: impl Into<String>, hook: ContainmentHook) {
        if let Ok(mut guard) = self.hooks.lock() {
            guard.push((name.into(), hook));
        }
    }

    pub fn latch_session_taint(&self, session_id: &str, source: impl Into<String>) {
        if let Ok(mut guard) = self.tainted_sessions.lock() {
            let entry = guard.entry(session_id.to_string()).or_default();
            let src = source.into();
            if !entry.contains(&src) {
                entry.push(src);
            }
        }
    }

    pub fn is_session_tainted(&self, session_id: &str) -> bool {
        self.tainted_sessions
            .lock()
            .map(|g| g.contains_key(session_id))
            .unwrap_or(true) // fail-closed
    }

    pub fn is_revoked(&self, session_id: Option<&str>, workload_id: &str) -> bool {
        let sess_rev = session_id
            .map(|sid| {
                self.revoked_sessions
                    .lock()
                    .map(|g| g.contains(sid))
                    .unwrap_or(true)
            })
            .unwrap_or(false);
        let wl_rev = self
            .revoked_workloads
            .lock()
            .map(|g| g.contains(workload_id))
            .unwrap_or(true);
        sess_rev || wl_rev
    }

    pub fn receipts(&self) -> Vec<KillSwitchReceipt> {
        self.events_log
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// Verify Ed25519 signature of `event` against pinned layer public keys and execute
    /// closed-loop revocation across proxy + all registered hooks (`veil-amnesia`, kernel cgroup).
    pub fn trigger_kill_switch(&self, event: &KillSwitchEvent) -> Result<KillSwitchReceipt> {
        let pubkey = self
            .trusted_signers
            .get(&event.signer_id)
            .ok_or_else(|| anyhow!("untrusted_kill_switch_signer:{}", event.signer_id))?;
        let sig_bytes = hex_decode(&event.signature_hex)
            .map_err(|_| anyhow!("invalid_kill_switch_signature_hex"))?;
        let payload = KillSwitchEvent::canonical_payload(
            &event.event_id,
            &event.session_id,
            &event.workload_id,
            &event.source_layer,
            &event.reason,
            event.triggered_at_ms,
            &event.signer_id,
        );
        UnparsedPublicKey::new(&ED25519, pubkey)
            .verify(&payload, &sig_bytes)
            .map_err(|_| anyhow!("kill_switch_ed25519_signature_invalid"))?;

        let t0 = Instant::now();

        // 1. Atomic proxy-layer session & workload revocation
        {
            let mut s = self
                .revoked_sessions
                .lock()
                .map_err(|_| anyhow!("revoked_sessions lock poisoned"))?;
            if !event.session_id.is_empty() {
                s.insert(event.session_id.clone());
            }
        }
        {
            let mut w = self
                .revoked_workloads
                .lock()
                .map_err(|_| anyhow!("revoked_workloads lock poisoned"))?;
            if !event.workload_id.is_empty() {
                w.insert(event.workload_id.clone());
            }
        }

        // 2. Fan out to registered cross-layer containment hooks (`veil-amnesia`, cgroup `nftables`)
        let hooks_snapshot: Vec<(String, ContainmentHook)> =
            self.hooks.lock().map(|g| g.clone()).unwrap_or_default();
        let mut hook_results = Vec::with_capacity(hooks_snapshot.len());
        for (name, hook) in hooks_snapshot {
            let ht0 = Instant::now();
            match hook(event) {
                Ok(detail) => hook_results.push(HookExecutionResult {
                    hook_name: name,
                    ok: true,
                    detail,
                    elapsed_us: ht0.elapsed().as_micros() as u64,
                }),
                Err(err) => hook_results.push(HookExecutionResult {
                    hook_name: name,
                    ok: false,
                    detail: err.to_string(),
                    elapsed_us: ht0.elapsed().as_micros() as u64,
                }),
            }
        }

        let convergence_us = t0.elapsed().as_micros() as u64;
        let all_layers_converged = hook_results.iter().all(|h| h.ok);
        let receipt = KillSwitchReceipt {
            event_id: event.event_id.clone(),
            session_id: event.session_id.clone(),
            workload_id: event.workload_id.clone(),
            source_layer: event.source_layer.clone(),
            reason: event.reason.clone(),
            proxy_session_revoked: true,
            hook_results,
            convergence_us,
            convergence_ms: (convergence_us as f64) / 1000.0,
            all_layers_converged,
        };
        if let Ok(mut log) = self.events_log.lock() {
            log.push(receipt.clone());
        }
        Ok(receipt)
    }
}

/// Helper to generate an Ed25519 signer keypair for a trusted defense layer (e.g. DB / Lure).
pub fn generate_layer_signer() -> Result<(Ed25519KeyPair, Vec<u8>)> {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| anyhow!("ed25519 layer signer keygen failed"))?;
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|_| anyhow!("ed25519 layer signer parse failed"))?;
    let pub_bytes = kp.public_key().as_ref().to_vec();
    Ok((kp, pub_bytes))
}

fn push_lp(buf: &mut Vec<u8>, slice: &[u8]) {
    buf.extend_from_slice(&(slice.len() as u32).to_le_bytes());
    buf.extend_from_slice(slice);
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(s: &str) -> Result<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return Err(anyhow!("odd hex length"));
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        out.push(u8::from_str_radix(&s[i..i + 2], 16)?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kill_switch_rejects_forged_signer_and_converges_all_hooks() {
        let (db_kp, db_pub) = generate_layer_signer().unwrap();
        let (rogue_kp, _) = generate_layer_signer().unwrap();
        let mut signers = BTreeMap::new();
        signers.insert("veil-db-guard".to_string(), db_pub);

        let ctrl = FabricController::new(signers);
        let amnesia_revoked = Arc::new(Mutex::new(false));
        let flag = amnesia_revoked.clone();
        ctrl.register_hook(
            "veil-amnesia",
            Arc::new(move |_ev| {
                *flag.lock().unwrap() = true;
                Ok("key_zeroized".to_string())
            }),
        );

        // 1. Forged signer must be rejected fail-closed without revoking session
        let forged = KillSwitchEvent::sign(
            &rogue_kp,
            "evt-forged",
            "sess-1",
            "wl-1",
            "veil-db-guard",
            "fake_dos",
            1000,
            "veil-db-guard",
        );
        assert!(ctrl.trigger_kill_switch(&forged).is_err());
        assert!(!ctrl.is_revoked(Some("sess-1"), "wl-1"));
        assert!(!*amnesia_revoked.lock().unwrap());

        // 2. Valid DB layer signature triggers closed-loop revocation
        let valid = KillSwitchEvent::sign(
            &db_kp,
            "evt-db-42501",
            "sess-1",
            "wl-1",
            "veil-db-guard",
            "pg_sqlstate_42501_drop_attempt",
            1001,
            "veil-db-guard",
        );
        let receipt = ctrl.trigger_kill_switch(&valid).unwrap();
        assert!(receipt.all_layers_converged);
        assert!(receipt.convergence_ms < 250.0);
        assert!(ctrl.is_revoked(Some("sess-1"), "wl-1"));
        assert!(*amnesia_revoked.lock().unwrap());
    }
}
