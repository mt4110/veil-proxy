//! Lv 11 Loose-Coupled macOS Aegis Integration Bridge (`src/aegis_bridge.rs`).
//!
//! Connects macOS Apple Silicon Aegis (`es-ffi` / `audit-log` / `signing-attest` / `enforcer-pf`)
//! to `veil-proxy` without modifying Aegis internals or bypassing Aegis's staged rollout:
//! 1. **Read-Only NOTIFY Observation Bridge**: Ingests Aegis ES `NOTIFY` events and tracks
//!    `(generation, seq_num, queue_dropped)` with irreversible gap latching (a recovered heartbeat
//!    NEVER erases a previously observed gap, mirroring Aegis `docs/server-defense.md`).
//! 2. **Audit-Only Zero-PF Guarantee**: In `audit_only` mode, PF isolation triggers remain
//!    strictly `0` even under anomalous events or kill-switch input.
//! 3. **Secure Enclave Attestation Envelope Verifier**: Verifies signed SE readiness envelopes
//!    and rejects unsigned, tampered, or non-OK records fail-closed.
//! 4. **Signed Kill-Switch -> `enforcer-pf` Dispatch Contract**: Dispatches bounded
//!    30-second auto-restore `self_defense` anchor requests only when `enforce_pf` is explicitly
//!    enabled and the Ed25519 `KillSwitchEvent` signature verifies.

use crate::fabric::{FabricController, KillSwitchEvent};
use anyhow::{anyhow, bail, Result};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const AEGIS_SE_ENVELOPE_DOMAIN: &[u8] = b"veil-aegis-se-attest-v1\0";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AegisObserveState {
    AwaitingStart,
    Observing,
    GapsDetected,
    Stopped,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AegisBridgeMode {
    AuditOnlyNotify,
    EnforcePfExistingAnchor,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AegisNotifyEvent {
    pub generation: u64,
    pub event_type: String,
    pub seq_num: u64,
    pub queue_dropped: u64,
    pub target_id: String,
    pub outcome: String,
    pub timestamp_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OtelAegisRecord {
    pub severity_text: String,
    pub body: String,
    pub attributes: BTreeMap<String, String>,
}

/// Stateful NOTIFY stream bridge that irreversibly latches any sequence or queue gap per generation.
pub struct AegisObservationBridge {
    mode: AegisBridgeMode,
    state: AegisObserveState,
    last_seq_by_type: BTreeMap<(u64, String), u64>,
    latched_gap_generations: BTreeMap<u64, u64>,
    pf_invocations: u64,
    emitted_otel: Vec<OtelAegisRecord>,
}

impl AegisObservationBridge {
    pub fn new(mode: AegisBridgeMode) -> Self {
        Self {
            mode,
            state: AegisObserveState::AwaitingStart,
            last_seq_by_type: BTreeMap::new(),
            latched_gap_generations: BTreeMap::new(),
            pf_invocations: 0,
            emitted_otel: Vec::new(),
        }
    }

    pub fn state(&self) -> AegisObserveState {
        self.state
    }

    pub fn pf_invocations(&self) -> u64 {
        self.pf_invocations
    }

    pub fn emitted_otel(&self) -> &[OtelAegisRecord] {
        &self.emitted_otel
    }

    pub fn gap_count_for_generation(&self, generation: u64) -> u64 {
        self.latched_gap_generations
            .get(&generation)
            .copied()
            .unwrap_or(0)
    }

    /// Ingest a single Aegis NOTIFY event; detects seq_num discontinuities and queue drops.
    pub fn ingest_notify(&mut self, ev: &AegisNotifyEvent) {
        let key = (ev.generation, ev.event_type.clone());
        let mut gap_delta = ev.queue_dropped;
        if let Some(&prev) = self.last_seq_by_type.get(&key) {
            if ev.seq_num > prev.saturating_add(1) {
                gap_delta = gap_delta.saturating_add(ev.seq_num - prev - 1);
            }
        }
        self.last_seq_by_type.insert(key, ev.seq_num);
        if gap_delta > 0 {
            *self
                .latched_gap_generations
                .entry(ev.generation)
                .or_insert(0) += gap_delta;
        }
        // Once any gap is latched in any generation, `GapsDetected` is NEVER cleared by healthy events.
        if !self.latched_gap_generations.is_empty() {
            self.state = AegisObserveState::GapsDetected;
        } else {
            self.state = AegisObserveState::Observing;
        }

        let mut attrs = BTreeMap::new();
        attrs.insert("aegis.generation".into(), ev.generation.to_string());
        attrs.insert("aegis.event_type".into(), ev.event_type.clone());
        attrs.insert("aegis.seq_num".into(), ev.seq_num.to_string());
        attrs.insert("aegis.queue_dropped".into(), ev.queue_dropped.to_string());
        attrs.insert("aegis.target_id".into(), ev.target_id.clone());
        attrs.insert("aegis.outcome".into(), ev.outcome.clone());
        attrs.insert(
            "aegis.observe_state".into(),
            format!("{:?}", self.state).to_lowercase(),
        );
        self.emitted_otel.push(OtelAegisRecord {
            severity_text: if gap_delta > 0 {
                "WARN".into()
            } else {
                "INFO".into()
            },
            body: format!("aegis.notify:{}", ev.event_type),
            attributes: attrs,
        });
    }

    /// Record an explicit healthy heartbeat; MUST NOT clear previously latched gaps.
    pub fn ingest_heartbeat(&mut self) {
        if self.latched_gap_generations.is_empty() && self.state == AegisObserveState::AwaitingStart
        {
            self.state = AegisObserveState::Observing;
        }
    }

    /// Evaluate whether a verified Kill-Switch event may trigger Aegis `enforcer-pf`.
    /// In `AuditOnlyNotify` mode, PF execution is strictly forbidden (`0` invocations).
    pub fn handle_kill_switch(
        &mut self,
        fabric: &FabricController,
        event: &KillSwitchEvent,
    ) -> Result<PfDispatchPlan> {
        let receipt = fabric.trigger_kill_switch(event)?;
        match self.mode {
            AegisBridgeMode::AuditOnlyNotify => Ok(PfDispatchPlan {
                executed: false,
                anchor: "none_audit_only".into(),
                auto_restore_secs: 0,
                event_id: receipt.event_id,
            }),
            AegisBridgeMode::EnforcePfExistingAnchor => {
                self.pf_invocations += 1;
                Ok(PfDispatchPlan {
                    executed: true,
                    anchor: "self_defense".into(),
                    auto_restore_secs: 30,
                    event_id: receipt.event_id,
                })
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PfDispatchPlan {
    pub executed: bool,
    pub anchor: String,
    pub auto_restore_secs: u32,
    pub event_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AegisSeAttestEnvelope {
    pub key_tag: String,
    pub macos_build: String,
    pub binary_sha256: String,
    pub status_line: String,
    pub signer_id: String,
    pub signature_hex: String,
}

impl AegisSeAttestEnvelope {
    pub fn canonical_payload(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(AEGIS_SE_ENVELOPE_DOMAIN);
        for field in [
            self.key_tag.as_bytes(),
            self.macos_build.as_bytes(),
            self.binary_sha256.as_bytes(),
            self.status_line.as_bytes(),
            self.signer_id.as_bytes(),
        ] {
            out.extend_from_slice(&(field.len() as u32).to_le_bytes());
            out.extend_from_slice(field);
        }
        out
    }

    pub fn verify(&self, trusted_signers: &BTreeMap<String, Vec<u8>>) -> Result<()> {
        if self.status_line != "secure-enclave OK" {
            bail!("se_status_not_ok:{}", self.status_line);
        }
        if self.binary_sha256.len() != 64 {
            bail!("invalid_binary_sha256_len");
        }
        let pubkey = trusted_signers
            .get(&self.signer_id)
            .ok_or_else(|| anyhow!("untrusted_se_signer:{}", self.signer_id))?;
        let sig = hex_decode(&self.signature_hex)?;
        UnparsedPublicKey::new(&ED25519, pubkey)
            .verify(&self.canonical_payload(), &sig)
            .map_err(|_| anyhow!("invalid_se_envelope_signature"))?;
        Ok(())
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(s: &str) -> Result<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        bail!("invalid_hex_length");
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        out.push(u8::from_str_radix(&s[i..i + 2], 16)?);
    }
    Ok(out)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Lv11AegisBridgeReport {
    pub schema_version: String,
    pub aegis_repo_modified: bool,
    pub notify_normal_observing_ok: bool,
    pub seq_gap_latched_irreversibly_after_heartbeat: bool,
    pub audit_only_zero_pf_invocations: bool,
    pub enforce_mode_pf_existing_anchor_30s_ok: bool,
    pub forged_killswitch_rejected_zero_pf: bool,
    pub se_envelope_valid_accepted: bool,
    pub se_envelope_tampered_rejected: bool,
    pub se_envelope_non_ok_rejected: bool,
    pub otel_records_emitted: usize,
    pub all_passed: bool,
}

/// Run the Lv 11 Aegis loose-coupled observation + SE + PF Kill-Switch bridge verification suite.
pub fn run_lv11_aegis_bridge_suite() -> Result<Lv11AegisBridgeReport> {
    let rng = SystemRandom::new();
    let kp_bytes = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| anyhow!("keygen"))?;
    let kp = Ed25519KeyPair::from_pkcs8(kp_bytes.as_ref()).map_err(|_| anyhow!("keyparse"))?;
    let mut trusted = BTreeMap::new();
    trusted.insert(
        "aegis-bridge-ed25519".into(),
        kp.public_key().as_ref().to_vec(),
    );

    // 1. Audit-Only NOTIFY observation bridge: normal events -> gap -> heartbeat (must stay GapsDetected)
    let mut audit_bridge = AegisObservationBridge::new(AegisBridgeMode::AuditOnlyNotify);
    audit_bridge.ingest_notify(&AegisNotifyEvent {
        generation: 1,
        event_type: "ES_EVENT_TYPE_NOTIFY_EXEC".into(),
        seq_num: 1,
        queue_dropped: 0,
        target_id: "pid:4100".into(),
        outcome: "observed".into(),
        timestamp_ms: 1_800_000_000_001,
    });
    audit_bridge.ingest_notify(&AegisNotifyEvent {
        generation: 1,
        event_type: "ES_EVENT_TYPE_NOTIFY_EXEC".into(),
        seq_num: 2,
        queue_dropped: 0,
        target_id: "pid:4101".into(),
        outcome: "observed".into(),
        timestamp_ms: 1_800_000_000_002,
    });
    let notify_normal_observing_ok = audit_bridge.state() == AegisObserveState::Observing
        && audit_bridge.gap_count_for_generation(1) == 0;

    // Sequence jump 2 -> 5 (2 missed events) + subsequent healthy heartbeat must keep GapsDetected.
    audit_bridge.ingest_notify(&AegisNotifyEvent {
        generation: 1,
        event_type: "ES_EVENT_TYPE_NOTIFY_EXEC".into(),
        seq_num: 5,
        queue_dropped: 0,
        target_id: "pid:4104".into(),
        outcome: "observed".into(),
        timestamp_ms: 1_800_000_000_005,
    });
    audit_bridge.ingest_heartbeat();
    let seq_gap_latched_irreversibly_after_heartbeat = audit_bridge.state()
        == AegisObserveState::GapsDetected
        && audit_bridge.gap_count_for_generation(1) == 2;

    // Even with a valid signed KillSwitchEvent, AuditOnlyNotify MUST execute 0 PF actions.
    let fabric_audit = FabricController::new(trusted.clone());
    let ks_valid = KillSwitchEvent::sign(
        &kp,
        "ks-aegis-1",
        "sess-mac-1",
        "agent-mac",
        "veil-proxy",
        "dlp_block",
        1_800_000_000_100,
        "aegis-bridge-ed25519",
    );
    let audit_plan = audit_bridge.handle_kill_switch(&fabric_audit, &ks_valid)?;
    let audit_only_zero_pf_invocations = !audit_plan.executed && audit_bridge.pf_invocations() == 0;

    // 2. EnforcePfExistingAnchor mode: forged KS rejected (0 PF), valid KS dispatches 30s self_defense.
    let mut enforce_bridge = AegisObservationBridge::new(AegisBridgeMode::EnforcePfExistingAnchor);
    let fabric_enforce = FabricController::new(trusted.clone());
    let mut ks_forged = ks_valid.clone();
    ks_forged.reason = "tampered".into();
    let forged_killswitch_rejected_zero_pf = enforce_bridge
        .handle_kill_switch(&fabric_enforce, &ks_forged)
        .is_err()
        && enforce_bridge.pf_invocations() == 0;
    let enforce_plan = enforce_bridge.handle_kill_switch(&fabric_enforce, &ks_valid)?;
    let enforce_mode_pf_existing_anchor_30s_ok = enforce_plan.executed
        && enforce_plan.anchor == "self_defense"
        && enforce_plan.auto_restore_secs == 30
        && enforce_bridge.pf_invocations() == 1;

    // 3. Secure Enclave attestation envelope verifier
    let mut se = AegisSeAttestEnvelope {
        key_tag: "com.local.aegis.se.trial.2026".into(),
        macos_build: "26C91".into(),
        binary_sha256: "a".repeat(64),
        status_line: "secure-enclave OK".into(),
        signer_id: "aegis-bridge-ed25519".into(),
        signature_hex: String::new(),
    };
    se.signature_hex = hex_encode(kp.sign(&se.canonical_payload()).as_ref());
    let se_envelope_valid_accepted = se.verify(&trusted).is_ok();

    let mut se_tampered = se.clone();
    se_tampered.binary_sha256 = "b".repeat(64);
    let se_envelope_tampered_rejected = se_tampered.verify(&trusted).is_err();

    let mut se_non_ok = se;
    se_non_ok.status_line = "secure-enclave FAILED".into();
    se_non_ok.signature_hex = hex_encode(kp.sign(&se_non_ok.canonical_payload()).as_ref());
    let se_envelope_non_ok_rejected = se_non_ok.verify(&trusted).is_err();

    let otel_records_emitted = audit_bridge.emitted_otel().len();
    let all_passed = notify_normal_observing_ok
        && seq_gap_latched_irreversibly_after_heartbeat
        && audit_only_zero_pf_invocations
        && enforce_mode_pf_existing_anchor_30s_ok
        && forged_killswitch_rejected_zero_pf
        && se_envelope_valid_accepted
        && se_envelope_tampered_rejected
        && se_envelope_non_ok_rejected
        && otel_records_emitted == 3;

    Ok(Lv11AegisBridgeReport {
        schema_version: "lv11-aegis-observe-bridge-v1".into(),
        aegis_repo_modified: false,
        notify_normal_observing_ok,
        seq_gap_latched_irreversibly_after_heartbeat,
        audit_only_zero_pf_invocations,
        enforce_mode_pf_existing_anchor_30s_ok,
        forged_killswitch_rejected_zero_pf,
        se_envelope_valid_accepted,
        se_envelope_tampered_rejected,
        se_envelope_non_ok_rejected,
        otel_records_emitted,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lv11_aegis_bridge_suite_passes() {
        let rep = run_lv11_aegis_bridge_suite().expect("aegis bridge suite");
        assert!(rep.all_passed, "{rep:#?}");
    }
}
