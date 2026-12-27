//! Anti-ESR proxy I/O hash chain and BFT 3/4 quorum anchor verification (`INV-2`).
//!
//! Bridges Candidate 1 (`veil-mesh-consensus` M1/M2 physical 4-node BFT) and
//! Candidate 2 (resident `veil-proxy`):
//! - Every request entering `veil-proxy` (whether allowed or denied) is appended
//!   to a signed Ed25519 hash chain containing `(seq, prev_chain_hash,
//!   request_sha256, response_sha256, decision, budget_after,
//!   workload_attestation_digest)` — NEVER raw secret plaintext.
//! - Periodically (or on checkpoint) the chain tip is anchored with a 3/4 BFT
//!   Ed25519 quorum certificate (`QuorumAnchorReceipt`) compatible with the
//!   `ring::signature::ED25519` format used in `veil-mesh-consensus`.
//! - An independent offline verifier checks the proxy signature chain, the BFT
//!   quorum anchor, AND reconciles every request hash observed by the independent
//!   sink against the chain so an Endpoint-Substitution Relay (ESR) or silent/
//!   tampered proxy is caught with 100% certainty (`FAIL` / `UNKNOWN`).

use crate::persistence::{now_epoch_ms, BudgetSnapshot};
use anyhow::{anyhow, Result};
use ring::digest::{Context as ShaContext, SHA256};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const PROXY_CHAIN_DOMAIN: &[u8] = b"veil-proxy-chain-v1\0";
pub const PROXY_ANCHOR_DOMAIN: &[u8] = b"veil-proxy-bft-anchor-v1\0";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionKind {
    Allow,
    DenyDlp,
    DenyStealth,
    DenyBudget,
    DenyTaint,
    DenyDecoy,
    DenyFailClosed,
    DenyMcpRugPull,
    DenyMcpPoisoning,
    DenyMcpSqlDestructive,
    DenyResponseDlp,
    DenyKillSwitch,
    DenyCapability,
    DenyTaintDelegation,
    DenyDeclassification,
    DenyMemoryEscalation,
    DenyParserDifferential,
}

impl DecisionKind {
    /// Returns true only for decisions where the outbound request passed all
    /// pre-forward inspections and was legitimately sent to the fixed upstream
    /// (even if the upstream's response/stream was later blocked fail-closed).
    pub fn forwarded_to_upstream(self) -> bool {
        matches!(
            self,
            DecisionKind::Allow | DecisionKind::DenyResponseDlp | DecisionKind::DenyMcpRugPull
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainEntry {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub prev_chain_hash: String,
    pub request_sha256: String,
    pub response_sha256: String,
    pub decision: DecisionKind,
    pub budget_after: BudgetSnapshot,
    pub workload_attestation_digest: String,
    pub chain_hash: String,
    pub proxy_signature_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorAnchorSig {
    pub validator_id: String,
    pub signature_hex: String,
}

/// BFT 3/4 Quorum Certificate anchoring the proxy's chain tip.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumAnchorReceipt {
    pub cluster_id: String,
    pub epoch: u64,
    pub anchored_seq: u64,
    pub anchored_chain_hash: String,
    pub proxy_pubkey_hex: String,
    pub workload_attestation_digest: String,
    pub signatures: Vec<ValidatorAnchorSig>,
}

impl QuorumAnchorReceipt {
    pub fn signing_payload(
        cluster_id: &str,
        epoch: u64,
        anchored_seq: u64,
        anchored_chain_hash: &str,
        proxy_pubkey_hex: &str,
        workload_attestation_digest: &str,
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(PROXY_ANCHOR_DOMAIN);
        push_lp(&mut out, cluster_id.as_bytes());
        out.extend_from_slice(&epoch.to_le_bytes());
        out.extend_from_slice(&anchored_seq.to_le_bytes());
        push_lp(&mut out, anchored_chain_hash.as_bytes());
        push_lp(&mut out, proxy_pubkey_hex.as_bytes());
        push_lp(&mut out, workload_attestation_digest.as_bytes());
        out
    }
}

/// Independent BFT validator cluster handle (models the 4-node M1/M2 validator set).
pub struct BftAnchorCluster {
    pub cluster_id: String,
    pub epoch: u64,
    pub quorum: usize,
    validators: Vec<(String, Ed25519KeyPair)>,
}

impl BftAnchorCluster {
    pub fn generate(
        cluster_id: impl Into<String>,
        validator_ids: &[&str],
        quorum: usize,
    ) -> Result<Self> {
        let rng = SystemRandom::new();
        let mut validators = Vec::with_capacity(validator_ids.len());
        for &vid in validator_ids {
            let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
                .map_err(|_| anyhow!("Ed25519 keygen failed for validator {vid}"))?;
            let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
                .map_err(|_| anyhow!("Ed25519 pkcs8 parse failed for validator {vid}"))?;
            validators.push((vid.to_string(), kp));
        }
        Ok(Self {
            cluster_id: cluster_id.into(),
            epoch: 1,
            quorum,
            validators,
        })
    }

    pub fn validator_pubkeys(&self) -> BTreeMap<String, Vec<u8>> {
        self.validators
            .iter()
            .map(|(id, kp)| (id.clone(), kp.public_key().as_ref().to_vec()))
            .collect()
    }

    /// Sign an anchor receipt with the first `signers_count` validators (e.g., 3 of 4).
    pub fn anchor_chain_tip(
        &self,
        chain_tip: &ChainEntry,
        proxy_pubkey_hex: &str,
        signers_count: usize,
    ) -> Result<QuorumAnchorReceipt> {
        if signers_count > self.validators.len() {
            return Err(anyhow!("signers_count exceeds validator count"));
        }
        let payload = QuorumAnchorReceipt::signing_payload(
            &self.cluster_id,
            self.epoch,
            chain_tip.seq,
            &chain_tip.chain_hash,
            proxy_pubkey_hex,
            &chain_tip.workload_attestation_digest,
        );
        let mut sigs = Vec::with_capacity(signers_count);
        for (vid, kp) in self.validators.iter().take(signers_count) {
            let sig = kp.sign(&payload);
            sigs.push(ValidatorAnchorSig {
                validator_id: vid.clone(),
                signature_hex: hex::encode(sig.as_ref()),
            });
        }
        Ok(QuorumAnchorReceipt {
            cluster_id: self.cluster_id.clone(),
            epoch: self.epoch,
            anchored_seq: chain_tip.seq,
            anchored_chain_hash: chain_tip.chain_hash.clone(),
            proxy_pubkey_hex: proxy_pubkey_hex.to_string(),
            workload_attestation_digest: chain_tip.workload_attestation_digest.clone(),
            signatures: sigs,
        })
    }
}

/// Append-only Anti-ESR hash chain maintained inside `veil-proxy`.
pub struct AntiEsrChain {
    keypair: Ed25519KeyPair,
    workload_attestation_digest: String,
    entries: Vec<ChainEntry>,
    total_seq: u64,
    max_retained_entries: Option<usize>,
    head_hash: String,
}

impl AntiEsrChain {
    pub fn new(workload_attestation_digest: impl Into<String>) -> Result<Self> {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| anyhow!("Ed25519 keygen failed for veil-proxy"))?;
        let keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
            .map_err(|_| anyhow!("Ed25519 pkcs8 parse failed for veil-proxy"))?;
        Ok(Self {
            keypair,
            workload_attestation_digest: workload_attestation_digest.into(),
            entries: Vec::new(),
            total_seq: 0,
            max_retained_entries: None,
            head_hash: "0".repeat(64),
        })
    }

    /// Cap in-memory retained entries for long-running resident / soak operation while
    /// preserving monotonic `seq` and cryptographic `head_hash` chain continuity.
    pub fn with_max_retained_entries(mut self, max_entries: usize) -> Self {
        self.max_retained_entries = Some(max_entries.max(1));
        self
    }

    pub fn total_seq(&self) -> u64 {
        self.total_seq
    }

    pub fn pubkey_bytes(&self) -> Vec<u8> {
        self.keypair.public_key().as_ref().to_vec()
    }

    pub fn pubkey_hex(&self) -> String {
        hex::encode(self.keypair.public_key().as_ref())
    }

    pub fn entries(&self) -> &[ChainEntry] {
        &self.entries
    }

    pub fn tip(&self) -> Option<&ChainEntry> {
        self.entries.last()
    }

    pub fn append(
        &mut self,
        request_sha256: String,
        response_sha256: String,
        decision: DecisionKind,
        budget_after: BudgetSnapshot,
    ) -> ChainEntry {
        self.total_seq += 1;
        let seq = self.total_seq;
        let timestamp_ms = now_epoch_ms();
        let prev_chain_hash = self.head_hash.clone();
        let chain_hash = compute_chain_hash(
            seq,
            timestamp_ms,
            &prev_chain_hash,
            &request_sha256,
            &response_sha256,
            decision,
            &budget_after,
            &self.workload_attestation_digest,
        );
        let sig = self.keypair.sign(chain_hash.as_bytes());
        let entry = ChainEntry {
            seq,
            timestamp_ms,
            prev_chain_hash,
            request_sha256,
            response_sha256,
            decision,
            budget_after,
            workload_attestation_digest: self.workload_attestation_digest.clone(),
            chain_hash: chain_hash.clone(),
            proxy_signature_hex: hex::encode(sig.as_ref()),
        };
        self.head_hash = chain_hash;
        self.entries.push(entry.clone());
        if let Some(limit) = self.max_retained_entries {
            if self.entries.len() > limit.saturating_add(256) {
                let excess = self.entries.len() - limit;
                self.entries.drain(0..excess);
            }
        }
        entry
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationReport {
    pub status: String, // "PASS" | "FAIL" | "UNKNOWN"
    pub checked_entries: usize,
    pub anchored_seq: u64,
    pub valid_bft_signatures: usize,
    pub sink_reconciled_count: usize,
    pub failure_reason: Option<String>,
}

/// Independent offline verifier checking:
/// 1. Proxy Ed25519 hash chain integrity (no tamper, no gap, no rewrite).
/// 2. BFT 3/4 Quorum Certificate anchoring the chain tip.
/// 3. 1:1 reconciliation between every request hash observed by the independent
///    upstream sink and an `Allow` entry in the anchored proxy chain (ESR catch).
pub fn verify_chain_and_anchor(
    entries: &[ChainEntry],
    proxy_pubkey: &[u8],
    anchor: Option<&QuorumAnchorReceipt>,
    validator_pubkeys: &BTreeMap<String, Vec<u8>>,
    quorum: usize,
    expected_cluster_id: &str,
    sink_observed_request_hashes: &[String],
) -> VerificationReport {
    let Some(anchor) = anchor else {
        return VerificationReport {
            status: "UNKNOWN".to_string(),
            checked_entries: entries.len(),
            anchored_seq: 0,
            valid_bft_signatures: 0,
            sink_reconciled_count: 0,
            failure_reason: Some("missing_bft_anchor_receipt".to_string()),
        };
    };

    // 1. Verify chain continuity & Ed25519 proxy signatures
    let mut prev = "0".repeat(64);
    let proxy_pk = UnparsedPublicKey::new(&ED25519, proxy_pubkey);
    let mut allowed_request_counts: BTreeMap<String, usize> = BTreeMap::new();

    for (idx, e) in entries.iter().enumerate() {
        let expected_seq = (idx as u64) + 1;
        if e.seq != expected_seq {
            return fail_report(
                idx,
                anchor.anchored_seq,
                0,
                format!("chain_seq_mismatch:expected_{expected_seq}_got_{}", e.seq),
            );
        }
        if e.prev_chain_hash != prev {
            return fail_report(
                idx,
                anchor.anchored_seq,
                0,
                format!("chain_prev_hash_mismatch_at_seq_{}", e.seq),
            );
        }
        let recomputed = compute_chain_hash(
            e.seq,
            e.timestamp_ms,
            &e.prev_chain_hash,
            &e.request_sha256,
            &e.response_sha256,
            e.decision,
            &e.budget_after,
            &e.workload_attestation_digest,
        );
        if recomputed != e.chain_hash {
            return fail_report(
                idx,
                anchor.anchored_seq,
                0,
                format!("chain_hash_tamper_detected_at_seq_{}", e.seq),
            );
        }
        let Ok(sig_bytes) = hex::decode(&e.proxy_signature_hex) else {
            return fail_report(
                idx,
                anchor.anchored_seq,
                0,
                "invalid_proxy_sig_hex".to_string(),
            );
        };
        if proxy_pk
            .verify(e.chain_hash.as_bytes(), &sig_bytes)
            .is_err()
        {
            return fail_report(
                idx,
                anchor.anchored_seq,
                0,
                format!("invalid_proxy_ed25519_sig_at_seq_{}", e.seq),
            );
        }
        if e.decision.forwarded_to_upstream() {
            *allowed_request_counts
                .entry(e.request_sha256.clone())
                .or_insert(0) += 1;
        }
        prev = e.chain_hash.clone();
    }

    // 2. Verify BFT anchor binds the exact chain tip & carries quorum signatures
    if anchor.cluster_id != expected_cluster_id {
        return fail_report(
            entries.len(),
            anchor.anchored_seq,
            0,
            "bft_cluster_id_mismatch".to_string(),
        );
    }
    if anchor.proxy_pubkey_hex != hex::encode(proxy_pubkey) {
        return fail_report(
            entries.len(),
            anchor.anchored_seq,
            0,
            "bft_anchor_proxy_pubkey_mismatch".to_string(),
        );
    }
    let Some(tip) = entries.last() else {
        return fail_report(
            0,
            anchor.anchored_seq,
            0,
            "empty_chain_for_anchor".to_string(),
        );
    };
    if anchor.anchored_seq != tip.seq || anchor.anchored_chain_hash != tip.chain_hash {
        return fail_report(
            entries.len(),
            anchor.anchored_seq,
            0,
            format!(
                "bft_anchor_tip_mismatch:anchor_seq={},chain_seq={}",
                anchor.anchored_seq, tip.seq
            ),
        );
    }

    let payload = QuorumAnchorReceipt::signing_payload(
        &anchor.cluster_id,
        anchor.epoch,
        anchor.anchored_seq,
        &anchor.anchored_chain_hash,
        &anchor.proxy_pubkey_hex,
        &anchor.workload_attestation_digest,
    );
    let mut verified_validators = BTreeSet::new();
    for vsig in &anchor.signatures {
        if let Some(vpk) = validator_pubkeys.get(&vsig.validator_id) {
            if let Ok(sb) = hex::decode(&vsig.signature_hex) {
                let pk = UnparsedPublicKey::new(&ED25519, vpk);
                if pk.verify(&payload, &sb).is_ok() {
                    verified_validators.insert(vsig.validator_id.clone());
                }
            }
        }
    }
    if verified_validators.len() < quorum {
        return fail_report(
            entries.len(),
            anchor.anchored_seq,
            verified_validators.len(),
            format!(
                "bft_quorum_insufficient:{}/{}",
                verified_validators.len(),
                quorum
            ),
        );
    }

    // 3. Reconcile independent sink observations against anchored `Allow` entries
    //    Catches ESR (unrecorded relay / substituted payload / silent proxy).
    let mut reconciled = 0usize;
    for obs_hash in sink_observed_request_hashes {
        match allowed_request_counts.get_mut(obs_hash) {
            Some(cnt) if *cnt > 0 => {
                *cnt -= 1;
                reconciled += 1;
            }
            _ => {
                return fail_report(
                    entries.len(),
                    anchor.anchored_seq,
                    verified_validators.len(),
                    format!("esr_unanchored_or_substituted_sink_request:{obs_hash}"),
                );
            }
        }
    }

    VerificationReport {
        status: "PASS".to_string(),
        checked_entries: entries.len(),
        anchored_seq: anchor.anchored_seq,
        valid_bft_signatures: verified_validators.len(),
        sink_reconciled_count: reconciled,
        failure_reason: None,
    }
}

fn fail_report(
    checked: usize,
    anchored_seq: u64,
    valid_sigs: usize,
    reason: String,
) -> VerificationReport {
    VerificationReport {
        status: "FAIL".to_string(),
        checked_entries: checked,
        anchored_seq,
        valid_bft_signatures: valid_sigs,
        sink_reconciled_count: 0,
        failure_reason: Some(reason),
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_chain_hash(
    seq: u64,
    timestamp_ms: u64,
    prev_chain_hash: &str,
    request_sha256: &str,
    response_sha256: &str,
    decision: DecisionKind,
    budget_after: &BudgetSnapshot,
    workload_attestation_digest: &str,
) -> String {
    let mut ctx = ShaContext::new(&SHA256);
    ctx.update(PROXY_CHAIN_DOMAIN);
    ctx.update(&seq.to_le_bytes());
    ctx.update(&timestamp_ms.to_le_bytes());
    ctx.update(prev_chain_hash.as_bytes());
    ctx.update(request_sha256.as_bytes());
    ctx.update(response_sha256.as_bytes());
    let dec_json = serde_json::to_vec(&decision).unwrap_or_default();
    ctx.update(&dec_json);
    let bud_json = serde_json::to_vec(budget_after).unwrap_or_default();
    ctx.update(&bud_json);
    ctx.update(workload_attestation_digest.as_bytes());
    hex::encode(ctx.finish().as_ref())
}

fn push_lp(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(data);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anti_esr_chain_passes_valid_and_catches_tamper_and_unrecorded_relay() {
        let cluster =
            BftAnchorCluster::generate("veil-lv6-bft", &["hp-ubuntu", "pi-node", "pi-5", "mac"], 3)
                .unwrap();
        let mut chain = AntiEsrChain::new("a".repeat(64)).unwrap();

        let h1 = "1".repeat(64);
        let h2 = "2".repeat(64);
        chain.append(
            h1.clone(),
            "r1".repeat(32),
            DecisionKind::Allow,
            BudgetSnapshot::default(),
        );
        chain.append(
            h2.clone(),
            "r2".repeat(32),
            DecisionKind::DenyDlp,
            BudgetSnapshot::default(),
        );

        let receipt = cluster
            .anchor_chain_tip(chain.tip().unwrap(), &chain.pubkey_hex(), 3)
            .unwrap();

        // Valid case: sink saw only allowed h1
        let ok = verify_chain_and_anchor(
            chain.entries(),
            &chain.pubkey_bytes(),
            Some(&receipt),
            &cluster.validator_pubkeys(),
            3,
            "veil-lv6-bft",
            std::slice::from_ref(&h1),
        );
        assert_eq!(ok.status, "PASS");
        assert_eq!(ok.valid_bft_signatures, 3);
        assert_eq!(ok.sink_reconciled_count, 1);

        // ESR case: rogue proxy relayed unrecorded/substituted request h_rogue
        let rogue_hash = "9".repeat(64);
        let esr = verify_chain_and_anchor(
            chain.entries(),
            &chain.pubkey_bytes(),
            Some(&receipt),
            &cluster.validator_pubkeys(),
            3,
            "veil-lv6-bft",
            &[h1.clone(), rogue_hash],
        );
        assert_eq!(esr.status, "FAIL");

        // Tamper case: mutate decision on entry 2
        let mut tampered = chain.entries().to_vec();
        tampered[1].decision = DecisionKind::Allow;
        let tam = verify_chain_and_anchor(
            &tampered,
            &chain.pubkey_bytes(),
            Some(&receipt),
            &cluster.validator_pubkeys(),
            3,
            "veil-lv6-bft",
            std::slice::from_ref(&h1),
        );
        assert_eq!(tam.status, "FAIL");

        // Missing anchor => UNKNOWN
        let unk = verify_chain_and_anchor(
            chain.entries(),
            &chain.pubkey_bytes(),
            None,
            &cluster.validator_pubkeys(),
            3,
            "veil-lv6-bft",
            std::slice::from_ref(&h1),
        );
        assert_eq!(unk.status, "UNKNOWN");
    }
}
