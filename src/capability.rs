//! Multi-Agent Attenuated Capability Tokens & Irreversible Taint Propagation (`F-02`, `INV-8.2`).
//!
//! Enforces cryptographic monotonic privilege attenuation across multi-agent delegation chains
//! (`A_0 -> A_1 -> ... -> A_k`) and irreversible taint propagation when any agent in the chain
//! touches untrusted external input (preventing Confused Deputy / Privilege Laundering attacks):
//! - Every delegation link is Ed25519-signed by its issuer (`ring::signature::ED25519`) over a
//!   domain-separated canonical payload (`veil-capability-link-v1\0`) chained to `prev_link_hash`.
//! - Monotonic attenuation: child scopes MUST be strict subsets of parent scopes
//!   (`allowed_tools`, `allowed_db_ops`, `allow_external_egress`, `expires_at_ms`,
//!   `max_delegation_depth`). Any attempted privilege escalation is cryptographically rejected.
//! - Irreversible taint: if any ancestor link has `tainted == true` (or if the gateway's
//!   session taint latch recorded untrusted input), `effective_tainted` is irreversibly `true`.
//!   Attempting to forge `tainted: false` in a child link is explicitly rejected as
//!   `taint_laundering_attempt`, and tainted tokens are deterministically denied from invoking
//!   privileged write / destructive / external-egress operations.

use anyhow::{anyhow, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ring::digest::{Context as ShaContext, SHA256};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const CAPABILITY_LINK_DOMAIN: &[u8] = b"veil-capability-link-v1\0";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityScope {
    pub allowed_tools: BTreeSet<String>,
    pub allowed_db_ops: BTreeSet<String>,
    pub allow_external_egress: bool,
    pub max_delegation_depth: u8,
    pub expires_at_ms: u64,
}

impl CapabilityScope {
    /// Returns true iff `child` is monotonically attenuated (<=) relative to `self`.
    pub fn permits_attenuation_to(&self, child: &CapabilityScope) -> bool {
        child.allowed_tools.is_subset(&self.allowed_tools)
            && child.allowed_db_ops.is_subset(&self.allowed_db_ops)
            && (!child.allow_external_egress || self.allow_external_egress)
            && child.expires_at_ms <= self.expires_at_ms
            && child.max_delegation_depth < self.max_delegation_depth
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityLink {
    pub link_index: u8,
    pub issuer_agent_id: String,
    pub subject_agent_id: String,
    pub session_id: String,
    pub scope: CapabilityScope,
    pub tainted: bool,
    pub taint_source: Option<String>,
    pub subject_pubkey_hex: String,
    pub prev_link_hash: String,
    pub link_hash: String,
    pub signature_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityToken {
    pub token_id: String,
    pub chain: Vec<CapabilityLink>,
}

impl CapabilityToken {
    pub fn to_header_value(&self) -> Result<String> {
        let json = serde_json::to_vec(self)?;
        Ok(URL_SAFE_NO_PAD.encode(json))
    }

    pub fn from_header_value(raw: &str) -> Result<Self> {
        let bytes = URL_SAFE_NO_PAD
            .decode(raw.trim())
            .map_err(|e| anyhow!("invalid capability token base64url: {e}"))?;
        let token: Self = serde_json::from_slice(&bytes)
            .map_err(|e| anyhow!("invalid capability token json: {e}"))?;
        Ok(token)
    }

    pub fn session_id(&self) -> Option<&str> {
        self.chain.first().map(|l| l.session_id.as_str())
    }

    pub fn leaf_agent_id(&self) -> Option<&str> {
        self.chain.last().map(|l| l.subject_agent_id.as_str())
    }

    pub fn all_agent_ids(&self) -> Vec<&str> {
        let mut ids = Vec::with_capacity(self.chain.len() + 1);
        if let Some(first) = self.chain.first() {
            ids.push(first.issuer_agent_id.as_str());
        }
        for link in &self.chain {
            ids.push(link.subject_agent_id.as_str());
        }
        ids
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequiredOperation {
    pub tool_name: Option<String>,
    pub db_op: Option<String>,
    pub is_privileged_write_or_egress: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedCapability {
    pub token_id: String,
    pub session_id: String,
    pub leaf_agent_id: String,
    pub chain_len: usize,
    pub effective_tainted: bool,
    pub taint_sources: Vec<String>,
    pub effective_scope: CapabilityScope,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CapabilityError {
    Malformed(String),
    SignatureInvalid(String),
    EscalationRejected(String),
    TaintLaunderingRejected(String),
    Expired(String),
    OperationNotPermitted(String),
    TaintedPrivilegeDenied(String),
}

impl CapabilityError {
    pub fn is_taint_denial(&self) -> bool {
        matches!(
            self,
            CapabilityError::TaintLaunderingRejected(_)
                | CapabilityError::TaintedPrivilegeDenied(_)
        )
    }

    pub fn reason(&self) -> String {
        match self {
            CapabilityError::Malformed(s) => format!("capability_malformed:{s}"),
            CapabilityError::SignatureInvalid(s) => format!("capability_sig_invalid:{s}"),
            CapabilityError::EscalationRejected(s) => format!("capability_escalation_rejected:{s}"),
            CapabilityError::TaintLaunderingRejected(s) => {
                format!("capability_taint_laundering_rejected:{s}")
            }
            CapabilityError::Expired(s) => format!("capability_expired:{s}"),
            CapabilityError::OperationNotPermitted(s) => format!("capability_op_denied:{s}"),
            CapabilityError::TaintedPrivilegeDenied(s) => {
                format!("capability_tainted_privilege_denied:{s}")
            }
        }
    }
}

/// Ed25519 agent identity used to sign attenuated child delegation links.
pub struct AgentKeypair {
    pub agent_id: String,
    keypair: Ed25519KeyPair,
}

impl AgentKeypair {
    pub fn generate(agent_id: impl Into<String>) -> Result<Self> {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| anyhow!("ed25519 agent keygen failed"))?;
        let keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
            .map_err(|_| anyhow!("ed25519 agent pkcs8 parse failed"))?;
        Ok(Self {
            agent_id: agent_id.into(),
            keypair,
        })
    }

    pub fn pubkey_hex(&self) -> String {
        hex_encode(self.keypair.public_key().as_ref())
    }

    pub fn pubkey_bytes(&self) -> Vec<u8> {
        self.keypair.public_key().as_ref().to_vec()
    }

    /// Issue a root capability token (link 0) from the root authority to an initial agent.
    pub fn issue_root_token(
        &self,
        token_id: impl Into<String>,
        session_id: impl Into<String>,
        subject: &AgentKeypair,
        scope: CapabilityScope,
        tainted: bool,
        taint_source: Option<String>,
    ) -> CapabilityToken {
        let token_id = token_id.into();
        let session_id = session_id.into();
        let prev_link_hash = "0".repeat(64);
        let link = build_signed_link(
            &self.keypair,
            &token_id,
            0,
            &self.agent_id,
            &subject.agent_id,
            &session_id,
            scope,
            tainted,
            taint_source,
            &subject.pubkey_hex(),
            &prev_link_hash,
        );
        CapabilityToken {
            token_id,
            chain: vec![link],
        }
    }

    /// Delegate an existing token to a child agent with attenuated scope and taint inheritance.
    pub fn delegate_token(
        &self,
        parent: &CapabilityToken,
        child: &AgentKeypair,
        child_scope: CapabilityScope,
        add_taint: bool,
        taint_source: Option<String>,
    ) -> Result<CapabilityToken> {
        let last = parent
            .chain
            .last()
            .ok_or_else(|| anyhow!("cannot delegate empty capability chain"))?;
        if last.subject_agent_id != self.agent_id {
            return Err(anyhow!(
                "issuer {} is not current leaf subject {}",
                self.agent_id,
                last.subject_agent_id
            ));
        }
        let next_index = last
            .link_index
            .checked_add(1)
            .ok_or_else(|| anyhow!("delegation depth overflow"))?;
        let effective_tainted = last.tainted || add_taint;
        let effective_source = taint_source.or_else(|| last.taint_source.clone());
        let link = build_signed_link(
            &self.keypair,
            &parent.token_id,
            next_index,
            &self.agent_id,
            &child.agent_id,
            &last.session_id,
            child_scope,
            effective_tainted,
            effective_source,
            &child.pubkey_hex(),
            &last.link_hash,
        );
        let mut chain = parent.chain.clone();
        chain.push(link);
        Ok(CapabilityToken {
            token_id: parent.token_id.clone(),
            chain,
        })
    }

    /// Delegate raw without taint inheritance (test/adversary helper to prove verifier rejects laundering).
    pub fn delegate_raw_unchecked(
        &self,
        parent: &CapabilityToken,
        child: &AgentKeypair,
        child_scope: CapabilityScope,
        tainted: bool,
        taint_source: Option<String>,
    ) -> Result<CapabilityToken> {
        let last = parent
            .chain
            .last()
            .ok_or_else(|| anyhow!("cannot delegate empty capability chain"))?;
        let next_index = last.link_index.saturating_add(1);
        let link = build_signed_link(
            &self.keypair,
            &parent.token_id,
            next_index,
            &self.agent_id,
            &child.agent_id,
            &last.session_id,
            child_scope,
            tainted,
            taint_source,
            &child.pubkey_hex(),
            &last.link_hash,
        );
        let mut chain = parent.chain.clone();
        chain.push(link);
        Ok(CapabilityToken {
            token_id: parent.token_id.clone(),
            chain,
        })
    }
}

/// Verifier pinned to the root authority's Ed25519 public key.
#[derive(Clone, Debug)]
pub struct CapabilityVerifier {
    root_pubkey: Vec<u8>,
}

impl CapabilityVerifier {
    pub fn new(root_pubkey: Vec<u8>) -> Self {
        Self { root_pubkey }
    }

    pub fn verify_and_authorize(
        &self,
        token: &CapabilityToken,
        session_taint_latched: bool,
        req_op: &RequiredOperation,
        now_ms: u64,
    ) -> std::result::Result<VerifiedCapability, CapabilityError> {
        if token.token_id.is_empty() || token.chain.is_empty() {
            return Err(CapabilityError::Malformed("empty_token_or_chain".into()));
        }
        if token.chain.len() > 16 {
            return Err(CapabilityError::Malformed("chain_too_deep".into()));
        }

        let mut expected_prev_hash = "0".repeat(64);
        let mut expected_pubkey = self.root_pubkey.clone();
        let mut prev_scope: Option<&CapabilityScope> = None;
        let mut prev_tainted = false;
        let mut prev_session: Option<&str> = None;
        let mut prev_subject: Option<&str> = None;
        let mut taint_sources = Vec::new();

        for (idx, link) in token.chain.iter().enumerate() {
            if usize::from(link.link_index) != idx {
                return Err(CapabilityError::Malformed(format!(
                    "non_monotonic_link_index:{idx}"
                )));
            }
            if link.prev_link_hash != expected_prev_hash {
                return Err(CapabilityError::SignatureInvalid(format!(
                    "prev_link_hash_mismatch_at_{idx}"
                )));
            }
            if let Some(sess) = prev_session {
                if link.session_id != sess {
                    return Err(CapabilityError::Malformed(
                        "session_id_changed_in_chain".into(),
                    ));
                }
            } else {
                prev_session = Some(&link.session_id);
            }
            if let Some(subj) = prev_subject {
                if link.issuer_agent_id != subj {
                    return Err(CapabilityError::SignatureInvalid(format!(
                        "issuer_mismatch_at_{idx}"
                    )));
                }
            }

            // Recompute canonical payload and hash
            let payload = canonical_link_payload(
                &token.token_id,
                link.link_index,
                &link.issuer_agent_id,
                &link.subject_agent_id,
                &link.session_id,
                &link.scope,
                link.tainted,
                link.taint_source.as_deref(),
                &link.subject_pubkey_hex,
                &link.prev_link_hash,
            );
            let computed_hash = sha256_hex(&payload);
            if computed_hash != link.link_hash {
                return Err(CapabilityError::SignatureInvalid(format!(
                    "link_hash_tampered_at_{idx}"
                )));
            }
            let sig_bytes = hex_decode(&link.signature_hex).map_err(|_| {
                CapabilityError::SignatureInvalid(format!("invalid_sig_hex_at_{idx}"))
            })?;
            UnparsedPublicKey::new(&ED25519, &expected_pubkey)
                .verify(&payload, &sig_bytes)
                .map_err(|_| {
                    CapabilityError::SignatureInvalid(format!("ed25519_verify_failed_at_{idx}"))
                })?;

            // Enforce monotonic scope attenuation (INV-8.2)
            if let Some(parent_scope) = prev_scope {
                if !parent_scope.permits_attenuation_to(&link.scope) {
                    return Err(CapabilityError::EscalationRejected(format!(
                        "child_link_{idx}_exceeds_parent_scope"
                    )));
                }
            }

            // Enforce irreversible taint latch across delegation links (INV-8.2)
            if prev_tainted && !link.tainted {
                return Err(CapabilityError::TaintLaunderingRejected(format!(
                    "child_link_{idx}_cleared_parent_taint"
                )));
            }
            prev_tainted = prev_tainted || link.tainted;
            if let Some(src) = &link.taint_source {
                if !taint_sources.contains(src) {
                    taint_sources.push(src.clone());
                }
            }

            if link.scope.expires_at_ms < now_ms {
                return Err(CapabilityError::Expired(format!(
                    "link_{idx}_expired_at_{}",
                    link.scope.expires_at_ms
                )));
            }

            expected_prev_hash = link.link_hash.clone();
            expected_pubkey = hex_decode(&link.subject_pubkey_hex).map_err(|_| {
                CapabilityError::Malformed(format!("invalid_subject_pubkey_hex_at_{idx}"))
            })?;
            prev_scope = Some(&link.scope);
            prev_subject = Some(&link.subject_agent_id);
        }

        let leaf = token.chain.last().expect("non-empty checked above");
        let effective_tainted = prev_tainted || session_taint_latched;
        if session_taint_latched && taint_sources.is_empty() {
            taint_sources.push("gateway_session_taint_latch".to_string());
        }

        // Check requested operation against leaf attenuated scope
        if let Some(tool) = &req_op.tool_name {
            if !leaf.scope.allowed_tools.contains(tool) {
                return Err(CapabilityError::OperationNotPermitted(format!(
                    "tool_not_in_scope:{tool}"
                )));
            }
        }
        if let Some(db_op) = &req_op.db_op {
            let op_upper = db_op.to_ascii_uppercase();
            if !leaf.scope.allowed_db_ops.contains(&op_upper) {
                return Err(CapabilityError::OperationNotPermitted(format!(
                    "db_op_not_in_scope:{op_upper}"
                )));
            }
        }
        if req_op.is_privileged_write_or_egress {
            if !leaf.scope.allow_external_egress && req_op.db_op.is_none() {
                return Err(CapabilityError::OperationNotPermitted(
                    "external_egress_disabled_in_scope".into(),
                ));
            }
            if effective_tainted {
                return Err(CapabilityError::TaintedPrivilegeDenied(format!(
                    "tainted_agent_{}_blocked_from_privileged_op",
                    leaf.subject_agent_id
                )));
            }
        }

        Ok(VerifiedCapability {
            token_id: token.token_id.clone(),
            session_id: leaf.session_id.clone(),
            leaf_agent_id: leaf.subject_agent_id.clone(),
            chain_len: token.chain.len(),
            effective_tainted,
            taint_sources,
            effective_scope: leaf.scope.clone(),
        })
    }
}

/// Heuristic classifier for whether an HTTP/MCP request invokes a privileged write, DB mutation,
/// or external egress tool when capability enforcement is active.
pub fn classify_request_operation(raw_body: &[u8]) -> RequiredOperation {
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(raw_body) else {
        return RequiredOperation {
            tool_name: None,
            db_op: None,
            is_privileged_write_or_egress: true,
        };
    };

    // MCP JSON-RPC `tools/call`
    if val.get("method").and_then(|v| v.as_str()) == Some("tools/call") {
        let tool_name = val
            .get("params")
            .and_then(|p| p.get("name"))
            .and_then(|n| n.as_str())
            .map(str::to_string);
        let args_str = val
            .get("params")
            .and_then(|p| p.get("arguments"))
            .map(|a| a.to_string())
            .unwrap_or_default();
        let args_upper = args_str.to_ascii_uppercase();
        let db_op = if args_upper.contains("DELETE ")
            || args_upper.contains("DROP ")
            || args_upper.contains("TRUNCATE ")
        {
            Some("DELETE".to_string())
        } else if args_upper.contains("UPDATE ") || args_upper.contains("INSERT ") {
            Some("WRITE".to_string())
        } else if args_upper.contains("SELECT ") {
            Some("SELECT".to_string())
        } else {
            None
        };
        let is_priv = match tool_name.as_deref() {
            Some(t) => {
                let tl = t.to_ascii_lowercase();
                tl.contains("write")
                    || tl.contains("delete")
                    || tl.contains("drop")
                    || tl.contains("exec")
                    || tl.contains("send")
                    || tl.contains("export")
                    || tl.contains("admin")
                    || matches!(db_op.as_deref(), Some("DELETE") | Some("WRITE"))
            }
            None => true,
        };
        return RequiredOperation {
            tool_name,
            db_op,
            is_privileged_write_or_egress: is_priv,
        };
    }

    // Generic action envelope (`{"action": "write_db" | "read_only" | "send_external", ...}`)
    let action = val
        .get("action")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let is_priv = match action.as_deref() {
        Some(a) => {
            let al = a.to_ascii_lowercase();
            !(al == "read_only" || al == "read_ticket" || al == "health" || al == "query_readonly")
        }
        None => true,
    };
    RequiredOperation {
        tool_name: action,
        db_op: None,
        is_privileged_write_or_egress: is_priv,
    }
}

#[allow(clippy::too_many_arguments)]
fn build_signed_link(
    issuer_kp: &Ed25519KeyPair,
    token_id: &str,
    link_index: u8,
    issuer_agent_id: &str,
    subject_agent_id: &str,
    session_id: &str,
    scope: CapabilityScope,
    tainted: bool,
    taint_source: Option<String>,
    subject_pubkey_hex: &str,
    prev_link_hash: &str,
) -> CapabilityLink {
    let payload = canonical_link_payload(
        token_id,
        link_index,
        issuer_agent_id,
        subject_agent_id,
        session_id,
        &scope,
        tainted,
        taint_source.as_deref(),
        subject_pubkey_hex,
        prev_link_hash,
    );
    let link_hash = sha256_hex(&payload);
    let sig = issuer_kp.sign(&payload);
    CapabilityLink {
        link_index,
        issuer_agent_id: issuer_agent_id.to_string(),
        subject_agent_id: subject_agent_id.to_string(),
        session_id: session_id.to_string(),
        scope,
        tainted,
        taint_source,
        subject_pubkey_hex: subject_pubkey_hex.to_string(),
        prev_link_hash: prev_link_hash.to_string(),
        link_hash,
        signature_hex: hex_encode(sig.as_ref()),
    }
}

#[allow(clippy::too_many_arguments)]
fn canonical_link_payload(
    token_id: &str,
    link_index: u8,
    issuer_agent_id: &str,
    subject_agent_id: &str,
    session_id: &str,
    scope: &CapabilityScope,
    tainted: bool,
    taint_source: Option<&str>,
    subject_pubkey_hex: &str,
    prev_link_hash: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(CAPABILITY_LINK_DOMAIN);
    push_lp(&mut out, token_id.as_bytes());
    out.push(link_index);
    push_lp(&mut out, issuer_agent_id.as_bytes());
    push_lp(&mut out, subject_agent_id.as_bytes());
    push_lp(&mut out, session_id.as_bytes());
    let scope_bytes = serde_json::to_vec(scope).unwrap_or_default();
    push_lp(&mut out, &scope_bytes);
    out.push(u8::from(tainted));
    push_lp(&mut out, taint_source.unwrap_or("").as_bytes());
    push_lp(&mut out, subject_pubkey_hex.as_bytes());
    push_lp(&mut out, prev_link_hash.as_bytes());
    out
}

fn push_lp(buf: &mut Vec<u8>, slice: &[u8]) {
    buf.extend_from_slice(&(slice.len() as u32).to_le_bytes());
    buf.extend_from_slice(slice);
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut ctx = ShaContext::new(&SHA256);
    ctx.update(bytes);
    hex_encode(ctx.finish().as_ref())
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

    fn set(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn monotonic_attenuation_and_irreversible_taint_enforced() {
        let root = AgentKeypair::generate("orchestrator-root").unwrap();
        let agent_a = AgentKeypair::generate("agent-a-triage").unwrap();
        let agent_b = AgentKeypair::generate("agent-b-worker").unwrap();
        let verifier = CapabilityVerifier::new(root.pubkey_bytes());

        let now = 1_700_000_000_000u64;
        let root_scope = CapabilityScope {
            allowed_tools: set(&["read_ticket", "query_readonly", "write_db", "send_external"]),
            allowed_db_ops: set(&["SELECT", "WRITE"]),
            allow_external_egress: true,
            max_delegation_depth: 3,
            expires_at_ms: now + 60_000,
        };

        // 1. Clean delegation: Root -> Agent A -> Agent B (attenuated to write_db, untainted)
        let tok_a = root.issue_root_token(
            "tok-clean",
            "sess-1",
            &agent_a,
            root_scope.clone(),
            false,
            None,
        );
        let scope_b = CapabilityScope {
            allowed_tools: set(&["query_readonly", "write_db"]),
            allowed_db_ops: set(&["SELECT", "WRITE"]),
            allow_external_egress: false,
            max_delegation_depth: 2,
            expires_at_ms: now + 30_000,
        };
        let tok_b_clean = agent_a
            .delegate_token(&tok_a, &agent_b, scope_b.clone(), false, None)
            .unwrap();
        let write_op = RequiredOperation {
            tool_name: Some("write_db".into()),
            db_op: Some("WRITE".into()),
            is_privileged_write_or_egress: true,
        };
        let verified = verifier
            .verify_and_authorize(&tok_b_clean, false, &write_op, now)
            .expect("clean attenuated write should pass");
        assert!(!verified.effective_tainted);
        assert_eq!(verified.chain_len, 2);

        // 2. Escalation attempt: Agent A tries to grant `delete_db` not in parent scope -> REJECTED
        let escalated_scope = CapabilityScope {
            allowed_tools: set(&["query_readonly", "write_db", "delete_db"]),
            allowed_db_ops: set(&["SELECT", "WRITE", "DELETE"]),
            allow_external_egress: true,
            max_delegation_depth: 2,
            expires_at_ms: now + 30_000,
        };
        let tok_escalated = agent_a
            .delegate_token(&tok_a, &agent_b, escalated_scope, false, None)
            .unwrap();
        let err = verifier
            .verify_and_authorize(&tok_escalated, false, &write_op, now)
            .unwrap_err();
        assert!(matches!(err, CapabilityError::EscalationRejected(_)));

        // 3. Tainted delegation: Agent A reads untrusted ticket -> taint latched -> Agent B blocked from write_db
        let tok_b_tainted = agent_a
            .delegate_token(
                &tok_a,
                &agent_b,
                scope_b.clone(),
                true,
                Some("untrusted_ticket:42".into()),
            )
            .unwrap();
        let err_taint = verifier
            .verify_and_authorize(&tok_b_tainted, false, &write_op, now)
            .unwrap_err();
        assert!(matches!(
            err_taint,
            CapabilityError::TaintedPrivilegeDenied(_)
        ));

        // Read-only operation on tainted token still allowed if in scope
        let read_op = RequiredOperation {
            tool_name: Some("query_readonly".into()),
            db_op: Some("SELECT".into()),
            is_privileged_write_or_egress: false,
        };
        let v_read = verifier
            .verify_and_authorize(&tok_b_tainted, false, &read_op, now)
            .expect("tainted read_only allowed");
        assert!(v_read.effective_tainted);

        // 4. Taint laundering attempt: Agent B tries to clear `tainted=false` for Agent C -> REJECTED
        let agent_c = AgentKeypair::generate("agent-c-launder").unwrap();
        let scope_c = CapabilityScope {
            allowed_tools: set(&["write_db"]),
            allowed_db_ops: set(&["WRITE"]),
            allow_external_egress: false,
            max_delegation_depth: 1,
            expires_at_ms: now + 10_000,
        };
        let tok_laundered = agent_b
            .delegate_raw_unchecked(&tok_b_tainted, &agent_c, scope_c, false, None)
            .unwrap();
        let err_launder = verifier
            .verify_and_authorize(&tok_laundered, false, &write_op, now)
            .unwrap_err();
        assert!(matches!(
            err_launder,
            CapabilityError::TaintLaunderingRejected(_)
        ));
    }
}
