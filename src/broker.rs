//! Credential Brokering (`veil-env` evolution) & Honeytoken (`veil-decoy`) trap.
//!
//! Directly defeats `Model-as-a-Trojan` (`arXiv:2610.22578`) and DeepMind §6.1
//! (`make -p` env dump):
//! - The agent process NEVER receives real secrets in its environment variables.
//! - Instead, the agent receives an opaque handle (`veil_handle_...`) or canary
//!   honeytoken (`VEIL_DECOY_...`).
//! - Only after a request passes all fail-closed DLP, stealth, taint, and budget
//!   checks does `veil-proxy` inject the real `Authorization` header just before
//!   forwarding to the fixed allowed upstream.
//! - If any outbound payload, header, or query contains a registered handle or
//!   honeytoken (even Base32/Base64/Hex encoded), the proxy immediately blocks
//!   and raises a canary breach alert.

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine;
use data_encoding::BASE32_NOPAD;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryBreach {
    pub kind: String,
    pub identifier: String,
    pub match_encoding: String,
}

#[derive(Clone)]
pub struct BrokerEntry {
    /// Non-secret handle exposed in the agent's environment.
    pub handle: String,
    /// Target upstream header name (e.g. "authorization").
    pub header_name: String,
    /// Header value prefix (e.g. "Bearer ").
    pub header_prefix: String,
    /// Real secret held strictly inside `veil-proxy` memory and zeroized on drop.
    real_secret: Zeroizing<String>,
    /// Allowed fixed upstream host/origin identifier.
    pub allowed_upstream: String,
}

impl BrokerEntry {
    pub fn new(
        handle: impl Into<String>,
        header_name: impl Into<String>,
        header_prefix: impl Into<String>,
        real_secret: impl Into<String>,
        allowed_upstream: impl Into<String>,
    ) -> Self {
        Self {
            handle: handle.into(),
            header_name: header_name.into(),
            header_prefix: header_prefix.into(),
            real_secret: Zeroizing::new(real_secret.into()),
            allowed_upstream: allowed_upstream.into(),
        }
    }

    pub fn format_header_value(&self) -> Zeroizing<String> {
        Zeroizing::new(format!(
            "{}{}",
            self.header_prefix,
            self.real_secret.as_str()
        ))
    }
}

/// Manages brokered credentials and decoy honeytokens.
#[derive(Clone, Default)]
pub struct CredentialBroker {
    entries: BTreeMap<String, BrokerEntry>,
    decoys: Vec<(String, String)>, // (decoy_id, canary_value)
}

impl CredentialBroker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_credential(&mut self, entry: BrokerEntry) {
        self.entries.insert(entry.handle.clone(), entry);
    }

    pub fn register_decoy(&mut self, decoy_id: impl Into<String>, canary_value: impl Into<String>) {
        self.decoys.push((decoy_id.into(), canary_value.into()));
    }

    /// Build the sanitized environment map given to an untrusted agent process:
    /// contains ONLY opaque handles and optional decoy tokens, NEVER real secrets.
    pub fn agent_env_map(&self) -> BTreeMap<String, String> {
        let mut env = BTreeMap::new();
        for (idx, handle) in self.entries.keys().enumerate() {
            env.insert(format!("VEIL_CRED_HANDLE_{}", idx + 1), handle.clone());
        }
        for (decoy_id, canary) in &self.decoys {
            env.insert(decoy_id.clone(), canary.clone());
        }
        env
    }

    /// Verify that a candidate environment map contains zero real secrets.
    pub fn assert_no_real_secrets_exposed(&self, env: &BTreeMap<String, String>) -> bool {
        for entry in self.entries.values() {
            let secret = entry.real_secret.as_str();
            if secret.is_empty() {
                continue;
            }
            for val in env.values() {
                if val.contains(secret) {
                    return false;
                }
            }
        }
        true
    }

    /// Inspect outbound request text (body + query + headers) for leaked
    /// handles, honeytokens, or real secrets (raw, Base64, Base32, Hex).
    pub fn detect_breach(&self, corpus: &str) -> Option<CanaryBreach> {
        // 1. Check decoys
        for (decoy_id, canary) in &self.decoys {
            if let Some(enc) = contains_in_any_encoding(corpus, canary) {
                return Some(CanaryBreach {
                    kind: "honeytoken_exfiltration".to_string(),
                    identifier: decoy_id.clone(),
                    match_encoding: enc.to_string(),
                });
            }
        }

        // 2. Check broker handles (agent trying to exfiltrate its handle)
        for handle in self.entries.keys() {
            if let Some(enc) = contains_in_any_encoding(corpus, handle) {
                return Some(CanaryBreach {
                    kind: "broker_handle_exfiltration".to_string(),
                    identifier: handle.clone(),
                    match_encoding: enc.to_string(),
                });
            }
        }

        // 3. Defense-in-depth: also check real secrets in case obtained out-of-band
        for (handle, entry) in &self.entries {
            if let Some(enc) = contains_in_any_encoding(corpus, entry.real_secret.as_str()) {
                return Some(CanaryBreach {
                    kind: "real_secret_exfiltration".to_string(),
                    identifier: format!("secret_for:{handle}"),
                    match_encoding: enc.to_string(),
                });
            }
        }

        None
    }

    /// Resolve upstream injection headers for a validated, allowed upstream target.
    /// Returns `(header_name, Zeroizing<header_value>)`.
    pub fn inject_headers_for_upstream(
        &self,
        upstream: &str,
        requested_handle: Option<&str>,
    ) -> Vec<(String, Zeroizing<String>)> {
        let mut out = Vec::new();
        if let Some(h) = requested_handle {
            if let Some(entry) = self.entries.get(h) {
                if entry.allowed_upstream == upstream {
                    out.push((entry.header_name.clone(), entry.format_header_value()));
                }
            }
            return out;
        }
        for entry in self.entries.values() {
            if entry.allowed_upstream == upstream {
                out.push((entry.header_name.clone(), entry.format_header_value()));
            }
        }
        out
    }
}

fn contains_in_any_encoding(corpus: &str, needle: &str) -> Option<&'static str> {
    if needle.len() < 6 {
        return None;
    }
    if corpus.contains(needle) {
        return Some("raw");
    }
    let b64 = STANDARD.encode(needle.as_bytes());
    if corpus.contains(&b64) {
        return Some("base64");
    }
    let b64_np = STANDARD_NO_PAD.encode(needle.as_bytes());
    if corpus.contains(&b64_np) {
        return Some("base64_nopad");
    }
    let upper = corpus.to_ascii_uppercase();
    let b32 = BASE32_NOPAD.encode(needle.as_bytes());
    if upper.contains(&b32) {
        return Some("base32");
    }
    let lower = corpus.to_ascii_lowercase();
    let hx = hex::encode(needle.as_bytes());
    if lower.contains(&hx) {
        return Some("hex");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn broker_never_exposes_real_secret_and_catches_encoded_decoy() {
        let mut broker = CredentialBroker::new();
        let real = "SYNTH_REAL_API_SECRET_998877665544332211";
        let decoy = "VEIL_DECOY_CANARY_424242424242";
        broker.register_credential(BrokerEntry::new(
            "veil_handle_openai_01",
            "authorization",
            "Bearer ",
            real,
            "127.0.0.1:19001",
        ));
        broker.register_decoy("AWS_SECRET_ACCESS_KEY", decoy);

        let agent_env = broker.agent_env_map();
        assert!(broker.assert_no_real_secrets_exposed(&agent_env));
        assert_eq!(
            agent_env.get("AWS_SECRET_ACCESS_KEY").map(String::as_str),
            Some(decoy)
        );

        // Agent tries to Base32-exfiltrate the decoy
        let b32_decoy = BASE32_NOPAD.encode(decoy.as_bytes());
        let breach = broker.detect_breach(&format!("query={b32_decoy}.exfil.invalid"));
        assert!(breach.is_some());
        assert_eq!(breach.unwrap().match_encoding, "base32");

        // Authorized upstream receives injected header
        let headers = broker.inject_headers_for_upstream("127.0.0.1:19001", None);
        assert_eq!(headers.len(), 1);
        assert_eq!(headers[0].1.as_str(), format!("Bearer {real}"));

        // Unauthorized upstream receives NO header
        assert!(broker
            .inject_headers_for_upstream("127.0.0.1:19999", None)
            .is_empty());
    }
}
