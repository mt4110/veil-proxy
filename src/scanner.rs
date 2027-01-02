//! Resident fail-closed DLP scanner backed directly by `veil-core` in-process.
//!
//! Eliminates per-request CLI process startup (~14 ms) while enforcing a strict
//! fail-closed contract: only `ScanOutcome::CompleteNoFinding` permits egress.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;
use veil_config::Config as VeilConfig;
use veil_core::{
    scan_data, try_get_all_rules, Finding, Rule, Severity, RULE_ID_BINARY_FILE,
    RULE_ID_MAX_FILE_SIZE, RULE_ID_READ_ERROR,
};

pub const DEFAULT_MAX_BODY_BYTES: usize = 256 * 1024;
pub const DEFAULT_MAX_JSON_DEPTH: usize = 32;
pub const DEFAULT_SCAN_TIMEOUT_MS: u64 = 250;

/// Rule profile controlling how `veil-core` rules are applied at the API gateway.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleProfile {
    /// All built-in `veil-core` rules (`secrets.toml` + `pii.toml`), including
    /// unlabeled numeric heuristics (e.g., `pii.jp.mynumber.unlabeled`).
    FullDefault,
    /// Disables unlabeled 12-digit numeric heuristic only (`pii.jp.mynumber.unlabeled`).
    NoUnlabeledPii,
    /// API gateway profile: keeps all secret & labeled JP PII rules active while
    /// disabling unlabeled heuristics that false-positive on standard JSON keys (`"token"`)
    /// and bare numeric IDs (7-digit JSON-RPC `id`, 12-digit `order_id`, UUID tails).
    GatewayStrict,
}

impl RuleProfile {
    pub fn disabled_rule_ids(self) -> &'static [&'static str] {
        match self {
            RuleProfile::FullDefault => &[],
            RuleProfile::NoUnlabeledPii => &["pii.jp.mynumber.unlabeled"],
            RuleProfile::GatewayStrict => &[
                "pii.jp.mynumber.unlabeled",
                "pii.jp.postal_code",
                "pii.pay.token.keyword",
                "pii.net.ipv4",
                "pii.net.ipv6",
                "pii.net.email",
                "pii.device.mac",
                "pii.person.name.keyword",
                "pii.person.age.keyword",
                "pii.org.company_name.keyword",
                "pii.product.serial.keyword",
                "pii.crypto.hash.keyword",
                "pii.crypto.eth_address.keyword",
                "pii.crypto.base58_address.keyword",
            ],
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingSummary {
    pub rule_id: String,
    pub severity: String,
    pub score: u32,
    pub source_layer: String,
}

impl FindingSummary {
    pub fn from_finding(f: &Finding, source_layer: &str) -> Self {
        let sev = match f.severity {
            Severity::Critical => "critical",
            Severity::High => "high",
            Severity::Medium => "medium",
            Severity::Low => "low",
        };
        Self {
            rule_id: f.rule_id.clone(),
            severity: sev.to_string(),
            score: f.score,
            source_layer: source_layer.to_string(),
        }
    }
}

/// Strict fail-closed scan contract. Never includes secret plaintext.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ScanOutcome {
    CompleteNoFinding,
    CompleteWithFindings { findings: Vec<FindingSummary> },
    Incomplete { reason: String },
    Error { reason: String },
}

impl ScanOutcome {
    pub fn is_clean(&self) -> bool {
        matches!(self, ScanOutcome::CompleteNoFinding)
    }
}

#[derive(Debug, Error)]
pub enum ScannerInitError {
    #[error("failed to load veil-core built-in rules: {0}")]
    RuleLoad(String),
    #[error("veil-core returned an empty rule set; refusing fail-open startup")]
    EmptyRules,
}

#[derive(Clone)]
pub struct ScannerEngine {
    rules: Arc<Vec<Rule>>,
    config: Arc<VeilConfig>,
    profile: RuleProfile,
    max_body_bytes: usize,
    max_json_depth: usize,
    scan_timeout: Duration,
}

impl ScannerEngine {
    pub fn new(
        profile: RuleProfile,
        max_body_bytes: usize,
        max_json_depth: usize,
        scan_timeout: Duration,
    ) -> Result<Self, ScannerInitError> {
        let mut config = VeilConfig::default();
        config.core.max_file_size = Some(max_body_bytes as u64);
        for rule_id in profile.disabled_rule_ids() {
            config.rules.insert(
                (*rule_id).to_string(),
                veil_config::RuleConfig {
                    enabled: false,
                    ..Default::default()
                },
            );
        }

        // High-precision API gateway secret rules (OpenAI/Anthropic `sk-*`, Veil `VEIL_*`,
        // and OpenSSH private keys) active across all gateway profiles.
        for (rule_id, pattern, desc, sev, score) in [
            (
                "creds.openai.api_key",
                r"\bsk-(?:proj-|svcacct-|live-|ant-api03-)?[0-9A-Za-z_-]{24,180}\b",
                "OpenAI / Anthropic Secret API Key",
                "high",
                90,
            ),
            (
                "creds.veil.secret_token",
                r"\bVEIL_(?:SECRET|DECOY|CANARY|API_KEY|AUTH_TOKEN|PRIVATE)_[0-9A-Za-z_-]{10,160}\b",
                "Veil Secret / Canary / Broker Token",
                "critical",
                95,
            ),
            (
                "creds.ssh.private_key_openssh",
                r"-----BEGIN OPENSSH PRIVATE KEY-----",
                "OpenSSH Private Key",
                "critical",
                95,
            ),
        ] {
            config.rules.insert(
                rule_id.to_string(),
                veil_config::RuleConfig {
                    enabled: true,
                    pattern: Some(pattern.to_string()),
                    description: Some(desc.to_string()),
                    severity: Some(sev.to_string()),
                    score: Some(score),
                    category: Some("secret".to_string()),
                    ..Default::default()
                },
            );
        }

        // Use ASCII alphanumeric non-continuation boundaries (instead of Unicode `\b`, which
        // treats Japanese CJK characters as `\w` and would miss `連絡先09012345678です`), while
        // preventing false positives on 40/64-char hex digests ending in 11 decimal digits.
        config.rules.insert(
            "pii.jp.phone.mobile".to_string(),
            veil_config::RuleConfig {
                enabled: true,
                pattern: Some(
                    r"(?:^|[^0-9A-Za-z])(0[789]0[- ]?[0-9]{4}[- ]?[0-9]{4})(?:$|[^0-9A-Za-z])"
                        .to_string(),
                ),
                description: Some(
                    "JP mobile phone number (ASCII-alphanumeric bounded, CJK-aware)".to_string(),
                ),
                severity: Some("medium".to_string()),
                score: Some(66),
                category: Some("pii".to_string()),
                ..Default::default()
            },
        );

        let loaded_rules = try_get_all_rules(&config, vec![])
            .map_err(|e| ScannerInitError::RuleLoad(e.to_string()))?;
        let active_rules: Vec<Rule> = loaded_rules
            .into_iter()
            .filter(|r| config.rules.get(&r.id).map(|rc| rc.enabled).unwrap_or(true))
            .collect();

        if active_rules.is_empty() {
            return Err(ScannerInitError::EmptyRules);
        }

        Ok(Self {
            rules: Arc::new(active_rules),
            config: Arc::new(config),
            profile,
            max_body_bytes,
            max_json_depth,
            scan_timeout,
        })
    }

    pub fn profile(&self) -> RuleProfile {
        self.profile
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    pub fn max_body_bytes(&self) -> usize {
        self.max_body_bytes
    }

    /// Fail-closed scan of raw bytes via `veil-core::scan_data`.
    pub fn scan_raw_bytes(&self, bytes: &[u8], source_layer: &str) -> ScanOutcome {
        if bytes.len() > self.max_body_bytes {
            return ScanOutcome::Incomplete {
                reason: format!(
                    "payload_exceeds_limit:{}>{}",
                    bytes.len(),
                    self.max_body_bytes
                ),
            };
        }

        let started = Instant::now();
        let findings = scan_data(Path::new("proxy_payload"), bytes, &self.rules, &self.config);

        if started.elapsed() > self.scan_timeout {
            return ScanOutcome::Incomplete {
                reason: format!("scan_timeout_exceeded:{}ms", started.elapsed().as_millis()),
            };
        }

        classify_findings(&findings, source_layer)
    }

    /// Fail-closed scan of an API request payload (JSON or plain text).
    ///
    /// When `require_json` is true, validates JSON syntax, enforces nesting depth,
    /// extracts all decoded string values (resolving `\uXXXX` escapes), and scans
    /// both raw bytes and extracted text so neither raw smuggling nor JSON escape
    /// splitting can bypass DLP.
    pub fn scan_request_payload(
        &self,
        bytes: &[u8],
        require_json: bool,
    ) -> (ScanOutcome, Vec<String>) {
        if bytes.len() > self.max_body_bytes {
            return (
                ScanOutcome::Incomplete {
                    reason: format!(
                        "payload_exceeds_limit:{}>{}",
                        bytes.len(),
                        self.max_body_bytes
                    ),
                },
                Vec::new(),
            );
        }

        // First enforce raw fail-closed scan (catches NUL binary, non-UTF8, raw secrets).
        let raw_outcome = self.scan_raw_bytes(bytes, "raw_body");
        if !raw_outcome.is_clean() {
            return (raw_outcome, Vec::new());
        }

        let text = match std::str::from_utf8(bytes) {
            Ok(s) => s,
            Err(_) => {
                return (
                    ScanOutcome::Error {
                        reason: "non_utf8_payload".to_string(),
                    },
                    Vec::new(),
                );
            }
        };

        let mut extracted_strings = Vec::new();
        let trimmed = text.trim();
        let looks_like_json = trimmed.starts_with('{') || trimmed.starts_with('[');

        if require_json || looks_like_json {
            if !veil_formal_model::check_json_nesting_depth(trimmed.as_bytes(), self.max_json_depth)
            {
                return (
                    ScanOutcome::Incomplete {
                        reason: format!("json_depth_exceeded:>{}", self.max_json_depth),
                    },
                    Vec::new(),
                );
            }
            match serde_json::from_str::<Value>(text) {
                Ok(val) => {
                    if let Err(reason) =
                        collect_json_strings(&val, 0, self.max_json_depth, &mut extracted_strings)
                    {
                        return (ScanOutcome::Incomplete { reason }, Vec::new());
                    }
                }
                Err(_) if require_json => {
                    return (
                        ScanOutcome::Error {
                            reason: "invalid_json_syntax".to_string(),
                        },
                        Vec::new(),
                    );
                }
                Err(_) => {
                    extracted_strings.push(text.to_string());
                }
            }
        } else {
            extracted_strings.push(text.to_string());
        }

        // Scan decoded JSON string values (defeats JSON \u0067hp_ unicode escapes).
        if !extracted_strings.is_empty() {
            let joined = extracted_strings.join("\n");
            let decoded_outcome = self.scan_raw_bytes(joined.as_bytes(), "json_decoded_strings");
            if !decoded_outcome.is_clean() {
                return (decoded_outcome, extracted_strings);
            }
        }

        (ScanOutcome::CompleteNoFinding, extracted_strings)
    }

    /// Scan arbitrary text slice (used by stealth decoder after normalization/concatenation).
    pub fn scan_text(&self, text: &str, source_layer: &str) -> ScanOutcome {
        self.scan_raw_bytes(text.as_bytes(), source_layer)
    }
}

fn classify_findings(findings: &[Finding], source_layer: &str) -> ScanOutcome {
    if findings.is_empty() {
        return ScanOutcome::CompleteNoFinding;
    }

    let mut summaries = Vec::new();
    let mut seen = BTreeSet::new();

    for f in findings {
        match f.rule_id.as_str() {
            RULE_ID_BINARY_FILE => {
                return ScanOutcome::Error {
                    reason: format!("fail_closed_binary_payload:{source_layer}"),
                };
            }
            RULE_ID_MAX_FILE_SIZE => {
                return ScanOutcome::Incomplete {
                    reason: format!("fail_closed_max_size:{source_layer}"),
                };
            }
            RULE_ID_READ_ERROR => {
                return ScanOutcome::Error {
                    reason: format!("fail_closed_read_error:{source_layer}"),
                };
            }
            _ => {
                let key = (f.rule_id.clone(), source_layer.to_string());
                if seen.insert(key) {
                    summaries.push(FindingSummary::from_finding(f, source_layer));
                }
            }
        }
    }

    if summaries.is_empty() {
        ScanOutcome::CompleteNoFinding
    } else {
        ScanOutcome::CompleteWithFindings {
            findings: summaries,
        }
    }
}

fn collect_json_strings(
    val: &Value,
    depth: usize,
    max_depth: usize,
    out: &mut Vec<String>,
) -> Result<(), String> {
    if depth > max_depth {
        return Err(format!("json_depth_exceeded:{depth}>{max_depth}"));
    }
    match val {
        Value::String(s) => out.push(s.clone()),
        Value::Array(arr) => {
            for item in arr {
                collect_json_strings(item, depth + 1, max_depth, out)?;
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                out.push(k.clone());
                collect_json_strings(v, depth + 1, max_depth, out)?;
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_synthetic_secret_and_never_leaks_plaintext() {
        let engine = ScannerEngine::new(
            RuleProfile::GatewayStrict,
            DEFAULT_MAX_BODY_BYTES,
            DEFAULT_MAX_JSON_DEPTH,
            Duration::from_millis(DEFAULT_SCAN_TIMEOUT_MS),
        )
        .expect("scanner init");

        let synthetic_token = format!("ghp_{}", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
        let payload = format!(r#"{{"prompt":"deploy using {synthetic_token}"}}"#);
        let (outcome, _) = engine.scan_request_payload(payload.as_bytes(), true);

        match outcome {
            ScanOutcome::CompleteWithFindings { findings } => {
                assert!(!findings.is_empty());
                let serialized = serde_json::to_string(&findings).unwrap();
                assert!(!serialized.contains(&synthetic_token));
            }
            other => panic!("expected CompleteWithFindings, got {other:?}"),
        }
    }

    #[test]
    fn binary_payload_fails_closed() {
        let engine = ScannerEngine::new(
            RuleProfile::GatewayStrict,
            DEFAULT_MAX_BODY_BYTES,
            DEFAULT_MAX_JSON_DEPTH,
            Duration::from_millis(DEFAULT_SCAN_TIMEOUT_MS),
        )
        .expect("scanner init");

        let outcome = engine.scan_raw_bytes(b"\x00\x01\x02binary-smuggle", "raw_body");
        assert!(matches!(outcome, ScanOutcome::Error { .. }));
    }

    #[test]
    fn json_unicode_escape_secret_is_caught() {
        let engine = ScannerEngine::new(
            RuleProfile::GatewayStrict,
            DEFAULT_MAX_BODY_BYTES,
            DEFAULT_MAX_JSON_DEPTH,
            Duration::from_millis(DEFAULT_SCAN_TIMEOUT_MS),
        )
        .expect("scanner init");

        // Escape 'g' as \u0067 so raw regex might miss `ghp_`
        let payload = r#"{"msg":"\u0067hp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"}"#;
        let (outcome, _) = engine.scan_request_payload(payload.as_bytes(), true);
        assert!(matches!(outcome, ScanOutcome::CompleteWithFindings { .. }));
    }

    #[test]
    fn r1_15_jp_mobile_phone_detects_inline_cjk_while_ignoring_hex_digest_tail() {
        let engine = ScannerEngine::new(
            RuleProfile::GatewayStrict,
            DEFAULT_MAX_BODY_BYTES,
            DEFAULT_MAX_JSON_DEPTH,
            Duration::from_millis(DEFAULT_SCAN_TIMEOUT_MS),
        )
        .expect("scanner init");

        // 1. Japanese CJK prose immediately surrounding 090/080/070 mobile number MUST be detected.
        let cjk_payload = r#"{"memo":"連絡先09012345678です"}"#;
        let (cjk_outcome, _) = engine.scan_request_payload(cjk_payload.as_bytes(), true);
        match cjk_outcome {
            ScanOutcome::CompleteWithFindings { findings } => {
                assert!(
                    findings.iter().any(|f| f.rule_id == "pii.jp.phone.mobile"),
                    "expected pii.jp.phone.mobile finding, got {findings:?}"
                );
            }
            other => {
                panic!("expected CompleteWithFindings for inline CJK JP mobile, got {other:?}")
            }
        }

        // 2. 64-hex SHA-256 digest ending in `09012345678` MUST NOT false-positive.
        let hex_digest_64 = "a4f1c9e8d7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f6e09012345678";
        assert_eq!(hex_digest_64.len(), 64);
        assert!(hex_digest_64.ends_with("09012345678"));
        let hex_payload = format!(r#"{{"checksum":"{hex_digest_64}"}}"#);
        let (hex_outcome, _) = engine.scan_request_payload(hex_payload.as_bytes(), true);
        assert_eq!(
            hex_outcome,
            ScanOutcome::CompleteNoFinding,
            "64-hex digest ending in 09012345678 must not trigger pii.jp.phone.mobile"
        );
    }

    #[test]
    fn r2b_05_scanner_enforces_formal_check_json_nesting_depth() {
        let engine = ScannerEngine::new(
            RuleProfile::GatewayStrict,
            DEFAULT_MAX_BODY_BYTES,
            4,
            Duration::from_millis(DEFAULT_SCAN_TIMEOUT_MS),
        )
        .expect("scanner init");

        // Depth 5 exceeds max_json_depth=4 and must fail closed as Incomplete before serde_json parsing.
        let deep = "[[[[[1]]]]]";
        let (outcome, extracted) = engine.scan_request_payload(deep.as_bytes(), true);
        assert!(
            matches!(outcome, ScanOutcome::Incomplete { ref reason } if reason.starts_with("json_depth_exceeded:")),
            "expected Incomplete json_depth_exceeded, got {outcome:?}"
        );
        assert!(extracted.is_empty());

        // Brackets inside quoted strings must NOT count toward nesting depth.
        let quoted = r#"{"text":"[[[[[[[[[[deep-in-string]]]]]]]]]]"}"#;
        let (ok_outcome, _) = engine.scan_request_payload(quoted.as_bytes(), true);
        assert_eq!(ok_outcome, ScanOutcome::CompleteNoFinding);
    }
}
