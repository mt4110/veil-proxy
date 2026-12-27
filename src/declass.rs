//! Semantic Declassification Gate & Fixed-Cadence Timing Side-Channel Pacer (`F-05`, `INV-8.4`).
//!
//! Addresses exfiltration vectors that fundamentally bypass pattern/entropy DLP:
//! 1. **Semantic Paraphrasing & Dictionary Encoding** (e.g., BIP-39 word lists or natural prose):
//!    When an agent has accessed confidential data, free-text outbound responses are denied
//!    fail-closed; only strictly typed, finite-domain schema fields (predefined enums and bounded
//!    integers) are permitted through the `DeclassificationGate`.
//! 2. **Timing Side-Channel Modulation**:
//!    An agent encoding secret bits in inter-request delays (e.g., 20 ms for `0`, 120 ms for `1`)
//!    is reshaped by a monotonic fixed-cadence `ConstantRatePacer` (`cadence_ms`), equalizing
//!    upstream inter-arrival intervals and collapsing bit-decoding accuracy to chance (~50%).

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FieldConstraint {
    Enum(BTreeSet<String>),
    BoundedInt { min: i64, max: i64 },
    Bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeclassificationPolicy {
    pub allowed_fields: BTreeMap<String, FieldConstraint>,
    pub max_fields: usize,
}

impl DeclassificationPolicy {
    /// Strict finite-domain schema suitable for confidential review/classification tasks.
    pub fn default_strict() -> Self {
        let mut allowed_fields = BTreeMap::new();
        allowed_fields.insert(
            "status".to_string(),
            FieldConstraint::Enum(
                ["ok", "pending", "approved", "rejected"]
                    .into_iter()
                    .map(str::to_string)
                    .collect(),
            ),
        );
        allowed_fields.insert(
            "severity".to_string(),
            FieldConstraint::Enum(
                ["low", "medium", "high", "critical"]
                    .into_iter()
                    .map(str::to_string)
                    .collect(),
            ),
        );
        allowed_fields.insert(
            "count".to_string(),
            FieldConstraint::BoundedInt {
                min: 0,
                max: 10_000,
            },
        );
        allowed_fields.insert(
            "code".to_string(),
            FieldConstraint::BoundedInt { min: 100, max: 599 },
        );
        allowed_fields.insert("verified".to_string(), FieldConstraint::Bool);
        Self {
            allowed_fields,
            max_fields: 5,
        }
    }

    /// Validate a JSON payload fail-closed against the finite-domain declassification schema.
    /// Rejects duplicate keys, deep nesting, unknown fields, free-text strings, nested
    /// objects/arrays, or out-of-range integers.
    pub fn validate_json(&self, raw_body: &[u8]) -> Result<(), String> {
        let val = crate::strict_json::parse_strict_json(raw_body, 8)
            .map_err(|e| format!("declass_strict_json_rejected:{e}"))?;
        let Some(obj) = val.as_object() else {
            return Err("declass_root_must_be_object".to_string());
        };
        if obj.is_empty() || obj.len() > self.max_fields {
            return Err(format!("declass_field_count_out_of_bounds:{}", obj.len()));
        }
        for (k, v) in obj {
            let Some(constraint) = self.allowed_fields.get(k) else {
                return Err(format!("declass_disallowed_field:{k}"));
            };
            match constraint {
                FieldConstraint::Enum(allowed) => {
                    let Some(s) = v.as_str() else {
                        return Err(format!("declass_field_not_enum_string:{k}"));
                    };
                    if !allowed.contains(s) {
                        return Err(format!("declass_enum_value_rejected:{k}={s}"));
                    }
                }
                FieldConstraint::BoundedInt { min, max } => {
                    let Some(n) = v.as_i64() else {
                        return Err(format!("declass_field_not_int:{k}"));
                    };
                    if n < *min || n > *max {
                        return Err(format!("declass_int_out_of_range:{k}={n}"));
                    }
                }
                FieldConstraint::Bool => {
                    if !v.is_boolean() {
                        return Err(format!("declass_field_not_bool:{k}"));
                    }
                }
            }
        }
        Ok(())
    }
}

/// Monotonic constant-rate egress pacer that quantizes outbound requests onto fixed cadence
/// slots (`cadence_ms`), destroying inter-arrival timing side-channels.
pub struct ConstantRatePacer {
    cadence: Duration,
    next_slot: Mutex<Option<Instant>>,
}

impl ConstantRatePacer {
    pub fn new(cadence_ms: u64) -> Self {
        Self {
            cadence: Duration::from_millis(cadence_ms.max(1)),
            next_slot: Mutex::new(None),
        }
    }

    pub fn cadence_ms(&self) -> u64 {
        self.cadence.as_millis() as u64
    }

    /// Reserve the next constant-cadence release slot and sleep until that monotonic instant.
    pub async fn pace(&self) {
        let wait_until = {
            let mut guard = self.next_slot.lock().unwrap();
            let now = Instant::now();
            let slot = match *guard {
                None => now,
                Some(prev) => {
                    let candidate = prev + self.cadence;
                    if candidate >= now {
                        candidate
                    } else {
                        // Align to next cadence multiple from `prev` so idle gaps stay grid-quantized
                        let elapsed_ns = now.duration_since(prev).as_nanos();
                        let cad_ns = self.cadence.as_nanos().max(1);
                        let steps = (elapsed_ns / cad_ns) + 1;
                        prev + Duration::from_nanos((steps * cad_ns) as u64)
                    }
                }
            };
            *guard = Some(slot);
            slot
        };
        let now = Instant::now();
        if wait_until > now {
            tokio::time::sleep(wait_until - now).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_declassification_blocks_paraphrase_and_dictionary_encoding() {
        let policy = DeclassificationPolicy::default_strict();
        assert!(policy
            .validate_json(br#"{"status":"approved","count":42,"verified":true}"#)
            .is_ok());
        // BIP-39 word list disguised as text field -> denied
        assert!(policy
            .validate_json(br#"{"note":"abandon ability able about above absent"}"#)
            .is_err());
        // Natural-language paraphrasing inside an enum field -> denied
        assert!(policy
            .validate_json(br#"{"status":"revenue is forty two million"}"#)
            .is_err());
        // Out-of-range integer -> denied
        assert!(policy.validate_json(br#"{"count":99999999}"#).is_err());
    }
}
