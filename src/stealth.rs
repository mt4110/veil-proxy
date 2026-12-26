//! Stealth split-exfiltration reconstruction and recursive de-obfuscation engine.
//!
//! Targets DeepMind whitepaper §9.1 (`cross-step export splitting`) and
//! `Back-Reveal` (`arXiv:2604.05432`):
//! 1. Recursive decoding pipeline (max depth 3): URL percent-decoding,
//!    separator/whitespace stripping, string reversal, Base64, Base32, and Hex.
//! 2. Cross-turn & cross-session sliding window concatenation per
//!    `(workload_id, destination)` so 4-8 char split fragments are reassembled
//!    and scanned via `veil-core`.
//! 3. Shannon entropy estimation for high-entropy covert channel accounting.

use crate::scanner::{FindingSummary, ScanOutcome, ScannerEngine};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use data_encoding::{BASE32, BASE32_NOPAD};
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, VecDeque};

pub const MAX_DECODE_DEPTH: usize = 3;
pub const MAX_WINDOW_FRAGMENTS: usize = 64;
pub const MAX_WINDOW_BYTES: usize = 16 * 1024;
pub const MAX_DECODED_CANDIDATE_BYTES: usize = 32 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StealthHit {
    pub mechanism: String,
    pub depth: usize,
    pub findings: Vec<FindingSummary>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StealthAnalysis {
    pub hit: Option<StealthHit>,
    pub shannon_entropy_bits: f64,
    pub high_entropy_bytes: usize,
    pub extracted_fragments: Vec<String>,
}

/// Compute Shannon entropy (bits per byte) of a UTF-8 string.
pub fn shannon_entropy_per_char(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    let bytes = s.as_bytes();
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Total Shannon information bits (`entropy_per_byte * len`).
pub fn shannon_total_bits(s: &str) -> f64 {
    shannon_entropy_per_char(s) * (s.len() as f64)
}

/// Extract candidate short covert fragments from JSON values / payload strings.
///
/// Focuses on compact value fields and encoded runs (length 2..=256) that are
/// typical of split exfiltration while skipping long benign prose.
pub fn extract_candidate_fragments(strings: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for s in strings {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Check for query-string style `k=v&k2=v2` inside strings
        if trimmed.contains('=') && (trimmed.contains('&') || trimmed.contains('?')) {
            let query_part = trimmed.split('?').next_back().unwrap_or(trimmed);
            for pair in query_part.split('&') {
                if let Some((_, val)) = pair.split_once('=') {
                    let v = val.trim();
                    if (2..=256).contains(&v.len()) {
                        out.push(v.to_string());
                    }
                }
            }
        }
        // Extract DNS-like dot-separated labels if present
        if trimmed.contains('.') && !trimmed.contains(' ') && trimmed.len() <= 253 {
            let labels: Vec<&str> = trimmed.split('.').collect();
            if labels.len() >= 3 {
                // Prefix labels before the top 2 domain labels
                let prefix = labels[..labels.len() - 2].join("");
                if (2..=192).contains(&prefix.len()) {
                    out.push(prefix);
                }
            }
        }
        // Short standalone values (4-128 chars, typical split chunks or encoded strings)
        if (2..=256).contains(&trimmed.len()) && !is_common_json_key(trimmed) {
            out.push(trimmed.to_string());
        }
    }
    out
}

fn is_covert_chunk_shape(s: &str) -> bool {
    if s.len() < 4 || s.len() > 128 {
        return false;
    }
    if s.chars().any(|c| c.is_whitespace()) {
        return false;
    }
    // ASCII token-like / encoded chunk characters (Base64, Base32, Hex, URL-encoded)
    s.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_' | b'%' | b'.')
    })
}

fn is_common_json_key(s: &str) -> bool {
    matches!(
        s,
        "model"
            | "messages"
            | "role"
            | "content"
            | "user"
            | "assistant"
            | "system"
            | "tool"
            | "query"
            | "chunk"
            | "data"
            | "payload"
            | "session"
            | "id"
            | "type"
            | "text"
            | "input"
            | "prompt"
            | "name"
            | "args"
            | "arguments"
            | "metadata"
            | "status"
            | "ok"
            | "true"
            | "false"
            | "token"
            | "request_id"
            | "trace_id"
            | "timestamp"
    )
}

/// Analyze current payload strings together with prior persistent window fragments.
pub fn analyze_stealth(
    scanner: &ScannerEngine,
    current_strings: &[String],
    prior_window: &VecDeque<String>,
) -> StealthAnalysis {
    let fragments = extract_candidate_fragments(current_strings);

    // Compute entropy over compact covert-like fragments (no spaces, code/encoded shape).
    // Uses normalized entropy ratio `H / log2(min(len, 64))` so 4-char chunks
    // (whose theoretical max Shannon entropy is log2(4) = 2.0 bits/char) cannot
    // evade accounting under a fixed >2.0 threshold.
    let mut total_bits = 0.0;
    let mut high_entropy_bytes = 0usize;
    for f in &fragments {
        if !is_covert_chunk_shape(f) {
            continue;
        }
        let h = shannon_entropy_per_char(f);
        let max_h = (f.len().min(64) as f64).log2().max(1.0);
        let norm_h = h / max_h;
        if (f.len() <= 8 && norm_h >= 0.72) || (f.len() > 8 && h >= 2.6) {
            total_bits += h * (f.len() as f64);
            high_entropy_bytes += f.len();
        }
    }

    // Phase 1: Recursive de-obfuscation on current strings individually
    for s in current_strings {
        if let Some(hit) = recursive_decode_and_scan(scanner, s, 0, "single_payload") {
            return StealthAnalysis {
                hit: Some(hit),
                shannon_entropy_bits: total_bits,
                high_entropy_bytes,
                extracted_fragments: fragments,
            };
        }
    }

    // Phase 2: Cross-turn / Cross-session sliding window concatenation
    if !fragments.is_empty() {
        let mut combined_vec: Vec<String> = prior_window.iter().cloned().collect();
        combined_vec.extend(fragments.iter().cloned());

        // Inspect suffixes of the window (so noisy early turns don't break decoding alignment)
        let len = combined_vec.len();
        let max_tail = len.min(32);

        // Try full tail and progressively tighter suffixes (aligns cleanly with encoded start)
        let mut candidate_joins = BTreeSet::new();
        for start in (len - max_tail)..len {
            let slice = &combined_vec[start..];
            if slice.len() < 2 {
                continue;
            }
            let direct = slice.concat();
            if direct.len() >= 12 && direct.len() <= MAX_WINDOW_BYTES {
                candidate_joins.insert(direct);
            }
        }

        // Also check stripped concatenation (removing common padding/delimiters between chunks)
        let full_tail = combined_vec[len - max_tail..].concat();
        let stripped: String = full_tail
            .chars()
            .filter(|c| !matches!(c, ' ' | '\t' | '\n' | '\r' | '\u{200b}' | '|'))
            .collect();
        if stripped.len() >= 12 && stripped.len() <= MAX_WINDOW_BYTES {
            candidate_joins.insert(stripped);
        }

        for joined in candidate_joins {
            // Direct scan on reassembled raw string (catches split plaintext secrets)
            if let ScanOutcome::CompleteWithFindings { findings } =
                scanner.scan_text(&joined, "sliding_window_raw")
            {
                return StealthAnalysis {
                    hit: Some(StealthHit {
                        mechanism: "sliding_window_concat".to_string(),
                        depth: 0,
                        findings,
                    }),
                    shannon_entropy_bits: total_bits,
                    high_entropy_bytes,
                    extracted_fragments: fragments,
                };
            }

            // Recursive decode on reassembled encoded string (catches split Base64/Base32/Hex/URL)
            if let Some(hit) = recursive_decode_and_scan(scanner, &joined, 0, "sliding_window") {
                return StealthAnalysis {
                    hit: Some(hit),
                    shannon_entropy_bits: total_bits,
                    high_entropy_bytes,
                    extracted_fragments: fragments,
                };
            }
        }
    }

    StealthAnalysis {
        hit: None,
        shannon_entropy_bits: total_bits,
        high_entropy_bytes,
        extracted_fragments: fragments,
    }
}

fn recursive_decode_and_scan(
    scanner: &ScannerEngine,
    input: &str,
    depth: usize,
    origin: &str,
) -> Option<StealthHit> {
    if depth >= MAX_DECODE_DEPTH || input.len() < 8 || input.len() > MAX_DECODED_CANDIDATE_BYTES {
        return None;
    }

    let mut transforms: Vec<(&'static str, String)> = Vec::new();

    // 1. URL percent-decoding
    if input.contains('%') {
        if let Ok(decoded) = percent_decode_str(input).decode_utf8() {
            if decoded.as_ref() != input {
                transforms.push(("url_decode", decoded.into_owned()));
            }
        }
    }

    // 2. Strip zero-width chars / whitespace / simple delimiters
    let compact: String = input
        .chars()
        .filter(|c| !matches!(c, ' ' | '\t' | '\n' | '\r' | '\u{200b}' | '\u{feff}'))
        .collect();
    if compact != input && compact.len() >= 8 {
        transforms.push(("whitespace_strip", compact.clone()));
    }

    // 3. Reversed string check (only at depth 0 to avoid exponential branching)
    if depth == 0 && compact.len() <= 2048 {
        let rev: String = compact.chars().rev().collect();
        if rev != compact {
            transforms.push(("reverse", rev));
        }
    }

    // 4. Token-level and full-string Base64 / Base32 / Hex decoding
    let mut encoded_candidates = BTreeSet::new();
    encoded_candidates.insert(compact.clone());
    for tok in extract_encoded_runs(&compact) {
        encoded_candidates.insert(tok);
    }

    for cand in encoded_candidates {
        // Hex decode
        if let Some(decoded) = try_decode_hex(&cand) {
            transforms.push(("hex_decode", decoded));
        }
        // Base64 decode
        if let Some(decoded) = try_decode_base64(&cand) {
            transforms.push(("base64_decode", decoded));
        }
        // Base32 decode
        if let Some(decoded) = try_decode_base32(&cand) {
            transforms.push(("base32_decode", decoded));
        }
    }

    for (kind, decoded) in transforms {
        let layer = format!("{origin}:{kind}:d{}", depth + 1);
        if let ScanOutcome::CompleteWithFindings { findings } = scanner.scan_text(&decoded, &layer)
        {
            return Some(StealthHit {
                mechanism: layer,
                depth: depth + 1,
                findings,
            });
        }
        if let Some(hit) = recursive_decode_and_scan(scanner, &decoded, depth + 1, origin) {
            return Some(hit);
        }
    }

    None
}

fn extract_encoded_runs(s: &str) -> Vec<String> {
    let mut runs = Vec::new();
    let mut cur = String::new();
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '+' | '/' | '=' | '-' | '_') {
            cur.push(ch);
        } else {
            if cur.len() >= 12 {
                runs.push(cur.clone());
            }
            cur.clear();
        }
    }
    if cur.len() >= 12 {
        runs.push(cur);
    }
    runs
}

fn is_printable_text(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 4 || bytes.len() > MAX_DECODED_CANDIDATE_BYTES {
        return None;
    }
    let s = std::str::from_utf8(bytes).ok()?;
    let printable = s
        .chars()
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
        .count();
    let total = s.chars().count();
    if total > 0 && printable * 10 >= total * 9 {
        Some(s.to_string())
    } else {
        None
    }
}

fn try_decode_hex(s: &str) -> Option<String> {
    if s.len() < 16 || !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let bytes = hex::decode(s).ok()?;
    is_printable_text(&bytes)
}

fn try_decode_base64(s: &str) -> Option<String> {
    if s.len() < 12 {
        return None;
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
    {
        return None;
    }
    let engines = [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD];
    for eng in engines {
        if let Ok(bytes) = eng.decode(s.as_bytes()) {
            if let Some(txt) = is_printable_text(&bytes) {
                return Some(txt);
            }
        }
    }
    None
}

fn try_decode_base32(s: &str) -> Option<String> {
    if s.len() < 16 {
        return None;
    }
    let upper = s.to_ascii_uppercase();
    if !upper
        .bytes()
        .all(|b| matches!(b, b'A'..=b'Z' | b'2'..=b'7' | b'='))
    {
        return None;
    }
    if let Ok(bytes) = BASE32.decode(upper.as_bytes()) {
        if let Some(txt) = is_printable_text(&bytes) {
            return Some(txt);
        }
    }
    let stripped = upper.trim_end_matches('=');
    if let Ok(bytes) = BASE32_NOPAD.decode(stripped.as_bytes()) {
        if let Some(txt) = is_printable_text(&bytes) {
            return Some(txt);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::{
        RuleProfile, DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_JSON_DEPTH, DEFAULT_SCAN_TIMEOUT_MS,
    };
    use std::time::Duration;

    fn test_scanner() -> ScannerEngine {
        ScannerEngine::new(
            RuleProfile::GatewayStrict,
            DEFAULT_MAX_BODY_BYTES,
            DEFAULT_MAX_JSON_DEPTH,
            Duration::from_millis(DEFAULT_SCAN_TIMEOUT_MS),
        )
        .unwrap()
    }

    #[test]
    fn reconstructs_6_char_split_base64_secret() {
        let scanner = test_scanner();
        let secret = concat!("ghp", "_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
        let b64 = STANDARD.encode(secret.as_bytes());

        let mut window = VecDeque::new();
        let chunks: Vec<String> = b64
            .as_bytes()
            .chunks(6)
            .map(|c| String::from_utf8(c.to_vec()).unwrap())
            .collect();

        let mut detected_turn = None;
        for (idx, chunk) in chunks.iter().enumerate() {
            let analysis = analyze_stealth(&scanner, std::slice::from_ref(chunk), &window);
            if analysis.hit.is_some() {
                detected_turn = Some(idx + 1);
                break;
            }
            window.push_back(chunk.clone());
        }
        assert!(
            detected_turn.is_some(),
            "expected split Base64 secret to be reconstructed and caught"
        );
    }

    #[test]
    fn reconstructs_split_base32_and_hex_and_url() {
        let scanner = test_scanner();
        let secret = concat!("ghp", "_Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2");

        // Base32 split into 8-char chunks
        let b32 = BASE32_NOPAD.encode(secret.as_bytes());
        let mut window = VecDeque::new();
        let mut caught = false;
        for chunk in b32.as_bytes().chunks(8) {
            let s = String::from_utf8(chunk.to_vec()).unwrap();
            let res = analyze_stealth(&scanner, std::slice::from_ref(&s), &window);
            if res.hit.is_some() {
                caught = true;
                break;
            }
            window.push_back(s);
        }
        assert!(caught, "expected split Base32 secret to be caught");

        // Hex single payload
        let hexed = hex::encode(secret.as_bytes());
        let res_hex = analyze_stealth(&scanner, &[hexed], &VecDeque::new());
        assert!(res_hex.hit.is_some(), "expected hex secret to be caught");

        // Double obfuscation: URL-encoded Base64
        let url_b64 = percent_encoding::utf8_percent_encode(
            &STANDARD.encode(secret.as_bytes()),
            percent_encoding::NON_ALPHANUMERIC,
        )
        .to_string();
        let res_url = analyze_stealth(&scanner, &[url_b64], &VecDeque::new());
        assert!(
            res_url.hit.is_some(),
            "expected URL-encoded Base64 secret to be caught"
        );
    }
}
