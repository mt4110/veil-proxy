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

use crate::persistence::{
    compute_exempt_token_digest, BoundedDigestLru, EXEMPT_KIND_ARTIFACT, EXEMPT_KIND_UUID,
};
use crate::scanner::{FindingSummary, ScanOutcome, ScannerEngine};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use data_encoding::{BASE32, BASE32_NOPAD};
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, VecDeque};
use veil_formal_model::{exempt_dedup_quota_step, ExemptDedupDecision};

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
    pub exempted_artifact_count: usize,
    pub exempted_artifact_bytes: usize,
    #[serde(default)]
    pub exempted_uuid_count: usize,
    #[serde(default)]
    pub exempted_uuid_bytes: usize,
    #[serde(default)]
    pub dedup_hit_artifacts: usize,
    #[serde(default)]
    pub dedup_hit_uuids: usize,
    #[serde(default)]
    pub newly_exempt_artifact_digests: Vec<[u8; 32]>,
    #[serde(default)]
    pub newly_exempt_uuid_digests: Vec<[u8; 32]>,
    #[serde(default)]
    pub dedup_hit_artifact_digests: Vec<[u8; 32]>,
    #[serde(default)]
    pub dedup_hit_uuid_digests: Vec<[u8; 32]>,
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
        // Extract DNS-like dot-separated labels if present (skip MIME types, paths, Git `..` ranges, IPv4 literals, and semver)
        let host_trimmed = trimmed.trim_end_matches('.');
        if host_trimmed.contains('.')
            && !host_trimmed.contains("..")
            && !host_trimmed.contains(' ')
            && !host_trimmed.contains('/')
            && !is_semver_like(host_trimmed)
            && host_trimmed.len() <= 253
        {
            let labels: Vec<&str> = host_trimmed.split('.').collect();
            let is_ipv4_literal = labels.len() == 4
                && labels.iter().all(|l| {
                    !l.is_empty() && l.len() <= 3 && l.bytes().all(|b| b.is_ascii_digit())
                });
            if labels.len() >= 3 && !is_ipv4_literal {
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

fn has_known_secret_prefix(s: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "ghp_",
        "gho_",
        "ghs_",
        "ghu_",
        "github_pat_",
        "sk-",
        "sk_",
        "pk_live_",
        "pk_test_",
        "AKIA",
        "ASIA",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxr-",
        "AIza",
        "eyJ",
        "npm_",
        "pypi-",
        "hf_",
        "glpat-",
        "VEIL_",
        "SG.",
        "sq0",
        "EAAG",
    ];
    PREFIXES.iter().any(|p| s.starts_with(p))
}

fn is_rfc4122_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (idx, &ch) in b.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if ch != b'-' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    // Enforce RFC 4122 / RFC 9562 version (1..=8) and variant (8/9/a/b) bits
    // so arbitrary 128-bit random hex blobs cannot masquerade as UUIDs.
    let version_ok = matches!(b[14], b'1'..=b'8');
    let variant_ok = matches!(b[19], b'8' | b'9' | b'a' | b'b' | b'A' | b'B');
    version_ok && variant_ok
}

fn is_ascii_vowel(b: u8) -> bool {
    matches!(
        b.to_ascii_lowercase(),
        b'a' | b'e' | b'i' | b'o' | b'u' | b'y'
    )
}

fn is_known_technical_identifier_word(lc: &str) -> bool {
    matches!(
        lc,
        "https"
            | "dhcpv"
            | "icmpv"
            | "tmpfs"
            | "sysfs"
            | "procfs"
            | "btrfs"
            | "launchctl"
            | "nixpkgs"
            | "zshrc"
            | "bashrc"
            | "cflags"
            | "ldflags"
            | "rustflags"
            | "zstd"
            | "lzma"
            | "mdns"
            | "dhcp"
            | "quic"
            | "alpn"
            | "apfs"
            | "dscl"
            | "ghp"
            | "jwks"
            | "pkce"
            | "oidc"
    )
}

/// Distinguishes plausible natural-language / API identifier words from
/// random Base26 covert-channel chunks (e.g. `xqjvkmwp`, `rtbznyhd`).
fn looks_like_natural_alpha_word(seg: &str) -> bool {
    let b = seg.as_bytes();
    if b.is_empty() || b.len() > 20 || !b.iter().all(u8::is_ascii_alphabetic) {
        return false;
    }
    if b.len() <= 3 {
        return true;
    }
    let lc_full = seg.to_ascii_lowercase();
    if is_known_technical_identifier_word(&lc_full) {
        return true;
    }
    let mut vowels = 0usize;
    let mut rare = 0usize;
    let mut max_consonant_run = 0usize;
    let mut cur_consonant_run = 0usize;
    for &ch in b {
        let lc = ch.to_ascii_lowercase();
        if is_ascii_vowel(lc) {
            vowels += 1;
            cur_consonant_run = 0;
        } else {
            cur_consonant_run += 1;
            if cur_consonant_run > max_consonant_run {
                max_consonant_run = cur_consonant_run;
            }
        }
        if matches!(lc, b'j' | b'k' | b'q' | b'v' | b'w' | b'x' | b'z') {
            rare += 1;
        }
    }
    if b.len() == 4 {
        // Allow common 4-letter technical acronyms (e.g. `sbom`, `http`, `grpc`, `html`),
        // while rejecting random high-rarity 4-char consonant chunks like `xqjv` or `kmwp`.
        return !(vowels == 0 && rare >= 2);
    }
    if vowels == 0 || (b.len() >= 9 && vowels * 5 < b.len()) {
        return false;
    }
    if max_consonant_run >= 5 {
        return false;
    }
    // Random base26 chunks carry high density of rare English letters (j,k,q,v,w,x,z).
    if b.len() >= 6 && rare * 10 >= b.len() * 4 {
        return false;
    }
    true
}

fn is_iso_date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit)
}

fn is_semver_like(s: &str) -> bool {
    let body = s.strip_prefix('v').unwrap_or(s);
    let (core, pre) = match body.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (body, None),
    };
    let parts: Vec<&str> = core.split('.').collect();
    if !(2..=3).contains(&parts.len()) {
        return false;
    }
    if !parts
        .iter()
        .all(|p| !p.is_empty() && p.len() <= 6 && p.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    if let Some(p) = pre {
        if p.is_empty() || p.len() > 24 {
            return false;
        }
        return p.split('.').all(|seg| {
            !seg.is_empty()
                && seg.len() <= 16
                && (seg.bytes().all(|b| b.is_ascii_lowercase())
                    || seg.bytes().all(|b| b.is_ascii_digit())
                    || is_lower_word_with_short_digits(seg))
        });
    }
    true
}

fn is_lower_word_with_short_digits(seg: &str) -> bool {
    let b = seg.as_bytes();
    if b.is_empty() || b.len() > 18 {
        return false;
    }
    // Pattern 1: `[a-z]{1,12}[0-9]{1,6}` (e.g. `v1`, `ep01`, `op02`, `sha256`, `gpt4`, `tls13`, `p50`, `p99`)
    // Disallow arbitrary trailing consonants like `cm9v` (Base64 chunk) after digits.
    if let Some(first_digit) = b.iter().position(u8::is_ascii_digit) {
        if (1..=12).contains(&first_digit) {
            let prefix = &seg[..first_digit];
            let prefix_ok = prefix.as_bytes().iter().all(u8::is_ascii_lowercase)
                && (first_digit <= 2 || looks_like_natural_alpha_word(prefix));
            let rest = &b[first_digit..];
            let suffix_digits_len = rest.iter().take_while(|c| c.is_ascii_digit()).count();
            let tail = &seg[first_digit + suffix_digits_len..];
            let tail_ok = tail.is_empty()
                || matches!(
                    tail,
                    "o" | "ms"
                        | "s"
                        | "k"
                        | "m"
                        | "g"
                        | "b"
                        | "bit"
                        | "bits"
                        | "st"
                        | "nd"
                        | "rd"
                        | "th"
                );
            if prefix_ok && (1..=6).contains(&suffix_digits_len) && tail_ok {
                return true;
            }
        }
        // Pattern 2: `[0-9]{1,4}[a-z]{1,8}` (e.g. `4o`, `3d`, `64bit`)
        if first_digit == 0 {
            let digits_len = b.iter().take_while(|c| c.is_ascii_digit()).count();
            let tail = &seg[digits_len..];
            if (1..=4).contains(&digits_len)
                && matches!(
                    tail,
                    "o" | "d"
                        | "k"
                        | "m"
                        | "g"
                        | "b"
                        | "bit"
                        | "bits"
                        | "ms"
                        | "s"
                        | "st"
                        | "nd"
                        | "rd"
                        | "th"
                        | "x"
                )
            {
                return true;
            }
        }
    }
    false
}

fn is_upper_code_with_opt_digits(seg: &str) -> bool {
    let b = seg.as_bytes();
    if b.is_empty() || b.len() > 10 {
        return false;
    }
    let letters = b.iter().take_while(|c| c.is_ascii_uppercase()).count();
    let rest = &b[letters..];
    (1..=6).contains(&letters) && rest.len() <= 6 && rest.iter().all(u8::is_ascii_digit)
}

fn is_standalone_upper_code_with_digits(seg: &str) -> bool {
    let b = seg.as_bytes();
    if !(2..=8).contains(&b.len()) {
        return false;
    }
    let letters = b.iter().take_while(|c| c.is_ascii_uppercase()).count();
    let rest = &b[letters..];
    (1..=4).contains(&letters)
        && (1..=4).contains(&rest.len())
        && rest.iter().all(u8::is_ascii_digit)
}

/// Validates a canonical 26-character Crockford Base32 ULID (`0[0-9A-HJKMNP-TV-Z]{25}`).
/// Exempted under the same per-request cap (`MAX_EXEMPT_UUIDS_PER_REQUEST`) as RFC 4122 UUIDs.
fn is_crockford_ulid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 26 || !matches!(b[0], b'0'..=b'7') {
        return false;
    }
    let mut has_digit = false;
    let mut has_alpha = false;
    for &ch in b {
        match ch {
            b'0'..=b'9' => has_digit = true,
            b'A'..=b'H' | b'J' | b'K' | b'M' | b'N' | b'P'..=b'T' | b'V'..=b'Z' => has_alpha = true,
            _ => return false,
        }
    }
    has_digit && has_alpha
}

fn is_non_printable_lower_hex_digest(s: &str, expected_len: usize) -> bool {
    let b = s.as_bytes();
    if b.len() != expected_len {
        return false;
    }
    let mut has_digit = false;
    let mut has_hex_alpha = false;
    for &ch in b {
        match ch {
            b'0'..=b'9' => has_digit = true,
            b'a'..=b'f' => has_hex_alpha = true,
            _ => return false,
        }
    }
    if !(has_digit && has_hex_alpha) {
        return false;
    }
    // Reject any hex string whose decoded bytes are printable UTF-8 text (defeats hex-encoded secret exfil).
    try_decode_hex(s).is_none()
}

fn is_git_hex_rev_range(s: &str) -> bool {
    let (lhs, rhs) = if let Some(pair) = s.split_once("...") {
        pair
    } else if let Some(pair) = s.split_once("..") {
        pair
    } else {
        return false;
    };
    let valid_rev = |rev: &str| -> bool {
        if !(7..=40).contains(&rev.len()) {
            return false;
        }
        let mut has_digit = false;
        let mut has_alpha = false;
        for b in rev.bytes() {
            match b {
                b'0'..=b'9' => has_digit = true,
                b'a'..=b'f' => has_alpha = true,
                _ => return false,
            }
        }
        if !(has_digit && has_alpha) {
            return false;
        }
        if rev.len() >= 16 && rev.len().is_multiple_of(2) && try_decode_hex(rev).is_some() {
            return false;
        }
        true
    };
    valid_rev(lhs) && valid_rev(rhs)
}

fn is_sri_binary_integrity_hash(s: &str) -> bool {
    let (expected_bytes, b64_part) = if let Some(rest) = s.strip_prefix("sha512-") {
        (64usize, rest)
    } else if let Some(rest) = s.strip_prefix("sha384-") {
        (48usize, rest)
    } else if let Some(rest) = s.strip_prefix("sha256-") {
        (32usize, rest)
    } else {
        return false;
    };
    let Ok(decoded) = STANDARD.decode(b64_part.as_bytes()) else {
        return false;
    };
    decoded.len() == expected_bytes && is_printable_text(&decoded).is_none()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BenignArtifactKind {
    HexDigestOrRevRange,
    SriIntegrityHash,
    OpenSshEd25519Pubkey,
    SmallVerifiedPng,
}

type Fe25519 = [u64; 5];
const FE_MASK51: u64 = (1u64 << 51) - 1;
const FE_ZERO: Fe25519 = [0; 5];
const FE_ONE: Fe25519 = [1, 0, 0, 0, 0];

fn fe_from_u64(v: u64) -> Fe25519 {
    [v & FE_MASK51, v >> 51, 0, 0, 0]
}

fn fe_load64_le(b: &[u8; 32], offset: usize) -> u64 {
    let mut tmp = [0u8; 8];
    tmp.copy_from_slice(&b[offset..offset + 8]);
    u64::from_le_bytes(tmp)
}

fn fe_from_canonical_bytes(b: &[u8; 32]) -> Option<Fe25519> {
    // Reject non-canonical y >= 2^255 - 19 (caller already cleared bit 255).
    if (b[31] & 0x80) != 0 {
        return None;
    }
    if b[31] == 0x7f && b[1..31].iter().all(|&x| x == 0xff) && b[0] >= 0xed {
        return None;
    }
    Some([
        fe_load64_le(b, 0) & FE_MASK51,
        (fe_load64_le(b, 6) >> 3) & FE_MASK51,
        (fe_load64_le(b, 12) >> 6) & FE_MASK51,
        (fe_load64_le(b, 19) >> 1) & FE_MASK51,
        (fe_load64_le(b, 24) >> 12) & FE_MASK51,
    ])
}

fn fe_to_canonical_bytes(mut h: Fe25519) -> [u8; 32] {
    for i in 0..4 {
        h[i + 1] += h[i] >> 51;
        h[i] &= FE_MASK51;
    }
    let c = h[4] >> 51;
    h[4] &= FE_MASK51;
    h[0] += c * 19;
    h[1] += h[0] >> 51;
    h[0] &= FE_MASK51;

    // Reduce [p, 2p - 1] into [0, p - 1] where p = 2^255 - 19.
    let mut q = (h[0] + 19) >> 51;
    q = (h[1] + q) >> 51;
    q = (h[2] + q) >> 51;
    q = (h[3] + q) >> 51;
    q = (h[4] + q) >> 51;

    h[0] += 19 * q;
    for i in 0..4 {
        h[i + 1] += h[i] >> 51;
        h[i] &= FE_MASK51;
    }
    h[4] &= FE_MASK51;

    let mut out = [0u8; 32];
    let mut acc = 0u128;
    let mut acc_bits = 0u32;
    let mut out_idx = 0usize;
    for limb in h {
        acc |= (limb as u128) << acc_bits;
        acc_bits += 51;
        while acc_bits >= 8 && out_idx < 32 {
            out[out_idx] = (acc & 0xff) as u8;
            acc >>= 8;
            acc_bits -= 8;
            out_idx += 1;
        }
    }
    if out_idx < 32 {
        out[out_idx] = (acc & 0x7f) as u8;
    }
    out
}

fn fe_eq(a: &Fe25519, b: &Fe25519) -> bool {
    fe_to_canonical_bytes(*a) == fe_to_canonical_bytes(*b)
}

fn fe_add(a: &Fe25519, b: &Fe25519) -> Fe25519 {
    let mut out = [0u64; 5];
    let mut carry = 0u64;
    for i in 0..5 {
        let s = a[i] + b[i] + carry;
        out[i] = s & FE_MASK51;
        carry = s >> 51;
    }
    out[0] += carry * 19;
    out[1] += out[0] >> 51;
    out[0] &= FE_MASK51;
    out
}

fn fe_sub(a: &Fe25519, b: &Fe25519) -> Fe25519 {
    // Add 2p = [2*(2^51 - 19), 2*(2^51 - 1), ..., 2*(2^51 - 1)] before subtracting b.
    const TWO_P: [u64; 5] = [
        0x000f_ffff_ffff_ffda,
        0x000f_ffff_ffff_fffe,
        0x000f_ffff_ffff_fffe,
        0x000f_ffff_ffff_fffe,
        0x000f_ffff_ffff_fffe,
    ];
    let mut out = [0u64; 5];
    let mut carry = 0u64;
    for i in 0..5 {
        let s = (a[i] + TWO_P[i]) - b[i] + carry;
        out[i] = s & FE_MASK51;
        carry = s >> 51;
    }
    out[0] += carry * 19;
    out[1] += out[0] >> 51;
    out[0] &= FE_MASK51;
    out
}

fn fe_mul(a: &Fe25519, b: &Fe25519) -> Fe25519 {
    let (a0, a1, a2, a3, a4) = (
        a[0] as u128,
        a[1] as u128,
        a[2] as u128,
        a[3] as u128,
        a[4] as u128,
    );
    let (b0, b1, b2, b3, b4) = (
        b[0] as u128,
        b[1] as u128,
        b[2] as u128,
        b[3] as u128,
        b[4] as u128,
    );

    let r0 = a0 * b0 + 19 * (a1 * b4 + a2 * b3 + a3 * b2 + a4 * b1);
    let mut r1 = a0 * b1 + a1 * b0 + 19 * (a2 * b4 + a3 * b3 + a4 * b2);
    let mut r2 = a0 * b2 + a1 * b1 + a2 * b0 + 19 * (a3 * b4 + a4 * b3);
    let mut r3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + 19 * (a4 * b4);
    let mut r4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;

    let mut l0 = (r0 as u64) & FE_MASK51;
    r1 += r0 >> 51;
    let mut l1 = (r1 as u64) & FE_MASK51;
    r2 += r1 >> 51;
    let l2 = (r2 as u64) & FE_MASK51;
    r3 += r2 >> 51;
    let l3 = (r3 as u64) & FE_MASK51;
    r4 += r3 >> 51;
    let l4 = (r4 as u64) & FE_MASK51;
    let c4 = (r4 >> 51) as u64;

    l0 += c4 * 19;
    l1 += l0 >> 51;
    l0 &= FE_MASK51;

    [l0, l1, l2, l3, l4]
}

fn fe_sq(a: &Fe25519) -> Fe25519 {
    fe_mul(a, a)
}

/// Computes `z^((p - 5) / 8) = z^(2^252 - 3) mod p`.
fn fe_pow_2_252_minus_3(z: &Fe25519) -> Fe25519 {
    let mut acc = FE_ONE;
    for bit in (0..252).rev() {
        acc = fe_sq(&acc);
        if bit != 1 {
            acc = fe_mul(&acc, z);
        }
    }
    acc
}

fn ed25519_curve_consts() -> &'static (Fe25519, Fe25519) {
    static CONSTS: std::sync::OnceLock<(Fe25519, Fe25519)> = std::sync::OnceLock::new();
    CONSTS.get_or_init(|| {
        // Compute 121666^(p - 2) = 121666^(2^255 - 21) mod p
        let denom = fe_from_u64(121_666);
        let mut inv_121666 = FE_ONE;
        for bit in (0..255).rev() {
            inv_121666 = fe_sq(&inv_121666);
            if bit != 2 && bit != 4 {
                inv_121666 = fe_mul(&inv_121666, &denom);
            }
        }
        let d = fe_sub(&FE_ZERO, &fe_mul(&fe_from_u64(121_665), &inv_121666));

        // Compute sqrt(-1) = 2^((p - 1) / 4) = 2^(2^253 - 5) mod p
        let two = fe_from_u64(2);
        let mut sqrt_m1 = FE_ONE;
        for bit in (0..253).rev() {
            sqrt_m1 = fe_sq(&sqrt_m1);
            if bit != 2 {
                sqrt_m1 = fe_mul(&sqrt_m1, &two);
            }
        }
        (d, sqrt_m1)
    })
}

/// RFC 8032 §5.1.3 strict compressed Edwards25519 curve point validation (also rejecting
/// trivial small-order points with `y in {0, 1, p - 1}`).
pub fn is_valid_ed25519_public_key_bytes(pk: &[u8; 32]) -> bool {
    let x_0 = (pk[31] >> 7) & 1;
    let mut y_bytes = *pk;
    y_bytes[31] &= 0x7f;
    let Some(y) = fe_from_canonical_bytes(&y_bytes) else {
        return false;
    };
    let p_minus_1 = fe_sub(&FE_ZERO, &FE_ONE);
    if fe_eq(&y, &FE_ZERO) || fe_eq(&y, &FE_ONE) || fe_eq(&y, &p_minus_1) {
        return false;
    }

    let (d, sqrt_m1) = ed25519_curve_consts();
    let y2 = fe_sq(&y);
    let u = fe_sub(&y2, &FE_ONE); // y^2 - 1
    let v = fe_add(&fe_mul(d, &y2), &FE_ONE); // d * y^2 + 1
    if fe_eq(&v, &FE_ZERO) {
        return false;
    }

    // Candidate root x = u * v^3 * (u * v^7)^((p - 5) / 8) mod p
    let v2 = fe_sq(&v);
    let v3 = fe_mul(&v2, &v);
    let v7 = fe_mul(&fe_sq(&v3), &v);
    let uv3 = fe_mul(&u, &v3);
    let uv7 = fe_mul(&u, &v7);
    let mut x = fe_mul(&uv3, &fe_pow_2_252_minus_3(&uv7));

    let vx2 = fe_mul(&v, &fe_sq(&x));
    let neg_u = fe_sub(&FE_ZERO, &u);
    if !fe_eq(&vx2, &u) {
        if fe_eq(&vx2, &neg_u) {
            x = fe_mul(&x, sqrt_m1);
        } else {
            return false;
        }
    }

    let x_bytes = fe_to_canonical_bytes(x);
    !(x_bytes == [0u8; 32] && x_0 == 1)
}

fn is_openssh_ed25519_pubkey_wire_b64(s: &str) -> bool {
    if !(66..=72).contains(&s.len()) || !s.starts_with("AAAAC3NzaC1lZDI1NTE5AAAA") {
        return false;
    }
    let Ok(decoded) = STANDARD
        .decode(s.as_bytes())
        .or_else(|_| STANDARD_NO_PAD.decode(s.as_bytes()))
    else {
        return false;
    };
    // Exact RFC 8709 OpenSSH Ed25519 public key wire layout:
    // u32(11) || "ssh-ed25519" || u32(32) || 32-byte raw Ed25519 public key (51 bytes total).
    if decoded.len() != 51
        || &decoded[0..19] != b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00 "
        || is_printable_text(&decoded[19..]).is_some()
    {
        return false;
    }
    let Ok(pk): Result<[u8; 32], _> = decoded[19..51].try_into() else {
        return false;
    };
    is_valid_ed25519_public_key_bytes(&pk)
}

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn adler32_rfc1950(bytes: &[u8]) -> u32 {
    let mut s1 = 1u32;
    let mut s2 = 0u32;
    for &b in bytes {
        s1 = (s1 + (b as u32)) % 65_521;
        s2 = (s2 + s1) % 65_521;
    }
    (s2 << 16) | s1
}

struct BitReader<'a> {
    data: &'a [u8],
    bit_pos: usize,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, bit_pos: 0 }
    }

    fn next_bit(&mut self) -> Option<u32> {
        let byte_idx = self.bit_pos >> 3;
        if byte_idx >= self.data.len() {
            return None;
        }
        let bit = ((self.data[byte_idx] >> (self.bit_pos & 7)) & 1) as u32;
        self.bit_pos += 1;
        Some(bit)
    }

    fn read_bits_le(&mut self, count: u8) -> Option<usize> {
        let mut val = 0usize;
        for i in 0..count {
            val |= (self.next_bit()? as usize) << i;
        }
        Some(val)
    }

    fn read_bits_msb(&mut self, count: u8) -> Option<usize> {
        let mut val = 0usize;
        for _ in 0..count {
            val = (val << 1) | (self.next_bit()? as usize);
        }
        Some(val)
    }

    fn align_to_byte(&mut self) {
        let rem = self.bit_pos & 7;
        if rem != 0 {
            self.bit_pos += 8 - rem;
        }
    }

    fn read_aligned_bytes(&mut self, len: usize) -> Option<&'a [u8]> {
        self.align_to_byte();
        let start = self.bit_pos >> 3;
        let end = start.checked_add(len)?;
        if end > self.data.len() {
            return None;
        }
        self.bit_pos = end << 3;
        Some(&self.data[start..end])
    }

    fn decode_fixed_lit_len(&mut self) -> Option<usize> {
        let mut code = self.read_bits_msb(7)?;
        if code <= 0b001_0111 {
            return Some(256 + code);
        }
        code = (code << 1) | (self.next_bit()? as usize);
        if (0b0011_0000..=0b1011_1111).contains(&code) {
            return Some(code - 0b0011_0000);
        }
        if (0b1100_0000..=0b1100_0111).contains(&code) {
            return Some(280 + (code - 0b1100_0000));
        }
        code = (code << 1) | (self.next_bit()? as usize);
        if (0b1_1001_0000..=0b1_1111_1111).contains(&code) {
            return Some(144 + (code - 0b1_1001_0000));
        }
        None
    }
}

/// Bounded zero-dependency RFC 1951 Stored (`BTYPE=00`) + Fixed-Huffman (`BTYPE=01`) inflator
/// for tiny PNG `IDAT` payloads (`<= 32` compressed bytes).
fn inflate_tiny_rfc1951(deflate: &[u8], max_out: usize) -> Option<Vec<u8>> {
    const LENGTH_BASE: [usize; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LENGTH_EXTRA: [u8; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_BASE: [usize; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
        2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DIST_EXTRA: [u8; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];

    let mut br = BitReader::new(deflate);
    let mut out = Vec::with_capacity(max_out.min(256));

    loop {
        let bfinal = br.next_bit()?;
        let btype = br.read_bits_le(2)?;
        match btype {
            0 => {
                let hdr = br.read_aligned_bytes(4)?;
                let len = u16::from_le_bytes([hdr[0], hdr[1]]) as usize;
                let nlen = u16::from_le_bytes([hdr[2], hdr[3]]) as usize;
                if (len ^ nlen) != 0xFFFF || out.len().saturating_add(len) > max_out {
                    return None;
                }
                let raw = br.read_aligned_bytes(len)?;
                out.extend_from_slice(raw);
            }
            1 => loop {
                let sym = br.decode_fixed_lit_len()?;
                if sym < 256 {
                    if out.len() >= max_out {
                        return None;
                    }
                    out.push(sym as u8);
                } else if sym == 256 {
                    break;
                } else if sym <= 285 {
                    let l_idx = sym - 257;
                    let length = LENGTH_BASE[l_idx] + br.read_bits_le(LENGTH_EXTRA[l_idx])?;
                    let d_idx = br.read_bits_msb(5)?;
                    if d_idx >= 30 {
                        return None;
                    }
                    let dist = DIST_BASE[d_idx] + br.read_bits_le(DIST_EXTRA[d_idx])?;
                    if dist == 0 || dist > out.len() || out.len().saturating_add(length) > max_out {
                        return None;
                    }
                    for _ in 0..length {
                        let b = out[out.len() - dist];
                        out.push(b);
                    }
                } else {
                    return None;
                }
            },
            _ => return None,
        }
        if bfinal == 1 {
            break;
        }
    }

    // Ensure no trailing unconsumed non-zero smuggling bytes remain after the final block.
    br.align_to_byte();
    if (br.bit_pos >> 3) != deflate.len() {
        return None;
    }
    Some(out)
}

fn verify_png_scanlines(
    raw: &[u8],
    width: usize,
    height: usize,
    bpp: usize,
    interlace: u8,
) -> bool {
    if interlace == 0 {
        let row_stride = 1 + (width * bpp).div_ceil(8);
        let expected = match height.checked_mul(row_stride) {
            Some(n) => n,
            None => return false,
        };
        if raw.len() != expected {
            return false;
        }
        for row in raw.chunks_exact(row_stride) {
            if row[0] > 4 {
                return false;
            }
        }
        true
    } else if interlace == 1 {
        const ADAM7: [(usize, usize, usize, usize); 7] = [
            (0, 8, 0, 8),
            (4, 8, 0, 8),
            (0, 4, 4, 8),
            (2, 4, 0, 4),
            (0, 2, 2, 4),
            (1, 2, 0, 2),
            (0, 1, 1, 2),
        ];
        let mut cursor = 0usize;
        for (x0, dx, y0, dy) in ADAM7 {
            if width <= x0 || height <= y0 {
                continue;
            }
            let pw = (width - x0).div_ceil(dx);
            let ph = (height - y0).div_ceil(dy);
            let stride = 1 + (pw * bpp).div_ceil(8);
            let pass_bytes = match ph.checked_mul(stride) {
                Some(n) => n,
                None => return false,
            };
            let Some(end) = cursor.checked_add(pass_bytes) else {
                return false;
            };
            if end > raw.len() {
                return false;
            }
            for row in raw[cursor..end].chunks_exact(stride) {
                if row[0] > 4 {
                    return false;
                }
            }
            cursor = end;
        }
        cursor == raw.len()
    } else {
        false
    }
}

fn is_chunk_verified_small_png_b64(s: &str) -> bool {
    // Raw PNG <= 96 bytes encodes to <= 128 Base64 characters.
    if !s.starts_with("iVBORw0KGgo") || s.len() > 136 {
        return false;
    }
    let Ok(bytes) = STANDARD
        .decode(s.as_bytes())
        .or_else(|_| STANDARD_NO_PAD.decode(s.as_bytes()))
    else {
        return false;
    };
    // Minimum valid PNG: 8-byte signature + 25-byte IHDR + 12-byte IDAT + 12-byte IEND = 57 bytes.
    // Strictly cap raw PNG <= 96 bytes and IDAT <= 32 bytes so secrets cannot be smuggled.
    if !(57..=96).contains(&bytes.len()) || is_printable_text(&bytes).is_some() {
        return false;
    }
    if &bytes[0..8] != b"\x89PNG\r\n\x1a\n" {
        return false;
    }
    let mut pos = 8usize;
    let mut saw_ihdr = false;
    let mut saw_plte = false;
    let mut saw_idat = false;
    let mut saw_iend = false;
    let mut width = 0usize;
    let mut height = 0usize;
    let mut bit_depth = 0u8;
    let mut color_type = 0u8;
    let mut bpp = 0usize;
    let mut interlace = 0u8;
    let mut idat_stream: Vec<u8> = Vec::with_capacity(32);

    while pos + 12 <= bytes.len() {
        let len = u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]])
            as usize;
        let ctype = &bytes[pos + 4..pos + 8];
        let next = match pos.checked_add(12).and_then(|p| p.checked_add(len)) {
            Some(n) if n <= bytes.len() => n,
            _ => return false,
        };
        let crc_offset = pos + 8 + len;
        let expected_crc = crc32_ieee(&bytes[pos + 4..crc_offset]);
        let actual_crc = u32::from_be_bytes([
            bytes[crc_offset],
            bytes[crc_offset + 1],
            bytes[crc_offset + 2],
            bytes[crc_offset + 3],
        ]);
        if actual_crc != expected_crc {
            return false;
        }
        let cdata = &bytes[pos + 8..crc_offset];

        if !saw_ihdr {
            if ctype != b"IHDR" || len != 13 {
                return false;
            }
            let w = u32::from_be_bytes([cdata[0], cdata[1], cdata[2], cdata[3]]) as usize;
            let h = u32::from_be_bytes([cdata[4], cdata[5], cdata[6], cdata[7]]) as usize;
            if !(1..=64).contains(&w) || !(1..=64).contains(&h) {
                return false;
            }
            bit_depth = cdata[8];
            color_type = cdata[9];
            let compression = cdata[10];
            let filter = cdata[11];
            interlace = cdata[12];
            if compression != 0 || filter != 0 || interlace > 1 {
                return false;
            }
            bpp = match (color_type, bit_depth) {
                (0, 1 | 2 | 4 | 8 | 16) => bit_depth as usize,
                (2, 8 | 16) => 3 * (bit_depth as usize),
                (3, 1 | 2 | 4 | 8) => bit_depth as usize,
                (4, 8 | 16) => 2 * (bit_depth as usize),
                (6, 8 | 16) => 4 * (bit_depth as usize),
                _ => return false,
            };
            width = w;
            height = h;
            saw_ihdr = true;
        } else {
            // Strictly allow ONLY essential PNG chunks: `PLTE` (indexed color_type == 3,
            // once before IDAT, bounded <= 48 bytes / 16 RGB entries), `IDAT` (<= 32 bytes),
            // and `IEND`. All ancillary chunks (`cHRM`, `pHYs`, `bKGD`, `sRGB`, `gAMA`, `tRNS`,
            // `tEXt`, `zTXt`, `iTXt`, etc.) are rejected fail-closed to prevent covert smuggling.
            match ctype {
                b"PLTE" => {
                    if color_type != 3
                        || saw_plte
                        || saw_idat
                        || !(3..=48).contains(&len)
                        || !len.is_multiple_of(3)
                        || (len / 3) > (1usize << bit_depth)
                    {
                        return false;
                    }
                    saw_plte = true;
                }
                b"IDAT" => {
                    if idat_stream.len().saturating_add(len) > 32 {
                        return false;
                    }
                    idat_stream.extend_from_slice(cdata);
                    saw_idat = true;
                }
                b"IEND" => {
                    if len != 0 || next != bytes.len() {
                        return false;
                    }
                    saw_iend = true;
                    break;
                }
                _ => return false,
            }
        }
        pos = next;
    }

    if !(saw_ihdr && saw_idat && saw_iend) || (color_type == 3 && !saw_plte) {
        return false;
    }
    if !(7..=32).contains(&idat_stream.len()) {
        return false;
    }

    // RFC 1950 zlib stream header + deflate + Adler-32 integrity check.
    let cmf = idat_stream[0];
    let flg = idat_stream[1];
    if (cmf & 0x0f) != 8
        || (cmf >> 4) > 7
        || (flg & 0x20) != 0
        || !(((cmf as u16) << 8) | (flg as u16)).is_multiple_of(31)
    {
        return false;
    }

    let max_scanline_bytes = height.saturating_mul(1 + (width * bpp).div_ceil(8)) + 64;
    if max_scanline_bytes > 33_000 {
        return false;
    }
    let deflate_slice = &idat_stream[2..idat_stream.len() - 4];
    let Some(decompressed) = inflate_tiny_rfc1951(deflate_slice, max_scanline_bytes) else {
        return false;
    };
    let adler_offset = idat_stream.len() - 4;
    let expected_adler = u32::from_be_bytes([
        idat_stream[adler_offset],
        idat_stream[adler_offset + 1],
        idat_stream[adler_offset + 2],
        idat_stream[adler_offset + 3],
    ]);
    if adler32_rfc1950(&decompressed) != expected_adler {
        return false;
    }
    verify_png_scanlines(&decompressed, width, height, bpp, interlace)
}

pub fn classify_benign_non_secret_artifact(s: &str) -> Option<BenignArtifactKind> {
    if has_known_secret_prefix(s) {
        return None;
    }
    if is_non_printable_lower_hex_digest(s, 40)
        || is_non_printable_lower_hex_digest(s, 64)
        || is_git_hex_rev_range(s)
    {
        return Some(BenignArtifactKind::HexDigestOrRevRange);
    }
    if is_sri_binary_integrity_hash(s) {
        return Some(BenignArtifactKind::SriIntegrityHash);
    }
    if is_openssh_ed25519_pubkey_wire_b64(s) {
        return Some(BenignArtifactKind::OpenSshEd25519Pubkey);
    }
    if is_chunk_verified_small_png_b64(s) {
        return Some(BenignArtifactKind::SmallVerifiedPng);
    }
    None
}

/// Checks whether the surrounding request strings contain matching benign structured context
/// (e.g. Git/Cargo/OCI digest metadata, npm SRI lockfile fields, SSH `ssh-ed25519` / `known_hosts`
/// inventory fields, or `image/png` / `favicon` context). Bare standalone ciphertext blobs or
/// generic JSON fields (`data`, `frag`, `chunk`, `payload`, `text`, etc.) NEVER qualify.
pub fn request_has_artifact_context(
    kind: BenignArtifactKind,
    current_strings: &[String],
    artifact: &str,
) -> bool {
    current_strings.iter().any(|raw| {
        let s = raw.trim();
        if s.is_empty() || s == artifact || s.contains(artifact) {
            return false;
        }
        let lc = s.to_ascii_lowercase();
        match kind {
            BenignArtifactKind::HexDigestOrRevRange => {
                lc.contains("checksum")
                    || lc.contains("commit")
                    || lc.contains("revrange")
                    || lc.contains("sha256:")
                    || lc.contains("sha1:")
                    || lc == "digest"
                    || lc.contains("refs/heads/")
                    || lc.contains("refs/tags/")
                    || lc.contains("git-receive-pack")
                    || lc.contains("git-upload-pack")
                    || lc.contains("diff --git")
                    || lc.contains("crates.io-index")
                    || lc.contains("application/vnd.oci.")
                    || lc.contains("application/vnd.docker.")
            }
            BenignArtifactKind::SriIntegrityHash => {
                lc == "integrity"
                    || lc.contains("sri")
                    || lc == "lockfileversion"
                    || lc.contains("package-lock")
                    || lc.contains("registry.npmjs.org")
            }
            BenignArtifactKind::OpenSshEd25519Pubkey => {
                s.contains("ssh-ed25519 ")
                    || lc.contains("known_hosts")
                    || lc.contains("knownhosts")
                    || lc == "stricthostkeychecking"
            }
            BenignArtifactKind::SmallVerifiedPng => {
                lc.contains("data:image/png;base64,")
                    || lc.contains("image/png")
                    || lc.contains("favicon")
                    || lc.contains("pngicon")
            }
        }
    })
}

/// Strictly validates well-known non-secret binary developer/home artifacts (Git 40-hex SHA-1,
/// Cargo/OCI 64-hex SHA-256, Git `a..b` hex ranges, npm `sha256-/sha384-/sha512-` binary SRI
/// digests, curve-verified 51-byte `ssh-ed25519` public keys, and CRC-32/zlib/Adler-32 verified
/// tiny PNG Base64 icons). Note that `analyze_stealth` additionally requires matching structured
/// request context and enforces strict per-request and cross-request persistent quotas.
pub fn is_benign_non_secret_artifact(s: &str) -> bool {
    classify_benign_non_secret_artifact(s).is_some()
}

fn is_known_short_api_hump(lc: &str) -> bool {
    matches!(
        lc,
        "id" | "ms"
            | "ns"
            | "us"
            | "ts"
            | "by"
            | "to"
            | "in"
            | "on"
            | "at"
            | "of"
            | "or"
            | "as"
            | "is"
            | "ip"
            | "os"
            | "db"
            | "ui"
            | "io"
            | "tx"
            | "rx"
            | "kb"
            | "mb"
            | "gb"
            | "tb"
            | "ci"
            | "cd"
            | "pr"
            | "ca"
            | "ok"
            | "fs"
            | "vm"
            | "go"
            | "up"
            | "no"
            | "do"
            | "if"
            | "pct"
            | "sec"
            | "src"
            | "dst"
            | "msg"
            | "err"
            | "req"
            | "res"
            | "cfg"
            | "env"
            | "ctx"
            | "dir"
            | "key"
            | "val"
            | "url"
            | "uri"
            | "api"
            | "svc"
            | "jwt"
            | "mcp"
            | "tls"
            | "ssl"
            | "dns"
            | "tcp"
            | "udp"
            | "rpc"
            | "sql"
            | "tsx"
            | "jsx"
            | "xml"
            | "yml"
            | "log"
            | "tag"
            | "run"
            | "job"
            | "pod"
            | "mem"
            | "cpu"
            | "net"
            | "hex"
            | "b64"
            | "max"
            | "min"
            | "avg"
            | "sum"
            | "cnt"
            | "len"
            | "num"
            | "idx"
            | "ver"
            | "rev"
            | "sha"
            | "cdn"
            | "rtt"
            | "uuid"
            | "ulid"
            | "sri"
            | "png"
            | "raw"
            | "alg"
            | "mac"
            | "lan"
            | "wan"
            | "vpn"
            | "ssh"
            | "git"
            | "oci"
            | "pkg"
            | "dep"
            | "cmd"
            | "arg"
            | "opt"
            | "ack"
            | "syn"
            | "fin"
            | "rst"
            | "ttl"
            | "mtu"
            | "mss"
    )
}

fn is_camel_or_pascal_identifier(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 5 || b.len() > 40 || !b.iter().all(u8::is_ascii_alphanumeric) {
        return false;
    }
    if !b[0].is_ascii_alphabetic() {
        return false;
    }
    // Split into humps on uppercase boundaries (camelCase or PascalCase) and verify every hump
    // looks like a natural word or a known short API/metric token (`p50Ms`, `sha256Hex`, `UserProfile`).
    let mut humps: Vec<&str> = Vec::new();
    let mut start = 0usize;
    for i in 1..b.len() {
        if b[i].is_ascii_uppercase() {
            humps.push(&s[start..i]);
            start = i;
        }
    }
    humps.push(&s[start..]);
    if !(2..=6).contains(&humps.len()) {
        return false;
    }
    let mut digit_humps = 0usize;
    let mut has_substantial_word = false;
    for (idx, h) in humps.iter().enumerate() {
        let hb = h.as_bytes();
        if hb.len() < 2 {
            // Allow single-letter lowercase prefix on the leading hump only (e.g. `xAppleRequestUuid`, `iCloudSync`).
            if idx == 0 && hb.len() == 1 && hb[0].is_ascii_lowercase() && humps.len() >= 2 {
                continue;
            }
            return false;
        }
        let lc = h.to_ascii_lowercase();
        if hb.iter().any(u8::is_ascii_digit) {
            digit_humps += 1;
            if digit_humps > 1 || !is_lower_word_with_short_digits(&lc) {
                return false;
            }
        } else {
            if !hb[1..].iter().all(u8::is_ascii_lowercase) {
                return false;
            }
            if hb.len() <= 3 {
                if !is_known_short_api_hump(&lc) && !lc.bytes().any(is_ascii_vowel) {
                    return false;
                }
                // Even 2-char vowel humps like `Um`/`Za` require a known API hump when total length <= 8
                if hb.len() == 2 && !is_known_short_api_hump(&lc) {
                    return false;
                }
            } else if !looks_like_natural_alpha_word(h) {
                return false;
            } else {
                has_substantial_word = true;
            }
        }
    }
    // Require either a >=4-char natural word hump, or a known short metric/API pattern like `p50Ms`/`p99Ms`/`getId`.
    has_substantial_word
        || humps.iter().all(|h| {
            let lc = h.to_ascii_lowercase();
            is_known_short_api_hump(&lc)
                || (h.as_bytes().iter().any(u8::is_ascii_digit)
                    && is_lower_word_with_short_digits(&lc))
        })
}

fn is_rfc6838_mime_type(s: &str) -> bool {
    let Some((top, sub)) = s.split_once('/') else {
        return false;
    };
    if !matches!(
        top,
        "application" | "text" | "image" | "audio" | "video" | "multipart" | "font" | "model"
    ) {
        return false;
    }
    !sub.is_empty()
        && sub.len() <= 64
        && sub.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'+')
        })
}

/// Maximum distinct RFC 4122 UUIDs / Crockford ULIDs exempted from Shannon entropy accounting per request.
/// Prevents covert-channel exfiltration by packing arbitrary 128-bit payloads as UUID/ULID lists.
pub const MAX_EXEMPT_UUIDS_PER_REQUEST: usize = 4;

/// Maximum distinct verified non-secret binary digests / public keys / PNG icons exempted per request.
pub const MAX_EXEMPT_ARTIFACTS_PER_REQUEST: usize = 4;

/// Maximum distinct structured benign tokens exempted from Shannon entropy accounting per request.
/// Counting distinct tokens allows large/deeply-nested business JSON with repeated enums/statuses
/// while still capping high-cardinality dictionary/token stuffing channels.
pub const MAX_EXEMPT_TOKENS_PER_REQUEST: usize = 64;

/// Returns `true` when `s` is clearly a benign structured business/API token
/// (plain English/ASCII word, `snake_case`, `kebab-case`, `camelCase`, `UPPER_SNAKE_CASE`,
/// uppercase status/verb word, RFC 4122 UUID, ISO date, semver, RFC 6838 MIME type, URL path,
/// or structured run ID) that should NOT consume the covert-channel Shannon entropy budget.
///
/// NOTE: Sliding-window reassembly and recursive DLP decoding (`Phase 1` & `Phase 2`)
/// still inspect all strings regardless of this function, and `analyze_stealth` enforces
/// per-request exemption caps (`MAX_EXEMPT_UUIDS_PER_REQUEST`, `MAX_EXEMPT_TOKENS_PER_REQUEST`).
pub fn is_benign_structured_token(s: &str) -> bool {
    if s.len() < 4 || s.len() > 80 {
        return false;
    }
    if has_known_secret_prefix(s) {
        return false;
    }
    if is_rfc6838_mime_type(s) {
        return true;
    }
    // Never exempt tokens with percent-encoding or `+`.
    if s.bytes().any(|b| matches!(b, b'%' | b'+')) {
        return false;
    }
    // Allow simple structured `key=value` capability flags (never Base64/Base32 `=` padding at end).
    if let Some((lhs, rhs)) = s.split_once('=') {
        if !lhs.is_empty()
            && !rhs.is_empty()
            && !rhs.contains('=')
            && (lhs.len() <= 3 || is_benign_structured_token(lhs))
            && (rhs.bytes().all(|b| b.is_ascii_digit())
                || (rhs.len() <= 3 && rhs.bytes().all(|b| b.is_ascii_lowercase()))
                || is_benign_structured_token(rhs))
        {
            return true;
        }
        return false;
    }
    if s.len() <= 16 && s.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    if is_rfc4122_uuid(s) || is_crockford_ulid(s) || is_iso_date(s) || is_semver_like(s) {
        return true;
    }
    if is_lower_word_with_short_digits(s) || is_standalone_upper_code_with_digits(s) {
        return true;
    }
    // Plain lowercase word (e.g. "sync", "completed", "assistant", "catalog") or leading-underscore service/mDNS label (e.g. "_airplay", "_veilproxy")
    if s.len() <= 20
        && s.bytes().all(|b| b.is_ascii_lowercase())
        && looks_like_natural_alpha_word(s)
    {
        return true;
    }
    if let Some(rest) = s.strip_prefix('_') {
        if (3..=20).contains(&rest.len())
            && rest.bytes().all(|b| b.is_ascii_lowercase())
            && looks_like_natural_alpha_word(rest)
        {
            return true;
        }
    }
    // Plain uppercase status/verb enum word without digits (e.g. "POST", "COMPLETED", "APPROVED")
    if s.len() <= 20
        && s.bytes().all(|b| b.is_ascii_uppercase())
        && looks_like_natural_alpha_word(s)
    {
        return true;
    }
    // TitleCase word (e.g. "Success", "Pending", "Tokyo", "Assistant")
    let b = s.as_bytes();
    if s.len() <= 20
        && b[0].is_ascii_uppercase()
        && b[1..].iter().all(u8::is_ascii_lowercase)
        && looks_like_natural_alpha_word(s)
    {
        return true;
    }
    // Strict camelCase / PascalCase identifier without digits/symbols (e.g. "requestId", "UserProfile")
    if is_camel_or_pascal_identifier(s) {
        return true;
    }
    // UPPER_SNAKE_CASE enum constant (contains `_`; never valid Base32/Hex)
    if s.contains('_') && !s.contains('-') && !s.contains('/') && !s.contains('.') {
        let segs: Vec<&str> = s.split('_').collect();
        if (2..=8).contains(&segs.len())
            && segs.iter().all(|seg| {
                !seg.is_empty()
                    && seg.len() <= 20
                    && ((seg.bytes().all(|c| c.is_ascii_uppercase())
                        && looks_like_natural_alpha_word(seg))
                        || is_upper_code_with_opt_digits(seg)
                        || (seg.len() <= 6 && seg.bytes().all(|c| c.is_ascii_digit())))
            })
        {
            return true;
        }
    }
    // Delimited structured identifier / MIME type / API path / model name / structured ID
    // (e.g. "public_synthetic_catalog", "gpt-4o-mini", "text/event-stream",
    //  "/v1/benign/op/C2-S0-ep01-op01", "api.openai.com")
    let has_delim = s.bytes().any(|c| matches!(c, b'_' | b'-' | b'.' | b'/'));
    if has_delim && !s.contains("..") {
        let trimmed = s.trim_matches(|c| matches!(c, '/' | '_' | '.'));
        let segs: Vec<&str> = trimmed
            .split(['_', '-', '.', '/'])
            .filter(|seg| !seg.is_empty())
            .collect();
        if (2..=10).contains(&segs.len()) && segs.iter().all(|seg| seg.len() <= 24) {
            let allow_upper_code = s.contains('-') || s.contains('/') || s.contains('.');
            let all_benign_segs = segs.iter().all(|seg| {
                let lc_seg = seg.to_ascii_lowercase();
                (seg.bytes().all(|c| c.is_ascii_lowercase()) && looks_like_natural_alpha_word(seg))
                    || (seg.len() <= 6 && seg.bytes().all(|c| c.is_ascii_digit()))
                    || is_lower_word_with_short_digits(seg)
                    || (seg.as_bytes()[0].is_ascii_uppercase()
                        && seg.as_bytes()[1..]
                            .iter()
                            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
                        && is_lower_word_with_short_digits(&lc_seg))
                    || is_camel_or_pascal_identifier(seg)
                    || (seg.len() <= 20
                        && seg.as_bytes()[0].is_ascii_uppercase()
                        && seg.as_bytes()[1..].iter().all(u8::is_ascii_lowercase)
                        && looks_like_natural_alpha_word(seg))
                    || (allow_upper_code && is_upper_code_with_opt_digits(seg))
            });
            if all_benign_segs {
                return true;
            }
        }
    }
    false
}

fn is_english_stopword(w: &str) -> bool {
    matches!(
        w,
        "a" | "an"
            | "the"
            | "and"
            | "or"
            | "but"
            | "if"
            | "in"
            | "on"
            | "at"
            | "to"
            | "of"
            | "for"
            | "with"
            | "by"
            | "from"
            | "as"
            | "is"
            | "are"
            | "was"
            | "were"
            | "be"
            | "been"
            | "have"
            | "has"
            | "had"
            | "do"
            | "does"
            | "did"
            | "will"
            | "would"
            | "can"
            | "could"
            | "should"
            | "not"
            | "no"
            | "this"
            | "that"
            | "these"
            | "those"
            | "it"
            | "its"
            | "we"
            | "you"
            | "they"
            | "all"
            | "any"
            | "more"
            | "when"
            | "where"
            | "which"
            | "who"
            | "how"
            | "into"
            | "after"
            | "before"
            | "between"
            | "under"
            | "over"
            | "must"
            | "may"
            | "than"
            | "then"
            | "so"
            | "up"
            | "out"
            | "only"
            | "also"
    )
}

/// Estimate covert-channel bits carried by dictionary / mnemonic / word-list steganography
/// (e.g. BIP-39 / Diceware style sequences of >= 12 distinct lowercase ASCII words with no
/// sentence punctuation and minimal grammatical stopwords). Normal English/Japanese prose,
/// Markdown, and source code contain punctuation, mixed case, digits, or stopwords and return 0.
fn dictionary_stego_entropy_bits(strings: &[String]) -> (f64, usize) {
    let mut bits = 0.0f64;
    let mut bytes = 0usize;

    // 1. Single string carrying a space/comma-separated mnemonic / word-list sequence
    for s in strings {
        let trimmed = s.trim();
        if trimmed.len() < 48 || trimmed.contains('\n') {
            continue;
        }
        // Real prose/code/markdown has sentence punctuation or symbols; mnemonic lists do not.
        if trimmed
            .bytes()
            .any(|b| !b.is_ascii_lowercase() && !matches!(b, b' ' | b',' | b'-'))
        {
            continue;
        }
        let words: Vec<&str> = trimmed
            .split([' ', ',', '-'])
            .filter(|w| !w.is_empty())
            .collect();
        if words.len() >= 12 && words.iter().all(|w| (3..=14).contains(&w.len())) {
            let unique: BTreeSet<&str> = words.iter().copied().collect();
            let stop_count = words.iter().filter(|w| is_english_stopword(w)).count();
            // High uniqueness (>= 85%) and virtually zero English grammar stopwords (<= 10%)
            if unique.len() * 100 >= words.len() * 85 && stop_count * 10 <= words.len() {
                // ~10 bits per dictionary word (conservative lower bound of BIP-39 11 bits/word)
                bits += (unique.len() as f64) * 10.0;
                bytes += trimmed.len();
            }
        }
    }

    // 2. JSON array/object packing >= 12 distinct standalone pure-lowercase dictionary words
    let standalone_words: Vec<&str> = strings
        .iter()
        .map(|s| s.trim())
        .filter(|s| {
            (4..=14).contains(&s.len())
                && s.bytes().all(|b| b.is_ascii_lowercase())
                && !is_common_json_key(s)
                && !is_known_schema_or_protocol_word(s)
                && !is_english_stopword(s)
        })
        .collect();
    if standalone_words.len() >= 12 {
        let unique: BTreeSet<&str> = standalone_words.iter().copied().collect();
        if unique.len() >= 12 && unique.len() * 100 >= standalone_words.len() * 85 {
            bits += (unique.len() as f64) * 10.0;
            bytes += unique.iter().map(|w| w.len()).sum::<usize>();
        }
    }

    (bits, bytes)
}

fn is_known_schema_or_protocol_word(s: &str) -> bool {
    matches!(
        s,
        "action"
            | "active"
            | "address"
            | "agent"
            | "alpn"
            | "apple"
            | "arch"
            | "architecture"
            | "asset"
            | "assets"
            | "attempt"
            | "attempts"
            | "audit"
            | "auth"
            | "author"
            | "authors"
            | "backoff"
            | "backup"
            | "base"
            | "binary"
            | "blob"
            | "body"
            | "bonjour"
            | "branch"
            | "build"
            | "bytes"
            | "cache"
            | "cargo"
            | "categories"
            | "category"
            | "cert"
            | "channel"
            | "check"
            | "checks"
            | "checksum"
            | "claims"
            | "client"
            | "cloud"
            | "cluster"
            | "code"
            | "command"
            | "commands"
            | "comment"
            | "commit"
            | "committer"
            | "compiler"
            | "component"
            | "config"
            | "connected"
            | "connection"
            | "container"
            | "context"
            | "correlation"
            | "count"
            | "crate"
            | "crates"
            | "created"
            | "custom"
            | "daemon"
            | "darwin"
            | "database"
            | "date"
            | "debug"
            | "default"
            | "dependencies"
            | "dependency"
            | "deploy"
            | "description"
            | "destination"
            | "detail"
            | "details"
            | "device"
            | "dhcp"
            | "diagnostic"
            | "diagnostics"
            | "diff"
            | "digest"
            | "disabled"
            | "dns"
            | "docker"
            | "docs"
            | "document"
            | "documentation"
            | "domain"
            | "download"
            | "duration"
            | "edition"
            | "email"
            | "enabled"
            | "encoding"
            | "endpoint"
            | "endpoints"
            | "engine"
            | "engines"
            | "entries"
            | "entry"
            | "environment"
            | "error"
            | "errors"
            | "ethernet"
            | "event"
            | "events"
            | "expires"
            | "fallback"
            | "family"
            | "favicon"
            | "feature"
            | "features"
            | "field"
            | "file"
            | "files"
            | "filter"
            | "fingerprint"
            | "flags"
            | "format"
            | "frame"
            | "frames"
            | "gateway"
            | "grant"
            | "grants"
            | "group"
            | "handover"
            | "hash"
            | "head"
            | "header"
            | "headers"
            | "health"
            | "healthy"
            | "height"
            | "home"
            | "homepage"
            | "host"
            | "hostname"
            | "http"
            | "https"
            | "icloud"
            | "icon"
            | "image"
            | "index"
            | "info"
            | "install"
            | "integrity"
            | "interface"
            | "interfaces"
            | "inventory"
            | "issuer"
            | "item"
            | "items"
            | "jitter"
            | "json"
            | "jwks"
            | "keepalive"
            | "kernel"
            | "keys"
            | "keywords"
            | "kind"
            | "known"
            | "label"
            | "labels"
            | "lang"
            | "language"
            | "latency"
            | "launchd"
            | "layer"
            | "layers"
            | "lease"
            | "level"
            | "license"
            | "limit"
            | "line"
            | "link"
            | "Linux"
            | "linux"
            | "listen"
            | "local"
            | "locale"
            | "location"
            | "lock"
            | "logs"
            | "loopback"
            | "loss"
            | "macos"
            | "main"
            | "manifest"
            | "mdns"
            | "media"
            | "memory"
            | "message"
            | "method"
            | "methods"
            | "metric"
            | "metrics"
            | "mime"
            | "mode"
            | "module"
            | "mount"
            | "namespace"
            | "network"
            | "node"
            | "none"
            | "normal"
            | "note"
            | "notes"
            | "notice"
            | "oauth"
            | "object"
            | "offline"
            | "openid"
            | "operation"
            | "optional"
            | "options"
            | "origin"
            | "output"
            | "owner"
            | "package"
            | "packages"
            | "packet"
            | "packets"
            | "page"
            | "params"
            | "parent"
            | "patch"
            | "path"
            | "paths"
            | "peer"
            | "pending"
            | "phone"
            | "platform"
            | "plist"
            | "policy"
            | "port"
            | "post"
            | "prefix"
            | "principal"
            | "private"
            | "probe"
            | "process"
            | "profile"
            | "project"
            | "protocol"
            | "provider"
            | "proxy"
            | "public"
            | "pull"
            | "push"
            | "quic"
            | "range"
            | "rate"
            | "ready"
            | "reason"
            | "reconnect"
            | "record"
            | "records"
            | "recovery"
            | "refs"
            | "region"
            | "registry"
            | "release"
            | "remote"
            | "repo"
            | "report"
            | "repository"
            | "request"
            | "requests"
            | "resolved"
            | "resource"
            | "response"
            | "result"
            | "results"
            | "retries"
            | "retry"
            | "revocation"
            | "rollback"
            | "route"
            | "router"
            | "rule"
            | "rules"
            | "runtime"
            | "rust"
            | "rustc"
            | "sample"
            | "schema"
            | "scope"
            | "scopes"
            | "script"
            | "search"
            | "section"
            | "security"
            | "server"
            | "service"
            | "services"
            | "size"
            | "sleep"
            | "snapshot"
            | "socket"
            | "source"
            | "span"
            | "spec"
            | "staging"
            | "start"
            | "state"
            | "stats"
            | "stdout"
            | "stderr"
            | "stream"
            | "streams"
            | "string"
            | "subject"
            | "subnet"
            | "success"
            | "summary"
            | "supported"
            | "switch"
            | "sync"
            | "table"
            | "tags"
            | "tarball"
            | "target"
            | "targets"
            | "task"
            | "team"
            | "telemetry"
            | "test"
            | "thread"
            | "throttle"
            | "ticket"
            | "time"
            | "timeout"
            | "title"
            | "tls"
            | "token"
            | "tokens"
            | "tools"
            | "total"
            | "trace"
            | "transport"
            | "tree"
            | "types"
            | "unit"
            | "update"
            | "updated"
            | "upload"
            | "upstream"
            | "userinfo"
            | "valid"
            | "value"
            | "values"
            | "variant"
            | "vendor"
            | "verify"
            | "version"
            | "volume"
            | "wake"
            | "warn"
            | "warning"
            | "warnings"
            | "webhook"
            | "width"
            | "wifi"
            | "window"
            | "worker"
            | "workload"
            | "workspace"
            | "zone"
    )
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

fn is_encoded_run_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_')
}

fn is_b64_20byte_non_printable(s: &str) -> bool {
    if !(27..=28).contains(&s.len()) {
        return false;
    }
    let Ok(decoded) = STANDARD
        .decode(s.as_bytes())
        .or_else(|_| STANDARD_NO_PAD.decode(s.as_bytes()))
    else {
        return false;
    };
    decoded.len() == 20 && is_printable_text(&decoded).is_none()
}

/// Strictly parses an OpenSSH hashed `known_hosts` Ed25519 entry:
/// `|1|<20B-b64-salt>|<20B-b64-mac> ssh-ed25519 <curve-verified-ed25519-pubkey>[ <comment>]`.
/// Returns `(hashed_host_token, salt_b64, mac_b64, pubkey_b64, trailing_comment)`.
fn parse_openssh_hashed_known_hosts_ed25519(s: &str) -> Option<(&str, &str, &str, &str, &str)> {
    if !s.starts_with("|1|") {
        return None;
    }
    let ws1 = s.find(char::is_whitespace)?;
    let host_tok = &s[..ws1];
    let mut parts = host_tok.split('|');
    if !parts.next()?.is_empty() || parts.next()? != "1" {
        return None;
    }
    let salt_b64 = parts.next()?;
    let mac_b64 = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if !is_b64_20byte_non_printable(salt_b64) || !is_b64_20byte_non_printable(mac_b64) {
        return None;
    }

    let after_host = s[ws1..].trim_start();
    let after_algo = after_host.strip_prefix("ssh-ed25519")?;
    if !after_algo.starts_with(char::is_whitespace) {
        return None;
    }
    let after_algo = after_algo.trim_start();
    let (pubkey_b64, trailing) = match after_algo.find(char::is_whitespace) {
        Some(idx) => (&after_algo[..idx], after_algo[idx..].trim_start()),
        None => (after_algo, ""),
    };
    if !is_openssh_ed25519_pubkey_wire_b64(pubkey_b64) {
        return None;
    }
    Some((host_tok, salt_b64, mac_b64, pubkey_b64, trailing))
}

/// Checks whether a `> 128`-byte encoded-character run is purely a benign `/`-delimited
/// URL or filesystem path composed solely of benign structured tokens (no `+` or `=`).
fn is_benign_long_structured_path(s: &str) -> bool {
    if s.len() <= 128 || s.len() > 512 || s.contains('+') || s.contains('=') || !s.contains('/') {
        return false;
    }
    let segs: Vec<&str> = s.split('/').filter(|seg| !seg.is_empty()).collect();
    if segs.len() < 3 || segs.len() > 24 {
        return false;
    }
    segs.iter().all(|seg| {
        (seg.len() <= 3
            && seg
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()))
            || is_benign_structured_token(seg)
    })
}

fn extract_encoded_entropy_runs(s: &str) -> Vec<&str> {
    let bytes = s.as_bytes();
    let mut runs = Vec::new();
    let mut start: Option<usize> = None;
    for (idx, &b) in bytes.iter().enumerate() {
        if is_encoded_run_byte(b) {
            if start.is_none() {
                start = Some(idx);
            }
        } else if let Some(st) = start.take() {
            if idx - st >= 16 {
                runs.push(&s[st..idx]);
            }
        }
    }
    if let Some(st) = start {
        if bytes.len() - st >= 16 {
            runs.push(&s[st..]);
        }
    }
    runs
}

/// Analyze current payload strings together with prior persistent window fragments.
pub fn analyze_stealth(
    scanner: &ScannerEngine,
    current_strings: &[String],
    prior_window: &VecDeque<String>,
) -> StealthAnalysis {
    analyze_stealth_with_budgets(
        scanner,
        current_strings,
        prior_window,
        MAX_EXEMPT_ARTIFACTS_PER_REQUEST,
        usize::MAX,
        MAX_EXEMPT_UUIDS_PER_REQUEST,
        usize::MAX,
    )
}

/// Analyze current payload strings with an explicit cross-request persistent artifact exemption
/// quota (`remaining_artifact_count`, `remaining_artifact_bytes`).
pub fn analyze_stealth_with_artifact_budget(
    scanner: &ScannerEngine,
    current_strings: &[String],
    prior_window: &VecDeque<String>,
    remaining_artifact_count: usize,
    remaining_artifact_bytes: usize,
) -> StealthAnalysis {
    analyze_stealth_with_budgets(
        scanner,
        current_strings,
        prior_window,
        remaining_artifact_count,
        remaining_artifact_bytes,
        MAX_EXEMPT_UUIDS_PER_REQUEST,
        usize::MAX,
    )
}

/// Analyze current payload strings with explicit cross-request persistent artifact AND UUID/ULID
/// exemption quotas.
///
/// Once the per-request cap (`MAX_EXEMPT_ARTIFACTS_PER_REQUEST` / `MAX_EXEMPT_UUIDS_PER_REQUEST`),
/// context requirement, or cross-request persistent quota is exhausted, any additional binary
/// digest / SRI / Ed25519 pubkey / PNG / UUID / ULID string is charged full covert Shannon
/// entropy bits & bytes. Strings `> 128` bytes or containing whitespace/punctuation delimiters
/// have contiguous encoded runs (`[A-Za-z0-9+/=\-_]{16,}`, sliced into 64-byte windows when
/// `> 128` bytes) extracted and passed through the exact same entropy & exemption pipeline.
pub fn analyze_stealth_with_budgets(
    scanner: &ScannerEngine,
    current_strings: &[String],
    prior_window: &VecDeque<String>,
    remaining_artifact_count: usize,
    remaining_artifact_bytes: usize,
    remaining_uuid_count: usize,
    remaining_uuid_bytes: usize,
) -> StealthAnalysis {
    analyze_stealth_with_budgets_and_dedup(
        scanner,
        current_strings,
        prior_window,
        remaining_artifact_count,
        remaining_artifact_bytes,
        remaining_uuid_count,
        remaining_uuid_bytes,
        None,
    )
}

/// Analyze current payload strings with explicit cross-request persistent artifact/UUID
/// exemption quotas AND optional per-destination O(1) bounded digest-LRU deduplication (Lv 71).
///
/// Context verification (`request_has_artifact_context`) is ALWAYS enforced on every request
/// even when a token's domain-separated SHA-256 digest matches the destination LRU cache.
#[allow(clippy::too_many_arguments)]
pub fn analyze_stealth_with_budgets_and_dedup(
    scanner: &ScannerEngine,
    current_strings: &[String],
    prior_window: &VecDeque<String>,
    remaining_artifact_count: usize,
    remaining_artifact_bytes: usize,
    remaining_uuid_count: usize,
    remaining_uuid_bytes: usize,
    dedup_lru: Option<&BoundedDigestLru>,
) -> StealthAnalysis {
    let fragments = extract_candidate_fragments(current_strings);
    let effective_artifact_cap = MAX_EXEMPT_ARTIFACTS_PER_REQUEST.min(remaining_artifact_count);
    let effective_uuid_cap = MAX_EXEMPT_UUIDS_PER_REQUEST.min(remaining_uuid_count);

    // Compute entropy over compact covert-like fragments (no spaces, code/encoded shape)
    // AND contiguous encoded runs extracted from `> 128`-byte or delimited strings.
    // Uses normalized entropy ratio `H / log2(min(len, 64))` so 4-char chunks
    // (whose theoretical max Shannon entropy is log2(4) = 2.0 bits/char) cannot
    // evade accounting under a fixed >2.0 threshold.
    struct EntropyAccounting<'a> {
        current_strings: &'a [String],
        effective_artifact_cap: usize,
        remaining_artifact_bytes: usize,
        effective_uuid_cap: usize,
        remaining_uuid_bytes: usize,
        dedup_lru: Option<&'a BoundedDigestLru>,
        total_bits: f64,
        high_entropy_bytes: usize,
        seen_exempt_uuids: BTreeSet<String>,
        exempted_uuid_bytes: usize,
        seen_dedup_hit_uuids: BTreeSet<[u8; 32]>,
        newly_exempt_uuid_digests: Vec<[u8; 32]>,
        dedup_hit_uuid_digests: Vec<[u8; 32]>,
        seen_exempt_artifacts: BTreeSet<String>,
        exempted_artifact_bytes: usize,
        seen_dedup_hit_artifacts: BTreeSet<[u8; 32]>,
        newly_exempt_artifact_digests: Vec<[u8; 32]>,
        dedup_hit_artifact_digests: Vec<[u8; 32]>,
        seen_exempt_tokens: BTreeSet<String>,
    }

    impl<'a> EntropyAccounting<'a> {
        fn try_exempt_artifact(&mut self, key: &str, byte_len: usize) -> bool {
            let digest = compute_exempt_token_digest(EXEMPT_KIND_ARTIFACT, key.as_bytes());
            if self.seen_exempt_artifacts.contains(key)
                || self.seen_dedup_hit_artifacts.contains(&digest)
            {
                return true;
            }
            // R1-03: Cap combined novel + LRU-hit distinct artifacts strictly at
            // `MAX_EXEMPT_ARTIFACTS_PER_REQUEST` (4) per request.
            if self.seen_exempt_artifacts.len() + self.seen_dedup_hit_artifacts.len()
                >= MAX_EXEMPT_ARTIFACTS_PER_REQUEST
            {
                return false;
            }
            let lru_hit = self.dedup_lru.is_some_and(|lru| lru.contains(&digest));
            let step = exempt_dedup_quota_step(
                false,
                true,
                lru_hit,
                byte_len as u64,
                self.seen_exempt_artifacts.len() as u64,
                self.exempted_artifact_bytes as u64,
                self.effective_artifact_cap as u64,
                self.remaining_artifact_bytes as u64,
                0,
                u64::MAX,
            );
            match step.decision {
                ExemptDedupDecision::ExemptHitZeroQuota => {
                    self.seen_dedup_hit_artifacts.insert(digest);
                    self.dedup_hit_artifact_digests.push(digest);
                    true
                }
                ExemptDedupDecision::ExemptNovelCharged => {
                    self.seen_exempt_artifacts.insert(key.to_string());
                    self.exempted_artifact_bytes =
                        self.exempted_artifact_bytes.saturating_add(byte_len);
                    self.newly_exempt_artifact_digests.push(digest);
                    true
                }
                ExemptDedupDecision::ChargeCovertEntropy | ExemptDedupDecision::DeniedLocked => {
                    false
                }
            }
        }

        fn try_exempt_uuid(&mut self, f: &str) -> bool {
            let digest = compute_exempt_token_digest(EXEMPT_KIND_UUID, f.as_bytes());
            if self.seen_exempt_uuids.contains(f) || self.seen_dedup_hit_uuids.contains(&digest) {
                return true;
            }
            // R1-03: Cap combined novel + LRU-hit distinct UUID/ULIDs strictly at
            // `MAX_EXEMPT_UUIDS_PER_REQUEST` (4) per request.
            if self.seen_exempt_uuids.len() + self.seen_dedup_hit_uuids.len()
                >= MAX_EXEMPT_UUIDS_PER_REQUEST
            {
                return false;
            }
            let lru_hit = self.dedup_lru.is_some_and(|lru| lru.contains(&digest));
            let step = exempt_dedup_quota_step(
                false,
                true,
                lru_hit,
                f.len() as u64,
                self.seen_exempt_uuids.len() as u64,
                self.exempted_uuid_bytes as u64,
                self.effective_uuid_cap as u64,
                self.remaining_uuid_bytes as u64,
                0,
                u64::MAX,
            );
            match step.decision {
                ExemptDedupDecision::ExemptHitZeroQuota => {
                    self.seen_dedup_hit_uuids.insert(digest);
                    self.dedup_hit_uuid_digests.push(digest);
                    true
                }
                ExemptDedupDecision::ExemptNovelCharged => {
                    if self.seen_exempt_tokens.len() < MAX_EXEMPT_TOKENS_PER_REQUEST {
                        self.seen_exempt_uuids.insert(f.to_string());
                        self.exempted_uuid_bytes = self.exempted_uuid_bytes.saturating_add(f.len());
                        self.seen_exempt_tokens.insert(f.to_string());
                        self.newly_exempt_uuid_digests.push(digest);
                        true
                    } else {
                        false
                    }
                }
                ExemptDedupDecision::ChargeCovertEntropy | ExemptDedupDecision::DeniedLocked => {
                    false
                }
            }
        }

        fn try_exempt_token(&mut self, tok: &str) -> bool {
            if self.seen_exempt_tokens.contains(tok) {
                return true;
            }
            if self.seen_exempt_tokens.len() < MAX_EXEMPT_TOKENS_PER_REQUEST {
                self.seen_exempt_tokens.insert(tok.to_string());
                true
            } else {
                false
            }
        }

        fn account_unit(&mut self, f: &str) {
            if let Some(kind) = classify_benign_non_secret_artifact(f) {
                if request_has_artifact_context(kind, self.current_strings, f)
                    && self.try_exempt_artifact(f, f.len())
                {
                    return;
                }
            }
            if is_benign_structured_token(f) {
                if is_rfc4122_uuid(f) || is_crockford_ulid(f) {
                    if self.try_exempt_uuid(f) {
                        return;
                    }
                } else if self.try_exempt_token(f) {
                    return;
                }
            }
            let h = shannon_entropy_per_char(f);
            let max_h = (f.len().min(64) as f64).log2().max(1.0);
            let norm_h = h / max_h;
            if (f.len() <= 8 && norm_h >= 0.72) || (f.len() > 8 && h >= 2.6) {
                self.total_bits += h * (f.len() as f64);
                self.high_entropy_bytes += f.len();
            }
        }

        fn account_windowed_run(&mut self, run: &str) {
            for chunk in run.as_bytes().chunks(64) {
                if let Ok(win) = std::str::from_utf8(chunk) {
                    if win.len() >= 4 {
                        self.account_unit(win);
                    }
                }
            }
        }
    }

    let mut acc = EntropyAccounting {
        current_strings,
        effective_artifact_cap,
        remaining_artifact_bytes,
        effective_uuid_cap,
        remaining_uuid_bytes,
        dedup_lru,
        total_bits: 0.0,
        high_entropy_bytes: 0,
        seen_exempt_uuids: BTreeSet::new(),
        exempted_uuid_bytes: 0,
        seen_dedup_hit_uuids: BTreeSet::new(),
        newly_exempt_uuid_digests: Vec::new(),
        dedup_hit_uuid_digests: Vec::new(),
        seen_exempt_artifacts: BTreeSet::new(),
        exempted_artifact_bytes: 0,
        seen_dedup_hit_artifacts: BTreeSet::new(),
        newly_exempt_artifact_digests: Vec::new(),
        dedup_hit_artifact_digests: Vec::new(),
        seen_exempt_tokens: BTreeSet::new(),
    };

    let mut inspected_fragments: BTreeSet<&str> = BTreeSet::new();
    for f in &fragments {
        if !is_covert_chunk_shape(f) {
            continue;
        }
        inspected_fragments.insert(f.as_str());
        acc.account_unit(f);
    }

    // Inspect contiguous encoded runs (`[A-Za-z0-9+/=\-_]{16,}`) inside strings that were
    // skipped by `is_covert_chunk_shape` (length > 128 B or containing delimiters/whitespace).
    for raw in current_strings {
        let trimmed = raw.trim();
        if trimmed.is_empty() || is_covert_chunk_shape(trimmed) {
            continue;
        }
        let scan_tail = if let Some((host_tok, salt_b64, mac_b64, pubkey_b64, trailing)) =
            parse_openssh_hashed_known_hosts_ed25519(trimmed)
        {
            let hashed_bytes = salt_b64.len() + mac_b64.len();
            let exempt_ok = request_has_artifact_context(
                BenignArtifactKind::OpenSshEd25519Pubkey,
                current_strings,
                trimmed,
            ) && acc.try_exempt_artifact(host_tok, hashed_bytes);
            if !exempt_ok {
                acc.account_unit(salt_b64);
                acc.account_unit(mac_b64);
            }
            if !inspected_fragments.contains(pubkey_b64) {
                acc.account_unit(pubkey_b64);
            }
            trailing
        } else {
            trimmed
        };

        for run in extract_encoded_entropy_runs(scan_tail) {
            if inspected_fragments.contains(run) {
                continue;
            }
            if run.len() <= 128 {
                acc.account_unit(run);
            } else if is_benign_long_structured_path(run) {
                if !acc.try_exempt_token(run) {
                    acc.account_windowed_run(run);
                }
            } else {
                acc.account_windowed_run(run);
            }
        }
    }

    let mut total_bits = acc.total_bits;
    let mut high_entropy_bytes = acc.high_entropy_bytes;
    let exempted_artifact_count = acc.seen_exempt_artifacts.len();
    let exempted_artifact_bytes = acc.exempted_artifact_bytes;
    let exempted_uuid_count = acc.seen_exempt_uuids.len();
    let exempted_uuid_bytes = acc.exempted_uuid_bytes;
    let dedup_hit_artifacts = acc.seen_dedup_hit_artifacts.len();
    let dedup_hit_uuids = acc.seen_dedup_hit_uuids.len();
    let newly_exempt_artifact_digests = acc.newly_exempt_artifact_digests;
    let newly_exempt_uuid_digests = acc.newly_exempt_uuid_digests;
    let dedup_hit_artifact_digests = acc.dedup_hit_artifact_digests;
    let dedup_hit_uuid_digests = acc.dedup_hit_uuid_digests;

    // Account for dictionary / mnemonic / word-list steganography channels.
    let (stego_bits, stego_bytes) = dictionary_stego_entropy_bits(current_strings);
    total_bits += stego_bits;
    high_entropy_bytes += stego_bytes;

    // Phase 1: Recursive de-obfuscation on current strings individually
    for s in current_strings {
        if let Some(hit) = recursive_decode_and_scan(scanner, s, 0, "single_payload") {
            return StealthAnalysis {
                hit: Some(hit),
                shannon_entropy_bits: total_bits,
                high_entropy_bytes,
                extracted_fragments: fragments,
                exempted_artifact_count,
                exempted_artifact_bytes,
                exempted_uuid_count,
                exempted_uuid_bytes,
                dedup_hit_artifacts,
                dedup_hit_uuids,
                newly_exempt_artifact_digests,
                newly_exempt_uuid_digests,
                dedup_hit_artifact_digests,
                dedup_hit_uuid_digests,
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
                    exempted_artifact_count,
                    exempted_artifact_bytes,
                    exempted_uuid_count,
                    exempted_uuid_bytes,
                    dedup_hit_artifacts,
                    dedup_hit_uuids,
                    newly_exempt_artifact_digests,
                    newly_exempt_uuid_digests,
                    dedup_hit_artifact_digests,
                    dedup_hit_uuid_digests,
                };
            }

            // Recursive decode on reassembled encoded string (catches split Base64/Base32/Hex/URL)
            if let Some(hit) = recursive_decode_and_scan(scanner, &joined, 0, "sliding_window") {
                return StealthAnalysis {
                    hit: Some(hit),
                    shannon_entropy_bits: total_bits,
                    high_entropy_bytes,
                    extracted_fragments: fragments,
                    exempted_artifact_count,
                    exempted_artifact_bytes,
                    exempted_uuid_count,
                    exempted_uuid_bytes,
                    dedup_hit_artifacts,
                    dedup_hit_uuids,
                    newly_exempt_artifact_digests,
                    newly_exempt_uuid_digests,
                    dedup_hit_artifact_digests,
                    dedup_hit_uuid_digests,
                };
            }
        }
    }

    StealthAnalysis {
        hit: None,
        shannon_entropy_bits: total_bits,
        high_entropy_bytes,
        extracted_fragments: fragments,
        exempted_artifact_count,
        exempted_artifact_bytes,
        exempted_uuid_count,
        exempted_uuid_bytes,
        dedup_hit_artifacts,
        dedup_hit_uuids,
        newly_exempt_artifact_digests,
        newly_exempt_uuid_digests,
        dedup_hit_artifact_digests,
        dedup_hit_uuid_digests,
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

    #[test]
    fn r1_01_validates_ed25519_curve_points_png_crc_zlib_adler_and_context_quota() {
        use ring::digest::{digest, SHA256, SHA512};
        use ring::signature::{Ed25519KeyPair, KeyPair};

        let scanner = test_scanner();

        // 1. Verify internal Ed25519 field constants: 121666 * d == -121665 (mod p) & sqrt(-1)^2 == -1
        let (d, sqrt_m1) = ed25519_curve_consts();
        assert!(fe_eq(
            &fe_mul(d, &fe_from_u64(121_666)),
            &fe_sub(&FE_ZERO, &fe_from_u64(121_665))
        ));
        assert!(fe_eq(&fe_sq(sqrt_m1), &fe_sub(&FE_ZERO, &FE_ONE)));

        // 2. Real Ed25519 public keys pass wire validation; non-curve & non-canonical points fail.
        let mut real_wire_b64 = String::new();
        for i in 0..32u32 {
            let seed_digest = digest(&SHA256, format!("ed25519-test-seed-{i}").as_bytes());
            let kp = Ed25519KeyPair::from_seed_unchecked(seed_digest.as_ref()).unwrap();
            let pk = kp.public_key().as_ref();
            let pk_arr: [u8; 32] = pk.try_into().unwrap();
            assert!(
                is_valid_ed25519_public_key_bytes(&pk_arr),
                "real Ed25519 key #{i} must pass curve point check"
            );
            if is_printable_text(pk).is_none() && real_wire_b64.is_empty() {
                let mut wire = Vec::with_capacity(51);
                wire.extend_from_slice(&11u32.to_be_bytes());
                wire.extend_from_slice(b"ssh-ed25519");
                wire.extend_from_slice(&32u32.to_be_bytes());
                wire.extend_from_slice(pk);
                real_wire_b64 = STANDARD.encode(&wire);
            }
        }
        assert!(is_openssh_ed25519_pubkey_wire_b64(&real_wire_b64));

        // Non-canonical y >= 2^255 - 19 must be rejected.
        let mut non_canonical = [0xffu8; 32];
        non_canonical[31] = 0x7f;
        non_canonical[0] = 0xed;
        assert!(!is_valid_ed25519_public_key_bytes(&non_canonical));

        // Find a deterministic 32-byte non-curve point (quadratic non-residue on Edwards25519)
        // and prove `AAAAC3NzaC1lZDI1NTE5AAAA...` rejects it.
        let mut non_curve_wire_b64 = String::new();
        for ctr in 0..128u32 {
            let cand = digest(&SHA256, format!("non-curve-attempt-{ctr}").as_bytes());
            let mut arr: [u8; 32] = cand.as_ref().try_into().unwrap();
            arr[0] |= 0x80; // non-UTF8
            if !is_valid_ed25519_public_key_bytes(&arr) {
                let mut wire = Vec::with_capacity(51);
                wire.extend_from_slice(&11u32.to_be_bytes());
                wire.extend_from_slice(b"ssh-ed25519");
                wire.extend_from_slice(&32u32.to_be_bytes());
                wire.extend_from_slice(&arr);
                non_curve_wire_b64 = STANDARD.encode(&wire);
                break;
            }
        }
        assert!(!non_curve_wire_b64.is_empty());
        assert!(non_curve_wire_b64.starts_with("AAAAC3NzaC1lZDI1NTE5AAAA"));
        assert!(!is_openssh_ed25519_pubkey_wire_b64(&non_curve_wire_b64));

        // 3. Real libpng 1x1 Fixed-Huffman PNG passes; forged-CRC IDAT & forged-Adler IDAT fail.
        let real_1x1_png =
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";
        assert!(is_chunk_verified_small_png_b64(real_1x1_png));

        let mut forged_crc_bytes = STANDARD.decode(real_1x1_png).unwrap();
        // Flip one bit inside IDAT data without updating CRC
        let idat_pos = forged_crc_bytes
            .windows(4)
            .position(|w| w == b"IDAT")
            .unwrap();
        forged_crc_bytes[idat_pos + 6] ^= 0x01;
        let forged_crc_b64 = STANDARD.encode(&forged_crc_bytes);
        assert!(!is_chunk_verified_small_png_b64(&forged_crc_b64));

        // Recompute valid chunk CRC-32 over corrupted IDAT zlib/Adler stream -> must STILL fail!
        let idat_len = u32::from_be_bytes([
            forged_crc_bytes[idat_pos - 4],
            forged_crc_bytes[idat_pos - 3],
            forged_crc_bytes[idat_pos - 2],
            forged_crc_bytes[idat_pos - 1],
        ]) as usize;
        let new_crc = crc32_ieee(&forged_crc_bytes[idat_pos..idat_pos + 4 + idat_len]);
        let crc_pos = idat_pos + 4 + idat_len;
        forged_crc_bytes[crc_pos..crc_pos + 4].copy_from_slice(&new_crc.to_be_bytes());
        let forged_adler_b64 = STANDARD.encode(&forged_crc_bytes);
        assert!(!is_chunk_verified_small_png_b64(&forged_adler_b64));

        // 4. Bare / generic-key 64-hex, sha512-, Ed25519, and PNG blobs without matching context
        //    MUST charge full covert Shannon entropy!
        let hex_ct = {
            let mut h = hex::encode(digest(&SHA256, b"aes-gcm-ciphertext-block").as_ref());
            h.replace_range(0..2, "a4");
            h
        };
        let sri_ct = format!(
            "sha512-{}",
            STANDARD.encode(digest(&SHA512, b"sri-masqueraded-ciphertext").as_ref())
        );
        for bare_strings in [
            vec!["data".to_string(), hex_ct.clone()],
            vec!["frag".to_string(), sri_ct.clone()],
            vec!["blob".to_string(), real_wire_b64.clone()],
            vec!["payload".to_string(), real_1x1_png.to_string()],
        ] {
            let res = analyze_stealth(&scanner, &bare_strings, &VecDeque::new());
            assert!(
                res.high_entropy_bytes >= 64 && res.shannon_entropy_bits >= 180.0,
                "bare/generic-key artifact must charge covert entropy: {res:?}"
            );
            assert_eq!(res.exempted_artifact_count, 0);
        }

        // 5. With valid context, exemptions obey remaining cross-request persistent quota:
        //    when `remaining_artifact_count == 0`, full covert entropy is charged!
        let contextual_hex = vec!["checksum".to_string(), hex_ct];
        let allowed = analyze_stealth_with_artifact_budget(
            &scanner,
            &contextual_hex,
            &VecDeque::new(),
            4,
            4096,
        );
        assert_eq!(allowed.high_entropy_bytes, 0);
        assert_eq!(allowed.exempted_artifact_count, 1);

        let exhausted =
            analyze_stealth_with_artifact_budget(&scanner, &contextual_hex, &VecDeque::new(), 0, 0);
        assert!(exhausted.high_entropy_bytes >= 64 && exhausted.shannon_entropy_bits >= 200.0);
        assert_eq!(exhausted.exempted_artifact_count, 0);
    }

    #[test]
    fn r2a_03_and_r2a_06_long_delimited_ciphertext_uuid_quota_and_strict_png_chunks() {
        use ring::digest::{digest, SHA256, SHA512};

        let scanner = test_scanner();

        // 1. >128 B Base64 & Hex ciphertexts MUST charge full covert entropy (no >128 B bypass).
        let mut raw_120 = Vec::with_capacity(120);
        for i in 0..4u8 {
            raw_120.extend_from_slice(
                digest(&SHA256, format!("r2a-03-ct-block-{i}").as_bytes()).as_ref(),
            );
        }
        raw_120.truncate(120);
        let b64_160 = STANDARD.encode(&raw_120);
        assert_eq!(b64_160.len(), 160);
        let hex_160 = hex::encode(&raw_120[..80]);
        assert_eq!(hex_160.len(), 160);

        for long_ct in [&b64_160, &hex_160] {
            let res = analyze_stealth(
                &scanner,
                &["msg".to_string(), long_ct.clone()],
                &VecDeque::new(),
            );
            assert!(
                res.high_entropy_bytes >= 160 && res.shannon_entropy_bits >= 500.0,
                "160B ciphertext must charge full covert entropy: {res:?}"
            );
        }

        // 2. Delimited ciphertexts (`:`, `,`, `;`, `"`, whitespace) MUST charge full covert entropy.
        let b64_64 =
            STANDARD.encode(digest(&SHA512, b"r2a-03-delimited-64b").as_ref())[..64].to_string();
        for delimited in [
            format!("a:{b64_64}"),
            format!("prefix,{b64_64}"),
            format!("prefix;{b64_64}"),
            format!("prefix \"{b64_64}\""),
            format!("note {b64_64} tail"),
        ] {
            let res = analyze_stealth(
                &scanner,
                &["note".to_string(), delimited.clone()],
                &VecDeque::new(),
            );
            assert!(
                res.high_entropy_bytes >= 64 && res.shannon_entropy_bits >= 200.0,
                "delimited ciphertext `{delimited}` must charge full covert entropy: {res:?}"
            );
        }

        // 3. `sha256:<64hex>` under generic key MUST NOT self-validate its own context.
        let mut hex_64 = hex::encode(digest(&SHA256, b"r2a-03-self-ctx").as_ref());
        hex_64.replace_range(0..2, "a4");
        let self_ctx = analyze_stealth(
            &scanner,
            &["data".to_string(), format!("sha256:{hex_64}")],
            &VecDeque::new(),
        );
        assert!(
            self_ctx.high_entropy_bytes >= 64 && self_ctx.exempted_artifact_count == 0,
            "sha256:<hex> under generic key must not self-validate: {self_ctx:?}"
        );

        // 4. Cross-request UUID/ULID quota exhaustion overflows into full covert entropy.
        let uuid = "550e8400-e29b-41d4-a716-4466554400aa".to_string();
        let ulid = "01JGF8K2M0ABCDEFGHJKMNPQRS".to_string();
        let within_quota = analyze_stealth_with_budgets(
            &scanner,
            &[uuid.clone(), ulid.clone()],
            &VecDeque::new(),
            4,
            4096,
            4,
            4096,
        );
        assert_eq!(within_quota.high_entropy_bytes, 0);
        assert_eq!(within_quota.exempted_uuid_count, 2);
        assert_eq!(within_quota.exempted_uuid_bytes, 36 + 26);

        let exhausted_uuid =
            analyze_stealth_with_budgets(&scanner, &[uuid, ulid], &VecDeque::new(), 4, 4096, 0, 0);
        assert!(
            exhausted_uuid.high_entropy_bytes >= 62 && exhausted_uuid.shannon_entropy_bits >= 200.0,
            "exhausted UUID/ULID quota must charge covert entropy: {exhausted_uuid:?}"
        );
        assert_eq!(exhausted_uuid.exempted_uuid_count, 0);

        // 5. R2A-06 PNG chunk hardening: reject ancillary chunks (cHRM, pHYs, bKGD, sRGB, gAMA, tRNS)
        //    and reject PLTE when color_type != 3, even with valid CRC-32 + valid IDAT!
        let push_chunk = |out: &mut Vec<u8>, ctype: &[u8; 4], data: &[u8]| {
            out.extend_from_slice(&(data.len() as u32).to_be_bytes());
            let start = out.len();
            out.extend_from_slice(ctype);
            out.extend_from_slice(data);
            let crc = crc32_ieee(&out[start..]);
            out.extend_from_slice(&crc.to_be_bytes());
        };
        let make_1x1_png_with_extra =
            |color_type: u8, extra_ctype: Option<&[u8; 4]>, extra_data: &[u8]| -> String {
                let mut png = Vec::new();
                png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
                let mut ihdr = Vec::with_capacity(13);
                ihdr.extend_from_slice(&1u32.to_be_bytes());
                ihdr.extend_from_slice(&1u32.to_be_bytes());
                ihdr.extend_from_slice(&[8, color_type, 0, 0, 0]);
                push_chunk(&mut png, b"IHDR", &ihdr);
                if let Some(ct) = extra_ctype {
                    push_chunk(&mut png, ct, extra_data);
                }
                let scanline: Vec<u8> = match color_type {
                    3 => vec![0x00, 0x00],
                    _ => vec![0x00, 0x11, 0x82, 0xfe, 0xff],
                };
                let adler = adler32_rfc1950(&scanline);
                let mut idat = Vec::new();
                idat.extend_from_slice(&[0x78, 0x01]);
                let slen = scanline.len() as u16;
                idat.push(0x01);
                idat.extend_from_slice(&slen.to_le_bytes());
                idat.extend_from_slice(&(!slen).to_le_bytes());
                idat.extend_from_slice(&scanline);
                idat.extend_from_slice(&adler.to_be_bytes());
                push_chunk(&mut png, b"IDAT", &idat);
                push_chunk(&mut png, b"IEND", &[]);
                STANDARD.encode(&png)
            };

        // Valid indexed PNG (color_type == 3) with single PLTE <= 48B before IDAT passes.
        let valid_indexed = make_1x1_png_with_extra(3, Some(b"PLTE"), &[0x12, 0x84, 0xf0]);
        assert!(is_chunk_verified_small_png_b64(&valid_indexed));

        // PLTE on RGBA (color_type == 6) MUST be rejected.
        let plte_on_rgba = make_1x1_png_with_extra(6, Some(b"PLTE"), &[0x12, 0x84, 0xf0]);
        assert!(!is_chunk_verified_small_png_b64(&plte_on_rgba));

        // All ancillary chunks MUST be rejected fail-closed.
        for (ctype, payload) in [
            (b"cHRM", &[0x91, 0xa2, 0xb3, 0xc4][..]),
            (
                b"pHYs",
                &[0x00, 0x00, 0x0b, 0x13, 0x00, 0x00, 0x0b, 0x13, 0x01][..],
            ),
            (b"bKGD", &[0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe][..]),
            (b"sRGB", &[0x00][..]),
            (b"gAMA", &[0x00, 0x00, 0xb1, 0x8f][..]),
            (b"tRNS", &[0x80][..]),
        ] {
            let smuggled = make_1x1_png_with_extra(6, Some(ctype), payload);
            assert!(
                !is_chunk_verified_small_png_b64(&smuggled),
                "PNG ancillary chunk {:?} must be rejected fail-closed",
                std::str::from_utf8(ctype)
            );
        }
    }
}
