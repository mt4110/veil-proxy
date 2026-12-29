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
    decoded.len() == 51
        && &decoded[0..19] == b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00 "
        && is_printable_text(&decoded[19..]).is_none()
}

fn is_chunk_verified_small_png_b64(s: &str) -> bool {
    if !s.starts_with("iVBORw0KGgo") || s.len() > 5600 {
        return false;
    }
    let Ok(bytes) = STANDARD
        .decode(s.as_bytes())
        .or_else(|_| STANDARD_NO_PAD.decode(s.as_bytes()))
    else {
        return false;
    };
    // Minimum valid PNG: 8-byte signature + 25-byte IHDR + 12-byte IDAT + 12-byte IEND = 57 bytes.
    if !(57..=4096).contains(&bytes.len()) || is_printable_text(&bytes).is_some() {
        return false;
    }
    if &bytes[0..8] != b"\x89PNG\r\n\x1a\n" {
        return false;
    }
    let mut pos = 8usize;
    let mut saw_ihdr = false;
    let mut saw_idat = false;
    let mut saw_iend = false;
    while pos + 12 <= bytes.len() {
        let len = u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]])
            as usize;
        let ctype = &bytes[pos + 4..pos + 8];
        let next = match pos.checked_add(12).and_then(|p| p.checked_add(len)) {
            Some(n) if n <= bytes.len() => n,
            _ => return false,
        };
        if !saw_ihdr {
            if ctype != b"IHDR" || len != 13 {
                return false;
            }
            saw_ihdr = true;
        } else {
            // Strictly allow standard non-text image chunks only (rejects tEXt / zTXt / iTXt smuggling).
            match ctype {
                b"PLTE" | b"tRNS" | b"sRGB" | b"gAMA" | b"cHRM" | b"pHYs" | b"bKGD" => {}
                b"IDAT" => saw_idat = true,
                b"IEND" => {
                    let crc = &bytes[pos + 8 + len..next];
                    if len != 0 || crc != b"\xae\x42\x60\x82" || next != bytes.len() {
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
    saw_ihdr && saw_idat && saw_iend && pos <= bytes.len()
}

/// Strictly validates well-known non-secret binary developer/home artifacts (Git 40-hex SHA-1,
/// Cargo/OCI 64-hex SHA-256, Git `a..b` hex ranges, npm `sha256-/sha384-/sha512-` binary SRI
/// digests, wire-verified 51-byte `ssh-ed25519` public keys, and chunk-verified non-text small
/// PNG Base64 icons). Phase 1 & Phase 2 DLP decoding still inspect every string regardless.
pub fn is_benign_non_secret_artifact(s: &str) -> bool {
    if has_known_secret_prefix(s) {
        return false;
    }
    is_non_printable_lower_hex_digest(s, 40)
        || is_non_printable_lower_hex_digest(s, 64)
        || is_git_hex_rev_range(s)
        || is_sri_binary_integrity_hash(s)
        || is_openssh_ed25519_pubkey_wire_b64(s)
        || is_chunk_verified_small_png_b64(s)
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
pub const MAX_EXEMPT_ARTIFACTS_PER_REQUEST: usize = 16;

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
    let mut seen_exempt_uuids: BTreeSet<&str> = BTreeSet::new();
    let mut seen_exempt_artifacts: BTreeSet<&str> = BTreeSet::new();
    let mut seen_exempt_tokens: BTreeSet<&str> = BTreeSet::new();
    for f in &fragments {
        if !is_covert_chunk_shape(f) {
            continue;
        }
        if is_benign_non_secret_artifact(f)
            && (seen_exempt_artifacts.contains(f.as_str())
                || seen_exempt_artifacts.len() < MAX_EXEMPT_ARTIFACTS_PER_REQUEST)
        {
            seen_exempt_artifacts.insert(f.as_str());
            continue;
        }
        if is_benign_structured_token(f) {
            if is_rfc4122_uuid(f) || is_crockford_ulid(f) {
                if seen_exempt_uuids.contains(f.as_str())
                    || (seen_exempt_uuids.len() < MAX_EXEMPT_UUIDS_PER_REQUEST
                        && seen_exempt_tokens.len() < MAX_EXEMPT_TOKENS_PER_REQUEST)
                {
                    seen_exempt_uuids.insert(f.as_str());
                    seen_exempt_tokens.insert(f.as_str());
                    continue;
                }
            } else if seen_exempt_tokens.contains(f.as_str())
                || seen_exempt_tokens.len() < MAX_EXEMPT_TOKENS_PER_REQUEST
            {
                seen_exempt_tokens.insert(f.as_str());
                continue;
            }
        }
        let h = shannon_entropy_per_char(f);
        let max_h = (f.len().min(64) as f64).log2().max(1.0);
        let norm_h = h / max_h;
        if (f.len() <= 8 && norm_h >= 0.72) || (f.len() > 8 && h >= 2.6) {
            total_bits += h * (f.len() as f64);
            high_entropy_bytes += f.len();
        }
    }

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
