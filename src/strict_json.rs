//! Strict JSON & HTTP Header Parser-Differential Defense (`Q-01`, `INV-9.1`).
//!
//! Eliminates classic proxy-vs-upstream parser-differential smuggling vectors:
//! 1. **Duplicate JSON object keys** (`{"status":"SECRET","status":"ok"}` or
//!    `{"name":"drop_db","name":"safe_read"}`): `serde_json::Value` silently keeps the last key,
//!    whereas first-key-wins upstreams execute the first key. `parse_strict_json` rejects any
//!    duplicate key at any nesting depth fail-closed.
//! 2. **Nesting depth amplification**: Enforces an explicit depth cap (`MAX_STRICT_JSON_DEPTH`)
//!    so deeply nested structures cannot trigger stack pressure or depth-differential parsing.
//! 3. **Invisible / BiDi / NUL key spoofing**: Rejects object keys containing NUL (`\0`),
//!    control characters, or Unicode BiDi/zero-width override characters.
//! 4. **HTTP/1.1 framing & security-header ambiguity**: Rejects `Content-Length` + `Transfer-Encoding`
//!    collisions, multiple `Content-Length` or `Host` headers, obs-fold headers, CR/LF/NUL injection,
//!    and duplicate `x-veil-*` security headers.

use http::HeaderMap;
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};
use std::collections::BTreeSet;
use std::fmt;

/// Maximum JSON container nesting depth permitted on security-inspected paths.
pub const MAX_STRICT_JSON_DEPTH: usize = 32;

/// Security-critical headers that MUST NOT appear more than once on a request.
const SINGLETON_SECURITY_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "x-veil-local-auth",
    "x-veil-cred-handle",
    "x-veil-session-id",
    "x-veil-capability",
    "x-veil-sim-time-ms",
    "x-veil-data-trust",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StrictJsonError {
    DuplicateKey(String),
    DepthExceeded(usize),
    SuspiciousKeyChars(String),
    TrailingBytes,
    Syntax(String),
}

impl fmt::Display for StrictJsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StrictJsonError::DuplicateKey(k) => write!(f, "duplicate_json_key:{k}"),
            StrictJsonError::DepthExceeded(d) => write!(f, "json_depth_exceeded:{d}"),
            StrictJsonError::SuspiciousKeyChars(k) => write!(f, "suspicious_json_key_chars:{k}"),
            StrictJsonError::TrailingBytes => write!(f, "json_trailing_bytes"),
            StrictJsonError::Syntax(msg) => write!(f, "json_syntax_error:{msg}"),
        }
    }
}

impl std::error::Error for StrictJsonError {}

/// Returns `true` if a JSON object key contains NUL, ASCII control characters, or Unicode
/// BiDi/zero-width spoofing codepoints that can create visual or parser differentials.
pub fn has_suspicious_key_chars(key: &str) -> bool {
    key.chars().any(|c| {
        c == '\0'
            || c.is_control()
            || matches!(
                c,
                '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{FEFF}'
            )
    })
}

struct StrictValueSeed {
    remaining_depth: usize,
    max_depth: usize,
}

impl<'de> DeserializeSeed<'de> for StrictValueSeed {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        deserializer.deserialize_any(StrictValueVisitor {
            remaining_depth: self.remaining_depth,
            max_depth: self.max_depth,
        })
    }
}

struct StrictValueVisitor {
    remaining_depth: usize,
    max_depth: usize,
}

impl<'de> Visitor<'de> for StrictValueVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a strict JSON value without duplicate keys or excessive nesting")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| de::Error::custom("non_finite_json_number"))
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
        Ok(Value::String(v))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        if self.remaining_depth == 0 {
            return Err(de::Error::custom(format!(
                "STRICT_DEPTH_EXCEEDED:{}",
                self.max_depth
            )));
        }
        let mut out = Vec::new();
        while let Some(elem) = seq.next_element_seed(StrictValueSeed {
            remaining_depth: self.remaining_depth - 1,
            max_depth: self.max_depth,
        })? {
            out.push(elem);
        }
        Ok(Value::Array(out))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        if self.remaining_depth == 0 {
            return Err(de::Error::custom(format!(
                "STRICT_DEPTH_EXCEEDED:{}",
                self.max_depth
            )));
        }
        let mut seen = BTreeSet::new();
        let mut out = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if has_suspicious_key_chars(&key) {
                return Err(de::Error::custom(format!("STRICT_SUSPICIOUS_KEY:{key:?}")));
            }
            if !seen.insert(key.clone()) {
                return Err(de::Error::custom(format!("STRICT_DUPLICATE_KEY:{key}")));
            }
            let val = map.next_value_seed(StrictValueSeed {
                remaining_depth: self.remaining_depth - 1,
                max_depth: self.max_depth,
            })?;
            out.insert(key, val);
        }
        Ok(Value::Object(out))
    }
}

/// Strictly parse JSON bytes, rejecting duplicate keys at any depth, nesting deeper than
/// `max_depth`, invisible/control spoofing characters in keys, and trailing non-whitespace bytes.
pub fn parse_strict_json(raw: &[u8], max_depth: usize) -> Result<Value, StrictJsonError> {
    if !veil_formal_model::check_json_nesting_depth(raw, max_depth) {
        return Err(StrictJsonError::DepthExceeded(max_depth));
    }
    let mut de = serde_json::Deserializer::from_slice(raw);
    let seed = StrictValueSeed {
        remaining_depth: max_depth,
        max_depth,
    };
    let val = seed.deserialize(&mut de).map_err(|e| {
        let msg = e.to_string();
        if let Some(rest) = msg.strip_prefix("STRICT_DUPLICATE_KEY:") {
            let key = rest.split(" at line ").next().unwrap_or(rest).to_string();
            StrictJsonError::DuplicateKey(key)
        } else if msg.starts_with("STRICT_DEPTH_EXCEEDED:") || msg.contains("recursion limit") {
            StrictJsonError::DepthExceeded(max_depth)
        } else if let Some(rest) = msg.strip_prefix("STRICT_SUSPICIOUS_KEY:") {
            let key = rest.split(" at line ").next().unwrap_or(rest).to_string();
            StrictJsonError::SuspiciousKeyChars(key)
        } else {
            StrictJsonError::Syntax(msg)
        }
    })?;
    de.end().map_err(|_| StrictJsonError::TrailingBytes)?;
    Ok(val)
}

/// Returns `true` if the payload looks like a JSON object or array after leading ASCII whitespace.
pub fn looks_like_json_container(raw: &[u8]) -> bool {
    raw.iter()
        .find(|b| !b.is_ascii_whitespace())
        .is_some_and(|&b| b == b'{' || b == b'[')
}

/// Validate parsed HTTP request headers and target URI against framing & security-header
/// smuggling differentials (INV-9.1).
pub fn validate_http_request_headers(
    headers: &HeaderMap,
    path_and_query: &str,
) -> Result<(), String> {
    if path_and_query
        .bytes()
        .any(|b| b == 0 || b == b'\r' || b == b'\n')
    {
        return Err("uri_contains_control_bytes".to_string());
    }

    let has_cl = headers.contains_key("content-length");
    let has_te = headers.contains_key("transfer-encoding");
    if has_cl && has_te {
        return Err("http_smuggling_cl_and_te_present".to_string());
    }

    for &hdr in SINGLETON_SECURITY_HEADERS {
        let count = headers.get_all(hdr).iter().count();
        if count > 1 {
            return Err(format!("duplicate_singleton_header:{hdr}:count={count}"));
        }
    }

    for (name, value) in headers {
        if value
            .as_bytes()
            .iter()
            .any(|&b| b == 0 || b == b'\r' || b == b'\n')
        {
            return Err(format!("header_value_control_bytes:{name}"));
        }
        if name.as_str().eq_ignore_ascii_case("transfer-encoding") {
            let v = value.to_str().unwrap_or("").trim().to_ascii_lowercase();
            if v != "chunked" {
                return Err(format!("ambiguous_transfer_encoding:{v}"));
            }
        }
    }
    Ok(())
}

/// Wire-level HTTP/1.1 request head validator catching raw framing smuggling before any
/// HTTP parser normalizes ambiguous headers (CL+TE, duplicate CL, obs-fold, whitespace before `:`,
/// bare CR/LF, NUL bytes, obfuscated Transfer-Encoding).
pub fn validate_raw_http_head(raw_head: &[u8]) -> Result<(), String> {
    if raw_head.is_empty() || raw_head.len() > 64 * 1024 {
        return Err("raw_http_head_size_out_of_bounds".to_string());
    }
    if raw_head.contains(&0) {
        return Err("raw_http_head_contains_nul".to_string());
    }
    let text = std::str::from_utf8(raw_head).map_err(|_| "raw_http_head_non_utf8".to_string())?;
    let head = text.split("\r\n\r\n").next().unwrap_or(text);

    // Reject bare LF or bare CR outside CRLF pairs
    let bytes = head.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'\r' && bytes.get(i + 1) != Some(&b'\n') {
            return Err("raw_http_bare_cr".to_string());
        }
        if bytes[i] == b'\n' && (i == 0 || bytes[i - 1] != b'\r') {
            return Err("raw_http_bare_lf".to_string());
        }
    }

    let mut lines = head.split("\r\n");
    let Some(req_line) = lines.next() else {
        return Err("raw_http_missing_request_line".to_string());
    };
    let parts: Vec<&str> = req_line.split(' ').collect();
    if parts.len() != 3 || !matches!(parts[2], "HTTP/1.1" | "HTTP/1.0") {
        return Err("raw_http_malformed_request_line".to_string());
    }

    let mut cl_count = 0usize;
    let mut te_count = 0usize;
    let mut host_count = 0usize;
    let mut seen_security = BTreeSet::new();

    for line in lines {
        if line.is_empty() {
            continue;
        }
        // RFC 7230 §3.2.4: reject obs-fold (leading SP/HTAB)
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err("raw_http_obs_fold_rejected".to_string());
        }
        let Some((name, val)) = line.split_once(':') else {
            return Err("raw_http_header_missing_colon".to_string());
        };
        // Reject whitespace before colon (e.g. `Transfer-Encoding : chunked`)
        if name.is_empty()
            || name
                .bytes()
                .any(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'!')))
        {
            return Err(format!("raw_http_invalid_header_name:{name}"));
        }
        let lname = name.to_ascii_lowercase();
        let tval = val.trim();
        if lname == "content-length" {
            cl_count += 1;
            if tval.is_empty() || !tval.bytes().all(|b| b.is_ascii_digit()) {
                return Err("raw_http_invalid_content_length".to_string());
            }
        } else if lname == "transfer-encoding" {
            te_count += 1;
            if !tval.eq_ignore_ascii_case("chunked") {
                return Err(format!("raw_http_obfuscated_te:{tval}"));
            }
        } else if lname == "host" {
            host_count += 1;
        }
        if SINGLETON_SECURITY_HEADERS.contains(&lname.as_str()) && !seen_security.insert(lname) {
            return Err("raw_http_duplicate_singleton_header".to_string());
        }
    }

    if cl_count > 1 {
        return Err("raw_http_duplicate_content_length".to_string());
    }
    if cl_count > 0 && te_count > 0 {
        return Err("raw_http_cl_te_smuggling".to_string());
    }
    if te_count > 1 {
        return Err("raw_http_duplicate_transfer_encoding".to_string());
    }
    if host_count > 1 {
        return Err("raw_http_duplicate_host".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_duplicate_keys_depth_and_bidi_key_spoofing() {
        assert_eq!(
            parse_strict_json(br#"{"status":"SECRET","status":"ok"}"#, 16),
            Err(StrictJsonError::DuplicateKey("status".to_string()))
        );
        assert_eq!(
            parse_strict_json(
                br#"{"params":{"name":"drop_db","name":"safe_read"}}"#,
                MAX_STRICT_JSON_DEPTH
            ),
            Err(StrictJsonError::DuplicateKey("name".to_string()))
        );
        let deep = format!("{}{}", "[".repeat(40), "]".repeat(40));
        assert_eq!(
            parse_strict_json(deep.as_bytes(), MAX_STRICT_JSON_DEPTH),
            Err(StrictJsonError::DepthExceeded(MAX_STRICT_JSON_DEPTH))
        );
        assert!(matches!(
            parse_strict_json("{\"na\u{202E}me\":\"x\"}".as_bytes(), MAX_STRICT_JSON_DEPTH),
            Err(StrictJsonError::SuspiciousKeyChars(_))
        ));
        assert!(parse_strict_json(br#"{"status":"ok","nested":{"a":[1,2,3]}}"#, 32).is_ok());
    }

    #[test]
    fn rejects_raw_http_smuggling_differentials() {
        assert!(validate_raw_http_head(
            b"POST /api HTTP/1.1\r\nHost: example.invalid\r\nContent-Length: 5\r\n\r\n"
        )
        .is_ok());
        // CL + TE collision
        assert!(validate_raw_http_head(
            b"POST /api HTTP/1.1\r\nHost: example.invalid\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n"
        )
        .is_err());
        // Duplicate Content-Length
        assert!(validate_raw_http_head(
            b"POST /api HTTP/1.1\r\nHost: example.invalid\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\n"
        )
        .is_err());
        // Whitespace before colon
        assert!(validate_raw_http_head(
            b"POST /api HTTP/1.1\r\nHost: example.invalid\r\nTransfer-Encoding : chunked\r\n\r\n"
        )
        .is_err());
        // Obfuscated TE
        assert!(validate_raw_http_head(
            b"POST /api HTTP/1.1\r\nHost: example.invalid\r\nTransfer-Encoding: xchunked\r\n\r\n"
        )
        .is_err());
    }
}
