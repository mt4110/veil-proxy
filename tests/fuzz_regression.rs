use std::time::Duration;
use veil_proxy::config::{validate_upstream_url, ProxyConfigFile};
use veil_proxy::formal_model::{
    check_json_nesting_depth, is_imds_or_metadata_host, validate_upstream_url_parts,
};
use veil_proxy::scanner::{RuleProfile, ScannerEngine};
use veil_proxy::stealth::extract_candidate_fragments;
use veil_proxy::strict_json::{
    has_suspicious_key_chars, parse_strict_json, validate_raw_http_head,
};

const FUZZ_SEED: u64 = 0x5EED_F022_1919_0001;
const DEFAULT_FUZZ_ITERS: usize = 2500;
const MAX_FUZZ_ITERS: usize = 100_000;

fn fuzz_iters() -> usize {
    std::env::var("VEIL_FUZZ_ITERS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .map(|n| n.clamp(1, MAX_FUZZ_ITERS))
        .unwrap_or(DEFAULT_FUZZ_ITERS)
}

struct Xorshift64Star {
    state: u64,
}

impl Xorshift64Star {
    const fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 { 1 } else { seed },
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        (self.next_u64() as usize) % bound
    }

    fn mutate_bytes(&mut self, seed: &[u8], max_len: usize) -> Vec<u8> {
        let mut buf = seed.to_vec();
        let ops = 1 + self.next_usize(4);
        for _ in 0..ops {
            match self.next_usize(6) {
                0 if !buf.is_empty() => {
                    let idx = self.next_usize(buf.len());
                    buf[idx] ^= 1u8 << self.next_usize(8);
                }
                1 if !buf.is_empty() => {
                    let idx = self.next_usize(buf.len());
                    buf[idx] = self.next_u64() as u8;
                }
                2 if buf.len() < max_len => {
                    let idx = self.next_usize(buf.len() + 1);
                    buf.insert(idx, self.next_u64() as u8);
                }
                3 if !buf.is_empty() => {
                    let idx = self.next_usize(buf.len());
                    buf.remove(idx);
                }
                4 if buf.len() > 1 => {
                    let new_len = self.next_usize(buf.len());
                    buf.truncate(new_len);
                }
                _ => {
                    let token: &[u8] = match self.next_usize(7) {
                        0 => b"\0",
                        1 => b"\r\n",
                        2 => b"@169.254.169.254",
                        3 => b"[::ffff:169.254.169.254]",
                        4 => "\u{200B}\u{202E}".as_bytes(),
                        5 => &[0xff, 0xfe, 0x80],
                        _ => b"999999999999999999999999",
                    };
                    if buf.len() + token.len() <= max_len {
                        let idx = self.next_usize(buf.len() + 1);
                        buf.splice(idx..idx, token.iter().copied());
                    }
                }
            }
        }
        buf
    }
}

#[test]
fn fuzz_ssrf_url_and_host_normalization() {
    let iters = fuzz_iters();
    let mut rng = Xorshift64Star::new(FUZZ_SEED);

    let curated_ssrf_evasions = [
        "",
        "https://169.254.169.254/latest/meta-data",
        "https://169.254.170.2/v2/credentials",
        "https://[::ffff:169.254.169.254]/latest/meta-data",
        "https://[::ffff:a9fe:a9fe]/latest/meta-data",
        "https://[fd00:ec2::254]/latest/meta-data",
        "https://[fd00:0ec2::0254]/latest/meta-data",
        "https://0251.0376.0251.0376/",
        "https://0xa9fea9fe/",
        "https://0xa9.0xfe.0xa9.0xfe/",
        "https://2852039166/",
        "https://169.254.43518/",
        "https://100.100.100.200/latest/meta-data",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://METADATA.GOOGLE.INTERNAL/computeMetadata/v1/",
        "https://metadata.google.internal./computeMetadata/v1/",
        "https://metadata.goog/",
        "https://evil@api.openai.com/",
        "https://api.openai.com@169.254.169.254/",
        "https://api.openai.com\r\nHost: 169.254.169.254/",
        "https://api.openai.com\0.evil.com/",
        "http://0177.0.0.1:8080/",
        "http://2130706433:8080/",
        "http://0x7f000001:8080/",
        "http://api.openai.com/",
        "ftp://api.openai.com/",
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/_INFO",
    ];

    for url in curated_ssrf_evasions {
        assert!(
            validate_upstream_url(url, false).is_err(),
            "SSRF evasion URL accepted (allow_http=false): {url:?}"
        );
        assert!(
            validate_upstream_url(url, true).is_err(),
            "SSRF evasion URL accepted (allow_http=true): {url:?}"
        );
    }

    assert!(is_imds_or_metadata_host("::ffff:169.254.169.254"));
    assert!(is_imds_or_metadata_host("[::ffff:169.254.169.254]"));
    assert!(is_imds_or_metadata_host("0251.0376.0251.0376"));
    assert!(is_imds_or_metadata_host("0xa9fea9fe"));
    assert!(is_imds_or_metadata_host("2852039166"));
    assert!(is_imds_or_metadata_host("METADATA.GOOGLE.INTERNAL."));

    let base_seeds = [
        "https://api.openai.com/v1",
        "http://127.0.0.1:8080/v1",
        "https://[::1]:8443/",
        "https://[::ffff:169.254.169.254]/",
        "https://user@example.com/",
    ];
    for i in 0..iters {
        let base = base_seeds[rng.next_usize(base_seeds.len())];
        let mutated = rng.mutate_bytes(base.as_bytes(), 256);
        let candidate = String::from_utf8_lossy(&mutated);
        let _ = validate_upstream_url(&candidate, i % 2 == 0);
        let _ = validate_upstream_url_parts("https", &candidate, &candidate, i % 2 == 0);
        let _ = is_imds_or_metadata_host(&candidate);
    }
}

#[test]
fn fuzz_strict_json_and_http_header_smuggling_parsers() {
    let iters = fuzz_iters();
    let mut rng = Xorshift64Star::new(FUZZ_SEED ^ 0x55AA_33CC);

    let deep_json = format!("{}{}", "[".repeat(128), "]".repeat(128));
    let curated_bad_json: Vec<&[u8]> = vec![
        b"",
        b"\0",
        b"{\"a\":1,\"a\":2}",
        b"{\"a\":1} trailing",
        deep_json.as_bytes(),
        "{\"ad\u{200B}min\":true}".as_bytes(),
        "{\"ad\u{202E}min\":true}".as_bytes(),
        b"\xff\xfe\x80",
    ];
    for bad in &curated_bad_json {
        assert!(
            parse_strict_json(bad, 32).is_err(),
            "malformed/adversarial JSON accepted: {:?}",
            String::from_utf8_lossy(bad)
        );
    }
    assert!(has_suspicious_key_chars("key\u{200B}name"));
    assert!(has_suspicious_key_chars("key\u{202E}name"));
    assert!(!check_json_nesting_depth(deep_json.as_bytes(), 32));

    let curated_bad_http: Vec<&[u8]> = vec![
        b"",
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n",
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nContent-Length: 8\r\n\r\n",
        b"POST / HTTP/1.1\nHost: a\n\n",
        b"POST / HTTP/1.1\rHost: a\r\r",
        b"POST / HTTP/1.1\r\nHost: a\0b\r\n\r\n",
        b"POST / HTTP/1.1\r\nHost : a\r\n\r\n",
        b"POST / HTTP/1.1\r\nHost: a\r\n obs-fold: bad\r\n\r\n",
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
    ];
    for bad in &curated_bad_http {
        assert!(
            validate_raw_http_head(bad).is_err(),
            "smuggled HTTP head accepted: {:?}",
            String::from_utf8_lossy(bad)
        );
    }

    let valid_json = br#"{"model":"gpt","messages":[{"role":"user","content":"hello"}]}"#;
    let valid_http =
        b"POST /v1/chat HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 2\r\n\r\n";
    for i in 0..iters {
        let j_mut = rng.mutate_bytes(valid_json, 2048);
        let _ = parse_strict_json(&j_mut, 32);
        let _ = check_json_nesting_depth(&j_mut, 32);

        let h_mut = rng.mutate_bytes(valid_http, 2048);
        let _ = validate_raw_http_head(&h_mut);
        if i % 4 == 0 {
            let s = String::from_utf8_lossy(&j_mut);
            let _ = has_suspicious_key_chars(&s);
        }
    }
}

#[test]
fn fuzz_config_toml_and_dlp_scanner() {
    let iters = fuzz_iters();
    let mut rng = Xorshift64Star::new(FUZZ_SEED ^ 0xCAFE_BABE);

    let curated_bad_toml = [
        "",
        "\0\0",
        "[server]\nlisten_addr = \"0.0.0.0:18080\"\n[upstream]\nbase_url = \"https://api.example.com\"\n",
        "[server]\nlisten_addr = \"127.0.0.1:18080\"\n[upstream]\nbase_url = \"https://[::ffff:169.254.169.254]/\"\n",
        "[server]\nlisten_addr = \"127.0.0.1:18080\"\n[upstream]\nbase_url = \"https://0251.0376.0251.0376/\"\n",
        "[server]\nmax_body_bytes = 999999999999999999999999999999\n",
    ];
    for cfg in curated_bad_toml {
        assert!(
            ProxyConfigFile::parse_toml(cfg).is_err(),
            "malformed/unsafe TOML config accepted: {cfg:?}"
        );
    }

    let scanner = ScannerEngine::new(
        RuleProfile::GatewayStrict,
        64 * 1024,
        32,
        Duration::from_millis(250),
    )
    .expect("scanner init");

    let valid_toml = "[server]\nlisten_addr = \"127.0.0.1:18080\"\n[upstream]\nbase_url = \"https://127.0.0.1:19443\"\n";
    let dlp_seed = b"{\"prompt\":\"normal text\",\"token\":\"sk-test-0000000000000000\"}";

    for i in 0..iters {
        let toml_mut = rng.mutate_bytes(valid_toml.as_bytes(), 1024);
        let toml_str = String::from_utf8_lossy(&toml_mut);
        let _ = ProxyConfigFile::parse_toml(&toml_str);

        let body_mut = rng.mutate_bytes(dlp_seed, 1024);
        let _ = scanner.scan_raw_bytes(&body_mut, "fuzz_raw");
        if i % 4 == 0 {
            let text = String::from_utf8_lossy(&body_mut).into_owned();
            let _ = scanner.scan_text(&text, "fuzz_text");
            let _ = extract_candidate_fragments(&[text]);
        }
    }
}
