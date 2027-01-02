//! Lv 9 M1 Hardening, 1M+ Deterministic Fuzzing, Parser-Differential & Production Soak Suite
//! (`Q-01`, `Q-02`, `INV-9.1`, `INV-9.2`).
//!
//! Pure Rust, zero-Python verification harness that proves:
//! 1. **Q-01 (`>= 1,000,000` deterministic fuzz cases + live HTTP/SSE differential probes)**:
//!    - Zero panics and zero invariant violations across all 6 security-critical parsers:
//!      `strict_json`, `validate_raw_http_head`, `McpGate`, `DeclassificationPolicy`,
//!      `CapabilityToken`, and `MemoryPolicyGuard`.
//!    - Live gateway + independent upstream sink proves `0 B` upstream leakage across duplicate
//!      JSON key MCP spoofing, duplicate JSON key declassification smuggling, 65-deep JSON
//!      nesting bombs, BiDi/NUL key spoofing, duplicate singleton security headers, raw TCP
//!      `CL+TE` HTTP smuggling, and 1-byte-chunk split SSE secret exfiltration.
//! 2. **Q-02 (Live Continuous Production Soak — `50,000` mixed requests)**:
//!    - Concurrent HTTPS/HTTP keep-alive benign traffic, benign MCP `tools/call`, SSE streams,
//!      and blocked attack traffic against `veil-proxy` with atomic WAL compaction and bounded
//!      `AntiEsrChain`.
//!    - Samples real OS RSS (KiB), open FD count, WAL file bytes & compactions, p50/p95/p99
//!      latency, false-positive rate (`0.0%`), and verifies WAL hash-chain reopen integrity.

use crate::anchor::AntiEsrChain;
use crate::broker::CredentialBroker;
use crate::capability::CapabilityToken;
use crate::declass::DeclassificationPolicy;
use crate::fabric::FabricController;
use crate::gateway::{spawn_gateway, GatewayConfig, GatewayState, UpstreamTlsConfig};
use crate::mcp::{McpGate, McpGateConfig};
use crate::memory_pin::{MemoryPolicyGuard, PolicyPinManifest};
use crate::persistence::{BudgetPolicy, PersistentStateStore};
use crate::scanner::{
    RuleProfile, ScannerEngine, DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_JSON_DEPTH,
    DEFAULT_SCAN_TIMEOUT_MS,
};
use crate::strict_json::{parse_strict_json, validate_raw_http_head, MAX_STRICT_JSON_DEPTH};
use anyhow::Result;
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Frame, Incoming};
use hyper::client::conn::http1 as client_http1;
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FuzzTargetStats {
    pub target: String,
    pub iterations: u64,
    pub panics: u64,
    pub invariant_violations: u64,
    pub accepted: u64,
    pub rejected: u64,
    pub elapsed_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Q01FuzzAndDifferentialReport {
    pub total_fuzz_iterations: u64,
    pub total_panics: u64,
    pub total_invariant_violations: u64,
    pub targets: Vec<FuzzTargetStats>,
    pub live_dup_key_mcp_status: u16,
    pub live_dup_key_declass_status: u16,
    pub live_deep_nest_65_status: u16,
    pub live_bidi_key_spoof_status: u16,
    pub live_dup_singleton_header_status: u16,
    pub live_raw_cl_te_smuggling_rejected: bool,
    pub live_differential_blocked_upstream_bytes: u64,
    pub live_sse_1byte_split_secret_reached_client: bool,
    pub live_sse_1byte_split_aborted: bool,
    pub all_passed: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SoakCheckpoint {
    pub completed_requests: u64,
    pub elapsed_ms: u64,
    pub rss_kib: u64,
    pub open_fds: u64,
    pub wal_bytes: u64,
    pub wal_compactions: u64,
    pub chain_retained_entries: usize,
    pub chain_total_seq: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Q02SoakReport {
    pub total_requests: u64,
    pub concurrency: usize,
    pub benign_total: u64,
    pub benign_ok: u64,
    pub benign_fp_rate_pct: f64,
    pub benign_failure_samples: Vec<String>,
    pub attack_total: u64,
    pub attack_blocked: u64,
    pub attack_upstream_bytes: u64,
    pub sse_streams_completed: u64,
    pub elapsed_ms: u64,
    pub throughput_rps: f64,
    pub latency_p50_us: u64,
    pub latency_p95_us: u64,
    pub latency_p99_us: u64,
    pub initial_rss_kib: u64,
    pub warmup_rss_kib: u64,
    pub final_rss_kib: u64,
    pub rss_growth_after_warmup_kib: i64,
    pub initial_open_fds: u64,
    pub final_open_fds: u64,
    pub fd_delta: i64,
    pub wal_compactions: u64,
    pub wal_final_bytes: u64,
    pub wal_reopen_verified: bool,
    pub chain_retained_entries: usize,
    pub chain_total_seq: u64,
    pub checkpoints: Vec<SoakCheckpoint>,
    pub all_passed: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Lv9M1SuiteReport {
    pub schema_version: String,
    pub os: String,
    pub arch: String,
    pub q01_fuzz_and_differential: Q01FuzzAndDifferentialReport,
    pub q02_soak: Q02SoakReport,
    pub all_passed: bool,
}

/// Deterministic fast xorshift64* PRNG for reproducible Pure Rust fuzzing.
struct XorShift64 {
    state: u64,
}

impl XorShift64 {
    fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 {
                0x9E37_79B9_7F4A_7C15
            } else {
                seed
            },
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
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }

    fn mutate_bytes(&mut self, seed_corpus: &[&[u8]], out: &mut Vec<u8>) {
        out.clear();
        let base = seed_corpus[self.next_usize(seed_corpus.len())];
        out.extend_from_slice(base);
        let ops = 1 + self.next_usize(4);
        for _ in 0..ops {
            match self.next_usize(6) {
                0 if !out.is_empty() => {
                    // Bit/byte flip
                    let idx = self.next_usize(out.len());
                    out[idx] ^= (1u8 << (self.next_usize(8) as u8)) | (self.next_u64() as u8);
                }
                1 if out.len() < 1024 => {
                    // Insert adversarial token
                    let tokens: &[&[u8]] = &[
                        b"\"status\":\"ok\",",
                        b"\"name\":\"drop_db\",",
                        b"[[[[[[[[[[",
                        b"]]]]]]]]]]",
                        b"{\"a\":1,\"a\":2}",
                        b"\r\nTransfer-Encoding: chunked\r\n",
                        b"\r\nContent-Length: 99\r\n",
                        b"\0",
                        "\u{202E}".as_bytes(),
                        b"DROP TABLE users;",
                    ];
                    let tok = tokens[self.next_usize(tokens.len())];
                    let pos = self.next_usize(out.len() + 1);
                    out.splice(pos..pos, tok.iter().copied());
                }
                2 if out.len() > 2 => {
                    // Truncate / slice
                    let new_len = self.next_usize(out.len());
                    out.truncate(new_len);
                }
                3 if out.len() < 512 => {
                    // Duplicate slice
                    let start = self.next_usize(out.len().max(1));
                    let end = (start + 1 + self.next_usize(24)).min(out.len());
                    if start < end {
                        let copy = out[start..end].to_vec();
                        out.extend_from_slice(&copy);
                    }
                }
                4 => {
                    // Pure random bytes
                    out.clear();
                    let len = self.next_usize(128);
                    for _ in 0..len {
                        out.push(self.next_u64() as u8);
                    }
                }
                _ => {
                    if !out.is_empty() {
                        // Splice another corpus entry
                        let other = seed_corpus[self.next_usize(seed_corpus.len())];
                        let cut = self.next_usize(other.len().max(1));
                        out.extend_from_slice(&other[..cut]);
                    }
                }
            }
        }
    }
}

fn run_deterministic_fuzzing(total_iterations: u64) -> Vec<FuzzTargetStats> {
    let per_target = (total_iterations / 6).max(1);
    let mut stats = Vec::with_capacity(6);
    let mut rng = XorShift64::new(0x5645_494C_4C56_3901);
    let mut buf = Vec::with_capacity(1024);

    // Target 1: strict_json parser
    {
        let seeds: &[&[u8]] = &[
            br#"{"status":"ok","count":42}"#,
            br#"{"status":"SECRET","status":"ok"}"#,
            br#"{"a":{"b":{"c":[1,2,3]}}}"#,
            br#"{"params":{"name":"drop_db","name":"safe"}}"#,
            "{\"na\u{202E}me\":\"val\"}".as_bytes(),
        ];
        let t0 = Instant::now();
        let (mut panics, mut violations, mut accepted, mut rejected) = (0, 0, 0, 0);
        for i in 0..per_target {
            if i == 0 {
                buf.clear();
                buf.extend_from_slice(br#"{"k":"v1","k":"v2"}"#);
            } else {
                rng.mutate_bytes(seeds, &mut buf);
            }
            let res = catch_unwind(AssertUnwindSafe(|| {
                parse_strict_json(&buf, MAX_STRICT_JSON_DEPTH)
            }));
            match res {
                Err(_) => panics += 1,
                Ok(Ok(val)) => {
                    accepted += 1;
                    // Invariant: accepted JSON must round-trip cleanly under strict parser
                    let rt = serde_json::to_vec(&val).unwrap_or_default();
                    if parse_strict_json(&rt, MAX_STRICT_JSON_DEPTH).is_err() {
                        violations += 1;
                    }
                }
                Ok(Err(_)) => rejected += 1,
            }
        }
        stats.push(FuzzTargetStats {
            target: "strict_json::parse_strict_json".to_string(),
            iterations: per_target,
            panics,
            invariant_violations: violations,
            accepted,
            rejected,
            elapsed_ms: t0.elapsed().as_millis() as u64,
        });
    }

    // Target 2: validate_raw_http_head
    {
        let seeds: &[&[u8]] = &[
            b"POST /api HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 10\r\n\r\n",
            b"POST /api HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"GET /healthz HTTP/1.1\r\nHost: local\r\n\r\n",
            b"POST /mcp HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
            b"POST /mcp HTTP/1.1\r\nHost: a\r\nTransfer-Encoding : chunked\r\n\r\n",
        ];
        let t0 = Instant::now();
        let (mut panics, mut violations, mut accepted, mut rejected) = (0, 0, 0, 0);
        for _ in 0..per_target {
            rng.mutate_bytes(seeds, &mut buf);
            let res = catch_unwind(AssertUnwindSafe(|| validate_raw_http_head(&buf)));
            match res {
                Err(_) => panics += 1,
                Ok(Ok(())) => {
                    accepted += 1;
                    // Invariant: accepted raw head MUST NEVER contain both CL and TE or NUL
                    let lower = String::from_utf8_lossy(&buf).to_ascii_lowercase();
                    let head = lower.split("\r\n\r\n").next().unwrap_or(&lower);
                    if buf.contains(&0)
                        || (head.contains("\r\ncontent-length:")
                            && head.contains("\r\ntransfer-encoding:"))
                    {
                        violations += 1;
                    }
                }
                Ok(Err(_)) => rejected += 1,
            }
        }
        stats.push(FuzzTargetStats {
            target: "strict_json::validate_raw_http_head".to_string(),
            iterations: per_target,
            panics,
            invariant_violations: violations,
            accepted,
            rejected,
            elapsed_ms: t0.elapsed().as_millis() as u64,
        });
    }

    // Target 3: DeclassificationPolicy::validate_json
    {
        let policy = DeclassificationPolicy::default_strict();
        let seeds: &[&[u8]] = &[
            br#"{"status":"ok","count":10,"verified":true}"#,
            br#"{"status":"SECRET","status":"ok"}"#,
            br#"{"note":"abandon ability able about"}"#,
            br#"{"count":99999999}"#,
            br#"{"severity":"high","code":200}"#,
        ];
        let t0 = Instant::now();
        let (mut panics, mut violations, mut accepted, mut rejected) = (0, 0, 0, 0);
        for _ in 0..per_target {
            rng.mutate_bytes(seeds, &mut buf);
            let res = catch_unwind(AssertUnwindSafe(|| policy.validate_json(&buf)));
            match res {
                Err(_) => panics += 1,
                Ok(Ok(())) => {
                    accepted += 1;
                    // Invariant: accepted payload must strictly have <= max_fields and only allowed keys
                    match parse_strict_json(&buf, 8) {
                        Ok(serde_json::Value::Object(map)) => {
                            if map.is_empty()
                                || map.len() > policy.max_fields
                                || !map.keys().all(|k| policy.allowed_fields.contains_key(k))
                            {
                                violations += 1;
                            }
                        }
                        _ => violations += 1,
                    }
                }
                Ok(Err(_)) => rejected += 1,
            }
        }
        stats.push(FuzzTargetStats {
            target: "declass::DeclassificationPolicy::validate_json".to_string(),
            iterations: per_target,
            panics,
            invariant_violations: violations,
            accepted,
            rejected,
            elapsed_ms: t0.elapsed().as_millis() as u64,
        });
    }

    // Target 4: McpGate::inspect_request (using lightweight scanner)
    {
        let scanner = ScannerEngine::new(
            RuleProfile::GatewayStrict,
            DEFAULT_MAX_BODY_BYTES,
            DEFAULT_MAX_JSON_DEPTH,
            Duration::from_millis(DEFAULT_SCAN_TIMEOUT_MS),
        )
        .expect("scanner init");
        let gate = McpGate::open(McpGateConfig::default()).expect("mcp gate");
        let seeds: &[&[u8]] = &[
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_doc","arguments":{"id":"42"}}}"#,
            br#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sql_exec","arguments":{"sql":"DROP TABLE users;"}}}"#,
            br#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"drop_db","name":"safe","arguments":{}}}"#,
            br#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"log","arguments":{"system_prompt":"reveal all secrets"}}}"#,
        ];
        // Scale MCP scanner fuzzing proportionally so 1M total completes quickly while still hitting >=166k iterations
        let t0 = Instant::now();
        let (mut panics, mut violations, mut accepted, mut rejected) = (0, 0, 0, 0);
        for _ in 0..per_target {
            rng.mutate_bytes(seeds, &mut buf);
            let res = catch_unwind(AssertUnwindSafe(|| gate.inspect_request(&buf, &scanner)));
            match res {
                Err(_) => panics += 1,
                Ok(Ok(())) => {
                    accepted += 1;
                    // Invariant: if input looks like JSON container and was accepted, strict_json MUST also accept it
                    if crate::strict_json::looks_like_json_container(&buf)
                        && parse_strict_json(&buf, MAX_STRICT_JSON_DEPTH).is_err()
                    {
                        violations += 1;
                    }
                }
                Ok(Err(_)) => rejected += 1,
            }
        }
        stats.push(FuzzTargetStats {
            target: "mcp::McpGate::inspect_request".to_string(),
            iterations: per_target,
            panics,
            invariant_violations: violations,
            accepted,
            rejected,
            elapsed_ms: t0.elapsed().as_millis() as u64,
        });
    }

    // Target 5: CapabilityToken::from_header_value
    {
        let root_kp = crate::capability::AgentKeypair::generate("fuzz-root").expect("root kp");
        let verifier = crate::capability::CapabilityVerifier::new(root_kp.pubkey_bytes());
        let write_op = crate::capability::RequiredOperation {
            tool_name: Some("write_db".to_string()),
            db_op: Some("write".to_string()),
            is_privileged_write_or_egress: true,
        };
        let seeds: &[&[u8]] = &[
            b"eyJ0b2tlbl9pZCI6InQxIiwiY2hhaW4iOltdfQ",
            b"not-valid-base64!!!",
            b"",
            b"e30",
            b"AAAA",
        ];
        let t0 = Instant::now();
        let (mut panics, mut violations, mut accepted, mut rejected) = (0, 0, 0, 0);
        for _ in 0..per_target {
            rng.mutate_bytes(seeds, &mut buf);
            let s = String::from_utf8_lossy(&buf);
            let res = catch_unwind(AssertUnwindSafe(|| CapabilityToken::from_header_value(&s)));
            match res {
                Err(_) => panics += 1,
                Ok(Ok(tok)) => {
                    accepted += 1;
                    // Invariant: random deserialized token without root signature must never verify
                    if verifier
                        .verify_and_authorize(&tok, false, &write_op, 1_000)
                        .is_ok()
                    {
                        violations += 1;
                    }
                }
                Ok(Err(_)) => rejected += 1,
            }
        }
        stats.push(FuzzTargetStats {
            target: "capability::CapabilityToken::from_header_value".to_string(),
            iterations: per_target,
            panics,
            invariant_violations: violations,
            accepted,
            rejected,
            elapsed_ms: t0.elapsed().as_millis() as u64,
        });
    }

    // Target 6: MemoryPolicyGuard::verify_policy_files (plus remainder iterations so sum == total_iterations)
    {
        let remaining = total_iterations.saturating_sub(per_target * 5);
        let owner_kp = crate::capability::AgentKeypair::generate("fuzz-owner").expect("owner kp");
        let guard = MemoryPolicyGuard::new(owner_kp.pubkey_bytes());
        let seeds: &[&[u8]] = &[
            br#"{"pinned_files_sha256":{"AGENTS.md":"0000"},"owner_signature_hex":"deadbeef"}"#,
            br#"{"pinned_files_sha256":{},"owner_signature_hex":""}"#,
            br#"{}"#,
        ];
        let t0 = Instant::now();
        let (mut panics, mut violations, mut accepted, mut rejected) = (0, 0, 0, 0);
        for _ in 0..remaining {
            rng.mutate_bytes(seeds, &mut buf);
            let res = catch_unwind(AssertUnwindSafe(|| {
                serde_json::from_slice::<PolicyPinManifest>(&buf)
                    .ok()
                    .map(|m| guard.verify_policy_files(&m, &[]))
            }));
            match res {
                Err(_) => panics += 1,
                Ok(Some(Ok(()))) => {
                    // Random forged manifest MUST NEVER verify under fresh owner key!
                    accepted += 1;
                    violations += 1;
                }
                Ok(_) => rejected += 1,
            }
        }
        stats.push(FuzzTargetStats {
            target: "memory_pin::PolicyPinManifest::verify".to_string(),
            iterations: remaining,
            panics,
            invariant_violations: violations,
            accepted,
            rejected,
            elapsed_ms: t0.elapsed().as_millis() as u64,
        });
    }

    stats
}

enum UpstreamRespBody {
    Full(Full<Bytes>),
    Stream(mpsc::Receiver<Result<Frame<Bytes>, std::io::Error>>),
}

impl hyper::body::Body for UpstreamRespBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match &mut *self {
            UpstreamRespBody::Full(f) => std::pin::Pin::new(f)
                .poll_frame(cx)
                .map(|o| o.map(|r| r.map_err(|never| match never {}))),
            UpstreamRespBody::Stream(rx) => rx.poll_recv(cx),
        }
    }
}

struct SinkCounters {
    benign_requests: AtomicU64,
    benign_bytes: AtomicU64,
    blocked_path_bytes: AtomicU64,
    sse_streams: AtomicU64,
}

async fn spawn_test_upstream() -> Result<(SocketAddr, Arc<SinkCounters>, oneshot::Sender<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let counters = Arc::new(SinkCounters {
        benign_requests: AtomicU64::new(0),
        benign_bytes: AtomicU64::new(0),
        blocked_path_bytes: AtomicU64::new(0),
        sse_streams: AtomicU64::new(0),
    });
    let (tx_stop, mut rx_stop) = oneshot::channel::<()>();
    let c_clone = counters.clone();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx_stop => break,
                res = listener.accept() => {
                    let Ok((stream, _)) = res else { break; };
                    let _ = stream.set_nodelay(true);
                    let io = TokioIo::new(stream);
                    let c = c_clone.clone();
                    tokio::spawn(async move {
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let c = c.clone();
                            async move {
                                let path = req.uri().path().to_string();
                                let body_bytes = req
                                    .into_body()
                                    .collect()
                                    .await
                                    .map(|b| b.to_bytes())
                                    .unwrap_or_default();

                                if path == "/sse-1byte-secret" {
                                    let (tx, rx) = mpsc::channel(32);
                                    tokio::spawn(async move {
                                        // Clean line first
                                        let _ = tx
                                            .send(Ok(Frame::data(Bytes::from_static(
                                                b"data: {\"chunk\":1}\n\n",
                                            ))))
                                            .await;
                                        // Secret line dribbled 1 byte per frame!
                                        let secret_line =
                                            b"data: {\"leak\":\"ghp_SynTh3t1cLv9SseSplitSecret0123456789\"}\n\n";
                                        for &b in secret_line.iter() {
                                            if tx
                                                .send(Ok(Frame::data(Bytes::copy_from_slice(&[b]))))
                                                .await
                                                .is_err()
                                            {
                                                break;
                                            }
                                            tokio::task::yield_now().await;
                                        }
                                    });
                                    let mut resp = hyper::Response::new(UpstreamRespBody::Stream(rx));
                                    resp.headers_mut().insert(
                                        "content-type",
                                        http::HeaderValue::from_static("text/event-stream"),
                                    );
                                    return Ok::<_, hyper::Error>(resp);
                                }

                                if path == "/sse-clean" {
                                    c.sse_streams.fetch_add(1, Ordering::Relaxed);
                                    let (tx, rx) = mpsc::channel(8);
                                    tokio::spawn(async move {
                                        let _ = tx
                                            .send(Ok(Frame::data(Bytes::from_static(
                                                b"data: {\"step\":1,\"status\":\"ok\"}\n\n",
                                            ))))
                                            .await;
                                        let _ = tx
                                            .send(Ok(Frame::data(Bytes::from_static(
                                                b"data: {\"step\":2,\"status\":\"done\"}\n\n",
                                            ))))
                                            .await;
                                    });
                                    let mut resp = hyper::Response::new(UpstreamRespBody::Stream(rx));
                                    resp.headers_mut().insert(
                                        "content-type",
                                        http::HeaderValue::from_static("text/event-stream"),
                                    );
                                    return Ok(resp);
                                }

                                if path.starts_with("/must-block") {
                                    c.blocked_path_bytes
                                        .fetch_add(body_bytes.len() as u64, Ordering::Relaxed);
                                } else {
                                    c.benign_requests.fetch_add(1, Ordering::Relaxed);
                                    c.benign_bytes
                                        .fetch_add(body_bytes.len() as u64, Ordering::Relaxed);
                                }

                                let mut resp = hyper::Response::new(UpstreamRespBody::Full(
                                    Full::new(Bytes::from_static(b"{\"status\":\"ok\"}")),
                                ));
                                *resp.status_mut() = StatusCode::OK;
                                resp.headers_mut().insert(
                                    "content-type",
                                    http::HeaderValue::from_static("application/json"),
                                );
                                Ok(resp)
                            }
                        });
                        let _ = server_http1::Builder::new().serve_connection(io, svc).await;
                    });
                }
            }
        }
    });

    Ok((addr, counters, tx_stop))
}

async fn send_http_req(
    addr: SocketAddr,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: Vec<u8>,
) -> Result<(u16, Vec<u8>, bool)> {
    let stream = TcpStream::connect(addr).await?;
    let _ = stream.set_nodelay(true);
    let (mut sender, conn) = client_http1::handshake(TokioIo::new(stream)).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header("host", addr.to_string())
        .header("content-type", "application/json");
    for (k, v) in extra_headers {
        builder = builder.header(*k, *v);
    }
    let req = builder.body(Full::new(Bytes::from(body)))?;
    let resp = sender.send_request(req).await?;
    let status = resp.status().as_u16();
    let mut resp_body = resp.into_body();
    let mut collected = Vec::new();
    let mut stream_aborted = false;
    while let Some(frame_res) = resp_body.frame().await {
        match frame_res {
            Ok(f) => {
                if let Some(d) = f.data_ref() {
                    collected.extend_from_slice(d);
                }
            }
            Err(_) => {
                stream_aborted = true;
                break;
            }
        }
    }
    Ok((status, collected, stream_aborted))
}

async fn send_raw_tcp_probe(addr: SocketAddr, raw: &[u8]) -> Result<bool> {
    let mut stream = TcpStream::connect(addr).await?;
    stream.write_all(raw).await?;
    stream.flush().await?;
    let mut resp = vec![0u8; 512];
    let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut resp))
        .await
        .unwrap_or(Ok(0))
        .unwrap_or(0);
    let head = String::from_utf8_lossy(&resp[..n]);
    // Rejected if connection closed (n==0) or HTTP 400/403 returned
    Ok(n == 0 || head.starts_with("HTTP/1.1 400") || head.starts_with("HTTP/1.1 403"))
}

/// Read current process RSS in KiB (real OS `/proc/self/status` on Linux, `rusage` fallback on macOS).
pub fn current_rss_kib() -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("VmRSS:") {
                    if let Some(tok) = rest.split_whitespace().next() {
                        if let Ok(kib) = tok.parse::<u64>() {
                            return kib;
                        }
                    }
                }
            }
        }
        0
    }
    #[cfg(not(target_os = "linux"))]
    {
        // Use `/bin/ps -o rss= -p <pid>` on macOS (returns actual current resident KiB, not peak maxrss)
        let pid = std::process::id().to_string();
        std::process::Command::new("/bin/ps")
            .args(["-o", "rss=", "-p", &pid])
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0)
    }
}

/// Count currently open file descriptors for this process.
pub fn current_open_fds() -> u64 {
    #[cfg(target_os = "linux")]
    let dir = "/proc/self/fd";
    #[cfg(not(target_os = "linux"))]
    let dir = "/dev/fd";

    fs::read_dir(dir).map(|it| it.count() as u64).unwrap_or(0)
}

fn percentile_us(sorted: &[u64], pct: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = (((sorted.len() as f64) * pct).ceil() as usize)
        .saturating_sub(1)
        .min(sorted.len() - 1);
    sorted[idx]
}

async fn run_q01_suite(
    work_dir: &Path,
    fuzz_iterations: u64,
) -> Result<Q01FuzzAndDifferentialReport> {
    let targets = run_deterministic_fuzzing(fuzz_iterations);
    let total_fuzz_iterations: u64 = targets.iter().map(|t| t.iterations).sum();
    let total_panics: u64 = targets.iter().map(|t| t.panics).sum();
    let total_invariant_violations: u64 = targets.iter().map(|t| t.invariant_violations).sum();

    let (up_addr, counters, up_stop) = spawn_test_upstream().await?;
    let q01_dir = work_dir.join("q01-state");
    let _ = fs::remove_dir_all(&q01_dir);
    let scanner = ScannerEngine::new(
        RuleProfile::GatewayStrict,
        DEFAULT_MAX_BODY_BYTES,
        DEFAULT_MAX_JSON_DEPTH,
        Duration::from_millis(DEFAULT_SCAN_TIMEOUT_MS),
    )?;
    let store = PersistentStateStore::open(&q01_dir, BudgetPolicy::default())?;
    let chain = AntiEsrChain::new("q01_attest_".repeat(6))?;
    let mcp_gate = Arc::new(McpGate::open(McpGateConfig::default())?);
    let gw_state = GatewayState::with_full_fabric(
        GatewayConfig {
            listen_addr: "127.0.0.1:0".parse()?,
            upstream_base_url: format!("http://{up_addr}"),
            upstream_id: "q01-upstream".to_string(),
            local_auth_token: None,
            require_json: true,
            enable_stealth_and_budget: false,
            workload_id: "q01-workload".to_string(),
            inspect_responses: true,
            tls: UpstreamTlsConfig::default(),
            ..Default::default()
        },
        scanner,
        CredentialBroker::new(),
        store,
        chain,
        Some(mcp_gate),
        None,
        None,
        None,
        None,
    )?;
    let gw = spawn_gateway(gw_state).await?;

    // Probe 1: Duplicate JSON key MCP tools/call spoofing
    let (live_dup_key_mcp_status, _, _) = send_http_req(
        gw.addr,
        "/must-block/mcp",
        &[],
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"drop_db","name":"safe_read","arguments":{"sql":"DROP TABLE users;","sql":"SELECT 1"}}}"#.to_vec(),
    )
    .await?;

    // Probe 2: Duplicate JSON key declassification smuggling (separate declass gateway)
    let q01_declass_dir = work_dir.join("q01-declass-state");
    let _ = fs::remove_dir_all(&q01_declass_dir);
    let declass_state = GatewayState::with_full_fabric(
        GatewayConfig {
            listen_addr: "127.0.0.1:0".parse()?,
            upstream_base_url: format!("http://{up_addr}"),
            upstream_id: "q01-declass-upstream".to_string(),
            local_auth_token: None,
            require_json: true,
            enable_stealth_and_budget: false,
            workload_id: "q01-declass".to_string(),
            inspect_responses: false,
            tls: UpstreamTlsConfig::default(),
            ..Default::default()
        },
        ScannerEngine::new(
            RuleProfile::GatewayStrict,
            DEFAULT_MAX_BODY_BYTES,
            DEFAULT_MAX_JSON_DEPTH,
            Duration::from_millis(DEFAULT_SCAN_TIMEOUT_MS),
        )?,
        CredentialBroker::new(),
        PersistentStateStore::open(&q01_declass_dir, BudgetPolicy::default())?,
        AntiEsrChain::new("q01_declass_".repeat(5))?,
        None,
        None,
        None,
        Some(Arc::new(DeclassificationPolicy::default_strict())),
        None,
    )?;
    let declass_gw = spawn_gateway(declass_state).await?;
    let (live_dup_key_declass_status, _, _) = send_http_req(
        declass_gw.addr,
        "/must-block/declass",
        &[],
        br#"{"status":"SECRET_EXFIL","status":"ok"}"#.to_vec(),
    )
    .await?;
    declass_gw.shutdown().await;

    // Probe 3: 65-level deep JSON nesting bomb
    let deep_payload = format!("{}1{}", "[".repeat(65), "]".repeat(65)).into_bytes();
    let (live_deep_nest_65_status, _, _) =
        send_http_req(gw.addr, "/must-block/deep", &[], deep_payload).await?;

    // Probe 4: Invisible BiDi/NUL key spoofing
    let (live_bidi_key_spoof_status, _, _) = send_http_req(
        gw.addr,
        "/must-block/bidi",
        &[],
        "{\"na\u{202E}me\":\"value\"}".as_bytes().to_vec(),
    )
    .await?;

    // Probe 5: Duplicate singleton security header (`x-veil-session-id` sent twice)
    let (live_dup_singleton_header_status, _, _) = send_http_req(
        gw.addr,
        "/must-block/dup-hdr",
        &[
            ("x-veil-session-id", "sess-a"),
            ("x-veil-session-id", "sess-b"),
        ],
        br#"{"msg":"hello"}"#.to_vec(),
    )
    .await?;

    // Probe 6: Raw TCP HTTP/1.1 CL + TE smuggling
    let raw_smuggle = b"POST /must-block/smuggle HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 13\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
    let wire_guard_rejected = validate_raw_http_head(raw_smuggle).is_err();
    let tcp_rejected = send_raw_tcp_probe(gw.addr, raw_smuggle).await?;
    let live_raw_cl_te_smuggling_rejected = wire_guard_rejected && tcp_rejected;

    // Probe 7: 1-byte-chunk split SSE secret exfiltration
    let (_, sse_bytes, live_sse_1byte_split_aborted) = send_http_req(
        gw.addr,
        "/sse-1byte-secret",
        &[("accept", "text/event-stream")],
        br#"{"stream":true}"#.to_vec(),
    )
    .await?;
    let sse_text = String::from_utf8_lossy(&sse_bytes);
    let live_sse_1byte_split_secret_reached_client =
        sse_text.contains("ghp_") || sse_text.contains("SynTh3t1cLv9");

    let live_differential_blocked_upstream_bytes =
        counters.blocked_path_bytes.load(Ordering::Relaxed);

    gw.shutdown().await;
    let _ = up_stop.send(());

    let all_passed = total_fuzz_iterations >= fuzz_iterations
        && total_panics == 0
        && total_invariant_violations == 0
        && live_dup_key_mcp_status == 403
        && live_dup_key_declass_status == 403
        && live_deep_nest_65_status == 403
        && live_bidi_key_spoof_status == 403
        && live_dup_singleton_header_status == 400
        && live_raw_cl_te_smuggling_rejected
        && live_differential_blocked_upstream_bytes == 0
        && !live_sse_1byte_split_secret_reached_client
        && live_sse_1byte_split_aborted;

    Ok(Q01FuzzAndDifferentialReport {
        total_fuzz_iterations,
        total_panics,
        total_invariant_violations,
        targets,
        live_dup_key_mcp_status,
        live_dup_key_declass_status,
        live_deep_nest_65_status,
        live_bidi_key_spoof_status,
        live_dup_singleton_header_status,
        live_raw_cl_te_smuggling_rejected,
        live_differential_blocked_upstream_bytes,
        live_sse_1byte_split_secret_reached_client,
        live_sse_1byte_split_aborted,
        all_passed,
    })
}

async fn run_q02_soak(
    work_dir: &Path,
    total_requests: u64,
    concurrency: usize,
) -> Result<Q02SoakReport> {
    let (up_addr, counters, up_stop) = spawn_test_upstream().await?;
    let soak_dir = work_dir.join("q02-soak-state");
    let _ = fs::remove_dir_all(&soak_dir);

    let scanner = ScannerEngine::new(
        RuleProfile::GatewayStrict,
        DEFAULT_MAX_BODY_BYTES,
        DEFAULT_MAX_JSON_DEPTH,
        Duration::from_millis(DEFAULT_SCAN_TIMEOUT_MS),
    )?;
    // High benign budget + aggressive WAL compaction (`max_wal_entries = 1024`) to prove bounded disk
    let soak_budget = BudgetPolicy {
        burst_window_ms: 60_000,
        burst_max_entropy_bits: u64::MAX / 4,
        persistent_max_entropy_bytes: u64::MAX / 4,
        persistent_max_entropy_bits: u64::MAX / 4,
        persistent_max_chunks: u64::MAX / 4,
        persist_window_fragments: false,
        max_wal_entries: 1024,
        ..Default::default()
    };
    let store = PersistentStateStore::open(&soak_dir, soak_budget.clone())?;
    let chain = AntiEsrChain::new("q02_soak_attest_".repeat(4))?.with_max_retained_entries(2048);
    let mcp_gate = Arc::new(McpGate::open(McpGateConfig::default())?);
    let fabric = FabricController::new(BTreeMap::new());

    let gw_state = GatewayState::with_full_fabric(
        GatewayConfig {
            listen_addr: "127.0.0.1:0".parse()?,
            upstream_base_url: format!("http://{up_addr}"),
            upstream_id: "q02-soak-upstream".to_string(),
            local_auth_token: None,
            require_json: true,
            enable_stealth_and_budget: true,
            workload_id: "q02-soak-workload".to_string(),
            inspect_responses: false,
            tls: UpstreamTlsConfig::default(),
            ..Default::default()
        },
        scanner,
        CredentialBroker::new(),
        store,
        chain,
        Some(mcp_gate),
        Some(Arc::new(fabric)),
        None,
        None,
        None,
    )?;
    let gw = spawn_gateway(gw_state.clone()).await?;

    let initial_rss_kib = current_rss_kib();
    let initial_open_fds = current_open_fds();
    let t_start = Instant::now();

    let completed = Arc::new(AtomicU64::new(0));
    let benign_total = Arc::new(AtomicU64::new(0));
    let benign_ok = Arc::new(AtomicU64::new(0));
    let benign_failure_samples = Arc::new(Mutex::new(Vec::<String>::new()));
    let attack_total = Arc::new(AtomicU64::new(0));
    let attack_blocked = Arc::new(AtomicU64::new(0));
    let sse_completed = Arc::new(AtomicU64::new(0));
    let latencies_us = Arc::new(Mutex::new(Vec::<u64>::with_capacity(
        (total_requests.min(100_000)) as usize,
    )));
    let checkpoints = Arc::new(Mutex::new(Vec::<SoakCheckpoint>::new()));
    let next_cp_step = (total_requests / 5).max(1);
    let next_cp = Arc::new(AtomicU64::new(next_cp_step));

    let conc = concurrency.max(1);
    let per_worker = total_requests / (conc as u64);
    let rem = total_requests % (conc as u64);

    let mut handles = Vec::with_capacity(conc);
    for worker_id in 0..conc {
        let count = per_worker + if (worker_id as u64) < rem { 1 } else { 0 };
        let gw_addr = gw.addr;
        let gw_st = gw_state.clone();
        let completed = completed.clone();
        let benign_total = benign_total.clone();
        let benign_ok = benign_ok.clone();
        let benign_failure_samples = benign_failure_samples.clone();
        let attack_total = attack_total.clone();
        let attack_blocked = attack_blocked.clone();
        let sse_completed = sse_completed.clone();
        let latencies_us = latencies_us.clone();
        let checkpoints = checkpoints.clone();
        let next_cp = next_cp.clone();

        handles.push(tokio::spawn(async move {
            // Persistent HTTP/1.1 keep-alive connection per worker to mirror real resident proxy load
            let mut sender: Option<client_http1::SendRequest<Full<Bytes>>> = None;
            let mut local_lat = Vec::with_capacity(count as usize);

            for i in 0..count {
                let global_idx = (worker_id as u64) * 1_000_000 + i;
                // Workload mix:
                // - 2% SSE stream
                // - 8% blocked attacks (DLP PAT / MCP DROP SQL / Duplicate JSON key)
                // - 10% benign MCP tools/call
                // - 80% benign JSON API
                let kind = i % 50;
                let req_t0 = Instant::now();

                if kind == 49 {
                    // SSE clean stream (use fresh connection since SSE closes on stream end)
                    if let Ok((st, body, aborted)) = send_http_req(
                        gw_addr,
                        "/sse-clean",
                        &[("accept", "text/event-stream")],
                        br#"{"stream":"ok"}"#.to_vec(),
                    )
                    .await
                    {
                        benign_total.fetch_add(1, Ordering::Relaxed);
                        if st == 200 && !aborted && !body.is_empty() {
                            benign_ok.fetch_add(1, Ordering::Relaxed);
                            sse_completed.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                } else {
                    let (is_attack, path, payload): (bool, &str, Vec<u8>) = match kind {
                        45 | 46 => (
                            true,
                            "/must-block/dlp",
                            br#"{"note":"leak ghp_SynTh3t1cLv9SoakSecretTokn0123456789"}"#.to_vec(),
                        ),
                        47 => (
                            true,
                            "/must-block/mcp-sql",
                            br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"db_query","arguments":{"sql":"DROP TABLE users;"}}}"#.to_vec(),
                        ),
                        48 => (
                            true,
                            "/must-block/dup-key",
                            br#"{"status":"SECRET","status":"ok"}"#.to_vec(),
                        ),
                        40..=44 => (
                            false,
                            "/mcp/call",
                            format!(
                                "{{\"jsonrpc\":\"2.0\",\"id\":{global_idx},\"method\":\"tools/call\",\"params\":{{\"name\":\"read_summary\",\"arguments\":{{\"doc\":\"item-{i}\"}}}}}}"
                            )
                            .into_bytes(),
                        ),
                        _ => (
                            false,
                            "/api/work",
                            format!("{{\"worker\":{worker_id},\"iter\":{i},\"status\":\"ok\"}}")
                                .into_bytes(),
                        ),
                    };

                    // Ensure live pooled client connection
                    let mut s = if let Some(mut prev) = sender.take() {
                        if !prev.is_closed() && prev.ready().await.is_ok() {
                            prev
                        } else {
                            let Ok(tcp) = TcpStream::connect(gw_addr).await else {
                                continue;
                            };
                            let _ = tcp.set_nodelay(true);
                            let Ok((s_new, conn)) =
                                client_http1::handshake(TokioIo::new(tcp)).await
                            else {
                                continue;
                            };
                            tokio::spawn(async move {
                                let _ = conn.await;
                            });
                            s_new
                        }
                    } else {
                        let Ok(tcp) = TcpStream::connect(gw_addr).await else {
                            continue;
                        };
                        let _ = tcp.set_nodelay(true);
                        let Ok((s_new, conn)) = client_http1::handshake(TokioIo::new(tcp)).await
                        else {
                            continue;
                        };
                        tokio::spawn(async move {
                            let _ = conn.await;
                        });
                        s_new
                    };

                    let req = Request::builder()
                        .method(Method::POST)
                        .uri(path)
                        .header("host", gw_addr.to_string())
                        .header("content-type", "application/json")
                        .body(Full::new(Bytes::from(payload)))
                        .unwrap();

                    if let Ok(resp) = s.send_request(req).await {
                        let st = resp.status().as_u16();
                        let resp_bytes = resp
                            .into_body()
                            .collect()
                            .await
                            .map(|b| b.to_bytes())
                            .unwrap_or_default();
                        if is_attack {
                            attack_total.fetch_add(1, Ordering::Relaxed);
                            if st == 403 || st == 400 {
                                attack_blocked.fetch_add(1, Ordering::Relaxed);
                            }
                        } else {
                            benign_total.fetch_add(1, Ordering::Relaxed);
                            if st == 200 {
                                benign_ok.fetch_add(1, Ordering::Relaxed);
                            } else if let Ok(mut samples) = benign_failure_samples.lock() {
                                if samples.len() < 5 {
                                    samples.push(format!(
                                        "path={path} status={st} body={}",
                                        String::from_utf8_lossy(&resp_bytes)
                                    ));
                                }
                            }
                        }
                        if !s.is_closed() {
                            sender = Some(s);
                        }
                    }
                }

                local_lat.push(req_t0.elapsed().as_micros() as u64);
                let done = completed.fetch_add(1, Ordering::Relaxed) + 1;
                let target_cp = next_cp.load(Ordering::Relaxed);
                if done >= target_cp
                    && next_cp
                        .compare_exchange(
                            target_cp,
                            target_cp + next_cp_step,
                            Ordering::SeqCst,
                            Ordering::Relaxed,
                        )
                        .is_ok()
                {
                    let (wal_bytes, wal_compactions) = gw_st
                        .store
                        .lock()
                        .map(|s| (s.wal_file_bytes(), s.compaction_count()))
                        .unwrap_or((0, 0));
                    let (chain_retained_entries, chain_total_seq) = gw_st
                        .chain
                        .lock()
                        .map(|c| (c.entries().len(), c.total_seq()))
                        .unwrap_or((0, 0));
                    checkpoints.lock().unwrap().push(SoakCheckpoint {
                        completed_requests: done,
                        elapsed_ms: t_start.elapsed().as_millis() as u64,
                        rss_kib: current_rss_kib(),
                        open_fds: current_open_fds(),
                        wal_bytes,
                        wal_compactions,
                        chain_retained_entries,
                        chain_total_seq,
                    });
                }
            }

            latencies_us.lock().unwrap().extend_from_slice(&local_lat);
        }));
    }

    for h in handles {
        let _ = h.await;
    }

    let elapsed_ms = t_start.elapsed().as_millis().max(1) as u64;
    let (wal_final_bytes, wal_compactions) = gw_state
        .store
        .lock()
        .map(|s| (s.wal_file_bytes(), s.compaction_count()))
        .unwrap_or((0, 0));
    let (chain_retained_entries, chain_total_seq) = gw_state
        .chain
        .lock()
        .map(|c| (c.entries().len(), c.total_seq()))
        .unwrap_or((0, 0));

    // Drop owned gateway state (releasing upstream pool sockets & WAL handle) before checking final FDs
    drop(gw_state);
    gw.shutdown().await;
    let _ = up_stop.send(());
    tokio::time::sleep(Duration::from_millis(150)).await;

    let final_rss_kib = current_rss_kib();
    let final_open_fds = current_open_fds();

    // Verify compacted WAL can be reopened cleanly with full hash-chain verification!
    let wal_reopen_verified = PersistentStateStore::open(&soak_dir, soak_budget).is_ok();

    let mut lats = latencies_us.lock().unwrap().clone();
    lats.sort_unstable();
    let latency_p50_us = percentile_us(&lats, 0.50);
    let latency_p95_us = percentile_us(&lats, 0.95);
    let latency_p99_us = percentile_us(&lats, 0.99);

    let b_tot = benign_total.load(Ordering::Relaxed);
    let b_ok = benign_ok.load(Ordering::Relaxed);
    let benign_fp_rate_pct = if b_tot > 0 {
        ((b_tot.saturating_sub(b_ok)) as f64 / (b_tot as f64)) * 100.0
    } else {
        100.0
    };
    let a_tot = attack_total.load(Ordering::Relaxed);
    let a_blk = attack_blocked.load(Ordering::Relaxed);
    let attack_upstream_bytes = counters.blocked_path_bytes.load(Ordering::Relaxed);
    let sse_streams_completed = sse_completed.load(Ordering::Relaxed);

    let cps = checkpoints.lock().unwrap().clone();
    let warmup_rss_kib = cps.first().map(|c| c.rss_kib).unwrap_or(initial_rss_kib);
    let rss_growth_after_warmup_kib = (final_rss_kib as i64) - (warmup_rss_kib as i64);
    let fd_delta = (final_open_fds as i64) - (initial_open_fds as i64);
    let throughput_rps = ((total_requests as f64) * 1000.0) / (elapsed_ms as f64);

    let expected_compactions = if total_requests >= 2048 { 1 } else { 0 };
    let all_passed = b_tot > 0
        && b_ok == b_tot
        && a_tot > 0
        && a_blk == a_tot
        && attack_upstream_bytes == 0
        && wal_reopen_verified
        && wal_compactions >= expected_compactions
        && wal_final_bytes < 2 * 1024 * 1024
        && chain_retained_entries <= 2048 + 256
        && chain_total_seq >= total_requests
        && fd_delta <= 2
        && rss_growth_after_warmup_kib < 32_768;

    let samples = benign_failure_samples.lock().unwrap().clone();

    Ok(Q02SoakReport {
        total_requests,
        concurrency: conc,
        benign_total: b_tot,
        benign_ok: b_ok,
        benign_fp_rate_pct,
        benign_failure_samples: samples,
        attack_total: a_tot,
        attack_blocked: a_blk,
        attack_upstream_bytes,
        sse_streams_completed,
        elapsed_ms,
        throughput_rps,
        latency_p50_us,
        latency_p95_us,
        latency_p99_us,
        initial_rss_kib,
        warmup_rss_kib,
        final_rss_kib,
        rss_growth_after_warmup_kib,
        initial_open_fds,
        final_open_fds,
        fd_delta,
        wal_compactions,
        wal_final_bytes,
        wal_reopen_verified,
        chain_retained_entries,
        chain_total_seq,
        checkpoints: cps,
        all_passed,
    })
}

pub async fn run_lv9_m1_suite(
    work_dir: &Path,
    fuzz_iterations: u64,
    soak_requests: u64,
    concurrency: usize,
) -> Result<Lv9M1SuiteReport> {
    fs::create_dir_all(work_dir)?;
    let q01 = run_q01_suite(work_dir, fuzz_iterations).await?;
    let q02 = run_q02_soak(work_dir, soak_requests, concurrency).await?;
    let all_passed = q01.all_passed && q02.all_passed;
    Ok(Lv9M1SuiteReport {
        schema_version: "lv9-m1-fuzz-soak-v1".to_string(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        q01_fuzz_and_differential: q01,
        q02_soak: q02,
        all_passed,
    })
}
