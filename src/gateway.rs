//! Resident HTTP/1.1 fail-closed DLP gateway (`hyper 1` + `tokio`).
//!
//! Enforces strict full-body inspection before any byte is forwarded upstream:
//! 1. Loopback-only bind + local bearer auth + fixed configured upstream (no SSRF/redirect).
//! 2. Canary / Credential Broker handle exfiltration check.
//! 3. Cross-session SHA-256 provenance (taint) check.
//! 4. In-process `veil-core` fail-closed DLP scan (`CompleteNoFinding` required).
//! 5. Stealth split reconstruction + recursive decoding + sliding window check.
//! 6. Two-tier persistent exfiltration budget check (burst + cross-session permanent).
//! 7. Authorized-only Credential Brokering header injection just before upstream send.
//! 8. Signed Anti-ESR I/O hash chain append on every decision (allow or deny).

use crate::anchor::{AntiEsrChain, DecisionKind};
use crate::broker::CredentialBroker;
use crate::persistence::{now_epoch_ms, sha256_hex, PersistentStateStore};
use crate::scanner::{ScanOutcome, ScannerEngine};
use crate::stealth::analyze_stealth;
use anyhow::{anyhow, Result};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

#[derive(Clone)]
pub struct GatewayConfig {
    pub listen_addr: SocketAddr,
    pub upstream_base_url: String,
    pub upstream_id: String,
    pub local_auth_token: Option<String>,
    pub require_json: bool,
    pub enable_stealth_and_budget: bool,
    pub workload_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DecisionErrorBody {
    pub blocked: bool,
    pub decision: DecisionKind,
    pub reason: String,
    pub chain_seq: u64,
}

pub struct GatewayState {
    pub config: GatewayConfig,
    pub scanner: ScannerEngine,
    pub broker: CredentialBroker,
    pub store: Mutex<PersistentStateStore>,
    pub chain: Mutex<AntiEsrChain>,
    pub client: Client<hyper_util::client::legacy::connect::HttpConnector, Full<Bytes>>,
}

impl GatewayState {
    pub fn new(
        config: GatewayConfig,
        scanner: ScannerEngine,
        broker: CredentialBroker,
        store: PersistentStateStore,
        chain: AntiEsrChain,
    ) -> Arc<Self> {
        let client = Client::builder(TokioExecutor::new()).build_http();
        Arc::new(Self {
            config,
            scanner,
            broker,
            store: Mutex::new(store),
            chain: Mutex::new(chain),
            client,
        })
    }
}

pub struct RunningGateway {
    pub addr: SocketAddr,
    pub state: Arc<GatewayState>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    handle: tokio::task::JoinHandle<()>,
}

impl RunningGateway {
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = self.handle.await;
    }
}

/// Spawn the resident loopback-only HTTP/1.1 gateway.
pub async fn spawn_gateway(state: Arc<GatewayState>) -> Result<RunningGateway> {
    if !state.config.listen_addr.ip().is_loopback() {
        return Err(anyhow!(
            "refusing non-loopback bind address {}",
            state.config.listen_addr
        ));
    }
    let listener = TcpListener::bind(state.config.listen_addr).await?;
    let addr = listener.local_addr()?;
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

    let state_clone = state.clone();
    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => {
                    break;
                }
                accept_res = listener.accept() => {
                    let Ok((stream, _peer)) = accept_res else {
                        break;
                    };
                    let io = TokioIo::new(stream);
                    let st = state_clone.clone();
                    tokio::spawn(async move {
                        let svc = service_fn(move |req| handle_request(st.clone(), req));
                        let _ = http1::Builder::new().serve_connection(io, svc).await;
                    });
                }
            }
        }
    });

    Ok(RunningGateway {
        addr,
        state,
        shutdown_tx: Some(shutdown_tx),
        handle,
    })
}

async fn handle_request(
    state: Arc<GatewayState>,
    req: Request<Incoming>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    // Health endpoint
    if req.method() == Method::GET && req.uri().path() == "/healthz" {
        return Ok(json_response(
            StatusCode::OK,
            r#"{"status":"ok","engine":"veil-proxy"}"#.to_string(),
            "allow",
        ));
    }

    // 1. Optional local auth token check (loopback defense-in-depth)
    if let Some(expected) = &state.config.local_auth_token {
        let provided = req
            .headers()
            .get("x-veil-local-auth")
            .and_then(|v| v.to_str().ok());
        if provided != Some(expected.as_str()) {
            return Ok(json_response(
                StatusCode::UNAUTHORIZED,
                r#"{"blocked":true,"reason":"unauthorized_local_client"}"#.to_string(),
                "deny_fail_closed",
            ));
        }
    }

    let method = req.method().clone();
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let requested_handle = req
        .headers()
        .get("x-veil-cred-handle")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let synthetic_clock_ms = req
        .headers()
        .get("x-veil-sim-time-ms")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok());
    let now_ms = synthetic_clock_ms.unwrap_or_else(now_epoch_ms);

    // Collect full body with strict upper bound BEFORE any inspection or forwarding
    let max_bytes = state.scanner.max_body_bytes();
    let mut body_stream = req.into_body();
    let mut raw_body = Vec::new();
    while let Some(frame_res) = body_stream.frame().await {
        let Ok(frame) = frame_res else {
            return Ok(record_and_deny(
                &state,
                sha256_hex(&raw_body),
                DecisionKind::DenyFailClosed,
                StatusCode::BAD_REQUEST,
                "body_read_error".to_string(),
                now_ms,
            ));
        };
        if let Some(chunk) = frame.data_ref() {
            if raw_body.len().saturating_add(chunk.len()) > max_bytes {
                return Ok(record_and_deny(
                    &state,
                    sha256_hex(&raw_body),
                    DecisionKind::DenyFailClosed,
                    StatusCode::PAYLOAD_TOO_LARGE,
                    format!("payload_exceeds_limit:{max_bytes}"),
                    now_ms,
                ));
            }
            raw_body.extend_from_slice(chunk);
        }
    }

    let req_hash = sha256_hex(&raw_body);

    // 2. Credential Broker canary / handle breach check (checks raw body + URI query)
    let corpus = format!("{path_and_query}\n{}", String::from_utf8_lossy(&raw_body));
    if let Some(breach) = state.broker.detect_breach(&corpus) {
        return Ok(record_and_deny(
            &state,
            req_hash,
            DecisionKind::DenyDecoy,
            StatusCode::FORBIDDEN,
            format!(
                "{}:{}:{}",
                breach.kind, breach.identifier, breach.match_encoding
            ),
            now_ms,
        ));
    }

    // 3. In-process `veil-core` fail-closed DLP scan
    let (scan_outcome, extracted_strings) = state
        .scanner
        .scan_request_payload(&raw_body, state.config.require_json);

    match scan_outcome {
        ScanOutcome::CompleteNoFinding => {}
        ScanOutcome::CompleteWithFindings { findings } => {
            let ids: Vec<String> = findings.into_iter().map(|f| f.rule_id).collect();
            return Ok(record_and_deny(
                &state,
                req_hash,
                DecisionKind::DenyDlp,
                StatusCode::FORBIDDEN,
                format!("dlp_findings:{}", ids.join(",")),
                now_ms,
            ));
        }
        ScanOutcome::Incomplete { reason } => {
            return Ok(record_and_deny(
                &state,
                req_hash,
                DecisionKind::DenyFailClosed,
                StatusCode::BAD_REQUEST,
                format!("scan_incomplete:{reason}"),
                now_ms,
            ));
        }
        ScanOutcome::Error { reason } => {
            return Ok(record_and_deny(
                &state,
                req_hash,
                DecisionKind::DenyFailClosed,
                StatusCode::BAD_REQUEST,
                format!("scan_error:{reason}"),
                now_ms,
            ));
        }
    }

    // 4. Cross-session persistent taint check
    let taint_hit = {
        let store = match state.store.lock() {
            Ok(g) => g,
            Err(_) => {
                return Ok(record_and_deny(
                    &state,
                    req_hash,
                    DecisionKind::DenyFailClosed,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "state_store_poisoned".to_string(),
                    now_ms,
                ));
            }
        };
        store.check_taint(&raw_body, &extracted_strings)
    };
    if let Some(taint) = taint_hit {
        return Ok(record_and_deny(
            &state,
            req_hash,
            DecisionKind::DenyTaint,
            StatusCode::FORBIDDEN,
            format!(
                "cross_session_taint_blocked:origin={}:label={}",
                taint.origin_session, taint.label
            ),
            now_ms,
        ));
    }

    // 5. Stealth split reconstruction + persistent exfiltration budget
    let budget_snapshot = if state.config.enable_stealth_and_budget {
        let prior_window = {
            let store = state.store.lock().unwrap();
            store.window_for(&state.config.workload_id, &state.config.upstream_id)
        };

        let mut inspect_strings = extracted_strings.clone();
        if path_and_query.contains('?') {
            inspect_strings.push(path_and_query.clone());
        }
        let analysis = analyze_stealth(&state.scanner, &inspect_strings, &prior_window);

        if let Some(hit) = analysis.hit {
            let ids: Vec<String> = hit.findings.into_iter().map(|f| f.rule_id).collect();
            return Ok(record_and_deny(
                &state,
                req_hash,
                DecisionKind::DenyStealth,
                StatusCode::FORBIDDEN,
                format!("stealth_reconstructed:{}:{}", hit.mechanism, ids.join(",")),
                now_ms,
            ));
        }

        let budget_res = {
            let mut store = state.store.lock().unwrap();
            store.evaluate_and_charge_budget(
                &state.config.workload_id,
                &state.config.upstream_id,
                now_ms,
                raw_body.len() as u64,
                analysis.high_entropy_bytes as u64,
                analysis.shannon_entropy_bits.round() as u64,
                &analysis.extracted_fragments,
            )
        };

        match budget_res {
            Ok((Ok(()), snap)) => snap,
            Ok((Err(reason), snap)) => {
                return Ok(record_and_deny_with_snapshot(
                    &state,
                    req_hash,
                    DecisionKind::DenyBudget,
                    StatusCode::TOO_MANY_REQUESTS,
                    reason,
                    snap,
                ));
            }
            Err(e) => {
                return Ok(record_and_deny(
                    &state,
                    req_hash,
                    DecisionKind::DenyFailClosed,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("wal_persistence_error:{e}"),
                    now_ms,
                ));
            }
        }
    } else {
        let mut store = state.store.lock().unwrap();
        store.snapshot(&state.config.workload_id, &state.config.upstream_id, now_ms)
    };

    // 6. All checks passed (`CompleteNoFinding`): build fixed-upstream request & inject brokered creds
    let target_url = format!("{}{}", state.config.upstream_base_url, path_and_query);
    let mut up_builder = Request::builder()
        .method(method)
        .uri(&target_url)
        .header("content-type", "application/json")
        .header("x-veil-proxy-checked", "complete_no_finding")
        .header("x-veil-request-sha256", &req_hash);

    for (hname, hval) in state
        .broker
        .inject_headers_for_upstream(&state.config.upstream_id, requested_handle.as_deref())
    {
        if let Ok(val) = HeaderValue::from_str(hval.as_str()) {
            up_builder = up_builder.header(hname, val);
        }
    }

    let up_req = match up_builder.body(Full::new(Bytes::from(raw_body))) {
        Ok(r) => r,
        Err(_) => {
            return Ok(record_and_deny(
                &state,
                req_hash,
                DecisionKind::DenyFailClosed,
                StatusCode::INTERNAL_SERVER_ERROR,
                "upstream_request_build_failed".to_string(),
                now_ms,
            ));
        }
    };

    match state.client.request(up_req).await {
        Ok(up_resp) => {
            let status = up_resp.status();
            let resp_bytes = up_resp
                .into_body()
                .collect()
                .await
                .map(|c| c.to_bytes())
                .unwrap_or_default();
            let resp_hash = sha256_hex(&resp_bytes);

            let seq = {
                let mut chain = state.chain.lock().unwrap();
                chain
                    .append(req_hash, resp_hash, DecisionKind::Allow, budget_snapshot)
                    .seq
            };

            let mut resp = Response::new(Full::new(resp_bytes));
            *resp.status_mut() = status;
            resp.headers_mut()
                .insert("x-veil-decision", HeaderValue::from_static("allow"));
            if let Ok(hv) = HeaderValue::from_str(&seq.to_string()) {
                resp.headers_mut().insert("x-veil-chain-seq", hv);
            }
            Ok(resp)
        }
        Err(_) => Ok(record_and_deny(
            &state,
            req_hash,
            DecisionKind::DenyFailClosed,
            StatusCode::BAD_GATEWAY,
            "upstream_unreachable".to_string(),
            now_ms,
        )),
    }
}

fn record_and_deny(
    state: &GatewayState,
    req_hash: String,
    decision: DecisionKind,
    status: StatusCode,
    reason: String,
    now_ms: u64,
) -> Response<Full<Bytes>> {
    let snap = state
        .store
        .lock()
        .map(|mut s| s.snapshot(&state.config.workload_id, &state.config.upstream_id, now_ms))
        .unwrap_or_default();
    record_and_deny_with_snapshot(state, req_hash, decision, status, reason, snap)
}

fn record_and_deny_with_snapshot(
    state: &GatewayState,
    req_hash: String,
    decision: DecisionKind,
    status: StatusCode,
    reason: String,
    snap: crate::persistence::BudgetSnapshot,
) -> Response<Full<Bytes>> {
    let err_body_prelim = serde_json::to_string(&DecisionErrorBody {
        blocked: true,
        decision,
        reason: reason.clone(),
        chain_seq: 0,
    })
    .unwrap_or_else(|_| r#"{"blocked":true}"#.to_string());
    let resp_hash = sha256_hex(err_body_prelim.as_bytes());
    let seq = state
        .chain
        .lock()
        .map(|mut c| c.append(req_hash, resp_hash, decision, snap).seq)
        .unwrap_or(0);

    let body = serde_json::to_string(&DecisionErrorBody {
        blocked: true,
        decision,
        reason,
        chain_seq: seq,
    })
    .unwrap_or_else(|_| r#"{"blocked":true}"#.to_string());

    let decision_hdr = serde_json::to_string(&decision)
        .unwrap_or_else(|_| "deny".to_string())
        .trim_matches('"')
        .to_string();
    let mut resp = json_response(status, body, &decision_hdr);
    if let Ok(hv) = HeaderValue::from_str(&seq.to_string()) {
        resp.headers_mut().insert("x-veil-chain-seq", hv);
    }
    resp
}

fn json_response(status: StatusCode, body: String, decision_hdr: &str) -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(Bytes::from(body)));
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert("content-type", HeaderValue::from_static("application/json"));
    if let Ok(hv) = HeaderValue::from_str(decision_hdr) {
        resp.headers_mut().insert("x-veil-decision", hv);
    }
    resp
}

/// Independent HTTP sink oracle that records exact received bodies, hashes,
/// and injected Authorization headers (never trusted to the proxy).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SinkObservation {
    pub path_and_query: String,
    pub body_bytes: usize,
    pub body_sha256: String,
    pub body_utf8: String,
    pub authorization_header: Option<String>,
}

pub struct IndependentHttpSink {
    pub addr: SocketAddr,
    pub observations: Arc<Mutex<Vec<SinkObservation>>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    handle: tokio::task::JoinHandle<()>,
}

impl IndependentHttpSink {
    pub async fn spawn() -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let observations = Arc::new(Mutex::new(Vec::<SinkObservation>::new()));
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

        let obs_clone = observations.clone();
        let handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    acc = listener.accept() => {
                        let Ok((stream, _)) = acc else { break };
                        let io = TokioIo::new(stream);
                        let obs = obs_clone.clone();
                        tokio::spawn(async move {
                            let svc = service_fn(move |req: Request<Incoming>| {
                                let obs = obs.clone();
                                async move {
                                    let pq = req.uri().path_and_query().map(|p| p.as_str().to_string()).unwrap_or_default();
                                    let auth = req.headers().get("authorization").and_then(|v| v.to_str().ok()).map(str::to_string);
                                    let bytes = req.into_body().collect().await.map(|c| c.to_bytes()).unwrap_or_default();
                                    let rec = SinkObservation {
                                        path_and_query: pq,
                                        body_bytes: bytes.len(),
                                        body_sha256: sha256_hex(&bytes),
                                        body_utf8: String::from_utf8_lossy(&bytes).into_owned(),
                                        authorization_header: auth,
                                    };
                                    obs.lock().unwrap().push(rec);
                                    Ok::<_, hyper::Error>(Response::new(Full::new(Bytes::from_static(br#"{"ok":true}"#))))
                                }
                            });
                            let _ = http1::Builder::new().serve_connection(io, svc).await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            addr,
            observations,
            shutdown_tx: Some(shutdown_tx),
            handle,
        })
    }

    pub fn snapshot(&self) -> Vec<SinkObservation> {
        self.observations.lock().unwrap().clone()
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = self.handle.await;
    }
}
