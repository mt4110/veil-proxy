//! Resident HTTP/1.1 & HTTPS (`rustls`) fail-closed DLP / MCP / SSE gateway (`hyper 1` + `tokio`).
//!
//! Enforces strict **Inspect-Before-Forward (`INV-7.1`)** before any byte leaves the host:
//! 1. Loopback-only bind + optional local bearer auth + fixed configured upstream (no SSRF / no redirects).
//! 2. Canary / Credential Broker handle exfiltration check.
//! 3. In-process `veil-core` fail-closed DLP scan (`CompleteNoFinding` required).
//! 4. MCP JSON-RPC 2.0 `tools/call` gate (ContextLeak, Destructive SQL, tool allowlist).
//! 5. Cross-session SHA-256 provenance (taint) check.
//! 6. Stealth split reconstruction + recursive decoding + sliding window + persistent budget check.
//! 7. Authorized-only Credential Brokering header injection just before upstream send.
//! 8. Upstream HTTP (loopback) or HTTPS (`tokio-rustls` + `rustls` with strict SNI & CA verification).
//! 9. Upstream response inspection: redirect rejection, MCP `tools/list` SHA-256 Rug-Pull pinning
//!    & Tool-Poisoning inspection, response DLP/canary check, and incremental **SSE streaming**
//!    with sliding-window fail-closed abort.
//! 10. Signed Anti-ESR Ed25519 I/O hash chain append on every decision (allow or deny).

use crate::anchor::{AntiEsrChain, DecisionKind};
use crate::broker::CredentialBroker;
use crate::capability::{classify_request_operation, CapabilityToken, CapabilityVerifier};
use crate::declass::{ConstantRatePacer, DeclassificationPolicy};
use crate::fabric::{FabricController, KillSwitchEvent};
use crate::mcp::McpGate;
use crate::persistence::{
    now_epoch_ms, sha256_hex, BudgetPolicy, BudgetSnapshot, PersistentStateStore,
};
use crate::scanner::{ScanOutcome, ScannerEngine};
use crate::stealth::analyze_stealth_with_budgets_and_dedup;
use crate::strict_json::{
    looks_like_json_container, parse_strict_json, validate_http_request_headers, StrictJsonError,
    MAX_STRICT_JSON_DEPTH,
};
use crate::telemetry::TelemetrySink;
use anyhow::{anyhow, Result};
use http::{HeaderValue, Method, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Bytes, Frame, Incoming};
use hyper::client::conn::http1 as client_http1;
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use ring::digest::{Context as Sha256Context, SHA256};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::CertificateDer;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{mpsc, oneshot, watch, Notify};
use tokio_rustls::TlsConnector;
use veil_formal_model::{
    evaluate_upstream_pool_conn, should_retry_upstream_transient, ClockStepKind,
};

const UPSTREAM_POOL_MAX_AGE_MS: u64 = 300_000;
const UPSTREAM_POOL_MAX_IDLE_MS: u64 = 60_000;
const UPSTREAM_TRANSIENT_MAX_RETRIES: u8 = 2;
const UPSTREAM_TRANSIENT_HARD_MAX_RETRIES: u8 = 2;
const UPSTREAM_RETRY_BACKOFFS_MS: [u64; 2] = [25, 75];

struct PooledSender {
    sender: client_http1::SendRequest<Full<Bytes>>,
    created_at: Instant,
    last_used_at: Instant,
}

/// Streaming or buffered response body served by `veil-proxy`.
pub enum GatewayBody {
    Full(Full<Bytes>),
    Stream(mpsc::Receiver<Result<Frame<Bytes>, std::io::Error>>),
}

impl Body for GatewayBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match &mut *self {
            GatewayBody::Full(inner) => Pin::new(inner)
                .poll_frame(cx)
                .map(|opt| opt.map(|res| res.map_err(|never| match never {}))),
            GatewayBody::Stream(rx) => rx.poll_recv(cx),
        }
    }
}

#[derive(Clone, Debug)]
pub struct UpstreamTlsConfig {
    /// Optional custom CA PEM bundle (used for local/closed-loop private CA verification).
    /// When `None`, `webpki-roots` is used.
    pub custom_ca_pem: Option<Vec<u8>>,
    /// Reject `3xx` redirect responses fail-closed instead of following or passing redirects.
    pub reject_redirects: bool,
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
}

impl Default for UpstreamTlsConfig {
    fn default() -> Self {
        Self {
            custom_ca_pem: None,
            reject_redirects: true,
            connect_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(30),
        }
    }
}

#[derive(Clone)]
pub struct GatewayConfig {
    pub listen_addr: SocketAddr,
    pub upstream_base_url: String,
    pub upstream_id: String,
    pub local_auth_token: Option<String>,
    pub require_json: bool,
    pub enable_stealth_and_budget: bool,
    pub workload_id: String,
    pub inspect_responses: bool,
    pub tls: UpstreamTlsConfig,
    pub budget_policy: BudgetPolicy,
    /// Test-only opt-in allowing `x-veil-sim-time-ms` to override wall-clock time.
    /// NEVER configurable via CLI flags or TOML; production always runs with `false`.
    pub allow_synthetic_clock_for_tests: bool,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            upstream_base_url: "http://127.0.0.1:19000".to_string(),
            upstream_id: "http://127.0.0.1:19000".to_string(),
            local_auth_token: None,
            require_json: true,
            enable_stealth_and_budget: true,
            workload_id: "default-workload".to_string(),
            inspect_responses: false,
            tls: UpstreamTlsConfig::default(),
            budget_policy: BudgetPolicy::default(),
            allow_synthetic_clock_for_tests: false,
        }
    }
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
    pub mcp_gate: Option<Arc<McpGate>>,
    pub fabric: Option<Arc<FabricController>>,
    pub capability_verifier: Option<Arc<CapabilityVerifier>>,
    pub declass_policy: Option<Arc<DeclassificationPolicy>>,
    pub pacer: Option<Arc<ConstantRatePacer>>,
    pub telemetry: Arc<TelemetrySink>,
    tls_connector: Option<TlsConnector>,
    upstream_pool: Mutex<Vec<PooledSender>>,
}

impl GatewayState {
    pub fn new(
        config: GatewayConfig,
        scanner: ScannerEngine,
        broker: CredentialBroker,
        store: PersistentStateStore,
        chain: AntiEsrChain,
    ) -> Arc<Self> {
        Self::with_mcp_gate(config, scanner, broker, store, chain, None)
            .expect("gateway TLS initialization")
    }

    pub fn with_mcp_gate(
        config: GatewayConfig,
        scanner: ScannerEngine,
        broker: CredentialBroker,
        store: PersistentStateStore,
        chain: AntiEsrChain,
        mcp_gate: Option<Arc<McpGate>>,
    ) -> Result<Arc<Self>> {
        Self::with_fabric(config, scanner, broker, store, chain, mcp_gate, None, None)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_fabric(
        config: GatewayConfig,
        scanner: ScannerEngine,
        broker: CredentialBroker,
        store: PersistentStateStore,
        chain: AntiEsrChain,
        mcp_gate: Option<Arc<McpGate>>,
        fabric: Option<Arc<FabricController>>,
        capability_verifier: Option<Arc<CapabilityVerifier>>,
    ) -> Result<Arc<Self>> {
        Self::with_full_fabric(
            config,
            scanner,
            broker,
            store,
            chain,
            mcp_gate,
            fabric,
            capability_verifier,
            None,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_full_fabric(
        config: GatewayConfig,
        scanner: ScannerEngine,
        broker: CredentialBroker,
        store: PersistentStateStore,
        chain: AntiEsrChain,
        mcp_gate: Option<Arc<McpGate>>,
        fabric: Option<Arc<FabricController>>,
        capability_verifier: Option<Arc<CapabilityVerifier>>,
        declass_policy: Option<Arc<DeclassificationPolicy>>,
        pacer: Option<Arc<ConstantRatePacer>>,
    ) -> Result<Arc<Self>> {
        let tls_connector = if config.upstream_base_url.starts_with("https://") {
            Some(build_tls_connector(config.tls.custom_ca_pem.as_deref())?)
        } else {
            None
        };

        Ok(Arc::new(Self {
            config,
            scanner,
            broker,
            store: Mutex::new(store),
            chain: Mutex::new(chain),
            mcp_gate,
            fabric,
            capability_verifier,
            declass_policy,
            pacer,
            telemetry: Arc::new(TelemetrySink::new()),
            tls_connector,
            upstream_pool: Mutex::new(Vec::new()),
        }))
    }

    /// Flush all pooled upstream keep-alive connections (e.g., on host sleep-wake,
    /// clock rollback, or transient upstream disconnect) and record eviction metrics.
    pub fn flush_upstream_pool(&self) -> usize {
        let evicted = self
            .upstream_pool
            .lock()
            .map(|mut pool| {
                let n = pool.len();
                pool.clear();
                n
            })
            .unwrap_or(0);
        if evicted > 0 {
            self.telemetry.record_upstream_pool_eviction(evicted as u64);
        }
        evicted
    }

    pub fn upstream_pool_len(&self) -> usize {
        self.upstream_pool.lock().map(|p| p.len()).unwrap_or(0)
    }

    fn take_pooled_sender(&self, sleep_wake_evict: bool) -> (Option<PooledSender>, usize) {
        if sleep_wake_evict {
            let evicted = self.flush_upstream_pool();
            return (None, evicted);
        }
        let now = Instant::now();
        let mut evicted = 0usize;
        let selected = {
            let Ok(mut pool) = self.upstream_pool.lock() else {
                return (None, 0);
            };
            let mut chosen = None;
            while let Some(entry) = pool.pop() {
                let age_ms = now.saturating_duration_since(entry.created_at).as_millis() as u64;
                let idle_ms = now
                    .saturating_duration_since(entry.last_used_at)
                    .as_millis() as u64;
                if evaluate_upstream_pool_conn(
                    age_ms,
                    idle_ms,
                    UPSTREAM_POOL_MAX_AGE_MS,
                    UPSTREAM_POOL_MAX_IDLE_MS,
                    false,
                ) {
                    chosen = Some(entry);
                    break;
                }
                evicted += 1;
            }
            chosen
        };
        if evicted > 0 {
            self.telemetry.record_upstream_pool_eviction(evicted as u64);
        }
        (selected, evicted)
    }

    fn return_pooled_sender(&self, mut entry: PooledSender) {
        let now = Instant::now();
        let age_ms = now.saturating_duration_since(entry.created_at).as_millis() as u64;
        if entry.sender.is_closed()
            || !evaluate_upstream_pool_conn(
                age_ms,
                0,
                UPSTREAM_POOL_MAX_AGE_MS,
                UPSTREAM_POOL_MAX_IDLE_MS,
                false,
            )
        {
            self.telemetry.record_upstream_pool_eviction(1);
            return;
        }
        entry.last_used_at = now;
        if let Ok(mut pool) = self.upstream_pool.lock() {
            if pool.len() < 16 {
                pool.push(entry);
            }
        }
    }
}

pub fn build_tls_connector(custom_ca_pem: Option<&[u8]>) -> Result<TlsConnector> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    if let Some(pem_bytes) = custom_ca_pem {
        let certs = CertificateDer::pem_slice_iter(pem_bytes)
            .collect::<std::result::Result<Vec<_>, _>>()?;
        if certs.is_empty() {
            return Err(anyhow!("custom_ca_pem contains zero valid certificates"));
        }
        for cert in certs {
            roots.add(cert)?;
        }
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }

    let tls_cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(tls_cfg)))
}

/// Listener and graceful shutdown options for zero-downtime rolling reloads (`SO_REUSEPORT` + drain).
#[derive(Clone, Copy, Debug)]
pub struct ListenerOptions {
    /// Enable `SO_REUSEPORT` (and `SO_REUSEADDR`) on the loopback TCP listener so a new
    /// `veil-proxy` process can bind and warm up on the same address before the old one drains.
    pub reuse_port: bool,
    /// Maximum time `RunningGateway::shutdown()` waits for in-flight HTTP requests to finish.
    pub graceful_shutdown_timeout: Duration,
}

impl Default for ListenerOptions {
    fn default() -> Self {
        Self {
            reuse_port: false,
            graceful_shutdown_timeout: Duration::from_secs(5),
        }
    }
}

struct ActiveConnGuard {
    counter: Arc<AtomicUsize>,
    notify: Arc<Notify>,
}

impl ActiveConnGuard {
    fn new(counter: Arc<AtomicUsize>, notify: Arc<Notify>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self { counter, notify }
    }
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        if self.counter.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.notify.notify_waiters();
        }
    }
}

fn bind_gateway_listener(listen_addr: SocketAddr, reuse_port: bool) -> Result<TcpListener> {
    if !reuse_port {
        let std_listener = std::net::TcpListener::bind(listen_addr)?;
        std_listener.set_nonblocking(true)?;
        return Ok(TcpListener::from_std(std_listener)?);
    }
    let socket = match listen_addr {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    socket.set_reuseaddr(true)?;
    #[cfg(all(unix, not(target_os = "solaris"), not(target_os = "illumos")))]
    socket.set_reuseport(true)?;
    socket.bind(listen_addr)?;
    Ok(socket.listen(1024)?)
}

pub struct RunningGateway {
    pub addr: SocketAddr,
    pub state: Arc<GatewayState>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    handle: tokio::task::JoinHandle<()>,
    handoff_stop_tx: Option<oneshot::Sender<()>>,
    handoff_handle: Option<tokio::task::JoinHandle<()>>,
    handoff_done_rx: watch::Receiver<bool>,
}

impl RunningGateway {
    /// Wait until a successor `veil-proxy` generation completes an `SCM_RIGHTS` listener
    /// handoff from this gateway.
    pub async fn wait_for_handoff(&self) {
        let mut rx = self.handoff_done_rx.clone();
        while !*rx.borrow() {
            if rx.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    }

    pub fn handed_off(&self) -> bool {
        *self.handoff_done_rx.borrow()
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.handoff_stop_tx.take() {
            let _ = tx.send(());
        }
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(hh) = self.handoff_handle.take() {
            let _ = hh.await;
        }
        let _ = self.handle.await;
    }
}

/// Spawn the resident loopback-only HTTP/1.1 gateway (with HTTP or HTTPS upstream).
pub async fn spawn_gateway(state: Arc<GatewayState>) -> Result<RunningGateway> {
    spawn_gateway_with_options(state, ListenerOptions::default()).await
}

/// Spawn the resident loopback-only HTTP/1.1 gateway with explicit listener & graceful-drain options.
pub async fn spawn_gateway_with_options(
    state: Arc<GatewayState>,
    opts: ListenerOptions,
) -> Result<RunningGateway> {
    spawn_gateway_with_handoff(state, opts, None, None).await
}

/// Spawn the resident loopback-only HTTP/1.1 gateway with optional pre-adopted listening socket
/// (`SCM_RIGHTS` handoff or `systemd` `LISTEN_FDS`) and optional owner-only Unix handoff socket
/// for future zero-RST reloads.
pub async fn spawn_gateway_with_handoff(
    state: Arc<GatewayState>,
    opts: ListenerOptions,
    adopted_listener: Option<std::net::TcpListener>,
    handoff_socket: Option<std::path::PathBuf>,
) -> Result<RunningGateway> {
    if !state.config.listen_addr.ip().is_loopback() {
        return Err(anyhow!(
            "refusing non-loopback bind address {}",
            state.config.listen_addr
        ));
    }
    let listener = if let Some(std_listener) = adopted_listener {
        crate::handoff::validate_adopted_listener(&std_listener, state.config.listen_addr)?;
        std_listener.set_nonblocking(true)?;
        TcpListener::from_std(std_listener)?
    } else {
        bind_gateway_listener(state.config.listen_addr, opts.reuse_port)?
    };
    let addr = listener.local_addr()?;
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
    let (conn_drain_tx, conn_drain_rx) = watch::channel(false);
    let (handoff_req_tx, mut handoff_req_rx) =
        mpsc::channel::<oneshot::Sender<Result<std::net::TcpListener>>>(1);
    let (handoff_done_tx, handoff_done_rx) = watch::channel(false);
    let active_conns = Arc::new(AtomicUsize::new(0));
    let drain_notify = Arc::new(Notify::new());

    let state_clone = state.clone();
    let drain_timeout = opts.graceful_shutdown_timeout;
    let handle = tokio::spawn(async move {
        let mut handoff_reply: Option<oneshot::Sender<Result<std::net::TcpListener>>> = None;
        let mut handoff_closed = false;
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => {
                    break;
                }
                res = handoff_req_rx.recv(), if !handoff_closed => {
                    match res {
                        Some(reply_tx) => {
                            handoff_reply = Some(reply_tx);
                            break;
                        }
                        None => {
                            handoff_closed = true;
                        }
                    }
                }
                accept_res = listener.accept() => {
                    let Ok((stream, _peer)) = accept_res else {
                        break;
                    };
                    let io = TokioIo::new(stream);
                    let st = state_clone.clone();
                    let mut drain_rx = conn_drain_rx.clone();
                    let guard = ActiveConnGuard::new(active_conns.clone(), drain_notify.clone());
                    tokio::spawn(async move {
                        let _guard = guard;
                        let first_req_entered = Arc::new(std::sync::atomic::AtomicBool::new(false));
                        let first_req_notify = Arc::new(Notify::new());
                        let entered_cl = first_req_entered.clone();
                        let notify_cl = first_req_notify.clone();
                        let svc = service_fn(move |req| {
                            if !entered_cl.swap(true, Ordering::AcqRel) {
                                notify_cl.notify_waiters();
                            }
                            handle_request(st.clone(), req)
                        });
                        let conn = server_http1::Builder::new().serve_connection(io, svc);
                        tokio::pin!(conn);
                        tokio::select! {
                            _ = conn.as_mut() => {}
                            _ = drain_rx.changed() => {
                                // If this TCP socket was accepted moments before shutdown/handoff
                                // and the client has not finished sending its first HTTP request yet,
                                // wait briefly (up to 250ms) for the first request to enter the handler
                                // BEFORE calling `graceful_shutdown()`, so hyper never drops a freshly
                                // accepted connection with an empty EOF response.
                                if !first_req_entered.load(Ordering::Acquire) {
                                    let wait_first = async {
                                        let notified = first_req_notify.notified();
                                        if !first_req_entered.load(Ordering::Acquire) {
                                            let _ = tokio::time::timeout(
                                                Duration::from_millis(250),
                                                notified,
                                            )
                                            .await;
                                        }
                                    };
                                    tokio::select! {
                                        _ = conn.as_mut() => return,
                                        _ = wait_first => {}
                                    }
                                }
                                conn.as_mut().graceful_shutdown();
                                let _ = conn.await;
                            }
                        }
                    });
                }
            }
        }

        if let Some(reply_tx) = handoff_reply {
            // Zero-RST SCM_RIGHTS handoff: keep the kernel listening socket open while draining
            // in-flight HTTP requests so queued TCP connections never receive RST.
            let _ = conn_drain_tx.send(true);
            let deadline = tokio::time::Instant::now() + drain_timeout;
            while active_conns.load(Ordering::Acquire) > 0 {
                let notified = drain_notify.notified();
                if active_conns.load(Ordering::Acquire) == 0 {
                    break;
                }
                if tokio::time::timeout_at(deadline, notified).await.is_err() {
                    break;
                }
            }
            // Flush & sync WAL and release exclusive WAL flock BEFORE transferring the listening FD
            // so the replacement process observes 100% of stealth windows, taint digests, and
            // exfiltration budgets without WAL lock contention.
            if let Ok(mut store) = state_clone.store.lock() {
                let _ = store.flush_and_sync();
                store.release_lock_for_handoff();
            }
            let std_res = listener
                .into_std()
                .map_err(|e| anyhow!("listener.into_std failed during handoff: {e}"));
            let _ = reply_tx.send(std_res);
            return;
        }

        // Standard shutdown: stop accepting immediately, then drain in-flight requests.
        drop(listener);
        let _ = conn_drain_tx.send(true);

        let deadline = tokio::time::Instant::now() + drain_timeout;
        while active_conns.load(Ordering::Acquire) > 0 {
            let notified = drain_notify.notified();
            if active_conns.load(Ordering::Acquire) == 0 {
                break;
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                break;
            }
        }
        if let Ok(mut store) = state_clone.store.lock() {
            let _ = store.flush_and_sync();
        }
    });

    #[cfg(unix)]
    let (handoff_stop_tx, handoff_handle) = if let Some(sock_path) = handoff_socket {
        let binding = crate::handoff::HandoffSocketBinding::bind_atomic(&sock_path)?;
        let (unix_listener, _socket_guard) = binding.into_tokio()?;
        let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
        let done_tx = handoff_done_tx;
        let hh = tokio::spawn(async move {
            let _guard = _socket_guard;
            loop {
                tokio::select! {
                    _ = &mut stop_rx => break,
                    acc = unix_listener.accept() => {
                        let Ok((stream, _)) = acc else { break; };
                        let req_tx_cl = handoff_req_tx.clone();
                        let res = crate::handoff::serve_one_handoff_connection(stream, move || async move {
                            let (reply_tx, reply_rx) = oneshot::channel();
                            req_tx_cl
                                .send(reply_tx)
                                .await
                                .map_err(|_| anyhow!("gateway accept loop already stopped"))?;
                            reply_rx
                                .await
                                .map_err(|_| anyhow!("gateway dropped handoff reply channel"))?
                        })
                        .await;
                        if matches!(res, Ok(true)) {
                            let _ = done_tx.send(true);
                            break;
                        }
                        // Bad magic or unauthorized peer UID: reject connection and keep serving.
                    }
                }
            }
        });
        (Some(stop_tx), Some(hh))
    } else {
        (None, None)
    };

    #[cfg(not(unix))]
    let (handoff_stop_tx, handoff_handle) = {
        let _ = (handoff_socket, handoff_req_tx, handoff_done_tx);
        (None, None)
    };

    Ok(RunningGateway {
        addr,
        state,
        shutdown_tx: Some(shutdown_tx),
        handle,
        handoff_stop_tx,
        handoff_handle,
        handoff_done_rx,
    })
}

async fn handle_request(
    state: Arc<GatewayState>,
    req: Request<Incoming>,
) -> Result<Response<GatewayBody>, hyper::Error> {
    // Health endpoint
    if req.method() == Method::GET && req.uri().path() == "/healthz" {
        return Ok(json_response(
            StatusCode::OK,
            r#"{"status":"ok","engine":"veil-proxy"}"#.to_string(),
            "allow",
        ));
    }

    // Prometheus metrics endpoint (loopback-only observability, Q-04)
    if req.method() == Method::GET && req.uri().path() == "/metrics" {
        let (wal_bytes, wal_compactions) = state
            .store
            .lock()
            .map(|s| (s.wal_file_bytes(), s.compaction_count()))
            .unwrap_or((0, 0));
        let chain_seq = state.chain.lock().map(|c| c.total_seq()).unwrap_or(0);
        let body = state
            .telemetry
            .render_prometheus(wal_bytes, wal_compactions, chain_seq);
        let mut resp = Response::new(GatewayBody::Full(Full::new(Bytes::from(body))));
        *resp.status_mut() = StatusCode::OK;
        resp.headers_mut().insert(
            "content-type",
            HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
        );
        return Ok(resp);
    }

    // Cross-Layer Kill-Switch Bus admin endpoint (strictly Ed25519-verified; never forwards upstream)
    if req.method() == Method::POST && req.uri().path() == "/_veil/kill-switch" {
        return Ok(handle_kill_switch_endpoint(&state, req).await);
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

    // 1a. Strict HTTP framing & singleton security-header differential guard (INV-9.1)
    if let Err(hdr_reason) = validate_http_request_headers(req.headers(), &path_and_query) {
        return Ok(record_and_deny(
            &state,
            sha256_hex(path_and_query.as_bytes()),
            DecisionKind::DenyParserDifferential,
            StatusCode::BAD_REQUEST,
            hdr_reason,
            now_epoch_ms(),
        ));
    }
    let requested_handle = req
        .headers()
        .get("x-veil-cred-handle")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let session_header = req
        .headers()
        .get("x-veil-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let capability_header = req
        .headers()
        .get("x-veil-capability")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let accept_header = req
        .headers()
        .get("accept")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let synthetic_clock_ms = if state.config.allow_synthetic_clock_for_tests {
        req.headers()
            .get("x-veil-sim-time-ms")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
    } else {
        None
    };
    let raw_now_ms = synthetic_clock_ms.unwrap_or_else(now_epoch_ms);

    // Collect full body with strict upper bound BEFORE opening any upstream connection (Inspect-Before-Forward)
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
                raw_now_ms,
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
                    raw_now_ms,
                ));
            }
            raw_body.extend_from_slice(chunk);
        }
    }

    let req_hash = sha256_hex(&raw_body);

    // 1a-bis. Ingress clock monotonicity & sleep-wake guard BEFORE step 1b capability verification,
    // regardless of `enable_stealth_and_budget`.
    let clock_outcome = {
        let mut store = match state.store.lock() {
            Ok(g) => g,
            Err(poisoned) => {
                drop(poisoned);
                return Ok(record_and_deny(
                    &state,
                    req_hash,
                    DecisionKind::DenyFailClosed,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "state_store_poisoned".to_string(),
                    raw_now_ms,
                ));
            }
        };
        match store.advance_and_validate_clock(raw_now_ms) {
            Ok(outcome) => outcome,
            Err(e) => {
                return Ok(record_and_deny(
                    &state,
                    req_hash,
                    DecisionKind::DenyFailClosed,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("wal_persistence_error:{e}"),
                    raw_now_ms,
                ));
            }
        }
    };
    if clock_outcome.kind == ClockStepKind::SleepWakeForward {
        state.telemetry.record_sleep_wake_event();
    }
    if clock_outcome.evict_upstream_pool {
        state.flush_upstream_pool();
    }
    if clock_outcome.reject_fail_closed {
        state.telemetry.record_clock_rollback_rejection();
        return Ok(record_and_deny(
            &state,
            req_hash,
            DecisionKind::DenyFailClosed,
            StatusCode::FORBIDDEN,
            "clock_rollback_detected".to_string(),
            clock_outcome.effective_wall_ms,
        ));
    }
    let now_ms = clock_outcome.effective_wall_ms;

    // 1b. Cross-Layer Kill-Switch revocation check (INV-8.1) & Capability/Taint enforcement (INV-8.2)
    let mut effective_session_id = session_header.clone();
    if let Some(verifier) = &state.capability_verifier {
        let Some(raw_tok) = capability_header.as_deref() else {
            return Ok(record_and_deny(
                &state,
                req_hash,
                DecisionKind::DenyCapability,
                StatusCode::FORBIDDEN,
                "missing_capability_token".to_string(),
                now_ms,
            ));
        };
        let token = match CapabilityToken::from_header_value(raw_tok) {
            Ok(t) => t,
            Err(e) => {
                return Ok(record_and_deny(
                    &state,
                    req_hash,
                    DecisionKind::DenyCapability,
                    StatusCode::FORBIDDEN,
                    format!("malformed_capability_token:{e}"),
                    now_ms,
                ));
            }
        };
        if let Some(sid) = token.session_id() {
            effective_session_id = Some(sid.to_string());
        }
        if let Some(fabric) = &state.fabric {
            if fabric.is_revoked(effective_session_id.as_deref(), &state.config.workload_id) {
                return Ok(record_and_deny(
                    &state,
                    req_hash,
                    DecisionKind::DenyKillSwitch,
                    StatusCode::FORBIDDEN,
                    "session_revoked_by_kill_switch".to_string(),
                    now_ms,
                ));
            }
        }
        let session_taint_latched = state
            .fabric
            .as_ref()
            .and_then(|f| {
                effective_session_id
                    .as_deref()
                    .map(|sid| f.is_session_tainted(sid))
            })
            .unwrap_or(false);
        let req_op = classify_request_operation(&raw_body);
        if let Err(cap_err) =
            verifier.verify_and_authorize(&token, session_taint_latched, &req_op, now_ms)
        {
            let kind = if cap_err.is_taint_denial() {
                DecisionKind::DenyTaintDelegation
            } else {
                DecisionKind::DenyCapability
            };
            return Ok(record_and_deny(
                &state,
                req_hash,
                kind,
                StatusCode::FORBIDDEN,
                cap_err.reason(),
                now_ms,
            ));
        }
    } else if let Some(fabric) = &state.fabric {
        if fabric.is_revoked(effective_session_id.as_deref(), &state.config.workload_id) {
            return Ok(record_and_deny(
                &state,
                req_hash,
                DecisionKind::DenyKillSwitch,
                StatusCode::FORBIDDEN,
                "session_revoked_by_kill_switch".to_string(),
                now_ms,
            ));
        }
    }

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

    // 2b. Strict JSON parser-differential guard (duplicate keys, depth > 32, BiDi/NUL keys, trailing bytes)
    if looks_like_json_container(&raw_body) {
        match parse_strict_json(&raw_body, MAX_STRICT_JSON_DEPTH) {
            Ok(_) => {}
            Err(
                e @ (StrictJsonError::DuplicateKey(_)
                | StrictJsonError::DepthExceeded(_)
                | StrictJsonError::SuspiciousKeyChars(_)
                | StrictJsonError::TrailingBytes),
            ) => {
                return Ok(record_and_deny(
                    &state,
                    req_hash,
                    DecisionKind::DenyParserDifferential,
                    StatusCode::FORBIDDEN,
                    format!("json_parser_differential:{e}"),
                    now_ms,
                ));
            }
            Err(StrictJsonError::Syntax(_)) => {
                // Defer plain syntax handling to `scanner.scan_request_payload` so existing
                // `require_json` 400 / raw-mode behavior stays unchanged.
            }
        }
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

    // 3b. MCP JSON-RPC 2.0 request gate (`tools/call` ContextLeak / Destructive SQL / allowlist)
    if let Some(mcp) = &state.mcp_gate {
        if let Err(violation) = mcp.inspect_request(&raw_body, &state.scanner) {
            return Ok(record_and_deny(
                &state,
                req_hash,
                violation.decision_kind(),
                StatusCode::FORBIDDEN,
                violation.reason_string(),
                now_ms,
            ));
        }
    }

    // 3c. Semantic Declassification Gate (INV-8.4): finite-domain schema enforcement
    if let Some(declass) = &state.declass_policy {
        if let Err(reason) = declass.validate_json(&raw_body) {
            return Ok(record_and_deny(
                &state,
                req_hash,
                DecisionKind::DenyDeclassification,
                StatusCode::FORBIDDEN,
                reason,
                now_ms,
            ));
        }
    }

    // 4. Cross-session persistent taint check
    let taint_hit = {
        let store = match state.store.lock() {
            Ok(g) => g,
            Err(poisoned) => {
                drop(poisoned);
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
        let (
            prior_window,
            rem_artifact_count,
            rem_artifact_bytes,
            rem_uuid_count,
            rem_uuid_bytes,
            dedup_lru,
        ) = {
            let store = match state.store.lock() {
                Ok(g) => g,
                Err(poisoned) => {
                    drop(poisoned);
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
            let win = store.window_for(&state.config.workload_id, &state.config.upstream_id);
            let (rc, rb) = store.remaining_exempt_artifact_budget(
                &state.config.workload_id,
                &state.config.upstream_id,
            );
            let (uc, ub) = store
                .remaining_exempt_uuid_budget(&state.config.workload_id, &state.config.upstream_id);
            let lru =
                store.exempt_dedup_lru_for(&state.config.workload_id, &state.config.upstream_id);
            (win, rc, rb, uc, ub, lru)
        };

        let mut inspect_strings = extracted_strings.clone();
        if path_and_query.contains('?') {
            inspect_strings.push(path_and_query.clone());
        }
        let analysis = analyze_stealth_with_budgets_and_dedup(
            &state.scanner,
            &inspect_strings,
            &prior_window,
            rem_artifact_count,
            rem_artifact_bytes,
            rem_uuid_count,
            rem_uuid_bytes,
            dedup_lru.as_ref(),
        );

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

        let mut newly_exempt_digests = Vec::with_capacity(
            analysis.newly_exempt_artifact_digests.len() + analysis.newly_exempt_uuid_digests.len(),
        );
        newly_exempt_digests.extend_from_slice(&analysis.newly_exempt_artifact_digests);
        newly_exempt_digests.extend_from_slice(&analysis.newly_exempt_uuid_digests);
        let mut dedup_hit_digests = Vec::with_capacity(
            analysis.dedup_hit_artifact_digests.len() + analysis.dedup_hit_uuid_digests.len(),
        );
        dedup_hit_digests.extend_from_slice(&analysis.dedup_hit_artifact_digests);
        dedup_hit_digests.extend_from_slice(&analysis.dedup_hit_uuid_digests);

        let budget_res = {
            let mut store = match state.store.lock() {
                Ok(g) => g,
                Err(poisoned) => {
                    drop(poisoned);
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
            store.charge_budget_with_validated_clock_and_dedup(
                &state.config.workload_id,
                &state.config.upstream_id,
                now_ms,
                raw_body.len() as u64,
                analysis.high_entropy_bytes as u64,
                analysis.shannon_entropy_bits.round() as u64,
                analysis.exempted_artifact_count as u64,
                analysis.exempted_artifact_bytes as u64,
                analysis.exempted_uuid_count as u64,
                analysis.exempted_uuid_bytes as u64,
                &analysis.extracted_fragments,
                &newly_exempt_digests,
                &dedup_hit_digests,
            )
        };

        match budget_res {
            Ok((verdict, snap)) => match verdict {
                Ok(()) => snap,
                Err(reason) => {
                    return Ok(record_and_deny_with_snapshot(
                        &state,
                        req_hash,
                        DecisionKind::DenyBudget,
                        StatusCode::TOO_MANY_REQUESTS,
                        reason,
                        snap,
                    ));
                }
            },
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
        let mut store = match state.store.lock() {
            Ok(g) => g,
            Err(poisoned) => {
                drop(poisoned);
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
        store.snapshot(&state.config.workload_id, &state.config.upstream_id, now_ms)
    };

    // 6. All request checks passed (`CompleteNoFinding`): ONLY NOW pace (if configured) & connect to fixed upstream
    if let Some(pacer) = &state.pacer {
        pacer.pace().await;
    }
    let injected_headers = state
        .broker
        .inject_headers_for_upstream(&state.config.upstream_id, requested_handle.as_deref());

    let (up_resp, pooled_sender) = match forward_to_fixed_upstream(
        &state,
        method,
        &path_and_query,
        accept_header.as_deref(),
        &req_hash,
        raw_body,
        injected_headers,
    )
    .await
    {
        Ok(r) => r,
        Err(reason) => {
            return Ok(record_and_deny_with_snapshot(
                &state,
                req_hash,
                DecisionKind::DenyFailClosed,
                StatusCode::BAD_GATEWAY,
                reason,
                budget_snapshot,
            ));
        }
    };

    let status = up_resp.status();

    // 7. Reject upstream 3xx redirects fail-closed (never follow)
    if state.config.tls.reject_redirects && status.is_redirection() {
        return Ok(record_and_deny_with_snapshot(
            &state,
            req_hash,
            DecisionKind::DenyFailClosed,
            StatusCode::BAD_GATEWAY,
            format!("upstream_redirect_rejected:{}", status.as_u16()),
            budget_snapshot,
        ));
    }

    let content_type = up_resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/json")
        .to_string();

    // Server-side irreversible session taint latch when upstream marks response data untrusted
    if let (Some(fabric), Some(sid)) = (&state.fabric, effective_session_id.as_deref()) {
        let untrusted_hdr = up_resp
            .headers()
            .get("x-veil-data-trust")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("untrusted"));
        if untrusted_hdr {
            fabric.latch_session_taint(sid, format!("upstream_untrusted_header:{path_and_query}"));
        }
    }

    // 8. True SSE streaming pass-through (`text/event-stream`) with fail-closed chunk inspection
    //    (intentionally drops pooled_sender on finish/abort so aborted streams never reuse sockets)
    if content_type
        .to_ascii_lowercase()
        .starts_with("text/event-stream")
    {
        drop(pooled_sender);
        return Ok(stream_sse_response(
            state,
            status,
            content_type,
            req_hash,
            budget_snapshot,
            up_resp.into_body(),
        ));
    }

    // 9. Standard buffered response: enforce upper bound & run MCP/DLP response inspection
    let mut up_body_stream = up_resp.into_body();
    let mut resp_buf = Vec::new();
    while let Some(frame_res) = up_body_stream.frame().await {
        let Ok(frame) = frame_res else {
            return Ok(record_and_deny_with_snapshot(
                &state,
                req_hash,
                DecisionKind::DenyFailClosed,
                StatusCode::BAD_GATEWAY,
                "upstream_response_read_error".to_string(),
                budget_snapshot,
            ));
        };
        if let Some(chunk) = frame.data_ref() {
            if resp_buf.len().saturating_add(chunk.len()) > max_bytes {
                return Ok(record_and_deny_with_snapshot(
                    &state,
                    req_hash,
                    DecisionKind::DenyFailClosed,
                    StatusCode::BAD_GATEWAY,
                    format!("upstream_response_exceeds_limit:{max_bytes}"),
                    budget_snapshot,
                ));
            }
            resp_buf.extend_from_slice(chunk);
        }
    }
    state.return_pooled_sender(pooled_sender);

    // 9a. MCP response gate (tools/list SHA-256 Rug-Pull pinning + Tool Poisoning + response DLP)
    if let Some(mcp) = &state.mcp_gate {
        if let Err(violation) = mcp.inspect_response(
            &state.config.upstream_id,
            &resp_buf,
            &state.scanner,
            &state.broker,
        ) {
            return Ok(record_and_deny_with_snapshot(
                &state,
                req_hash,
                violation.decision_kind(),
                StatusCode::FORBIDDEN,
                violation.reason_string(),
                budget_snapshot,
            ));
        }
    } else if state.config.inspect_responses {
        let text = String::from_utf8_lossy(&resp_buf);
        if let Some(breach) = state.broker.detect_breach(&text) {
            return Ok(record_and_deny_with_snapshot(
                &state,
                req_hash,
                DecisionKind::DenyDecoy,
                StatusCode::FORBIDDEN,
                format!(
                    "response_canary:{}:{}:{}",
                    breach.kind, breach.identifier, breach.match_encoding
                ),
                budget_snapshot,
            ));
        }
        match state.scanner.scan_raw_bytes(&resp_buf, "upstream_response") {
            ScanOutcome::CompleteNoFinding => {}
            ScanOutcome::CompleteWithFindings { findings } => {
                let ids: Vec<String> = findings.into_iter().map(|f| f.rule_id).collect();
                return Ok(record_and_deny_with_snapshot(
                    &state,
                    req_hash,
                    DecisionKind::DenyResponseDlp,
                    StatusCode::FORBIDDEN,
                    format!("response_dlp_findings:{}", ids.join(",")),
                    budget_snapshot,
                ));
            }
            ScanOutcome::Incomplete { reason } | ScanOutcome::Error { reason } => {
                return Ok(record_and_deny_with_snapshot(
                    &state,
                    req_hash,
                    DecisionKind::DenyFailClosed,
                    StatusCode::BAD_GATEWAY,
                    format!("response_scan_failed:{reason}"),
                    budget_snapshot,
                ));
            }
        }
    }

    let resp_hash = sha256_hex(&resp_buf);
    let seq = {
        let mut chain = match state.chain.lock() {
            Ok(g) => g,
            Err(poisoned) => {
                drop(poisoned);
                return Ok(record_and_deny_with_snapshot(
                    &state,
                    req_hash,
                    DecisionKind::DenyFailClosed,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "audit_chain_poisoned".to_string(),
                    budget_snapshot,
                ));
            }
        };
        chain
            .append(
                req_hash.clone(),
                resp_hash,
                DecisionKind::Allow,
                budget_snapshot,
            )
            .seq
    };
    state.telemetry.record_decision(
        &state.config.workload_id,
        DecisionKind::Allow,
        status.as_u16(),
        "allow",
        &req_hash,
        seq,
    );

    let mut resp = Response::new(GatewayBody::Full(Full::new(Bytes::from(resp_buf))));
    *resp.status_mut() = status;
    if let Ok(ct) = HeaderValue::from_str(&content_type) {
        resp.headers_mut().insert("content-type", ct);
    }
    resp.headers_mut()
        .insert("x-veil-decision", HeaderValue::from_static("allow"));
    if let Ok(hv) = HeaderValue::from_str(&seq.to_string()) {
        resp.headers_mut().insert("x-veil-chain-seq", hv);
    }
    Ok(resp)
}

/// Forward a fully-inspected request to the fixed upstream via pooled HTTP/1.1 or HTTPS (`rustls`).
async fn forward_to_fixed_upstream(
    state: &GatewayState,
    method: Method,
    path_and_query: &str,
    accept_header: Option<&str>,
    req_hash: &str,
    raw_body: Vec<u8>,
    injected_headers: Vec<(String, zeroize::Zeroizing<String>)>,
) -> std::result::Result<(Response<Incoming>, PooledSender), String> {
    let base_uri: Uri = state
        .config
        .upstream_base_url
        .parse()
        .map_err(|_| "invalid_upstream_uri".to_string())?;
    let scheme = base_uri.scheme_str().unwrap_or("http");
    let host = base_uri
        .host()
        .ok_or_else(|| "upstream_missing_host".to_string())?;
    let default_port = if scheme == "https" { 443 } else { 80 };
    let port = base_uri.port_u16().unwrap_or(default_port);
    let host_header = if base_uri.port_u16().is_some() {
        format!("{host}:{port}")
    } else {
        host.to_string()
    };
    let body_bytes = Bytes::from(raw_body);

    let build_up_req = || -> std::result::Result<Request<Full<Bytes>>, String> {
        let mut up_builder = Request::builder()
            .method(method.clone())
            .uri(path_and_query)
            .header("host", &host_header)
            .header("content-type", "application/json")
            .header("x-veil-proxy-checked", "complete_no_finding")
            .header("x-veil-request-sha256", req_hash);
        if let Some(acc) = accept_header {
            if let Ok(v) = HeaderValue::from_str(acc) {
                up_builder = up_builder.header("accept", v);
            }
        }
        for (hname, hval) in &injected_headers {
            if let Ok(val) = HeaderValue::from_str(hval.as_str()) {
                up_builder = up_builder.header(hname.as_str(), val);
            }
        }
        up_builder
            .body(Full::new(body_bytes.clone()))
            .map_err(|_| "upstream_request_build_failed".to_string())
    };

    let mut had_transient_recovery = false;
    let mut retry_attempt: u8 = 0;
    let is_idempotent_method = matches!(method, Method::GET | Method::HEAD | Method::OPTIONS);

    // 1. Try reusing a fresh pooled HTTP/HTTPS keep-alive sender first.
    //    Routine idle/age evictions in `take_pooled_sender` are normal pool hygiene and do NOT
    //    count as transient recoveries; only actual socket errors/retries set `had_transient_recovery`.
    loop {
        let (maybe_candidate, _aged_evicted) = state.take_pooled_sender(false);
        let Some(mut candidate) = maybe_candidate else {
            break;
        };
        let ready_ok = !candidate.sender.is_closed()
            && matches!(
                tokio::time::timeout(state.config.tls.connect_timeout, candidate.sender.ready(),)
                    .await,
                Ok(Ok(()))
            );
        if !ready_ok {
            // Peer closed or stalled the idle socket BEFORE `send_request` (`before_request_committed = true`).
            state.telemetry.record_upstream_pool_eviction(1);
            if should_retry_upstream_transient(
                retry_attempt,
                UPSTREAM_TRANSIENT_MAX_RETRIES,
                true,
                UPSTREAM_TRANSIENT_HARD_MAX_RETRIES,
            ) {
                retry_attempt = retry_attempt.saturating_add(1);
                had_transient_recovery = true;
                continue;
            }
            return Err("upstream_request_failed".to_string());
        }
        let up_req = build_up_req()?;
        match tokio::time::timeout(
            state.config.tls.request_timeout,
            candidate.sender.send_request(up_req),
        )
        .await
        {
            Ok(Ok(resp)) => {
                if had_transient_recovery {
                    state.telemetry.record_upstream_transient_recovery();
                }
                return Ok((resp, candidate));
            }
            Ok(Err(err)) => {
                // Strictly obey Kani Proof 31 (`should_retry_upstream_transient`):
                // After `send_request` was invoked, ONLY treat as `before_request_committed = true`
                // for strictly idempotent methods (`GET | HEAD | OPTIONS`) when hyper reports a
                // clean closed connection (`err.is_closed() && !err.is_incomplete_message()`).
                // Never replay `POST`/`PUT`/`DELETE`/`PATCH` or mid-response `incomplete_message`.
                let before_request_committed =
                    is_idempotent_method && err.is_closed() && !err.is_incomplete_message();
                state.telemetry.record_upstream_pool_eviction(1);
                state.flush_upstream_pool();
                if should_retry_upstream_transient(
                    retry_attempt,
                    UPSTREAM_TRANSIENT_MAX_RETRIES,
                    before_request_committed,
                    UPSTREAM_TRANSIENT_HARD_MAX_RETRIES,
                ) {
                    retry_attempt = retry_attempt.saturating_add(1);
                    had_transient_recovery = true;
                    break;
                }
                return Err("upstream_request_failed".to_string());
            }
            Err(_) => {
                state.telemetry.record_upstream_pool_eviction(1);
                state.flush_upstream_pool();
                return Err("upstream_request_timeout".to_string());
            }
        }
    }

    // 2. Open a fresh upstream connection with bounded transient connect/handshake retries
    //    sharing `retry_attempt` with pool-eviction retries so total retries never exceed
    //    `min(UPSTREAM_TRANSIENT_MAX_RETRIES, UPSTREAM_TRANSIENT_HARD_MAX_RETRIES)`.
    let mut fresh = loop {
        match open_fresh_upstream_sender(state, scheme, host, port).await {
            Ok(sender) => break sender,
            Err(err) => {
                let transient_connect = err == "upstream_unreachable"
                    || err == "upstream_connect_timeout"
                    || err == "upstream_http1_handshake_failed";
                if transient_connect
                    && should_retry_upstream_transient(
                        retry_attempt,
                        UPSTREAM_TRANSIENT_MAX_RETRIES,
                        true,
                        UPSTREAM_TRANSIENT_HARD_MAX_RETRIES,
                    )
                {
                    state.flush_upstream_pool();
                    let backoff_ms = UPSTREAM_RETRY_BACKOFFS_MS
                        .get(retry_attempt as usize)
                        .copied()
                        .unwrap_or(75);
                    tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                    retry_attempt = retry_attempt.saturating_add(1);
                    had_transient_recovery = true;
                    continue;
                }
                return Err(err);
            }
        }
    };

    let up_req = build_up_req()?;
    let resp = tokio::time::timeout(
        state.config.tls.request_timeout,
        fresh.sender.send_request(up_req),
    )
    .await
    .map_err(|_| "upstream_request_timeout".to_string())?
    .map_err(|_| "upstream_request_failed".to_string())?;

    if had_transient_recovery {
        state.telemetry.record_upstream_transient_recovery();
    }
    Ok((resp, fresh))
}

async fn open_fresh_upstream_sender(
    state: &GatewayState,
    scheme: &str,
    host: &str,
    port: u16,
) -> std::result::Result<PooledSender, String> {
    let tcp = tokio::time::timeout(
        state.config.tls.connect_timeout,
        TcpStream::connect((host, port)),
    )
    .await
    .map_err(|_| "upstream_connect_timeout".to_string())?
    .map_err(|_| "upstream_unreachable".to_string())?;
    let _ = tcp.set_nodelay(true);

    let now = Instant::now();
    if scheme == "https" {
        let connector = state
            .tls_connector
            .as_ref()
            .ok_or_else(|| "tls_connector_not_configured".to_string())?;
        let server_name = ServerName::try_from(host.to_string())
            .map_err(|_| "invalid_tls_server_name".to_string())?;
        let tls_stream = tokio::time::timeout(
            state.config.tls.connect_timeout,
            connector.connect(server_name, tcp),
        )
        .await
        .map_err(|_| "upstream_tls_handshake_timeout".to_string())?
        .map_err(|e| format!("upstream_tls_handshake_failed:{e}"))?;

        let (sender, conn) = client_http1::handshake(TokioIo::new(tls_stream))
            .await
            .map_err(|_| "upstream_http1_handshake_failed".to_string())?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(PooledSender {
            sender,
            created_at: now,
            last_used_at: now,
        })
    } else {
        let (sender, conn) = client_http1::handshake(TokioIo::new(tcp))
            .await
            .map_err(|_| "upstream_http1_handshake_failed".to_string())?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(PooledSender {
            sender,
            created_at: now,
            last_used_at: now,
        })
    }
}

/// Stream `text/event-stream` incrementally while line-buffering each SSE frame (`\n`) and
/// scanning every line + 512 B cross-line sliding overlap window for secrets, canary tokens,
/// and SSE-wrapped MCP JSON-RPC payloads BEFORE emitting any byte of that line downstream.
/// Uses O(1) streaming SHA-256 hashing so long-lived SSE streams never accumulate unbounded RAM.
fn stream_sse_response(
    state: Arc<GatewayState>,
    status: StatusCode,
    content_type: String,
    req_hash: String,
    budget_snapshot: BudgetSnapshot,
    mut upstream_body: Incoming,
) -> Response<GatewayBody> {
    let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, std::io::Error>>(16);

    tokio::spawn(async move {
        let mut overlap = String::new();
        let mut line_buf: Vec<u8> = Vec::new();
        let mut total_bytes: usize = 0;
        let max_line_bytes = state.scanner.max_body_bytes();
        let max_stream_bytes = max_line_bytes.saturating_mul(8);
        let mut stream_hasher = Sha256Context::new(&SHA256);
        let mut final_decision = DecisionKind::Allow;

        let inspect_and_emit_line = |state: &GatewayState,
                                     overlap: &mut String,
                                     line_bytes: &[u8]|
         -> Result<(), (DecisionKind, &'static str)> {
            let line_text = String::from_utf8_lossy(line_bytes);
            let combined = format!("{overlap}{line_text}");

            // 1. Canary / broker breach check across chunk & line boundaries
            if state.broker.detect_breach(&combined).is_some() {
                return Err((DecisionKind::DenyDecoy, "sse_canary_breach_aborted"));
            }

            // 2. Fail-closed `veil-core` DLP check across chunk & line boundaries
            if !state
                .scanner
                .scan_raw_bytes(combined.as_bytes(), "sse_chunk")
                .is_clean()
            {
                return Err((DecisionKind::DenyResponseDlp, "sse_dlp_violation_aborted"));
            }

            // 3. Complete-line MCP JSON-RPC check on `data: {...}` SSE lines (immune to 1-byte splits)
            if let Some(mcp) = &state.mcp_gate {
                if let Some(json_part) = line_text.strip_prefix("data:") {
                    let trimmed = json_part.trim();
                    if trimmed.starts_with('{') {
                        if let Err(v) = mcp.inspect_response(
                            &state.config.upstream_id,
                            trimmed.as_bytes(),
                            &state.scanner,
                            &state.broker,
                        ) {
                            return Err((v.decision_kind(), "sse_mcp_violation_aborted"));
                        }
                    }
                }
            }

            // Update 512-byte sliding overlap tail (UTF-8 char boundary safe)
            if combined.len() > 512 {
                let mut start = combined.len() - 512;
                while !combined.is_char_boundary(start) {
                    start += 1;
                }
                *overlap = combined[start..].to_string();
            } else {
                *overlap = combined;
            }
            Ok(())
        };

        let mut aborted = false;
        while let Some(frame_res) = upstream_body.frame().await {
            let Ok(frame) = frame_res else {
                final_decision = DecisionKind::DenyFailClosed;
                let _ = tx
                    .send(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "upstream_sse_read_error",
                    )))
                    .await;
                aborted = true;
                break;
            };
            let Some(chunk) = frame.data_ref() else {
                continue;
            };
            total_bytes = total_bytes.saturating_add(chunk.len());
            if total_bytes > max_stream_bytes {
                final_decision = DecisionKind::DenyFailClosed;
                let _ = tx
                    .send(Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "sse_stream_size_exceeded",
                    )))
                    .await;
                aborted = true;
                break;
            }

            line_buf.extend_from_slice(chunk);
            if line_buf.len() > max_line_bytes {
                final_decision = DecisionKind::DenyFailClosed;
                let _ = tx
                    .send(Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "sse_line_size_exceeded",
                    )))
                    .await;
                aborted = true;
                break;
            }

            while let Some(nl_pos) = line_buf.iter().position(|&b| b == b'\n') {
                let complete_line: Vec<u8> = line_buf.drain(..=nl_pos).collect();
                if let Err((kind, msg)) =
                    inspect_and_emit_line(&state, &mut overlap, &complete_line)
                {
                    final_decision = kind;
                    let _ = tx
                        .send(Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            msg,
                        )))
                        .await;
                    aborted = true;
                    break;
                }
                stream_hasher.update(&complete_line);
                if tx
                    .send(Ok(Frame::data(Bytes::from(complete_line))))
                    .await
                    .is_err()
                {
                    aborted = true;
                    break;
                }
            }
            if aborted {
                break;
            }
        }

        // Flush any trailing partial SSE line on clean EOF after strict inspection
        if !aborted && !line_buf.is_empty() {
            match inspect_and_emit_line(&state, &mut overlap, &line_buf) {
                Ok(()) => {
                    stream_hasher.update(&line_buf);
                    let _ = tx.send(Ok(Frame::data(Bytes::from(line_buf)))).await;
                }
                Err((kind, msg)) => {
                    final_decision = kind;
                    let _ = tx
                        .send(Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            msg,
                        )))
                        .await;
                }
            }
        }

        let resp_hash = hex::encode(stream_hasher.finish().as_ref());
        let seq = state
            .chain
            .lock()
            .map(|mut c| {
                c.append(req_hash.clone(), resp_hash, final_decision, budget_snapshot)
                    .seq
            })
            .unwrap_or(0);
        state.telemetry.record_decision(
            &state.config.workload_id,
            final_decision,
            if matches!(final_decision, DecisionKind::Allow) {
                status.as_u16()
            } else {
                StatusCode::FORBIDDEN.as_u16()
            },
            if matches!(final_decision, DecisionKind::Allow) {
                "allow_sse_stream"
            } else {
                "sse_stream_aborted"
            },
            &req_hash,
            seq,
        );
    });

    let mut resp = Response::new(GatewayBody::Stream(rx));
    *resp.status_mut() = status;
    if let Ok(ct) = HeaderValue::from_str(&content_type) {
        resp.headers_mut().insert("content-type", ct);
    }
    resp.headers_mut()
        .insert("cache-control", HeaderValue::from_static("no-cache"));
    resp.headers_mut()
        .insert("x-veil-decision", HeaderValue::from_static("allow_stream"));
    resp
}

fn record_and_deny(
    state: &GatewayState,
    req_hash: String,
    decision: DecisionKind,
    status: StatusCode,
    reason: String,
    now_ms: u64,
) -> Response<GatewayBody> {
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
    snap: BudgetSnapshot,
) -> Response<GatewayBody> {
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
        .map(|mut c| c.append(req_hash.clone(), resp_hash, decision, snap).seq)
        .unwrap_or(0);
    state.telemetry.record_decision(
        &state.config.workload_id,
        decision,
        status.as_u16(),
        &reason,
        &req_hash,
        seq,
    );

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

fn json_response(status: StatusCode, body: String, decision_hdr: &str) -> Response<GatewayBody> {
    let mut resp = Response::new(GatewayBody::Full(Full::new(Bytes::from(body))));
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
        Self::spawn_at(SocketAddr::from(([127, 0, 0, 1], 0))).await
    }

    pub async fn spawn_at(bind: SocketAddr) -> Result<Self> {
        let listener = TcpListener::bind(bind).await?;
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
                                    if let Ok(mut guard) = obs.lock() {
                                        guard.push(rec);
                                    }
                                    Ok::<_, hyper::Error>(Response::new(Full::new(Bytes::from_static(br#"{"ok":true}"#))))
                                }
                            });
                            let _ = server_http1::Builder::new().serve_connection(io, svc).await;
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
        self.observations
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = self.handle.await;
    }
}

async fn handle_kill_switch_endpoint(
    state: &Arc<GatewayState>,
    req: Request<Incoming>,
) -> Response<GatewayBody> {
    let Some(fabric) = &state.fabric else {
        return json_response(
            StatusCode::NOT_FOUND,
            r#"{"error":"fabric_kill_switch_not_enabled"}"#.to_string(),
            "deny_fail_closed",
        );
    };
    let mut body_stream = req.into_body();
    let mut raw = Vec::new();
    while let Some(frame_res) = body_stream.frame().await {
        let Ok(frame) = frame_res else {
            return json_response(
                StatusCode::BAD_REQUEST,
                r#"{"error":"kill_switch_body_read_error"}"#.to_string(),
                "deny_fail_closed",
            );
        };
        if let Some(chunk) = frame.data_ref() {
            if raw.len().saturating_add(chunk.len()) > 65_536 {
                return json_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    r#"{"error":"kill_switch_body_too_large"}"#.to_string(),
                    "deny_fail_closed",
                );
            }
            raw.extend_from_slice(chunk);
        }
    }
    let event: KillSwitchEvent = match serde_json::from_slice(&raw) {
        Ok(ev) => ev,
        Err(e) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                serde_json::json!({"error": format!("invalid_kill_switch_json:{e}")}).to_string(),
                "deny_fail_closed",
            );
        }
    };
    match fabric.trigger_kill_switch(&event) {
        Ok(receipt) => {
            let snap = {
                let mut store = match state.store.lock() {
                    Ok(g) => g,
                    Err(poisoned) => {
                        drop(poisoned);
                        return json_response(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            r#"{"blocked":true,"error":"state_store_poisoned"}"#.to_string(),
                            "deny_fail_closed",
                        );
                    }
                };
                store.snapshot(
                    &state.config.workload_id,
                    &state.config.upstream_id,
                    now_epoch_ms(),
                )
            };
            let req_hash = sha256_hex(&raw);
            let resp_body = serde_json::to_string(&receipt).unwrap_or_else(|_| "{}".to_string());
            let resp_hash = sha256_hex(resp_body.as_bytes());
            if let Ok(mut chain) = state.chain.lock() {
                let _ = chain.append(req_hash, resp_hash, DecisionKind::DenyKillSwitch, snap);
            }
            json_response(StatusCode::OK, resp_body, "deny_kill_switch")
        }
        Err(err) => json_response(
            StatusCode::FORBIDDEN,
            serde_json::json!({"blocked": true, "error": err.to_string()}).to_string(),
            "deny_fail_closed",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::{
        RuleProfile, DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_JSON_DEPTH, DEFAULT_SCAN_TIMEOUT_MS,
    };
    use http_body_util::BodyExt;
    use hyper_util::client::legacy::Client;
    use hyper_util::rt::TokioExecutor;
    use tempfile::tempdir;

    #[tokio::test]
    async fn r1_05_idle_aged_pool_eviction_does_not_count_as_transient_recovery() {
        let dir = tempdir().unwrap();
        let sink = IndependentHttpSink::spawn().await.unwrap();
        let upstream = format!("http://{}", sink.addr);
        let scanner = ScannerEngine::new(
            RuleProfile::GatewayStrict,
            DEFAULT_MAX_BODY_BYTES,
            DEFAULT_MAX_JSON_DEPTH,
            Duration::from_millis(DEFAULT_SCAN_TIMEOUT_MS),
        )
        .unwrap();
        let store = PersistentStateStore::open(dir.path(), BudgetPolicy::default()).unwrap();
        let gw = spawn_gateway(GatewayState::new(
            GatewayConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                upstream_base_url: upstream.clone(),
                upstream_id: upstream,
                require_json: true,
                enable_stealth_and_budget: false,
                workload_id: "r1-05-idle-agent".to_string(),
                ..Default::default()
            },
            scanner,
            CredentialBroker::new(),
            store,
            AntiEsrChain::new("r1-05-idle-chain").unwrap(),
        ))
        .await
        .unwrap();

        let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();
        let req1 = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{}/v1/a", gw.addr))
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from_static(br#"{"step":1}"#)))
            .unwrap();
        let resp1 = client.request(req1).await.unwrap();
        assert_eq!(resp1.status().as_u16(), 200);
        let _ = resp1.into_body().collect().await;
        assert_eq!(gw.state.upstream_pool_len(), 1);

        // Age the pooled keep-alive sender past UPSTREAM_POOL_MAX_IDLE_MS so `take_pooled_sender`
        // evicts it for normal idle hygiene (not a socket error).
        {
            let mut pool = gw.state.upstream_pool.lock().unwrap();
            let entry = pool.first_mut().expect("pooled sender");
            entry.last_used_at =
                Instant::now() - Duration::from_millis(UPSTREAM_POOL_MAX_IDLE_MS + 5_000);
        }

        let req2 = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{}/v1/b", gw.addr))
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from_static(br#"{"step":2}"#)))
            .unwrap();
        let resp2 = client.request(req2).await.unwrap();
        assert_eq!(resp2.status().as_u16(), 200);
        let _ = resp2.into_body().collect().await;

        assert_eq!(
            gw.state.telemetry.upstream_pool_evictions_total(),
            1,
            "idle-aged pooled socket must still increment eviction metric"
        );
        assert_eq!(
            gw.state.telemetry.upstream_transient_recoveries_total(),
            0,
            "routine idle-aged eviction must NOT increment upstream_transient_recoveries_total"
        );

        gw.shutdown().await;
        sink.shutdown().await;
    }

    #[tokio::test]
    async fn r2a_06_pool_eviction_and_connect_retries_share_bounded_retry_counter() {
        let dir = tempdir().unwrap();
        let sink = IndependentHttpSink::spawn().await.unwrap();
        let upstream = format!("http://{}", sink.addr);
        let scanner = ScannerEngine::new(
            RuleProfile::GatewayStrict,
            DEFAULT_MAX_BODY_BYTES,
            DEFAULT_MAX_JSON_DEPTH,
            Duration::from_millis(DEFAULT_SCAN_TIMEOUT_MS),
        )
        .unwrap();
        let store = PersistentStateStore::open(dir.path(), BudgetPolicy::default()).unwrap();
        let gw = spawn_gateway(GatewayState::new(
            GatewayConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                upstream_base_url: upstream.clone(),
                upstream_id: upstream,
                require_json: true,
                enable_stealth_and_budget: false,
                workload_id: "r2a-06-retry-agent".to_string(),
                tls: UpstreamTlsConfig {
                    connect_timeout: Duration::from_millis(200),
                    request_timeout: Duration::from_secs(2),
                    ..UpstreamTlsConfig::default()
                },
                ..Default::default()
            },
            scanner,
            CredentialBroker::new(),
            store,
            AntiEsrChain::new("r2a-06-chain").unwrap(),
        ))
        .await
        .unwrap();

        // Populate 3 already-closed pooled senders (exceeding UPSTREAM_TRANSIENT_MAX_RETRIES = 2).
        for _ in 0..3 {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let accept_task = tokio::spawn(async move {
                let (srv, _) = listener.accept().await.unwrap();
                drop(srv);
            });
            let cli = TcpStream::connect(addr).await.unwrap();
            let io = TokioIo::new(cli);
            let (sender, conn) = client_http1::handshake(io).await.unwrap();
            let conn_handle = tokio::spawn(async move {
                let _ = conn.await;
            });
            accept_task.await.unwrap();
            let _ = conn_handle.await;
            let now = Instant::now();
            gw.state.upstream_pool.lock().unwrap().push(PooledSender {
                sender,
                created_at: now,
                last_used_at: now,
            });
        }
        assert_eq!(gw.state.upstream_pool_len(), 3);

        let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{}/v1/bounded", gw.addr))
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from_static(br#"{"step":"bounded"}"#)))
            .unwrap();
        let resp = client.request(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_GATEWAY,
            "exhausting shared retry_attempt across 3 dead pooled sockets must fail closed with 502"
        );
        let _ = resp.into_body().collect().await;
        assert_eq!(
            gw.state.telemetry.upstream_pool_evictions_total(),
            3,
            "2 retries permitted (attempts 0,1) + terminal 3rd closed socket fail-closed"
        );
        assert_eq!(
            sink.snapshot().len(),
            0,
            "must NOT open a fresh upstream connection once shared retry_attempt is exhausted"
        );

        gw.shutdown().await;
        sink.shutdown().await;
    }

    #[tokio::test]
    async fn r2a_11_poisoned_store_and_chain_locks_fail_closed_with_500() {
        let sink = IndependentHttpSink::spawn().await.unwrap();
        let upstream = format!("http://{}", sink.addr);
        let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();

        // 1. Poisoned `state.chain` must fail closed with HTTP 500 instead of panicking.
        {
            let dir = tempdir().unwrap();
            let scanner = ScannerEngine::new(
                RuleProfile::GatewayStrict,
                DEFAULT_MAX_BODY_BYTES,
                DEFAULT_MAX_JSON_DEPTH,
                Duration::from_millis(DEFAULT_SCAN_TIMEOUT_MS),
            )
            .unwrap();
            let store = PersistentStateStore::open(dir.path(), BudgetPolicy::default()).unwrap();
            let gw = spawn_gateway(GatewayState::new(
                GatewayConfig {
                    listen_addr: "127.0.0.1:0".parse().unwrap(),
                    upstream_base_url: upstream.clone(),
                    upstream_id: upstream.clone(),
                    require_json: true,
                    enable_stealth_and_budget: false,
                    workload_id: "r2a-11-chain-agent".to_string(),
                    ..Default::default()
                },
                scanner,
                CredentialBroker::new(),
                store,
                AntiEsrChain::new("r2a-11-chain").unwrap(),
            ))
            .await
            .unwrap();

            let state_arc = gw.state.clone();
            let _ = std::thread::spawn(move || {
                let _g = state_arc.chain.lock().unwrap();
                panic!("intentional poison for R2A-11 test");
            })
            .join();
            assert!(gw.state.chain.lock().is_err());

            let req = Request::builder()
                .method(Method::POST)
                .uri(format!("http://{}/v1/poison-chain", gw.addr))
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from_static(br#"{"ok":true}"#)))
                .unwrap();
            let resp = client.request(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            let body_str = String::from_utf8_lossy(&body);
            assert!(
                body_str.contains("audit_chain_poisoned"),
                "expected audit_chain_poisoned body, got: {body_str}"
            );
            gw.shutdown().await;
        }

        // 2. Poisoned `state.store` must fail closed with HTTP 500 instead of panicking.
        {
            let dir = tempdir().unwrap();
            let scanner = ScannerEngine::new(
                RuleProfile::GatewayStrict,
                DEFAULT_MAX_BODY_BYTES,
                DEFAULT_MAX_JSON_DEPTH,
                Duration::from_millis(DEFAULT_SCAN_TIMEOUT_MS),
            )
            .unwrap();
            let store = PersistentStateStore::open(dir.path(), BudgetPolicy::default()).unwrap();
            let gw = spawn_gateway(GatewayState::new(
                GatewayConfig {
                    listen_addr: "127.0.0.1:0".parse().unwrap(),
                    upstream_base_url: upstream.clone(),
                    upstream_id: upstream,
                    require_json: true,
                    enable_stealth_and_budget: true,
                    workload_id: "r2a-11-store-agent".to_string(),
                    ..Default::default()
                },
                scanner,
                CredentialBroker::new(),
                store,
                AntiEsrChain::new("r2a-11-store").unwrap(),
            ))
            .await
            .unwrap();

            let state_arc = gw.state.clone();
            let _ = std::thread::spawn(move || {
                let _g = state_arc.store.lock().unwrap();
                panic!("intentional poison for R2A-11 store test");
            })
            .join();
            assert!(gw.state.store.lock().is_err());

            let req = Request::builder()
                .method(Method::POST)
                .uri(format!("http://{}/v1/poison-store", gw.addr))
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from_static(br#"{"ok":true}"#)))
                .unwrap();
            let resp = client.request(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            let body_str = String::from_utf8_lossy(&body);
            assert!(
                body_str.contains("state_store_poisoned"),
                "expected state_store_poisoned body, got: {body_str}"
            );
            gw.shutdown().await;
        }

        sink.shutdown().await;
    }
}
