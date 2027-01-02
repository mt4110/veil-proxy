//! Lv 81 Multi-Day Clock Guard, Sleep-Wake Pool Eviction, Upstream Transient Recovery,
//! and WAL Byte-Threshold Compaction / Doctor Warning Integration Suite.

use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::fs;
use std::net::SocketAddr;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tempfile::tempdir;
use tokio::net::TcpListener;
use veil_proxy::anchor::AntiEsrChain;
use veil_proxy::broker::CredentialBroker;
use veil_proxy::capability::{AgentKeypair, CapabilityScope, CapabilityVerifier};
use veil_proxy::gateway::{spawn_gateway, GatewayConfig, GatewayState, IndependentHttpSink};
use veil_proxy::onboarding::{run_doctor, run_init, CheckStatus, InitOptions};
use veil_proxy::persistence::{
    now_epoch_ms, BudgetPolicy, ClockStepKind, PersistentStateStore, UnlockDestinationGrantV1,
};
use veil_proxy::scanner::{
    RuleProfile, ScannerEngine, DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_JSON_DEPTH,
    DEFAULT_SCAN_TIMEOUT_MS,
};

fn build_scanner() -> ScannerEngine {
    ScannerEngine::new(
        RuleProfile::GatewayStrict,
        DEFAULT_MAX_BODY_BYTES,
        DEFAULT_MAX_JSON_DEPTH,
        Duration::from_millis(DEFAULT_SCAN_TIMEOUT_MS),
    )
    .expect("scanner")
}

async fn post_json_at(
    client: &Client<hyper_util::client::legacy::connect::HttpConnector, Full<Bytes>>,
    addr: SocketAddr,
    path: &str,
    body: &str,
    sim_time_ms: u64,
) -> (u16, String) {
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{addr}{path}"))
        .header("content-type", "application/json")
        .header("x-veil-sim-time-ms", sim_time_ms.to_string())
        .body(Full::new(Bytes::from(body.as_bytes().to_vec())))
        .unwrap();
    let resp = client.request(req).await.unwrap();
    let status = resp.status().as_u16();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

async fn get_text(
    client: &Client<hyper_util::client::legacy::connect::HttpConnector, Full<Bytes>>,
    addr: SocketAddr,
    path: &str,
) -> (u16, String) {
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!("http://{addr}{path}"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = client.request(req).await.unwrap();
    let status = resp.status().as_u16();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

#[tokio::test]
async fn lv81_clock_rollback_attack_fail_closed_egress_and_unlock_replay() {
    let dir = tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let sink = IndependentHttpSink::spawn().await.unwrap();
    let upstream = format!("http://{}", sink.addr);
    let workload = "lv81-clock-agent";
    let t0_ms = 1_750_000_000_000u64;

    // 1. Live gateway: normal request advances WAL high-water mark; -60s rollback fails closed.
    {
        let store = PersistentStateStore::open(&state_dir, BudgetPolicy::default()).unwrap();
        let gw = spawn_gateway(GatewayState::new(
            GatewayConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                upstream_base_url: upstream.clone(),
                upstream_id: upstream.clone(),
                local_auth_token: None,
                require_json: true,
                enable_stealth_and_budget: true,
                workload_id: workload.to_string(),
                allow_synthetic_clock_for_tests: true,
                ..Default::default()
            },
            build_scanner(),
            CredentialBroker::new(),
            store,
            AntiEsrChain::new("lv81-clock-chain-1").unwrap(),
        ))
        .await
        .unwrap();

        let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();
        let (st1, _) = post_json_at(&client, gw.addr, "/v1/chat", r#"{"msg":"ok"}"#, t0_ms).await;
        assert_eq!(st1, 200);
        assert_eq!(sink.snapshot().len(), 1);

        let seq_before = gw.state.store.lock().unwrap().seq();
        let hw_before = gw.state.store.lock().unwrap().high_water_wall_ms();
        assert_eq!(hw_before, t0_ms);

        // Adversarial wall-clock rollback of -60s (> 5s jitter) -> 100% Fail-Closed!
        let (st_rb, body_rb) = post_json_at(
            &client,
            gw.addr,
            "/v1/chat",
            r#"{"msg":"rolled_back"}"#,
            t0_ms - 60_000,
        )
        .await;
        assert_eq!(st_rb, 403, "clock rollback must fail closed: {body_rb}");
        assert!(body_rb.contains("clock_rollback_detected"));
        assert_eq!(
            sink.snapshot().len(),
            1,
            "rolled-back request must never reach upstream"
        );
        assert_eq!(
            gw.state.store.lock().unwrap().seq(),
            seq_before,
            "clock rollback must not corrupt WAL state"
        );
        assert_eq!(
            gw.state.store.lock().unwrap().high_water_wall_ms(),
            t0_ms,
            "high_water_wall_ms must never decrease"
        );
        assert_eq!(gw.state.store.lock().unwrap().clock_rollback_events(), 1);
        assert_eq!(gw.state.telemetry.clock_rollback_rejections_total(), 1);

        // Compact WAL and verify `high_water_wall_ms` survives compaction + restart.
        gw.state.store.lock().unwrap().compact().unwrap();
        gw.shutdown().await;
    }

    // 2. Restarted store preserves `high_water_wall_ms` from `CompactionSnapshot` and still rejects rollback.
    {
        let mut reopened = PersistentStateStore::open(&state_dir, BudgetPolicy::default()).unwrap();
        assert_eq!(reopened.high_water_wall_ms(), t0_ms);
        let (verdict, _, step) = reopened
            .evaluate_and_charge_budget_with_clock_and_dedup(
                workload,
                &upstream,
                t0_ms - 30_000,
                32,
                0,
                0,
                0,
                0,
                0,
                0,
                &[],
                &[],
                &[],
            )
            .unwrap();
        assert_eq!(step.kind, ClockStepKind::ClockRollbackAttack);
        assert!(step.reject_fail_closed);
        assert_eq!(verdict.unwrap_err(), "clock_rollback_detected");

        // 3. Lock destination at T_lock = t0_ms + 100_000 (unix 1_750_000_100), then prove
        //    expired unlock grant replay under clock rollback is rejected both inside & outside jitter.
        let t_lock_ms = t0_ms + 100_000;
        let t_lock_unix = t_lock_ms / 1_000;
        let (lock_v, _) = reopened
            .evaluate_and_charge_budget(
                workload,
                &upstream,
                t_lock_ms,
                64,
                40,
                160,
                &["exfil".to_string()],
            )
            .unwrap();
        assert!(lock_v.is_err());
        assert!(reopened.is_persistent_locked(workload, &upstream));
        assert_eq!(reopened.high_water_wall_ms(), t_lock_ms);

        let rng = SystemRandom::new();
        let mut seed = [0u8; 32];
        rng.fill(&mut seed).unwrap();
        let kp = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        let pub_bytes = kp.public_key().as_ref();
        let ledger = dir.path().join("unlock-audit.jsonl");

        // Grant expired right at `t_lock_unix` (`issued_at = t_lock_unix - 100`, `ttl = 100`).
        let expired_grant = UnlockDestinationGrantV1::sign_new(
            "grant-expired-rollback".to_string(),
            workload.to_string(),
            upstream.clone(),
            reopened.head_hash().to_string(),
            reopened.seq(),
            t_lock_unix - 100,
            100,
            "Testing expired unlock grant rollback guard".to_string(),
            "ops-key-1".to_string(),
            &kp,
        )
        .unwrap();

        // (a) Clock rolled back 3s (within 5s jitter) -> effective_now clamped to t_lock_unix -> Expired!
        let err_jitter = reopened
            .unlock_destination(
                &expired_grant,
                pub_bytes,
                None,
                t_lock_unix - 3,
                Some(&ledger),
            )
            .unwrap_err()
            .to_string();
        assert!(
            err_jitter.contains("Expired"),
            "grant expired at WAL high-water must stay Expired within jitter: {err_jitter}"
        );
        assert!(reopened.is_persistent_locked(workload, &upstream));

        // (b) Clock rolled back 50s (beyond 5s jitter) -> unlock_clock_rollback_detected!
        let err_rb = reopened
            .unlock_destination(
                &expired_grant,
                pub_bytes,
                None,
                t_lock_unix - 50,
                Some(&ledger),
            )
            .unwrap_err()
            .to_string();
        assert!(
            err_rb.contains("unlock_clock_rollback_detected"),
            "large clock rollback must fail closed on unlock: {err_rb}"
        );
        assert!(reopened.is_persistent_locked(workload, &upstream));
        assert!(!ledger.exists());

        // (c) Legitimate non-expired grant at current/forward wall clock succeeds cleanly.
        let fresh_grant = UnlockDestinationGrantV1::sign_new(
            "grant-valid-forward".to_string(),
            workload.to_string(),
            upstream.clone(),
            reopened.head_hash().to_string(),
            reopened.seq(),
            t_lock_unix,
            300,
            "Verified legitimate unlock after rollback check".to_string(),
            "ops-key-1".to_string(),
            &kp,
        )
        .unwrap();
        reopened
            .unlock_destination(
                &fresh_grant,
                pub_bytes,
                None,
                t_lock_unix + 10,
                Some(&ledger),
            )
            .unwrap();
        assert!(!reopened.is_persistent_locked(workload, &upstream));
    }

    sink.shutdown().await;
}

#[tokio::test]
async fn lv81_sleep_wake_forward_jump_zero_false_lock_prunes_burst_and_evicts_pool() {
    let dir = tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let sink = IndependentHttpSink::spawn().await.unwrap();
    let upstream = format!("http://{}", sink.addr);
    let workload = "lv81-sleep-agent";
    let t0_ms = 1_750_000_000_000u64;

    let store = PersistentStateStore::open(&state_dir, BudgetPolicy::default()).unwrap();
    let gw = spawn_gateway(GatewayState::new(
        GatewayConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            upstream_base_url: upstream.clone(),
            upstream_id: upstream.clone(),
            local_auth_token: None,
            require_json: true,
            enable_stealth_and_budget: true,
            workload_id: workload.to_string(),
            allow_synthetic_clock_for_tests: true,
            ..Default::default()
        },
        build_scanner(),
        CredentialBroker::new(),
        store,
        AntiEsrChain::new("lv81-sleep-chain").unwrap(),
    ))
    .await
    .unwrap();

    let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();

    // 1. Pre-sleep request establishes a live pooled keep-alive socket.
    let (st1, _) = post_json_at(
        &client,
        gw.addr,
        "/v1/chat",
        r#"{"msg":"before_sleep"}"#,
        t0_ms,
    )
    .await;
    assert_eq!(st1, 200);
    assert_eq!(
        gw.state.upstream_pool_len(),
        1,
        "keep-alive socket should be pooled after first request"
    );

    // 2. Also inject a 60-bit pre-sleep burst event at t0_ms directly on a second destination
    //    so we can verify sleep-wake cleanly prunes burst windows without false locking.
    {
        let mut st = gw.state.store.lock().unwrap();
        let (r_pre, _, step_pre) = st
            .evaluate_and_charge_budget_with_clock_and_dedup(
                workload,
                "burst-check.invalid",
                t0_ms + 1_000,
                32,
                10,
                60,
                0,
                0,
                0,
                0,
                &[],
                &[],
                &[],
            )
            .unwrap();
        assert!(r_pre.is_ok());
        assert_eq!(step_pre.kind, ClockStepKind::Normal);
    }

    // 3. Simulate host sleep/wake forward jump of +2 hours (+7_200_000 ms) while monotonic clock pauses.
    let t_wake_ms = t0_ms + 7_200_000;
    let (st2, body2) = post_json_at(
        &client,
        gw.addr,
        "/v1/chat",
        r#"{"msg":"after_2h_sleep_wake"}"#,
        t_wake_ms,
    )
    .await;
    assert_eq!(st2, 200, "sleep-wake must have 0% false lock: {body2}");
    assert_eq!(gw.state.telemetry.sleep_wake_events_total(), 1);
    assert!(
        gw.state.telemetry.upstream_pool_evictions_total() >= 1,
        "pre-sleep pooled socket must be evicted on sleep-wake"
    );
    assert_eq!(gw.state.store.lock().unwrap().sleep_wake_events(), 1);

    // 4. Verify pre-sleep burst window was cleanly pruned (another 60-bit event is allowed,
    //    since 60 <= 80 whereas unpruned 60+60=120 would have falsely tripped burst lock).
    {
        let mut st = gw.state.store.lock().unwrap();
        let (r_post, snap_post) = st
            .evaluate_and_charge_budget(
                workload,
                "burst-check.invalid",
                t_wake_ms + 500,
                32,
                10,
                35,
                &[],
            )
            .unwrap();
        assert!(r_post.is_ok(), "post-wake burst must not false-lock");
        assert_eq!(snap_post.burst_entropy_bits, 35);
    }

    // 5. Verify `/metrics` exposes all 4 Lv 81 Prometheus counters.
    let (m_st, metrics) = get_text(&client, gw.addr, "/metrics").await;
    assert_eq!(m_st, 200);
    assert!(metrics.contains("veil_proxy_sleep_wake_events_total 1"));
    assert!(metrics.contains("veil_proxy_upstream_pool_evictions_total 1"));
    assert!(metrics.contains("veil_proxy_clock_rollback_rejections_total 0"));
    assert!(metrics.contains("veil_proxy_upstream_transient_recoveries_total 0"));

    gw.shutdown().await;
    sink.shutdown().await;
}

#[test]
fn lv81_minor_ntp_jitter_clamped_no_ttl_extension_no_false_lock() {
    let dir = tempdir().unwrap();
    let mut store = PersistentStateStore::open(dir.path(), BudgetPolicy::default()).unwrap();
    let t0_ms = 1_750_000_010_000u64;

    let (r1, _, step1) = store
        .evaluate_and_charge_budget_with_clock_and_dedup(
            "ntp-agent",
            "https://api.example.invalid",
            t0_ms,
            64,
            10,
            50,
            0,
            0,
            0,
            0,
            &[],
            &[],
            &[],
        )
        .unwrap();
    assert!(r1.is_ok());
    assert_eq!(step1.kind, ClockStepKind::Normal);
    assert_eq!(store.high_water_wall_ms(), t0_ms);

    // -2s backward NTP adjustment (within 5s jitter) -> clamped to t0_ms, no false lock, no rollback count.
    let (r2, snap2, step2) = store
        .evaluate_and_charge_budget_with_clock_and_dedup(
            "ntp-agent",
            "https://api.example.invalid",
            t0_ms - 2_000,
            64,
            0,
            0,
            0,
            0,
            0,
            0,
            &[],
            &[],
            &[],
        )
        .unwrap();
    assert!(r2.is_ok(), "minor NTP jitter must not false-lock");
    assert_eq!(step2.kind, ClockStepKind::MinorNtpJitter);
    assert_eq!(step2.effective_wall_ms, t0_ms);
    assert_eq!(step2.next_high_water_wall_ms, t0_ms);
    assert!(!step2.reject_fail_closed);
    assert!(!step2.evict_upstream_pool);
    assert_eq!(store.high_water_wall_ms(), t0_ms);
    assert_eq!(store.clock_rollback_events(), 0);
    assert_eq!(snap2.burst_entropy_bits, 50);
}

#[tokio::test]
async fn lv81_upstream_stale_pooled_socket_and_transient_connect_recovery() {
    // Part A: Mock upstream drops keep-alive connection right after serving request #1.
    // Proxy must evict the dead pooled socket, open a fresh connection, and return HTTP 200.
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = listener.local_addr().unwrap();
        let served = Arc::new(AtomicUsize::new(0));
        let served_cl = served.clone();

        let server_task = tokio::spawn(async move {
            for conn_idx in 0..2usize {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let sc = served_cl.clone();
                if conn_idx == 0 {
                    // Serve exactly one response with keep-alive, then abruptly drop the TCP stream
                    // so the client puts it in its keep-alive pool and hits EOF/reset on request #2.
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let sc = sc.clone();
                        async move {
                            let _ = req.into_body().collect().await;
                            let n = sc.fetch_add(1, Ordering::SeqCst) + 1;
                            let mut r = hyper::Response::new(Full::new(Bytes::from(format!(
                                r#"{{"ok":true,"n":{n}}}"#
                            ))));
                            *r.status_mut() = StatusCode::OK;
                            r.headers_mut().insert(
                                "content-type",
                                http::HeaderValue::from_static("application/json"),
                            );
                            Ok::<_, hyper::Error>(r)
                        }
                    });
                    // Use graceful shutdown right after first response finishes by serving with keep_alive(true)
                    // inside a short timeout so the socket returns to the client's pool and then closes.
                    let _ = tokio::time::timeout(
                        Duration::from_millis(80),
                        server_http1::Builder::new()
                            .keep_alive(true)
                            .serve_connection(io, svc),
                    )
                    .await;
                } else {
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let sc = sc.clone();
                            async move {
                                let _ = req.into_body().collect().await;
                                let n = sc.fetch_add(1, Ordering::SeqCst) + 1;
                                let mut r = hyper::Response::new(Full::new(Bytes::from(format!(
                                    r#"{{"ok":true,"n":{n}}}"#
                                ))));
                                *r.status_mut() = StatusCode::OK;
                                r.headers_mut().insert(
                                    "content-type",
                                    http::HeaderValue::from_static("application/json"),
                                );
                                Ok::<_, hyper::Error>(r)
                            }
                        });
                        let _ = server_http1::Builder::new()
                            .keep_alive(true)
                            .serve_connection(io, svc)
                            .await;
                    });
                }
            }
        });

        let dir = tempdir().unwrap();
        let store = PersistentStateStore::open(dir.path(), BudgetPolicy::default()).unwrap();
        let gw = spawn_gateway(GatewayState::new(
            GatewayConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                upstream_base_url: format!("http://{up_addr}"),
                upstream_id: format!("http://{up_addr}"),
                local_auth_token: None,
                require_json: true,
                enable_stealth_and_budget: true,
                workload_id: "lv81-pool-agent".to_string(),
                allow_synthetic_clock_for_tests: true,
                ..Default::default()
            },
            build_scanner(),
            CredentialBroker::new(),
            store,
            AntiEsrChain::new("lv81-pool-chain").unwrap(),
        ))
        .await
        .unwrap();

        let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();
        let t0 = 1_750_000_000_000u64;
        let (st1, body1) = post_json_at(&client, gw.addr, "/v1/a", r#"{"step":1}"#, t0).await;
        assert_eq!(st1, 200, "first request must succeed: {body1}");
        assert_eq!(gw.state.upstream_pool_len(), 1);

        // Wait for server conn #0 to time out & close while sitting in the proxy's pool.
        tokio::time::sleep(Duration::from_millis(130)).await;

        let (st2, body2) =
            post_json_at(&client, gw.addr, "/v1/b", r#"{"step":2}"#, t0 + 1_000).await;
        assert_eq!(
            st2, 200,
            "proxy must recover cleanly from dead pooled socket: {body2}"
        );
        assert!(body2.contains(r#""n":2"#));
        assert!(
            gw.state.telemetry.upstream_pool_evictions_total() >= 1,
            "dead pooled socket eviction must be counted"
        );
        assert!(
            gw.state.telemetry.upstream_transient_recoveries_total() >= 1,
            "transient stale-pool recovery must be counted"
        );

        gw.shutdown().await;
        let _ = server_task.await;
    }

    // Part B: First TCP connect fails (ECONNREFUSED because listener is momentarily closed),
    // then listener rebinds during the 25ms+75ms retry backoff -> proxy auto-recovers HTTP 200!
    {
        let probe_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let transient_addr = probe_listener.local_addr().unwrap();
        drop(probe_listener);

        let dir = tempdir().unwrap();
        let store = PersistentStateStore::open(dir.path(), BudgetPolicy::default()).unwrap();
        let gw = spawn_gateway(GatewayState::new(
            GatewayConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                upstream_base_url: format!("http://{transient_addr}"),
                upstream_id: format!("http://{transient_addr}"),
                local_auth_token: None,
                require_json: true,
                enable_stealth_and_budget: true,
                workload_id: "lv81-retry-agent".to_string(),
                allow_synthetic_clock_for_tests: true,
                ..Default::default()
            },
            build_scanner(),
            CredentialBroker::new(),
            store,
            AntiEsrChain::new("lv81-retry-chain").unwrap(),
        ))
        .await
        .unwrap();

        let rebind_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            let listener = TcpListener::bind(transient_addr).await.unwrap();
            if let Ok((stream, _)) = listener.accept().await {
                let io = TokioIo::new(stream);
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let _ = req.into_body().collect().await;
                    let mut r = hyper::Response::new(Full::new(Bytes::from_static(
                        br#"{"recovered":true}"#,
                    )));
                    *r.status_mut() = StatusCode::OK;
                    r.headers_mut().insert(
                        "content-type",
                        http::HeaderValue::from_static("application/json"),
                    );
                    Ok::<_, hyper::Error>(r)
                });
                let _ = server_http1::Builder::new().serve_connection(io, svc).await;
            }
        });

        let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();
        let (st, body) = post_json_at(
            &client,
            gw.addr,
            "/v1/retry",
            r#"{"msg":"transient_connect"}"#,
            1_750_000_000_000,
        )
        .await;
        assert_eq!(st, 200, "transient connect must auto-recover: {body}");
        assert!(body.contains(r#""recovered":true"#));
        assert!(
            gw.state.telemetry.upstream_transient_recoveries_total() >= 1,
            "transient connect recovery must increment metric"
        );

        gw.shutdown().await;
        let _ = rebind_task.await;
    }
}

#[test]
fn lv81_wal_byte_threshold_auto_compaction_doctor_warning_and_wal_recover_config() {
    // 1. Byte-threshold WAL auto-compaction triggers even when entry count is far below max_wal_entries.
    let compact_dir = tempdir().unwrap();
    let policy = BudgetPolicy {
        max_wal_entries: 100_000, // entry count will NOT trigger compaction
        wal_compact_bytes: 4_096, // 4 KiB byte cap triggers compaction cleanly
        wal_warn_bytes: 64 * 1024,
        ..BudgetPolicy::default()
    };
    let t0 = 1_750_000_000_000u64;
    {
        let mut store = PersistentStateStore::open(compact_dir.path(), policy.clone()).unwrap();
        for i in 0..30u64 {
            let (r, _) = store
                .evaluate_and_charge_budget(
                    "byte-compact-agent",
                    "https://api.example.invalid",
                    t0 + i * 1_000,
                    64,
                    0,
                    0,
                    &[],
                )
                .unwrap();
            assert!(r.is_ok());
        }
        assert!(
            store.compaction_count() >= 1,
            "byte-threshold auto-compaction must trigger before max_wal_entries"
        );
        assert!(
            store.wal_file_bytes() < 4_096,
            "compacted WAL should remain below wal_compact_bytes (got {})",
            store.wal_file_bytes()
        );
    }

    // Reopen after byte-triggered compaction and verify high_water_wall_ms & total_requests survived.
    {
        let mut reopened = PersistentStateStore::open(compact_dir.path(), policy).unwrap();
        assert_eq!(reopened.high_water_wall_ms(), t0 + 29 * 1_000);
        let snap = reopened.snapshot(
            "byte-compact-agent",
            "https://api.example.invalid",
            t0 + 30 * 1_000,
        );
        assert_eq!(snap.total_requests, 30);
    }

    // 2. Doctor warns (`state_wal_size_healthy == Warn`) when WAL >= configured `wal_warn_bytes`.
    let ws_dir = tempdir().unwrap();
    let ws = ws_dir.path().join("ws");
    let init_rep = run_init(&InitOptions {
        dir: ws.clone(),
        listen_addr: "127.0.0.1:18080".parse().unwrap(),
        upstream_url: "https://api.example.invalid".to_string(),
        workload_id: "lv81-doctor-agent".to_string(),
        force: true,
    })
    .unwrap();
    let cfg_path = std::path::PathBuf::from(&init_rep.config_path);
    let orig_cfg = fs::read_to_string(&cfg_path).unwrap();
    // Set wal_compact_bytes = 64 KiB and wal_warn_bytes = 128 KiB (respecting
    // wal_warn_bytes >= wal_compact_bytes + 64 KiB) so a ~140 KiB WAL triggers doctor Warn.
    let updated_cfg = orig_cfg.replace(
        "enable_stealth_and_budget = true",
        "enable_stealth_and_budget = true\nwal_compact_bytes = 65536\nwal_warn_bytes = 131072",
    );
    fs::write(&cfg_path, updated_cfg).unwrap();

    // Clean empty WAL passes `state_wal_size_healthy`.
    let clean_doc = run_doctor(&ws, Some(&cfg_path)).unwrap();
    assert!(clean_doc.healthy);
    assert!(clean_doc
        .checks
        .iter()
        .any(|c| c.id == "state_wal_size_healthy" && c.status == CheckStatus::Pass));

    // Populate > 128 KiB of valid hash-chained WAL entries in `ws/state`.
    let state_dir = ws.join("state");
    {
        let warn_policy = BudgetPolicy {
            max_wal_entries: 100_000,
            wal_compact_bytes: 16 * 1024 * 1024,
            wal_warn_bytes: 131_072,
            ..BudgetPolicy::default()
        };
        let mut store = PersistentStateStore::open(&state_dir, warn_policy).unwrap();
        let mut step = 0u64;
        while store.wal_file_bytes() < 140_000 {
            let (r, _) = store
                .evaluate_and_charge_budget(
                    "lv81-doctor-agent",
                    "https://api.example.invalid",
                    t0 + step * 100,
                    64,
                    0,
                    0,
                    &[format!(
                        "frag-padding-payload-{step:06}-xxxxxxxxxxxxxxxxxxxx"
                    )],
                )
                .unwrap();
            assert!(r.is_ok());
            step += 1;
        }
        assert!(store.wal_size_warnings() >= 1);
    }

    let warn_doc = run_doctor(&ws, Some(&cfg_path)).unwrap();
    assert!(
        warn_doc.healthy,
        "WAL warning (below 64 MiB hard cap) should be Warn, not Fail"
    );
    let wal_size_check = warn_doc
        .checks
        .iter()
        .find(|c| c.id == "state_wal_size_healthy")
        .expect("state_wal_size_healthy check must exist");
    assert_eq!(wal_size_check.status, CheckStatus::Warn);
    assert!(wal_size_check.detail.contains("warning threshold"));

    // 3. `veil-proxy wal-recover --state-dir ... --config ... --json` succeeds cleanly.
    let bin = env!("CARGO_BIN_EXE_veil-proxy");
    let out = Command::new(bin)
        .args([
            "wal-recover",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--config",
            cfg_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run wal-recover --config");
    assert!(
        out.status.success(),
        "wal-recover --config failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[tokio::test]
async fn r1_01_production_gateway_ignores_sim_time_header() {
    let dir = tempdir().unwrap();
    let sink = IndependentHttpSink::spawn().await.unwrap();
    let upstream = format!("http://{}", sink.addr);
    let workload = "r1-01-prod-agent";

    let root = AgentKeypair::generate("root-auth").unwrap();
    let agent = AgentKeypair::generate("worker-1").unwrap();
    let verifier = Arc::new(CapabilityVerifier::new(root.pubkey_bytes()));

    let store = PersistentStateStore::open(dir.path(), BudgetPolicy::default()).unwrap();
    // Default production config: `allow_synthetic_clock_for_tests` MUST be `false`.
    let cfg = GatewayConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        upstream_base_url: upstream.clone(),
        upstream_id: upstream.clone(),
        require_json: true,
        enable_stealth_and_budget: true,
        workload_id: workload.to_string(),
        ..Default::default()
    };
    assert!(!cfg.allow_synthetic_clock_for_tests);

    let gw = spawn_gateway(
        GatewayState::with_fabric(
            cfg,
            build_scanner(),
            CredentialBroker::new(),
            store,
            AntiEsrChain::new("r1-01-prod-chain").unwrap(),
            None,
            None,
            Some(verifier),
        )
        .unwrap(),
    )
    .await
    .unwrap();

    let real_now = now_epoch_ms();
    let valid_scope = CapabilityScope {
        allowed_tools: std::collections::BTreeSet::new(),
        allowed_db_ops: std::collections::BTreeSet::new(),
        allow_external_egress: true,
        max_delegation_depth: 2,
        expires_at_ms: real_now + 300_000,
    };
    let valid_tok = root
        .issue_root_token("tok-valid", "sess-r101", &agent, valid_scope, false, None)
        .to_header_value()
        .unwrap();

    let expired_scope = CapabilityScope {
        allowed_tools: std::collections::BTreeSet::new(),
        allowed_db_ops: std::collections::BTreeSet::new(),
        allow_external_egress: true,
        max_delegation_depth: 2,
        expires_at_ms: real_now.saturating_sub(60_000),
    };
    let expired_tok = root
        .issue_root_token(
            "tok-expired",
            "sess-r101",
            &agent,
            expired_scope,
            false,
            None,
        )
        .to_header_value()
        .unwrap();

    // Seed a 60-bit burst event at real wall time (limit is 80 bits).
    {
        let mut st = gw.state.store.lock().unwrap();
        let (res, _) = st
            .evaluate_and_charge_budget(workload, &upstream, real_now, 32, 10, 60, &[])
            .unwrap();
        assert!(res.is_ok());
    }

    let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();

    // 1. Forged year-2100 header `x-veil-sim-time-ms: 4102444800000` MUST be completely ignored:
    //    - Does NOT poison WAL high-water clock
    //    - Does NOT trigger fake sleep-wake or evict the burst window
    //    - Does NOT falsely expire `valid_tok`
    let req_future = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{}/v1/chat", gw.addr))
        .header("content-type", "application/json")
        .header("x-veil-capability", &valid_tok)
        .header("x-veil-sim-time-ms", "4102444800000")
        .body(Full::new(Bytes::from_static(br#"{"msg":"hello"}"#)))
        .unwrap();
    let resp_future = client.request(req_future).await.unwrap();
    let st_future = resp_future.status().as_u16();
    let body_future =
        String::from_utf8_lossy(&resp_future.into_body().collect().await.unwrap().to_bytes())
            .into_owned();
    assert_eq!(
        st_future, 200,
        "valid request with ignored sim-time header must pass: {body_future}"
    );
    {
        let mut st = gw.state.store.lock().unwrap();
        assert!(
            st.high_water_wall_ms() < 4_000_000_000_000,
            "WAL high_water_wall_ms must NOT be poisoned by x-veil-sim-time-ms (got {})",
            st.high_water_wall_ms()
        );
        assert_eq!(gw.state.telemetry.sleep_wake_events_total(), 0);
        // Burst window must STILL retain the 60-bit event (not evicted by year-2100 header).
        let snap = st.snapshot(workload, &upstream, now_epoch_ms());
        assert_eq!(
            snap.burst_entropy_bits, 60,
            "burst window must NOT be evicted by forged x-veil-sim-time-ms"
        );
        let (burst_res, _) = st
            .evaluate_and_charge_budget(workload, &upstream, now_epoch_ms(), 32, 5, 30, &[])
            .unwrap();
        assert!(
            burst_res
                .unwrap_err()
                .starts_with("burst_entropy_budget_exceeded:"),
            "60 + 30 > 80 burst limit must still trigger"
        );
    }

    // 2. Forged past `x-veil-sim-time-ms` MUST NOT bypass capability expiry!
    let past_ms = real_now.saturating_sub(120_000);
    let req_past = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{}/v1/chat", gw.addr))
        .header("content-type", "application/json")
        .header("x-veil-capability", &expired_tok)
        .header("x-veil-sim-time-ms", past_ms.to_string())
        .body(Full::new(Bytes::from_static(br#"{"msg":"bypass"}"#)))
        .unwrap();
    let resp_past = client.request(req_past).await.unwrap();
    let st_past = resp_past.status().as_u16();
    let body_past =
        String::from_utf8_lossy(&resp_past.into_body().collect().await.unwrap().to_bytes())
            .into_owned();
    assert_eq!(
        st_past, 403,
        "expired capability must stay denied: {body_past}"
    );
    assert!(
        body_past.contains("capability_expired"),
        "forged past x-veil-sim-time-ms must be ignored so capability_expired triggers: {body_past}"
    );
    assert_eq!(sink.snapshot().len(), 1);

    gw.shutdown().await;
    sink.shutdown().await;
}

#[tokio::test]
async fn r1_02_non_idempotent_post_not_replayed_on_mid_response_drop_while_get_recovers() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Part A: Non-idempotent POST dropped after upstream reads the request MUST NOT be replayed.
    for send_partial_headers in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = listener.local_addr().unwrap();
        let charge_hits = Arc::new(AtomicUsize::new(0));
        let charge_hits_cl = charge_hits.clone();

        let server_task = tokio::spawn(async move {
            let mut handled_conns = 0usize;
            while handled_conns < 2 {
                let Ok(Ok((mut stream, _))) =
                    tokio::time::timeout(Duration::from_millis(400), listener.accept()).await
                else {
                    break;
                };
                handled_conns += 1;
                let hits = charge_hits_cl.clone();
                let partial = send_partial_headers;
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    // Request 1 on this connection
                    let Ok(n1) = stream.read(&mut buf).await else {
                        return;
                    };
                    if n1 == 0 {
                        return;
                    }
                    let req1 = String::from_utf8_lossy(&buf[..n1]);
                    if req1.starts_with("POST /v1/warmup ") {
                        let resp = concat!(
                            "HTTP/1.1 200 OK\r\n",
                            "Content-Type: application/json\r\n",
                            "Content-Length: 11\r\n",
                            "Connection: keep-alive\r\n\r\n",
                            r#"{"ok":true}"#
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        let _ = stream.flush().await;

                        // Wait for request 2 (`POST /v1/charge`) on the SAME pooled keep-alive socket.
                        let Ok(n2) = stream.read(&mut buf).await else {
                            return;
                        };
                        if n2 == 0 {
                            return;
                        }
                        let req2 = String::from_utf8_lossy(&buf[..n2]);
                        if req2.starts_with("POST /v1/charge ") {
                            hits.fetch_add(1, Ordering::SeqCst);
                            if partial {
                                let _ = stream
                                    .write_all(
                                        b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\n{\"half",
                                    )
                                    .await;
                                let _ = stream.flush().await;
                            }
                            // Drop TCP connection mid-response (simulating crash after executing side effect).
                            drop(stream);
                        }
                    } else if req1.starts_with("POST /v1/charge ") {
                        // A second connection receiving `/v1/charge` proves an illegal POST replay!
                        hits.fetch_add(1, Ordering::SeqCst);
                        let resp = concat!(
                            "HTTP/1.1 200 OK\r\n",
                            "Content-Type: application/json\r\n",
                            "Content-Length: 15\r\n\r\n",
                            r#"{"replayed":1}"#
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });

        let dir = tempdir().unwrap();
        let store = PersistentStateStore::open(dir.path(), BudgetPolicy::default()).unwrap();
        let gw = spawn_gateway(GatewayState::new(
            GatewayConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                upstream_base_url: format!("http://{up_addr}"),
                upstream_id: format!("http://{up_addr}"),
                require_json: true,
                enable_stealth_and_budget: false,
                workload_id: "r1-02-post-agent".to_string(),
                ..Default::default()
            },
            build_scanner(),
            CredentialBroker::new(),
            store,
            AntiEsrChain::new("r1-02-post-chain").unwrap(),
        ))
        .await
        .unwrap();

        let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();
        let req_warm = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{}/v1/warmup", gw.addr))
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from_static(br#"{"step":1}"#)))
            .unwrap();
        let resp_warm = client.request(req_warm).await.unwrap();
        assert_eq!(resp_warm.status().as_u16(), 200);
        assert_eq!(gw.state.upstream_pool_len(), 1);

        let req_charge = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{}/v1/charge", gw.addr))
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from_static(br#"{"amount":100}"#)))
            .unwrap();
        let resp_charge = client.request(req_charge).await.unwrap();
        assert_eq!(
            resp_charge.status().as_u16(),
            502,
            "dropped POST (partial={send_partial_headers}) must fail closed 502 without replay"
        );
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(
            charge_hits.load(Ordering::SeqCst),
            1,
            "non-idempotent POST (partial={send_partial_headers}) must NEVER be replayed a second time"
        );

        gw.shutdown().await;
        let _ = server_task.await;
    }

    // Part B: Idempotent GET on a closed keep-alive socket auto-recovers cleanly with HTTP 200.
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = listener.local_addr().unwrap();
        let get_hits = Arc::new(AtomicUsize::new(0));
        let get_hits_cl = get_hits.clone();

        let server_task = tokio::spawn(async move {
            for conn_idx in 0..2usize {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let hits = get_hits_cl.clone();
                if conn_idx == 0 {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let hits = hits.clone();
                        async move {
                            let _ = req.into_body().collect().await;
                            let n = hits.fetch_add(1, Ordering::SeqCst) + 1;
                            let mut r = hyper::Response::new(Full::new(Bytes::from(format!(
                                r#"{{"ok":true,"n":{n}}}"#
                            ))));
                            *r.status_mut() = StatusCode::OK;
                            r.headers_mut().insert(
                                "content-type",
                                http::HeaderValue::from_static("application/json"),
                            );
                            Ok::<_, hyper::Error>(r)
                        }
                    });
                    let _ = tokio::time::timeout(
                        Duration::from_millis(60),
                        server_http1::Builder::new()
                            .keep_alive(true)
                            .serve_connection(io, svc),
                    )
                    .await;
                } else {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let hits = hits.clone();
                        async move {
                            let _ = req.into_body().collect().await;
                            let n = hits.fetch_add(1, Ordering::SeqCst) + 1;
                            let mut r = hyper::Response::new(Full::new(Bytes::from(format!(
                                r#"{{"ok":true,"n":{n}}}"#
                            ))));
                            *r.status_mut() = StatusCode::OK;
                            r.headers_mut().insert(
                                "content-type",
                                http::HeaderValue::from_static("application/json"),
                            );
                            Ok::<_, hyper::Error>(r)
                        }
                    });
                    let _ = server_http1::Builder::new()
                        .keep_alive(true)
                        .serve_connection(io, svc)
                        .await;
                }
            }
        });

        let dir = tempdir().unwrap();
        let store = PersistentStateStore::open(dir.path(), BudgetPolicy::default()).unwrap();
        let gw = spawn_gateway(GatewayState::new(
            GatewayConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                upstream_base_url: format!("http://{up_addr}"),
                upstream_id: format!("http://{up_addr}"),
                require_json: false,
                enable_stealth_and_budget: false,
                workload_id: "r1-02-get-agent".to_string(),
                ..Default::default()
            },
            build_scanner(),
            CredentialBroker::new(),
            store,
            AntiEsrChain::new("r1-02-get-chain").unwrap(),
        ))
        .await
        .unwrap();

        let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();
        let (st1, _) = get_text(&client, gw.addr, "/v1/item/1").await;
        assert_eq!(st1, 200);
        assert_eq!(gw.state.upstream_pool_len(), 1);

        tokio::time::sleep(Duration::from_millis(110)).await;

        let (st2, body2) = get_text(&client, gw.addr, "/v1/item/2").await;
        assert_eq!(st2, 200, "idempotent GET must auto-recover: {body2}");
        assert!(body2.contains(r#""n":2"#));
        assert!(gw.state.telemetry.upstream_transient_recoveries_total() >= 1);

        gw.shutdown().await;
        let _ = server_task.await;
    }
}

#[tokio::test]
async fn r1_03_ingress_clock_guard_without_budget_and_prevents_capability_resurrection() {
    let dir = tempdir().unwrap();
    let sink = IndependentHttpSink::spawn().await.unwrap();
    let upstream = format!("http://{}", sink.addr);
    let workload = "r1-03-nobudget-agent";

    let root = AgentKeypair::generate("root-auth").unwrap();
    let agent = AgentKeypair::generate("worker-1").unwrap();
    let verifier = Arc::new(CapabilityVerifier::new(root.pubkey_bytes()));

    let store = PersistentStateStore::open(dir.path(), BudgetPolicy::default()).unwrap();
    let gw = spawn_gateway(
        GatewayState::with_fabric(
            GatewayConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                upstream_base_url: upstream.clone(),
                upstream_id: upstream.clone(),
                require_json: true,
                enable_stealth_and_budget: false,
                workload_id: workload.to_string(),
                allow_synthetic_clock_for_tests: true,
                ..Default::default()
            },
            build_scanner(),
            CredentialBroker::new(),
            store,
            AntiEsrChain::new("r1-03-nobudget-chain").unwrap(),
            None,
            None,
            Some(verifier),
        )
        .unwrap(),
    )
    .await
    .unwrap();

    let t0_ms = 1_750_000_000_000u64;
    let short_scope = CapabilityScope {
        allowed_tools: std::collections::BTreeSet::new(),
        allowed_db_ops: std::collections::BTreeSet::new(),
        allow_external_egress: true,
        max_delegation_depth: 2,
        expires_at_ms: t0_ms + 33_000,
    };
    let short_tok = root
        .issue_root_token("tok-short", "sess-r103", &agent, short_scope, false, None)
        .to_header_value()
        .unwrap();

    let long_scope = CapabilityScope {
        allowed_tools: std::collections::BTreeSet::new(),
        allowed_db_ops: std::collections::BTreeSet::new(),
        allow_external_egress: true,
        max_delegation_depth: 2,
        expires_at_ms: t0_ms + 10_000_000,
    };
    let long_tok = root
        .issue_root_token("tok-long", "sess-r103", &agent, long_scope, false, None)
        .to_header_value()
        .unwrap();

    let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();
    let send_with_cap = |tok: String, sim_ms: u64, msg: &'static str| {
        let client = client.clone();
        let addr = gw.addr;
        async move {
            let req = Request::builder()
                .method(Method::POST)
                .uri(format!("http://{addr}/v1/chat"))
                .header("content-type", "application/json")
                .header("x-veil-capability", tok)
                .header("x-veil-sim-time-ms", sim_ms.to_string())
                .body(Full::new(Bytes::from(format!(r#"{{"msg":"{msg}"}}"#))))
                .unwrap();
            let resp = client.request(req).await.unwrap();
            let st = resp.status().as_u16();
            let body =
                String::from_utf8_lossy(&resp.into_body().collect().await.unwrap().to_bytes())
                    .into_owned();
            (st, body)
        }
    };

    // 1. Advance high-water clock to t0_ms + 35_000 (past short_tok's expiry at t0_ms + 33_000).
    let (st1, body1) = send_with_cap(long_tok.clone(), t0_ms + 35_000, "advance").await;
    assert_eq!(st1, 200, "initial request must pass: {body1}");
    assert_eq!(gw.state.upstream_pool_len(), 1);
    assert_eq!(
        gw.state.store.lock().unwrap().high_water_wall_ms(),
        t0_ms + 35_000
    );

    // 2. Minor backward jitter (-3s to t0_ms + 32_000 < short_tok expiry 33_000) MUST NOT resurrect
    //    `short_tok` because ingress clamps `effective_wall_ms` to `t0_ms + 35_000` before step 1b!
    let (st_jitter, body_jitter) =
        send_with_cap(short_tok.clone(), t0_ms + 32_000, "resurrect_jitter").await;
    assert_eq!(
        st_jitter, 403,
        "expired token must NOT be resurrected by NTP jitter: {body_jitter}"
    );
    assert!(
        body_jitter.contains("capability_expired"),
        "expected capability_expired via clamped effective_wall_ms, got: {body_jitter}"
    );

    // 3. Large wall-clock rollback (-60s) MUST be rejected fail-closed at ingress BEFORE step 1b
    //    even with `enable_stealth_and_budget == false` and a valid (or expired) token, and MUST flush pool!
    let (st_rb, body_rb) = send_with_cap(long_tok.clone(), t0_ms - 25_000, "rollback_attack").await;
    assert_eq!(
        st_rb, 403,
        "rollback must be rejected even with enable_stealth_and_budget=false: {body_rb}"
    );
    assert!(body_rb.contains("clock_rollback_detected"));
    assert_eq!(gw.state.telemetry.clock_rollback_rejections_total(), 1);
    assert_eq!(
        gw.state.upstream_pool_len(),
        0,
        "clock rollback must flush upstream pool"
    );
    assert_eq!(sink.snapshot().len(), 1);

    // 4. Re-establish a pooled socket, then verify SleepWakeForward (+2h) flushes pool & records metric
    //    even when `enable_stealth_and_budget == false`.
    let (st_ok2, _) = send_with_cap(long_tok.clone(), t0_ms + 36_000, "repool").await;
    assert_eq!(st_ok2, 200);
    assert_eq!(gw.state.upstream_pool_len(), 1);

    let (st_wake, body_wake) = send_with_cap(long_tok, t0_ms + 7_236_000, "after_sleep_wake").await;
    assert_eq!(st_wake, 200, "sleep-wake must pass: {body_wake}");
    assert_eq!(gw.state.telemetry.sleep_wake_events_total(), 1);
    assert!(gw.state.telemetry.upstream_pool_evictions_total() >= 2);

    gw.shutdown().await;
    sink.shutdown().await;
}
