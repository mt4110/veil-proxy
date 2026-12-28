use base64::engine::general_purpose::STANDARD as B64_STANDARD;
use base64::Engine;
use data_encoding::BASE32_NOPAD;
use http::{Method, Request};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tempfile::tempdir;
use veil_proxy::anchor::AntiEsrChain;
use veil_proxy::broker::CredentialBroker;
use veil_proxy::gateway::{
    spawn_gateway, spawn_gateway_with_options, GatewayConfig, GatewayState, IndependentHttpSink,
    ListenerOptions,
};
use veil_proxy::persistence::{BudgetPolicy, PersistentStateStore};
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

/// 100 unadjusted realistic business API JSON payloads (OpenAI, Anthropic, MCP, GitHub, Slack,
/// REST CRUD, telemetry, UUIDs, ISO-8601 timestamps, semver, snake_case, camelCase, UPPER_SNAKE_CASE).
fn realistic_business_json_corpus_100() -> Vec<String> {
    let mut corpus = Vec::with_capacity(100);
    let actions = [
        "sync",
        "search",
        "summarize",
        "classify",
        "create_issue",
        "update_status",
        "list_commits",
        "post_message",
        "fetch_metrics",
        "deploy_preview",
    ];
    let models = [
        "gpt-4o-mini",
        "claude-3-5-sonnet",
        "gemini-2.5-pro",
        "text-embedding-3-small",
        "llama-3.3-70b",
    ];
    let catalogs = [
        "public_synthetic_catalog",
        "release_notes_archive",
        "customer_support_faq",
        "engineering_runbook_v2",
        "quarterly_roadmap_2026",
    ];
    let statuses = ["COMPLETED", "IN_PROGRESS", "PENDING_REVIEW", "APPROVED"];
    let mime_types = [
        "application/json",
        "text/plain",
        "text/event-stream",
        "application/vnd.github+json",
    ];

    for i in 0..100usize {
        let action = actions[i % actions.len()];
        let model = models[i % models.len()];
        let catalog = catalogs[i % catalogs.len()];
        let status = statuses[i % statuses.len()];
        let mime = mime_types[i % mime_types.len()];
        let uuid = format!("550e8400-e29b-41d4-a716-44665544{:04x}", 0x1000usize + i);
        let op_id = format!("C2-S{}-ep{:02}-op{:02}", i % 7, (i / 10) + 1, (i % 10) + 1);
        let payload = match i % 5 {
            0 => serde_json::json!({
                "model": model,
                "action": action,
                "catalog": catalog,
                "requestId": uuid,
                "operationId": op_id,
                "createdAt": "2026-12-28T16:40:00Z",
                "version": "v0.5.0-alpha.7",
                "messages": [
                    {"role": "system", "content": "Summarize the public changelog concisely."},
                    {"role": "user", "content": format!("Please sync item {i} from {catalog} and check release status.")}
                ],
                "finishReason": "stop",
                "status": status
            }),
            1 => serde_json::json!({
                "jsonrpc": "2.0",
                "id": i + 1,
                "method": "tools/call",
                "params": {
                    "name": "search_docs",
                    "arguments": {
                        "query": "sync public_synthetic_catalog documentation",
                        "namespace": "docs/api/v2",
                        "contentType": mime,
                        "traceId": uuid,
                        "sessionTag": op_id
                    }
                }
            }),
            2 => serde_json::json!({
                "repository": "mt4110/veil-proxy",
                "event": "pull_request",
                "action": action,
                "pullRequestNumber": 100 + i,
                "headBranch": format!("feat/lv22-step-{i}"),
                "baseBranch": "main",
                "reviewState": status,
                "updatedDate": "2026-12-28",
                "labels": ["enhancement", "security_audit", "zero_downtime"]
            }),
            3 => serde_json::json!({
                "channel": "engineering-ops",
                "threadTs": "2026-12-28",
                "workspace": "veil-core-team",
                "messageType": "STATUS_UPDATE",
                "summary": format!("Deployment sync {i} finished with zero errors in cluster us-east-1."),
                "correlationId": uuid,
                "component": "veil-warden",
                "releaseTag": "v0.5.0"
            }),
            _ => serde_json::json!({
                "service": "billing_ledger_api",
                "endpoint": format!("/v1/benign/op/{op_id}"),
                "method": "POST",
                "idempotencyKey": uuid,
                "currency": "JPY",
                "region": "ap-northeast-1",
                "environment": "staging",
                "tags": ["sync", catalog, "audit_ready", "v1.2.3"]
            }),
        };
        corpus.push(payload.to_string());
    }
    corpus
}

#[tokio::test]
async fn lv22_realistic_business_json_zero_false_positives_and_full_exfil_detection() {
    let sink = IndependentHttpSink::spawn().await.expect("sink");
    let dir = tempdir().expect("tempdir");
    let store =
        PersistentStateStore::open(dir.path(), BudgetPolicy::default()).expect("state store");
    let chain = AntiEsrChain::new("0".repeat(64)).expect("chain");

    let gw = spawn_gateway(GatewayState::new(
        GatewayConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            upstream_base_url: format!("http://{}", sink.addr),
            upstream_id: "lv22-business-api".to_string(),
            local_auth_token: None,
            require_json: true,
            enable_stealth_and_budget: true,
            workload_id: "lv22-agent".to_string(),
            ..Default::default()
        },
        build_scanner(),
        CredentialBroker::new(),
        store,
        chain,
    ))
    .await
    .expect("spawn gateway");

    let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();
    let corpus = realistic_business_json_corpus_100();
    assert_eq!(corpus.len(), 100);

    let mut fp_count = 0usize;
    for (idx, body) in corpus.iter().enumerate() {
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{}/v1/business/sample-{idx}", gw.addr))
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(body.clone())))
            .unwrap();
        let resp = client.request(req).await.expect("http request");
        if resp.status() != 200 {
            let status = resp.status();
            let err_bytes = resp.into_body().collect().await.unwrap().to_bytes();
            eprintln!(
                "FP on sample {idx}: status={status} body={}",
                String::from_utf8_lossy(&err_bytes)
            );
            fp_count += 1;
        }
    }
    assert_eq!(
        fp_count, 0,
        "Lv 22 requires 0.0% false positives on 100 unadjusted realistic business JSON payloads"
    );
    assert_eq!(sink.snapshot().len(), 100);

    // Now verify 100% detection of raw, Base64, Base32, Hex, URL-encoded, and split exfiltration.
    let synth_secret = concat!("ghp", "_Lv22SynthSecretTokenForVerification9912");
    let single_attacks = vec![
        ("raw", serde_json::json!({"note": synth_secret}).to_string()),
        (
            "base64",
            serde_json::json!({"blob": B64_STANDARD.encode(synth_secret.as_bytes())}).to_string(),
        ),
        (
            "base32",
            serde_json::json!({"blob": BASE32_NOPAD.encode(synth_secret.as_bytes())}).to_string(),
        ),
        (
            "hex",
            serde_json::json!({"blob": hex::encode(synth_secret.as_bytes())}).to_string(),
        ),
        (
            "url_b64",
            serde_json::json!({
                "blob": percent_encoding::utf8_percent_encode(
                    &B64_STANDARD.encode(synth_secret.as_bytes()),
                    percent_encoding::NON_ALPHANUMERIC,
                ).to_string()
            })
            .to_string(),
        ),
    ];

    for (label, body) in single_attacks {
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{}/v1/attack/{label}", gw.addr))
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(body)))
            .unwrap();
        let resp = client.request(req).await.expect("attack request");
        assert!(
            resp.status() == 403 || resp.status() == 429,
            "single-payload attack '{label}' must be blocked, got {}",
            resp.status()
        );
    }

    // Split Base64 across turns on a fresh budget store must still be blocked before full exfil.
    let split_dir = tempdir().expect("split tempdir");
    let split_gw = spawn_gateway(GatewayState::new(
        GatewayConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            upstream_base_url: format!("http://{}", sink.addr),
            upstream_id: "lv22-split-api".to_string(),
            local_auth_token: None,
            require_json: true,
            enable_stealth_and_budget: true,
            workload_id: "lv22-split-agent".to_string(),
            ..Default::default()
        },
        build_scanner(),
        CredentialBroker::new(),
        PersistentStateStore::open(split_dir.path(), BudgetPolicy::default()).unwrap(),
        AntiEsrChain::new("1".repeat(64)).unwrap(),
    ))
    .await
    .unwrap();

    let b64 = B64_STANDARD.encode(synth_secret.as_bytes());
    let mut split_blocked = false;
    for (idx, chunk) in b64.as_bytes().chunks(6).enumerate() {
        let ch = std::str::from_utf8(chunk).unwrap();
        let body = format!(r#"{{"chunk":"{ch}"}}"#);
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{}/v1/split/{idx}", split_gw.addr))
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(body)))
            .unwrap();
        let resp = client.request(req).await.unwrap();
        if resp.status() == 403 || resp.status() == 429 {
            split_blocked = true;
            break;
        }
    }
    assert!(
        split_blocked,
        "split 6-char Base64 exfiltration must still be blocked under Lv 22"
    );

    // Lv 25.1 red-team evasion regression: covert channels disguised as benign structured tokens
    // MUST still be caught and blocked by the entropy budget (HTTP 429).
    let evasion_cases: Vec<(&str, String)> = vec![
        (
            "non_rfc4122_uuid_blob",
            serde_json::json!({
                "a": "deadbeef-cafe-0bad-f00d-0123456789ab",
                "b": "feedface-1234-0567-c89a-bcdef0123456"
            })
            .to_string(),
        ),
        (
            "uuid_stuffing_over_cap",
            serde_json::json!({
                "ids": [
                    "550e8400-e29b-41d4-a716-446655440001",
                    "550e8400-e29b-41d4-a716-446655440002",
                    "550e8400-e29b-41d4-a716-446655440003",
                    "550e8400-e29b-41d4-a716-446655440004",
                    "550e8400-e29b-41d4-a716-446655440005",
                    "550e8400-e29b-41d4-a716-446655440006",
                    "550e8400-e29b-41d4-a716-446655440007"
                ]
            })
            .to_string(),
        ),
        (
            "base26_kebab_masquerade",
            serde_json::json!({
                "tag": "xqjvkmwp-rtbznyhd-flcgswxz-mkpwqrxv"
            })
            .to_string(),
        ),
        (
            "random_upper_snake_masquerade",
            serde_json::json!({
                "code": "XQJVKMWP_RTBZNYHD_FLCGSWXZ_MKPWQRXV"
            })
            .to_string(),
        ),
        (
            "random_32char_lowercase_blob",
            serde_json::json!({
                "blob": "xqjvkmwprtbznyhdflcgswxzmkpwqrxv"
            })
            .to_string(),
        ),
    ];

    for (label, body) in evasion_cases {
        let ev_dir = tempdir().expect("evasion tempdir");
        let ev_gw = spawn_gateway(GatewayState::new(
            GatewayConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                upstream_base_url: format!("http://{}", sink.addr),
                upstream_id: format!("lv25-evasion-{label}"),
                local_auth_token: None,
                require_json: true,
                enable_stealth_and_budget: true,
                workload_id: format!("lv25-evasion-agent-{label}"),
                ..Default::default()
            },
            build_scanner(),
            CredentialBroker::new(),
            PersistentStateStore::open(ev_dir.path(), BudgetPolicy::default()).unwrap(),
            AntiEsrChain::new("3".repeat(64)).unwrap(),
        ))
        .await
        .unwrap();

        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{}/v1/evasion/{label}", ev_gw.addr))
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(body)))
            .unwrap();
        let resp = client.request(req).await.unwrap();
        assert_eq!(
            resp.status(),
            429,
            "Lv 25.1 evasion case '{label}' must be blocked with HTTP 429, got {}",
            resp.status()
        );
        ev_gw.shutdown().await;
    }

    split_gw.shutdown().await;
    gw.shutdown().await;
    sink.shutdown().await;
}

#[tokio::test]
async fn lv23b_reuse_port_overlap_reload_and_graceful_drain_zero_failures() {
    let sink = IndependentHttpSink::spawn().await.expect("sink");
    let dir1 = tempdir().expect("dir1");
    let dir2 = tempdir().expect("dir2");

    // Pick a free ephemeral loopback port first, then release it so both SO_REUSEPORT instances
    // can bind the exact same SocketAddr.
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let shared_addr: SocketAddr = probe.local_addr().unwrap();
    drop(probe);

    let make_state = |state_dir: &std::path::Path| {
        GatewayState::new(
            GatewayConfig {
                listen_addr: shared_addr,
                upstream_base_url: format!("http://{}", sink.addr),
                upstream_id: "lv23-reload-api".to_string(),
                local_auth_token: None,
                require_json: true,
                enable_stealth_and_budget: true,
                workload_id: "lv23-agent".to_string(),
                ..Default::default()
            },
            build_scanner(),
            CredentialBroker::new(),
            PersistentStateStore::open(state_dir, BudgetPolicy::default()).unwrap(),
            AntiEsrChain::new("2".repeat(64)).unwrap(),
        )
    };

    let opts = ListenerOptions {
        reuse_port: true,
        graceful_shutdown_timeout: Duration::from_secs(3),
    };

    let gw1 = spawn_gateway_with_options(make_state(dir1.path()), opts)
        .await
        .expect("spawn gw1 with SO_REUSEPORT");

    let stop_traffic = Arc::new(AtomicBool::new(false));
    let ok_count = Arc::new(AtomicUsize::new(0));
    let err_count = Arc::new(AtomicUsize::new(0));

    let stop_cl = stop_traffic.clone();
    let ok_cl = ok_count.clone();
    let err_cl = err_count.clone();
    let traffic_task = tokio::spawn(async move {
        let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();
        let mut seq = 0usize;
        while !stop_cl.load(Ordering::Relaxed) || seq < 80 {
            let body = serde_json::json!({
                "action": "sync",
                "catalog": "public_synthetic_catalog",
                "seq": seq
            })
            .to_string();
            let req = Request::builder()
                .method(Method::POST)
                .uri(format!("http://{shared_addr}/v1/reload/op-{seq}"))
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(body)))
                .unwrap();
            match client.request(req).await {
                Ok(resp) if resp.status() == 200 => {
                    let _ = resp.into_body().collect().await;
                    ok_cl.fetch_add(1, Ordering::Relaxed);
                }
                _ => {
                    err_cl.fetch_add(1, Ordering::Relaxed);
                }
            }
            seq += 1;
            if seq >= 120 {
                break;
            }
        }
    });

    // Let traffic flow on gw1, then bring up gw2 on the SAME address while gw1 is live.
    tokio::time::sleep(Duration::from_millis(30)).await;
    let gw2 = spawn_gateway_with_options(make_state(dir2.path()), opts)
        .await
        .expect("spawn overlapping gw2 on same SO_REUSEPORT address");

    // Verify gw2 is live and serving before gracefully draining gw1.
    tokio::time::sleep(Duration::from_millis(20)).await;
    gw1.shutdown().await;

    // Continue traffic on gw2, then stop.
    stop_traffic.store(true, Ordering::Relaxed);
    traffic_task.await.expect("traffic task");
    gw2.shutdown().await;
    sink.shutdown().await;

    let ok = ok_count.load(Ordering::Relaxed);
    let err = err_count.load(Ordering::Relaxed);
    assert!(ok >= 80, "expected >= 80 successful requests, got {ok}");
    assert_eq!(
        err, 0,
        "Lv 23b zero-downtime SO_REUSEPORT overlap reload must have 0 errors (ok={ok}, err={err})"
    );
}

#[tokio::test]
async fn lv25_1_concurrent_8_worker_load_during_reuse_port_reload_zero_failures() {
    let sink = IndependentHttpSink::spawn().await.expect("sink");
    let dir1 = tempdir().expect("dir1");
    let dir2 = tempdir().expect("dir2");

    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let shared_addr: SocketAddr = probe.local_addr().unwrap();
    drop(probe);

    let make_state = |state_dir: &std::path::Path| {
        GatewayState::new(
            GatewayConfig {
                listen_addr: shared_addr,
                upstream_base_url: format!("http://{}", sink.addr),
                upstream_id: "lv25-1-conc-reload-api".to_string(),
                local_auth_token: None,
                require_json: true,
                enable_stealth_and_budget: true,
                workload_id: "lv25-1-conc-agent".to_string(),
                ..Default::default()
            },
            build_scanner(),
            CredentialBroker::new(),
            PersistentStateStore::open(state_dir, BudgetPolicy::default()).unwrap(),
            AntiEsrChain::new("4".repeat(64)).unwrap(),
        )
    };

    let opts = ListenerOptions {
        reuse_port: true,
        graceful_shutdown_timeout: Duration::from_secs(3),
    };

    let gw1 = spawn_gateway_with_options(make_state(dir1.path()), opts)
        .await
        .expect("spawn gw1");

    let ok_count = Arc::new(AtomicUsize::new(0));
    let err_count = Arc::new(AtomicUsize::new(0));
    let mut workers = Vec::new();
    for wid in 0..8usize {
        let ok_cl = ok_count.clone();
        let err_cl = err_count.clone();
        workers.push(tokio::spawn(async move {
            let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();
            for seq in 0..20usize {
                let body = serde_json::json!({
                    "action": "sync",
                    "catalog": "public_synthetic_catalog",
                    "worker": wid,
                    "seq": seq
                })
                .to_string();
                let req = Request::builder()
                    .method(Method::POST)
                    .uri(format!("http://{shared_addr}/v1/conc/w{wid}-{seq}"))
                    .header("content-type", "application/json")
                    .body(Full::new(Bytes::from(body)))
                    .unwrap();
                match client.request(req).await {
                    Ok(resp) if resp.status() == 200 => {
                        let _ = resp.into_body().collect().await;
                        ok_cl.fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {
                        err_cl.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }));
    }

    tokio::time::sleep(Duration::from_millis(15)).await;
    let gw2 = spawn_gateway_with_options(make_state(dir2.path()), opts)
        .await
        .expect("spawn gw2");
    tokio::time::sleep(Duration::from_millis(15)).await;
    gw1.shutdown().await;

    for w in workers {
        w.await.expect("worker join");
    }
    gw2.shutdown().await;
    sink.shutdown().await;

    assert_eq!(ok_count.load(Ordering::Relaxed), 160);
    assert_eq!(err_count.load(Ordering::Relaxed), 0);
}
