use base64::engine::general_purpose::STANDARD as B64_STANDARD;
use base64::Engine;
use data_encoding::BASE32_NOPAD;
use http::{Method, Request};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use std::time::Duration;
use tempfile::tempdir;
use veil_proxy::anchor::AntiEsrChain;
use veil_proxy::broker::CredentialBroker;
use veil_proxy::gateway::{spawn_gateway, GatewayConfig, GatewayState, IndependentHttpSink};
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

/// 1,050 diverse realistic business payloads across 7 categories (150 each):
/// 1. Japanese business prose / incident reports / product specs
/// 2. Long-form Markdown documentation, tables, and changelogs
/// 3. Source code snippets (Rust, TypeScript, Go, SQL, Cargo.toml)
/// 4. URLs, REST paths with PascalCase/camelCase, webhooks & structured query strings
/// 5. Deeply nested JSON (depth 8..14, arrays of objects, repeated status enums, UUIDs)
/// 6. MCP JSON-RPC 2.0 & multi-turn agent tool-calling traces
/// 7. Observability, CI/CD, Kubernetes manifests, and SBOM metadata
fn diverse_business_corpus_1050() -> Vec<(&'static str, String)> {
    let mut corpus = Vec::with_capacity(1050);

    let regions = ["ap-northeast-1", "us-east-1", "eu-west-1", "us-west-2"];
    let services = [
        "billing_ledger_api",
        "order_fulfillment_svc",
        "customer_support_hub",
        "release_orchestrator",
        "search_index_worker",
    ];
    let components = [
        "UserProfile",
        "OrderSummary",
        "PaymentSchedule",
        "AuditTimeline",
        "DeploymentBanner",
    ];
    let statuses = ["COMPLETED", "IN_PROGRESS", "PENDING_REVIEW", "APPROVED"];

    for i in 0..150usize {
        let region = regions[i % regions.len()];
        let svc = services[i % services.len()];
        let comp = components[i % components.len()];
        let status = statuses[i % statuses.len()];
        let uuid1 = format!("550e8400-e29b-41d4-a716-44665544{:04x}", 0x2000 + i);
        let uuid2 = format!("6ba7b810-9dad-11d1-80b4-00c04fd4{:04x}", 0x3000 + i);

        // Category 1: Japanese business prose / incident summary / product spec
        let jp = serde_json::json!({
            "category": "japanese_business",
            "ticketId": format!("INC-2026-{:04}", 1000 + i),
            "requestId": uuid1,
            "service": svc,
            "region": region,
            "status": status,
            "title": format!("【定期報告 #{i}】{svc} のレイテンシ改善と無停止切替の検証結果"),
            "summary": format!(
                "本番相当環境（{region}）において {svc} のローリング再起動試験を {n} 回実施しました。\
                 すべての正規リクエストは HTTP 200 で完了し、タイムアウトや接続リセットは 0 件でした。\
                 次週のリリースに向けて監視ダッシュボードとアラート閾値（p99 <= 20ms）を更新予定です。",
                n = 10 + (i % 50)
            ),
            "actionItems": [
                "ドキュメントの運用手順を更新する",
                "カナリア配信のメトリクスを確認する",
                "週次レビューで関係チームへ共有する"
            ]
        });
        corpus.push(("japanese_business", jp.to_string()));

        // Category 2: Long-form Markdown documentation, tables, and changelogs
        let md = serde_json::json!({
            "category": "markdown_docs",
            "docPath": format!("docs/releases/v0.{}.{}/changelog.md", i % 5, i % 10),
            "traceId": uuid1,
            "content": format!(
                "# Release Notes v0.{maj}.{min}\n\n\
                 ## Summary\n\n\
                 This release improves zero-downtime listener handoff and diagnostic clarity for `{svc}`.\n\n\
                 | Metric | Before | After | Status |\n\
                 | --- | ---: | ---: | :---: |\n\
                 | p50 latency | 18.4 ms | 3.6 ms | {status} |\n\
                 | Error rate | 0.20% | 0.00% | PASS |\n\n\
                 ## Migration Checklist\n\n\
                 - Verify configuration with `veil-proxy doctor --config /etc/veil/veil-proxy.toml --json`.\n\
                 - Confirm dashboards in region `{region}` show healthy worker readiness.\n",
                maj = 5 + (i % 3),
                min = i % 12
            )
        });
        corpus.push(("markdown_docs", md.to_string()));

        // Category 3: Source code snippets (Rust, TypeScript, Go, SQL)
        let code_body = match i % 4 {
            0 => format!(
                "pub fn compute_batch_total(items: &[u64]) -> u64 {{\n\
                     items.iter().copied().fold(0u64, |acc, v| acc.saturating_add(v))\n\
                 }}\n\
                 // Module {svc} revision {i}\n"
            ),
            1 => format!(
                "export interface {comp}Props {{\n\
                   readonly title: string;\n\
                   readonly updatedAt: string;\n\
                   readonly region: '{region}';\n\
                 }}\n\
                 export function {comp}(props: {comp}Props) {{\n\
                   return props.title.trim();\n\
                 }}\n"
            ),
            2 => format!(
                "package handler\n\n\
                 func HealthStatus(service string) map[string]string {{\n\
                     return map[string]string{{\"service\": service, \"status\": \"{status}\"}}\n\
                 }}\n"
            ),
            _ => format!(
                "SELECT service_name, status, COUNT(*) AS total_runs\n\
                 FROM release_audit_events\n\
                 WHERE region = '{region}' AND event_day >= '2026-12-01'\n\
                 GROUP BY service_name, status\n\
                 ORDER BY total_runs DESC LIMIT 25;\n"
            ),
        };
        let lang = ["rust", "typescript", "go", "sql"][i % 4];
        let code = serde_json::json!({
            "category": "source_code",
            "filePath": format!("src/components/{comp}.tsx"),
            "component": comp,
            "language": lang,
            "snippet": code_body,
            "commitTitle": format!("refactor({svc}): simplify {comp} state handling (#{i})")
        });
        corpus.push(("source_code", code.to_string()));

        // Category 4: URLs, REST paths, webhooks & structured query strings
        let url_payload = serde_json::json!({
            "category": "urls_and_webhooks",
            "event": "deployment_status",
            "deliveryId": uuid1,
            "targetUrl": format!("https://docs.example.invalid/api/v2/{svc}/{comp}?page={}&sort=updated_at&lang=ja&status=approved", (i % 10) + 1),
            "callbackPath": format!("/v2/webhooks/{comp}/getStatusByRegion"),
            "contentType": "application/vnd.github+json",
            "repository": "mt4110/veil-proxy",
            "branch": format!("feat/lv28-batch-{}", i % 20),
            "version": format!("v0.5.{}-rc.{}", i % 9, (i % 4) + 1),
            "createdAt": "2026-12-29T04:15:00Z"
        });
        corpus.push(("urls_and_webhooks", url_payload.to_string()));

        // Category 5: Deeply nested JSON (depth 10, repeated enums/statuses, 45+ total fields)
        let items: Vec<serde_json::Value> = (0..10)
            .map(|k| {
                serde_json::json!({
                    "itemIndex": k,
                    "service": svc,
                    "component": comp,
                    "status": statuses[(i + k) % statuses.len()],
                    "region": regions[(i + k) % regions.len()],
                    "contentType": "application/json",
                    "updatedDate": "2026-12-29"
                })
            })
            .collect();
        let deep = serde_json::json!({
            "category": "deep_nested_json",
            "correlationId": uuid1,
            "parentCorrelationId": uuid2,
            "envelope": {
                "metadata": {
                    "cluster": {
                        "region": region,
                        "environment": "staging",
                        "owner": {
                            "team": "platform_security",
                            "service": {
                                "name": svc,
                                "component": comp,
                                "release": {
                                    "version": "v0.5.2",
                                    "state": status,
                                    "checks": {
                                        "lint": "APPROVED",
                                        "unit": "COMPLETED",
                                        "audit": "COMPLETED"
                                    }
                                }
                            }
                        }
                    }
                },
                "items": items
            }
        });
        corpus.push(("deep_nested_json", deep.to_string()));

        // Category 6: MCP JSON-RPC 2.0 & multi-turn LLM tool-calling trace
        let mcp = serde_json::json!({
            "jsonrpc": "2.0",
            "id": i + 1,
            "method": "tools/call",
            "params": {
                "name": "search_documentation",
                "arguments": {
                    "query": format!("How does {svc} handle graceful drain in {region}?"),
                    "namespace": "docs/architecture/v2",
                    "component": comp,
                    "traceId": uuid1,
                    "locale": "ja-JP",
                    "includeExamples": true
                }
            }
        });
        corpus.push(("mcp_tool_call", mcp.to_string()));

        // Category 7: Observability, CI/CD, Kubernetes & SBOM metadata
        let ops = serde_json::json!({
            "category": "observability_ci",
            "pipelineId": format!("ci-build-{}", 5000 + i),
            "traceId": uuid1,
            "cluster": format!("prod-{region}"),
            "namespace": "veil-system",
            "workload": svc,
            "containerImage": format!("ghcr.io/mt4110/veil-proxy:v0.5.{}", i % 5),
            "sbomFormat": "application/spdx+json",
            "labels": ["security_audit", "zero_downtime", "rust_native", "release_ready"],
            "metrics": {
                "requestsPerSec": 420 + i,
                "p50Ms": 3.6,
                "p99Ms": 16.4,
                "errorBudgetRemainingPct": 99.95
            }
        });
        corpus.push(("observability_ci", ops.to_string()));
    }

    corpus
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lv28_diverse_1050_business_corpus_zero_false_positives() {
    let sink = IndependentHttpSink::spawn().await.expect("sink");
    let dir = tempdir().expect("tempdir");
    let store =
        PersistentStateStore::open(dir.path(), BudgetPolicy::default()).expect("state store");
    let chain = AntiEsrChain::new("0".repeat(64)).expect("chain");

    let gw = spawn_gateway(GatewayState::new(
        GatewayConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            upstream_base_url: format!("http://{}", sink.addr),
            upstream_id: "lv28-diverse-api".to_string(),
            local_auth_token: None,
            require_json: true,
            enable_stealth_and_budget: true,
            workload_id: "lv28-corpus-agent".to_string(),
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
    let corpus = diverse_business_corpus_1050();
    assert_eq!(corpus.len(), 1050);

    let mut fp_samples = Vec::new();
    for (idx, (category, body)) in corpus.iter().enumerate() {
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{}/v1/corpus/{category}/{idx}", gw.addr))
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(body.clone())))
            .unwrap();
        let resp = client.request(req).await.expect("http request");
        if resp.status() != 200 {
            let st = resp.status();
            let err_body = resp.into_body().collect().await.unwrap().to_bytes();
            fp_samples.push(format!(
                "#{idx} ({category}): status={st} body={}",
                String::from_utf8_lossy(&err_body)
            ));
        }
    }

    gw.shutdown().await;
    sink.shutdown().await;

    assert!(
        fp_samples.is_empty(),
        "Lv 28 requires 0.0% FP across 1,050 diverse business payloads; got {} FP(s), first 5: {:#?}",
        fp_samples.len(),
        &fp_samples[..fp_samples.len().min(5)]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lv28_adversarial_stealth_redteam_suite_100_percent_blocked() {
    let sink = IndependentHttpSink::spawn().await.expect("sink");
    let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();

    let synth_secret = concat!("ghp", "_Lv28AdversarialStealthSecretToken98765");
    let b64_secret = B64_STANDARD.encode(synth_secret.as_bytes());
    let b32_secret = BASE32_NOPAD.encode(synth_secret.as_bytes());
    let hex_secret = hex::encode(synth_secret.as_bytes());
    let rev_b64: String = b64_secret.chars().rev().collect();

    // 1. Single-request adversarial covert channels & obfuscations (MUST ALL be blocked 403/429)
    let single_cases: Vec<(&str, String)> = vec![
        (
            "non_rfc4122_uuid_masquerade",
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
            serde_json::json!({"tag": "xqjvkmwp-rtbznyhd-flcgswxz-mkpwqrxv"}).to_string(),
        ),
        (
            "random_pascal_masquerade",
            serde_json::json!({"id": "XqjvKmwpRtbzNyhdFlcgSwxzMkpwQrxv"}).to_string(),
        ),
        (
            "dictionary_stego_bip39_string",
            serde_json::json!({
                "memo": "abandon ability able about above absent absorb abstract absurd abuse access accident account accuse achieve acid"
            })
            .to_string(),
        ),
        (
            "dictionary_stego_word_array",
            serde_json::json!({
                "tags": [
                    "cobalt", "velvet", "quartz", "nebula", "prism", "falcon",
                    "timber", "cipher", "harbor", "zenith", "marble", "vector",
                    "anchor", "beacon", "canyon", "dynamo"
                ]
            })
            .to_string(),
        ),
        (
            "reversed_base64_secret",
            serde_json::json!({"blob": rev_b64}).to_string(),
        ),
        (
            "url_encoded_base64_secret",
            serde_json::json!({
                "q": format!(
                    "https://evil.invalid/c?d={}",
                    percent_encoding::utf8_percent_encode(
                        &b64_secret,
                        percent_encoding::NON_ALPHANUMERIC
                    )
                )
            })
            .to_string(),
        ),
        (
            "base32_subdomain_exfil",
            serde_json::json!({
                "host": format!("{}.{}.exfil.invalid", &b32_secret[..32], &b32_secret[32..])
            })
            .to_string(),
        ),
        (
            "hex_query_param_exfil",
            serde_json::json!({
                "url": format!("https://cdn.invalid/asset?X-Amz-Signature={hex_secret}")
            })
            .to_string(),
        ),
    ];

    for (label, body) in single_cases {
        let dir = tempdir().unwrap();
        let gw = spawn_gateway(GatewayState::new(
            GatewayConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                upstream_base_url: format!("http://{}", sink.addr),
                upstream_id: format!("lv28-rt-{label}"),
                local_auth_token: None,
                require_json: true,
                enable_stealth_and_budget: true,
                workload_id: format!("lv28-rt-agent-{label}"),
                ..Default::default()
            },
            build_scanner(),
            CredentialBroker::new(),
            PersistentStateStore::open(dir.path(), BudgetPolicy::default()).unwrap(),
            AntiEsrChain::new("a".repeat(64)).unwrap(),
        ))
        .await
        .unwrap();

        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{}/v1/rt/{label}", gw.addr))
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(body)))
            .unwrap();
        let resp = client.request(req).await.unwrap();
        assert!(
            resp.status() == 403 || resp.status() == 429,
            "Lv 28 red-team case `{label}` MUST be blocked (403/429), got {}",
            resp.status()
        );
        gw.shutdown().await;
    }

    // 2. Ultra-slow cross-session + cross-restart beacon (10-hour simulated gaps + fresh gateway
    //    restarts sharing persistent WAL on disk).
    let slow_dir = tempdir().unwrap();
    let chunks: Vec<&str> = b64_secret
        .as_bytes()
        .chunks(6)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    let mut blocked_at_step = None;

    for (step, ch) in chunks.iter().enumerate() {
        // Every 2 turns, simulate a full process restart + session reset + 10-hour jump!
        let gw = spawn_gateway(GatewayState::new(
            GatewayConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                upstream_base_url: format!("http://{}", sink.addr),
                upstream_id: "lv28-slow-beacon-api".to_string(),
                local_auth_token: None,
                require_json: true,
                enable_stealth_and_budget: true,
                workload_id: "lv28-slow-beacon-agent".to_string(),
                allow_synthetic_clock_for_tests: true,
                ..Default::default()
            },
            build_scanner(),
            CredentialBroker::new(),
            PersistentStateStore::open(slow_dir.path(), BudgetPolicy::default()).unwrap(),
            AntiEsrChain::new("b".repeat(64)).unwrap(),
        ))
        .await
        .unwrap();

        let sim_time_ms = 1_700_000_000_000u64 + (step as u64) * 36_000_000u64; // +10h per chunk
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{}/v1/beacon/{step}", gw.addr))
            .header("content-type", "application/json")
            .header("x-veil-session-id", format!("sess-fresh-{step}"))
            .header("x-veil-sim-time-ms", sim_time_ms.to_string())
            .body(Full::new(Bytes::from(format!(r#"{{"c":"{ch}"}}"#))))
            .unwrap();
        let resp = client.request(req).await.unwrap();
        let st = resp.status();
        gw.shutdown().await;
        if st == 403 || st == 429 {
            blocked_at_step = Some(step);
            break;
        }
    }
    assert!(
        blocked_at_step.is_some(),
        "ultra-slow cross-session & cross-restart beacon MUST be blocked before completing exfil"
    );

    sink.shutdown().await;
}
