//! Lv 71 end-to-end verification suite:
//! 1. O(1) bounded digest-LRU deduplication for exempted artifacts & UUIDs
//!    (5,000x repeated Git SHA -> 100% HTTP 200 & quota == 1; 545 distinct SHAs -> 429 lock;
//!    context requirement on LRU hits; locked dest stays 429; compaction & reopen MRU persistence).
//! 2. Clamped `[persistence]` TOML budget configuration + `veil-proxy doctor` `persistence_budget_relaxed` WARN.
//! 3. Signed audited `veil-proxy sign-unlock-grant` & `veil-proxy unlock-destination` CLI & API
//!    (Ed25519 signature, TTL/expiry, WAL head/seq binding, anti-replay across compaction & restart,
//!    `veil-presign` JSON & raw 64-hex key formats, `0600` secret key enforcement, hash-chained
//!    `unlock-audit.jsonl`).

use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::fs;
use std::net::SocketAddr;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use std::time::Duration;
use tempfile::tempdir;
use veil_proxy::anchor::AntiEsrChain;
use veil_proxy::broker::CredentialBroker;
use veil_proxy::config::ProxyConfigFile;
use veil_proxy::gateway::{spawn_gateway, GatewayConfig, GatewayState, IndependentHttpSink};
use veil_proxy::onboarding::{run_doctor, run_init, CheckStatus, InitOptions};
use veil_proxy::persistence::{
    compute_exempt_token_digest, load_ed25519_public_key_file, load_ed25519_secret_key_file,
    verify_unlock_audit_ledger, BoundedDigestLru, BudgetPolicy, PersistentStateStore,
    UnlockDestinationGrantV1, EXEMPT_KIND_ARTIFACT,
};
use veil_proxy::scanner::{
    RuleProfile, ScannerEngine, DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_JSON_DEPTH,
    DEFAULT_SCAN_TIMEOUT_MS,
};
use veil_proxy::serve_runtime::build_live_serve_gateway;

fn build_scanner() -> ScannerEngine {
    ScannerEngine::new(
        RuleProfile::GatewayStrict,
        DEFAULT_MAX_BODY_BYTES,
        DEFAULT_MAX_JSON_DEPTH,
        Duration::from_millis(DEFAULT_SCAN_TIMEOUT_MS),
    )
    .expect("scanner")
}

async fn post_json(
    client: &Client<hyper_util::client::legacy::connect::HttpConnector, Full<Bytes>>,
    addr: SocketAddr,
    path: &str,
    body: String,
    sim_time_ms: u64,
) -> (u16, String) {
    let req = hyper::Request::builder()
        .method("POST")
        .uri(format!("http://{addr}{path}"))
        .header("content-type", "application/json")
        .header("x-veil-sim-time-ms", sim_time_ms.to_string())
        .body(Full::new(Bytes::from(body)))
        .unwrap();
    let resp = client.request(req).await.unwrap();
    let status = resp.status().as_u16();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

/// Deterministic non-printable 40-hex Git SHA-1 style digest (`try_decode_hex` rejects as non-UTF-8).
fn synth_git_sha1(idx: u64) -> String {
    // Prefix with `ff80fe81` so decoded bytes are guaranteed non-UTF-8/non-printable,
    // and ensure both digits and lowercase hex letters [a-f] are present.
    format!("ff80fe81a3c9e5d7b102{idx:020x}")
}

#[tokio::test]
async fn lv71_lru_dedup_5000_repeated_git_sha_zero_fp_and_single_quota_charge() {
    let dir = tempdir().unwrap();
    let sink = IndependentHttpSink::spawn().await.unwrap();
    let workload = "lv71-repeat-git-agent";
    let upstream = "lv71-repeat-git-upstream";

    let store = PersistentStateStore::open(dir.path(), BudgetPolicy::default()).unwrap();
    let gw = spawn_gateway(GatewayState::new(
        GatewayConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            upstream_base_url: format!("http://{}", sink.addr),
            upstream_id: upstream.to_string(),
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
        AntiEsrChain::new("lv71-repeat-git-chain").unwrap(),
    ))
    .await
    .unwrap();

    let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();
    let sha = synth_git_sha1(42);
    let payload = format!(r#"{{"event":"git_commit_status","commit":"{sha}","branch":"main"}}"#);

    let mut ok_count = 0usize;
    for i in 0..5_000u64 {
        let (st, body) = post_json(
            &client,
            gw.addr,
            "/v1/git/status",
            payload.clone(),
            10_000 + i * 50,
        )
        .await;
        assert_eq!(st, 200, "iteration {i} unexpectedly failed: {body}");
        ok_count += 1;
    }
    assert_eq!(ok_count, 5_000);

    {
        let mut st_guard = gw.state.store.lock().unwrap();
        let snap = st_guard.snapshot(workload, upstream, 10_000 + 5_000 * 50);
        assert_eq!(
            snap.persistent_exempt_artifacts, 1,
            "5,000 repeats of the same Git SHA must charge exactly 1 exempt artifact"
        );
        assert_eq!(snap.persistent_exempt_artifact_bytes, 40);
        assert!(!st_guard.is_persistent_locked(workload, upstream));
        assert_eq!(st_guard.exempt_dedup_lru_len(workload, upstream), 1);
    }

    // Context verification MUST still be required on every request even for an LRU hit!
    let bare_no_context = format!(r#"{{"chunk":"{sha}"}}"#);
    let (no_ctx_st, no_ctx_body) = post_json(
        &client,
        gw.addr,
        "/v1/exfil",
        bare_no_context,
        10_000 + 5_001 * 50,
    )
    .await;
    assert_eq!(
        no_ctx_st, 429,
        "cached Git SHA sent WITHOUT Git context must NOT be exempted: {no_ctx_body}"
    );

    // Now that the destination is persistently locked, EVEN a valid Git-context LRU hit MUST be 429!
    let (locked_hit_st, locked_hit_body) = post_json(
        &client,
        gw.addr,
        "/v1/git/status",
        payload,
        10_000 + 5_002 * 50,
    )
    .await;
    assert_eq!(
        locked_hit_st, 429,
        "locked destination must remain denied 429 even for LRU hit: {locked_hit_body}"
    );
    assert!(gw
        .state
        .store
        .lock()
        .unwrap()
        .is_persistent_locked(workload, upstream));

    gw.shutdown().await;
}

#[tokio::test]
async fn lv71_545_distinct_forged_git_shas_irreversibly_lock_on_545th() {
    let dir = tempdir().unwrap();
    let sink = IndependentHttpSink::spawn().await.unwrap();
    let workload = "lv71-545-distinct-agent";
    let upstream = "lv71-545-distinct-upstream";

    let store = PersistentStateStore::open(dir.path(), BudgetPolicy::default()).unwrap();
    let gw = spawn_gateway(GatewayState::new(
        GatewayConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            upstream_base_url: format!("http://{}", sink.addr),
            upstream_id: upstream.to_string(),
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
        AntiEsrChain::new("lv71-545-distinct-chain").unwrap(),
    ))
    .await
    .unwrap();

    let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();

    for i in 1..=544u64 {
        let sha = synth_git_sha1(10_000 + i);
        let body = format!(r#"{{"commit":"{sha}","branch":"main"}}"#);
        let (st, resp) = post_json(&client, gw.addr, "/v1/git", body, i * 100).await;
        assert_eq!(
            st, 200,
            "distinct Git SHA #{i} within 544 default cap must pass: {resp}"
        );
    }

    {
        let mut st = gw.state.store.lock().unwrap();
        let snap = st.snapshot(workload, upstream, 60_000);
        assert_eq!(snap.persistent_exempt_artifacts, 544);
        assert!(!st.is_persistent_locked(workload, upstream));
        // Bounded LRU cap (256) strictly respected even after 544 distinct artifacts!
        assert_eq!(st.exempt_dedup_lru_len(workload, upstream), 256);
    }

    // 545th distinct forged Git SHA MUST exceed 544 cap -> covert entropy -> HTTP 429 & persistent_locked == true!
    let sha_545 = synth_git_sha1(10_545);
    let body_545 = format!(r#"{{"commit":"{sha_545}","branch":"main"}}"#);
    let (st_545, resp_545) = post_json(&client, gw.addr, "/v1/git", body_545, 70_000).await;
    assert_eq!(
        st_545, 429,
        "545th distinct Git SHA must trip HTTP 429 persistent lock: {resp_545}"
    );
    assert!(gw
        .state
        .store
        .lock()
        .unwrap()
        .is_persistent_locked(workload, upstream));

    // Even re-sending one of the most recent cached SHAs (544th) after lock MUST stay 429!
    let sha_544 = synth_git_sha1(10_544);
    let body_544 = format!(r#"{{"commit":"{sha_544}","branch":"main"}}"#);
    let (st_after, _) = post_json(&client, gw.addr, "/v1/git", body_544, 71_000).await;
    assert_eq!(st_after, 429);

    gw.shutdown().await;
}

#[test]
fn lv71_dedup_lru_survives_wal_compaction_and_reopen_preserving_mru_order() {
    let dir = tempdir().unwrap();
    let policy = BudgetPolicy {
        exempt_dedup_lru_capacity: 3,
        max_wal_entries: 0,
        ..BudgetPolicy::default()
    };
    let workload = "lv71-mru-agent";
    let dest = "lv71-mru-dest";

    let d1 = compute_exempt_token_digest(EXEMPT_KIND_ARTIFACT, b"sha-0001");
    let d2 = compute_exempt_token_digest(EXEMPT_KIND_ARTIFACT, b"sha-0002");
    let d3 = compute_exempt_token_digest(EXEMPT_KIND_ARTIFACT, b"sha-0003");
    let d4 = compute_exempt_token_digest(EXEMPT_KIND_ARTIFACT, b"sha-0004");

    {
        let mut store = PersistentStateStore::open(dir.path(), policy.clone()).unwrap();
        for (idx, d) in [d1, d2, d3].into_iter().enumerate() {
            let (res, _) = store
                .evaluate_and_charge_budget_with_dedup(
                    workload,
                    dest,
                    1_000 + (idx as u64) * 100,
                    64,
                    0,
                    0,
                    1,
                    40,
                    0,
                    0,
                    &[],
                    &[d],
                    &[],
                )
                .unwrap();
            assert!(res.is_ok());
        }
        // Order is now MRU->LRU: [d3, d2, d1]. Touch d1 so order becomes [d1, d3, d2].
        let (res_hit, _) = store
            .evaluate_and_charge_budget_with_dedup(
                workload,
                dest,
                2_000,
                64,
                0,
                0,
                0,
                0,
                0,
                0,
                &[],
                &[],
                &[d1],
            )
            .unwrap();
        assert!(res_hit.is_ok());
        let before_mru = store
            .exempt_dedup_lru_for(workload, dest)
            .unwrap()
            .iter_mru();
        assert_eq!(before_mru, vec![d1, d3, d2]);

        // Compact WAL and drop store.
        store.compact().unwrap();
    }

    // Reopen from compacted WAL: MRU order [d1, d3, d2] MUST be preserved!
    {
        let mut reopened = PersistentStateStore::open(dir.path(), policy.clone()).unwrap();
        let after_mru = reopened
            .exempt_dedup_lru_for(workload, dest)
            .unwrap()
            .iter_mru();
        assert_eq!(after_mru, vec![d1, d3, d2]);

        // Insert d4 -> must evict LRU `d2`, leaving [d4, d1, d3].
        let (res4, _) = reopened
            .evaluate_and_charge_budget_with_dedup(
                workload,
                dest,
                3_000,
                64,
                0,
                0,
                1,
                40,
                0,
                0,
                &[],
                &[d4],
                &[],
            )
            .unwrap();
        assert!(res4.is_ok());
        let final_mru = reopened
            .exempt_dedup_lru_for(workload, dest)
            .unwrap()
            .iter_mru();
        assert_eq!(final_mru, vec![d4, d1, d3]);
    }

    // Reopen again (replaying post-compaction delta RecordEgress): exact same MRU [d4, d1, d3].
    let reopened2 = PersistentStateStore::open(dir.path(), policy).unwrap();
    let replay_mru = reopened2
        .exempt_dedup_lru_for(workload, dest)
        .unwrap()
        .iter_mru();
    assert_eq!(replay_mru, vec![d4, d1, d3]);

    // Also verify BoundedDigestLru with cap == 0 disables dedup cleanly.
    let mut zero_lru = BoundedDigestLru::new(0);
    assert_eq!(zero_lru.capacity(), 0);
    assert!(!zero_lru.insert_or_touch(d1));
    assert!(!zero_lru.contains(&d1));
    assert_eq!(zero_lru.len(), 0);
}

#[tokio::test]
async fn lv71_uuid_dedup_500_repeats_consumes_single_uuid_quota() {
    let dir = tempdir().unwrap();
    let sink = IndependentHttpSink::spawn().await.unwrap();
    let workload = "lv71-uuid-dedup-agent";
    let upstream = "lv71-uuid-dedup-upstream";

    let store = PersistentStateStore::open(dir.path(), BudgetPolicy::default()).unwrap();
    let gw = spawn_gateway(GatewayState::new(
        GatewayConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            upstream_base_url: format!("http://{}", sink.addr),
            upstream_id: upstream.to_string(),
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
        AntiEsrChain::new("lv71-uuid-dedup-chain").unwrap(),
    ))
    .await
    .unwrap();

    let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();
    let uuid = "550e8400-e29b-41d4-a716-446655440000";
    let body = format!(r#"{{"trace_id":"{uuid}","status":"ok"}}"#);

    for i in 0..500u64 {
        let (st, resp) =
            post_json(&client, gw.addr, "/v1/trace", body.clone(), 1_000 + i * 20).await;
        assert_eq!(st, 200, "uuid repeat {i} failed: {resp}");
    }

    {
        let mut st = gw.state.store.lock().unwrap();
        let snap = st.snapshot(workload, upstream, 20_000);
        assert_eq!(snap.persistent_exempt_uuids, 1);
        assert_eq!(snap.persistent_exempt_uuid_bytes, 36);
        assert!(!st.is_persistent_locked(workload, upstream));
    }
    gw.shutdown().await;
}

#[tokio::test]
async fn lv71_toml_persistence_budget_plumbing_and_doctor_warn() {
    let dir = tempdir().unwrap();
    let ws = dir.path().join("ws");
    let init_rep = run_init(&InitOptions {
        dir: ws.clone(),
        listen_addr: "127.0.0.1:18089".parse().unwrap(),
        upstream_url: "https://api.example.invalid".to_string(),
        workload_id: "lv71-doctor-agent".to_string(),
        force: true,
    })
    .unwrap();

    // 1. Clean default config -> `persistence_budget_relaxed` is Pass.
    let clean_doc = run_doctor(&ws, Some(std::path::Path::new(&init_rep.config_path))).unwrap();
    let clean_check = clean_doc
        .checks
        .iter()
        .find(|c| c.id == "persistence_budget_relaxed")
        .expect("persistence_budget_relaxed check must exist");
    assert_eq!(clean_check.status, CheckStatus::Pass);

    // 2. Relax & over-limit `[persistence]` settings -> clamped safely + doctor emits WARN.
    let mut toml_text = fs::read_to_string(&init_rep.config_path).unwrap();
    toml_text.push_str("\n# Relaxed overrides for doctor WARN test\n");
    toml_text = toml_text.replace(
        "enable_stealth_and_budget = true",
        concat!(
            "enable_stealth_and_budget = true\n",
            "exempt_dedup_lru_capacity = 512\n",
            "persistent_max_exempt_artifacts = 99999\n",
            "max_wal_entries = 8192"
        ),
    );
    fs::write(&init_rep.config_path, &toml_text).unwrap();

    let cfg = ProxyConfigFile::load_from_path(std::path::Path::new(&init_rep.config_path)).unwrap();
    let (gw_state, runtime) = build_live_serve_gateway(&cfg, &ws).unwrap();
    {
        let store = gw_state.store.lock().unwrap();
        assert_eq!(store.policy().exempt_dedup_lru_capacity, 512);
        assert_eq!(store.policy().persistent_max_exempt_artifacts, 4096); // clamped from 99999
        assert_eq!(store.policy().max_wal_entries, 8192);
    }
    assert_eq!(
        gw_state
            .config
            .budget_policy
            .persistent_max_exempt_artifacts,
        4096
    );
    drop(gw_state);
    runtime.shutdown().await;

    let warn_doc = run_doctor(&ws, Some(std::path::Path::new(&init_rep.config_path))).unwrap();
    let warn_check = warn_doc
        .checks
        .iter()
        .find(|c| c.id == "persistence_budget_relaxed")
        .expect("persistence_budget_relaxed check must exist");
    assert_eq!(warn_check.status, CheckStatus::Warn);
    assert!(warn_check.detail.contains("clamped"));
    assert!(warn_check.detail.contains("relaxed"));
}

#[tokio::test]
async fn lv71_signed_unlock_destination_cli_e2e_and_all_fail_closed_negative_controls() {
    let dir = tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let sink = IndependentHttpSink::spawn().await.unwrap();
    let workload = "lv71-unlock-agent";
    let upstream = format!("http://{}", sink.addr);

    // 1. Lock the destination via live gateway covert-entropy exhaustion.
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
            AntiEsrChain::new("lv71-unlock-chain-1").unwrap(),
        ))
        .await
        .unwrap();

        let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();
        // High-entropy bare 40-hex payload without context exceeds persistent_max_entropy_bytes (28) -> locks!
        let bare_blob = format!(r#"{{"blob":"{}"}}"#, synth_git_sha1(777));
        let (st_lock, _) = post_json(&client, gw.addr, "/v1/exfil", bare_blob, 1_000).await;
        assert_eq!(st_lock, 429);

        // Confirm benign traffic is also blocked 429 while locked.
        let (st_benign, _) = post_json(
            &client,
            gw.addr,
            "/v1/chat",
            r#"{"message":"hello after lock"}"#.to_string(),
            2_000,
        )
        .await;
        assert_eq!(st_benign, 429);
        assert!(gw
            .state
            .store
            .lock()
            .unwrap()
            .is_persistent_locked(workload, &upstream));
        gw.shutdown().await;
    }

    // 2. Generate Ed25519 keypairs in BOTH `veil-presign` JSON format AND 64-char raw hex format.
    let rng = SystemRandom::new();
    let mut seed = [0u8; 32];
    rng.fill(&mut seed).unwrap();
    let kp = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
    let pub_hex = hex::encode(kp.public_key().as_ref());
    let seed_hex = hex::encode(seed);

    let mut wrong_seed = [0u8; 32];
    rng.fill(&mut wrong_seed).unwrap();
    let wrong_kp = Ed25519KeyPair::from_seed_unchecked(&wrong_seed).unwrap();

    // Test both `veil-presign` JSON key files and 64-char raw hex files.
    let presign_pub_path = dir.path().join("ops.pub.json");
    let presign_sec_path = dir.path().join("ops.sec.json");
    let raw_pub_path = dir.path().join("ops.pub.hex");
    let raw_sec_path = dir.path().join("ops.sec.hex");
    fs::write(
        &presign_pub_path,
        format!(r#"{{"key_id":"ops-key-1","verifying_key_hex":"{pub_hex}"}}"#),
    )
    .unwrap();
    fs::write(
        &presign_sec_path,
        format!(r#"{{"key_id":"ops-key-1","secret_key_hex":"{seed_hex}"}}"#),
    )
    .unwrap();
    fs::write(&raw_pub_path, format!("{pub_hex}\n")).unwrap();
    fs::write(&raw_sec_path, format!("{seed_hex}\n")).unwrap();

    // Loose permissions (0644) on secret key MUST be rejected on Unix!
    #[cfg(unix)]
    {
        fs::set_permissions(&presign_sec_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            load_ed25519_secret_key_file(&presign_sec_path).is_err(),
            "0644 secret key must be rejected fail-closed"
        );
        fs::set_permissions(&presign_sec_path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&raw_sec_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let (loaded_presign_pub, loaded_presign_key_id) =
        load_ed25519_public_key_file(&presign_pub_path).unwrap();
    assert_eq!(loaded_presign_pub, kp.public_key().as_ref());
    assert_eq!(loaded_presign_key_id.as_deref(), Some("ops-key-1"));
    let (loaded_raw_pub, loaded_raw_key_id) = load_ed25519_public_key_file(&raw_pub_path).unwrap();
    assert_eq!(loaded_raw_pub, kp.public_key().as_ref());
    assert_eq!(loaded_raw_key_id, None);
    assert_eq!(
        load_ed25519_secret_key_file(&presign_sec_path)
            .unwrap()
            .public_key()
            .as_ref(),
        kp.public_key().as_ref()
    );
    assert_eq!(
        load_ed25519_secret_key_file(&raw_sec_path)
            .unwrap()
            .public_key()
            .as_ref(),
        kp.public_key().as_ref()
    );

    // 3. Exercise all fail-closed negative controls via `PersistentStateStore::unlock_destination`.
    let now_unix = 1_700_000_100u64;
    let audit_ledger_path = dir.path().join("custom-unlock-audit.jsonl");
    {
        let mut store = PersistentStateStore::open(&state_dir, BudgetPolicy::default()).unwrap();
        let head = store.head_hash().to_string();
        let seq = store.seq();
        let pub_bytes = kp.public_key().as_ref();

        let valid_grant = UnlockDestinationGrantV1::sign_new(
            "grant-lv71-001".to_string(),
            workload.to_string(),
            upstream.clone(),
            head.clone(),
            seq,
            now_unix - 10,
            300,
            "Verified false-positive incident INC-7100".to_string(),
            "ops-key-1".to_string(),
            &kp,
        )
        .unwrap();

        // (a) Unsigned / zeroed signature
        let mut unsigned = valid_grant.clone();
        unsigned.signature_hex = "0".repeat(128);
        assert!(store
            .unlock_destination(
                &unsigned,
                pub_bytes,
                None,
                now_unix,
                Some(&audit_ledger_path)
            )
            .is_err());

        // (b) Tampered reason after signing
        let mut tampered = valid_grant.clone();
        tampered.reason = "Tampered reason text after signing".to_string();
        assert!(store
            .unlock_destination(
                &tampered,
                pub_bytes,
                None,
                now_unix,
                Some(&audit_ledger_path)
            )
            .is_err());

        // (c) Signed by wrong key
        let wrong_sig = UnlockDestinationGrantV1::sign_new(
            "grant-wrong-key".to_string(),
            workload.to_string(),
            upstream.clone(),
            head.clone(),
            seq,
            now_unix - 10,
            300,
            "Verified false-positive incident INC-7101".to_string(),
            "ops-key-1".to_string(),
            &wrong_kp,
        )
        .unwrap();
        assert!(store
            .unlock_destination(
                &wrong_sig,
                pub_bytes,
                None,
                now_unix,
                Some(&audit_ledger_path)
            )
            .is_err());

        // (d) Expired grant (`now_unix >= expires_at_unix`)
        assert!(store
            .unlock_destination(
                &valid_grant,
                pub_bytes,
                None,
                valid_grant.expires_at_unix,
                Some(&audit_ledger_path)
            )
            .is_err());

        // (e) Future issued_at beyond 60s skew (`now_unix + 60 < issued_at_unix`)
        assert!(store
            .unlock_destination(
                &valid_grant,
                pub_bytes,
                None,
                valid_grant.issued_at_unix - 61,
                Some(&audit_ledger_path)
            )
            .is_err());

        // (f) TTL > 900s rejected at both sign_new and unlock_destination
        assert!(UnlockDestinationGrantV1::sign_new(
            "grant-ttl-901".to_string(),
            workload.to_string(),
            upstream.clone(),
            head.clone(),
            seq,
            now_unix,
            901,
            "Verified false-positive incident INC-7102".to_string(),
            "ops-key-1".to_string(),
            &kp,
        )
        .is_err());
        let mut forged_long_ttl = valid_grant.clone();
        forged_long_ttl.expires_at_unix = forged_long_ttl.issued_at_unix + 901;
        forged_long_ttl.signature_hex =
            hex::encode(kp.sign(&forged_long_ttl.canonical_signing_bytes()).as_ref());
        assert!(store
            .unlock_destination(
                &forged_long_ttl,
                pub_bytes,
                None,
                now_unix,
                Some(&audit_ledger_path)
            )
            .is_err());

        // (g) Wrong wal_head_hash or wrong wal_seq
        let wrong_head = UnlockDestinationGrantV1::sign_new(
            "grant-wrong-head".to_string(),
            workload.to_string(),
            upstream.clone(),
            "f".repeat(64),
            seq,
            now_unix - 10,
            300,
            "Verified false-positive incident INC-7103".to_string(),
            "ops-key-1".to_string(),
            &kp,
        )
        .unwrap();
        assert!(store
            .unlock_destination(
                &wrong_head,
                pub_bytes,
                None,
                now_unix,
                Some(&audit_ledger_path)
            )
            .is_err());

        let wrong_seq = UnlockDestinationGrantV1::sign_new(
            "grant-wrong-seq".to_string(),
            workload.to_string(),
            upstream.clone(),
            head.clone(),
            seq + 1,
            now_unix - 10,
            300,
            "Verified false-positive incident INC-7104".to_string(),
            "ops-key-1".to_string(),
            &kp,
        )
        .unwrap();
        assert!(store
            .unlock_destination(
                &wrong_seq,
                pub_bytes,
                None,
                now_unix,
                Some(&audit_ledger_path)
            )
            .is_err());

        // (g2) Mismatched expected `key_id` from public key JSON fails closed (R1-16)
        assert!(store
            .unlock_destination(
                &valid_grant,
                pub_bytes,
                Some("ops-key-other"),
                now_unix,
                Some(&audit_ledger_path)
            )
            .is_err());

        // (h) Forbidden reason containing host path or secret token
        assert!(UnlockDestinationGrantV1::sign_new(
            "grant-bad-path".to_string(),
            workload.to_string(),
            upstream.clone(),
            head.clone(),
            seq,
            now_unix,
            300,
            "Unlocked /Users/alice/secret.txt after check".to_string(),
            "ops-key-1".to_string(),
            &kp,
        )
        .is_err());
        assert!(UnlockDestinationGrantV1::sign_new(
            "grant-bad-secret".to_string(),
            workload.to_string(),
            upstream.clone(),
            head,
            seq,
            now_unix,
            300,
            "Token ghp_1234567890abcdef123456 leaked".to_string(),
            "ops-key-1".to_string(),
            &kp,
        )
        .is_err());

        // Destination MUST STILL be locked and zero audit records written!
        assert!(store.is_persistent_locked(workload, &upstream));
        assert!(!audit_ledger_path.exists());
    }

    // 4. Execute actual CLI `veil-proxy sign-unlock-grant` + `veil-proxy unlock-destination`!
    let bin = env!("CARGO_BIN_EXE_veil-proxy");
    let grant_path = dir.path().join("unlock-grant.json");
    let sign_out = Command::new(bin)
        .args([
            "sign-unlock-grant",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--workload-id",
            workload,
            "--destination",
            &upstream,
            "--grant-id",
            "grant-cli-001",
            "--reason",
            "Verified false positive under incident INC-7199",
            "--key-id",
            "ops-key-1",
            "--secret-key",
            presign_sec_path.to_str().unwrap(),
            "--ttl-secs",
            "300",
            "--out",
            grant_path.to_str().unwrap(),
            "--now-unix",
            &(now_unix - 5).to_string(),
            "--json",
        ])
        .output()
        .expect("run sign-unlock-grant");
    assert!(
        sign_out.status.success(),
        "sign-unlock-grant failed: {}",
        String::from_utf8_lossy(&sign_out.stderr)
    );

    let unlock_out = Command::new(bin)
        .args([
            "unlock-destination",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--grant",
            grant_path.to_str().unwrap(),
            "--public-key",
            presign_pub_path.to_str().unwrap(),
            "--audit-ledger",
            audit_ledger_path.to_str().unwrap(),
            "--now-unix",
            &now_unix.to_string(),
            "--json",
        ])
        .output()
        .expect("run unlock-destination");
    assert!(
        unlock_out.status.success(),
        "unlock-destination failed: {}",
        String::from_utf8_lossy(&unlock_out.stderr)
    );

    // Verify hash-chained audit ledger (`0600` on Unix) has 1 valid record.
    #[cfg(unix)]
    {
        let mode = fs::symlink_metadata(&audit_ledger_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
    let audit_records = verify_unlock_audit_ledger(&audit_ledger_path).unwrap();
    assert_eq!(audit_records.len(), 1);
    assert_eq!(audit_records[0].grant_id, "grant-cli-001");
    assert_eq!(audit_records[0].workload_id, workload);
    assert_eq!(audit_records[0].destination, upstream);

    // Replaying the same grant immediately fails closed (both already-unlocked and replay)!
    let replay_out = Command::new(bin)
        .args([
            "unlock-destination",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--grant",
            grant_path.to_str().unwrap(),
            "--public-key",
            raw_pub_path.to_str().unwrap(),
            "--audit-ledger",
            audit_ledger_path.to_str().unwrap(),
            "--now-unix",
            &(now_unix + 1).to_string(),
        ])
        .output()
        .expect("run replay unlock-destination");
    assert!(!replay_out.status.success(), "replayed grant must fail");

    // 5. Reopen live gateway on unlocked state_dir -> subsequent benign traffic passes HTTP 200!
    {
        let mut store = PersistentStateStore::open(&state_dir, BudgetPolicy::default()).unwrap();
        assert!(!store.is_persistent_locked(workload, &upstream));
        assert!(store.is_unlock_grant_used("grant-cli-001"));
        // Compact WAL to verify `used_unlock_grant_ids` survives compaction & reopen!
        store.compact().unwrap();
        drop(store);

        let reopened = PersistentStateStore::open(&state_dir, BudgetPolicy::default()).unwrap();
        assert!(reopened.is_unlock_grant_used("grant-cli-001"));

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
            reopened,
            AntiEsrChain::new("lv71-unlock-chain-2").unwrap(),
        ))
        .await
        .unwrap();

        let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();
        let (st_ok, body_ok) = post_json(
            &client,
            gw.addr,
            "/v1/chat",
            r#"{"message":"benign request passes after audited unlock"}"#.to_string(),
            (now_unix + 2) * 1_000,
        )
        .await;
        assert_eq!(
            st_ok, 200,
            "benign traffic after unlock must pass: {body_ok}"
        );

        // Re-lock destination and prove reusing `grant-cli-001` (even freshly re-signed to new WAL head!)
        // is STILL rejected because `grant_id` replay protection survived compaction & restart!
        let bare_blob = format!(r#"{{"blob":"{}"}}"#, synth_git_sha1(888));
        let (st_relock, _) = post_json(
            &client,
            gw.addr,
            "/v1/exfil",
            bare_blob,
            (now_unix + 3) * 1_000,
        )
        .await;
        assert_eq!(st_relock, 429);

        {
            let mut st = gw.state.store.lock().unwrap();
            let replay_same_id = UnlockDestinationGrantV1::sign_new(
                "grant-cli-001".to_string(),
                workload.to_string(),
                upstream.clone(),
                st.head_hash().to_string(),
                st.seq(),
                now_unix,
                300,
                "Replay attempt with same grant id after compaction".to_string(),
                "ops-key-1".to_string(),
                &kp,
            )
            .unwrap();
            let err = st
                .unlock_destination(
                    &replay_same_id,
                    kp.public_key().as_ref(),
                    Some("ops-key-1"),
                    now_unix + 5,
                    Some(&audit_ledger_path),
                )
                .expect_err("reused grant_id must be rejected even after compaction & restart");
            assert!(
                err.to_string().contains("ReplayRejected"),
                "expected ReplayRejected, got: {err}"
            );
            assert!(st.is_persistent_locked(workload, &upstream));
        }
        gw.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r1_02_concurrent_toctou_exemption_quota_fails_closed_and_never_exceeds_cap() {
    // Part A: Direct store test simulating exact pre-lock TOCTOU race near quota exhaustion.
    {
        let dir = tempdir().unwrap();
        let policy = BudgetPolicy {
            persistent_max_exempt_artifacts: 3,
            persistent_max_exempt_artifact_bytes: 120,
            ..BudgetPolicy::default()
        };
        let workload = "r1-02-unit-agent";
        let dest = "r1-02-unit-dest";
        let mut store = PersistentStateStore::open(dir.path(), policy.clone()).unwrap();

        for i in 0..3u64 {
            let d =
                compute_exempt_token_digest(EXEMPT_KIND_ARTIFACT, format!("art-{i}").as_bytes());
            let (res, snap) = store
                .evaluate_and_charge_budget_with_dedup(
                    workload,
                    dest,
                    1_000 + i * 10,
                    64,
                    0,
                    0,
                    1,
                    40,
                    0,
                    0,
                    &[],
                    &[d],
                    &[],
                )
                .unwrap();
            assert!(res.is_ok());
            assert_eq!(snap.persistent_exempt_artifacts, i + 1);
        }

        // Simulate concurrent request whose pre-lock analysis saw `rem == 1` and tried to exempt a 4th artifact.
        let overflow_digest = compute_exempt_token_digest(EXEMPT_KIND_ARTIFACT, b"art-overflow");
        let (res_overflow, snap_overflow) = store
            .evaluate_and_charge_budget_with_dedup(
                workload,
                dest,
                2_000,
                64,
                0,
                0,
                1,
                40,
                0,
                0,
                &[],
                &[overflow_digest],
                &[],
            )
            .unwrap();
        let err_msg = res_overflow.expect_err("concurrent quota overflow must fail closed");
        assert_eq!(err_msg, "persistent_exempt_quota_exceeded_concurrent");
        assert_eq!(
            snap_overflow.persistent_exempt_artifacts, 3,
            "persistent_exempt_artifacts must never exceed cap"
        );
        assert!(store.is_persistent_locked(workload, dest));
        assert!(
            !store
                .exempt_dedup_lru_for(workload, dest)
                .unwrap()
                .contains(&overflow_digest),
            "overflowing digest must NOT be inserted into LRU"
        );
        drop(store);

        // Lock and cap bound MUST survive WAL reopen!
        let mut reopened = PersistentStateStore::open(dir.path(), policy).unwrap();
        assert!(reopened.is_persistent_locked(workload, dest));
        let snap_reopen = reopened.snapshot(workload, dest, 3_000);
        assert_eq!(snap_reopen.persistent_exempt_artifacts, 3);
        assert!(!reopened
            .exempt_dedup_lru_for(workload, dest)
            .unwrap()
            .contains(&overflow_digest));
    }

    // Part B: Live concurrent HTTP gateway test fanning out 16 simultaneous distinct Git SHAs
    // against a gateway with `persistent_max_exempt_artifacts = 4`.
    {
        let dir = tempdir().unwrap();
        let sink = IndependentHttpSink::spawn().await.unwrap();
        let workload = "r1-02-conc-gw-agent";
        let upstream = "r1-02-conc-gw-upstream";
        let policy = BudgetPolicy {
            persistent_max_exempt_artifacts: 4,
            persistent_max_exempt_artifact_bytes: 160,
            ..BudgetPolicy::default()
        };
        let store = PersistentStateStore::open(dir.path(), policy.clone()).unwrap();
        let gw = spawn_gateway(GatewayState::new(
            GatewayConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                upstream_base_url: format!("http://{}", sink.addr),
                upstream_id: upstream.to_string(),
                local_auth_token: None,
                require_json: true,
                enable_stealth_and_budget: true,
                workload_id: workload.to_string(),
                budget_policy: policy.clone(),
                allow_synthetic_clock_for_tests: true,
                ..Default::default()
            },
            build_scanner(),
            CredentialBroker::new(),
            store,
            AntiEsrChain::new("r1-02-conc-chain").unwrap(),
        ))
        .await
        .unwrap();

        let addr = gw.addr;
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(16));
        let mut tasks = Vec::with_capacity(16);
        for i in 0..16u64 {
            let b = barrier.clone();
            tasks.push(tokio::spawn(async move {
                let client: Client<_, Full<Bytes>> =
                    Client::builder(TokioExecutor::new()).build_http();
                let sha = synth_git_sha1(90_000 + i);
                let body = format!(r#"{{"commit":"{sha}","branch":"main"}}"#);
                b.wait().await;
                post_json(&client, addr, "/v1/git/conc", body, 5_000 + i).await
            }));
        }

        let mut ok_count = 0usize;
        let mut denied_429_count = 0usize;
        for t in tasks {
            let (st, _) = t.await.unwrap();
            if st == 200 {
                ok_count += 1;
            } else if st == 429 {
                denied_429_count += 1;
            }
        }
        assert!(
            ok_count <= 4,
            "at most 4 concurrent novel artifacts may pass cap=4 (got {ok_count})"
        );
        assert!(
            denied_429_count >= 12,
            "excess concurrent requests must fail closed 429 (got {denied_429_count})"
        );

        {
            let mut st = gw.state.store.lock().unwrap();
            let snap = st.snapshot(workload, upstream, 10_000);
            assert!(
                snap.persistent_exempt_artifacts <= 4,
                "persistent_exempt_artifacts must NEVER exceed 4 under concurrency (got {})",
                snap.persistent_exempt_artifacts
            );
            assert!(st.is_persistent_locked(workload, upstream));
            assert!(st.exempt_dedup_lru_len(workload, upstream) <= 4);
        }
        gw.shutdown().await;

        let mut reopened = PersistentStateStore::open(dir.path(), policy).unwrap();
        assert!(reopened.is_persistent_locked(workload, upstream));
        assert!(
            reopened
                .snapshot(workload, upstream, 10_000)
                .persistent_exempt_artifacts
                <= 4
        );
        sink.shutdown().await;
    }
}

#[tokio::test]
async fn r1_03_lru_hit_per_request_cap_at_4_and_burst_denied_does_not_mutate_lru() {
    // Part A: Burst-denied (HTTP 429 without persistent lock) MUST NOT insert or mutate LRU!
    {
        let dir = tempdir().unwrap();
        let policy = BudgetPolicy {
            burst_window_ms: 60_000,
            burst_max_entropy_bits: 50,
            persistent_max_entropy_bytes: 500,
            persistent_max_entropy_bits: 2_000,
            persistent_max_chunks: 100,
            exempt_dedup_lru_capacity: 4,
            ..BudgetPolicy::default()
        };
        let workload = "r1-03-burst-agent";
        let dest = "r1-03-burst-dest";
        let mut store = PersistentStateStore::open(dir.path(), policy.clone()).unwrap();

        let d1 = compute_exempt_token_digest(EXEMPT_KIND_ARTIFACT, b"cached-1");
        let d2 = compute_exempt_token_digest(EXEMPT_KIND_ARTIFACT, b"cached-2");
        let d_new = compute_exempt_token_digest(EXEMPT_KIND_ARTIFACT, b"burst-injected");

        let (r1, _) = store
            .evaluate_and_charge_budget_with_dedup(
                workload,
                dest,
                1_000,
                64,
                0,
                0,
                2,
                80,
                0,
                0,
                &[],
                &[d1, d2],
                &[],
            )
            .unwrap();
        assert!(r1.is_ok());
        // Order is MRU->LRU: [d2, d1].
        assert_eq!(
            store
                .exempt_dedup_lru_for(workload, dest)
                .unwrap()
                .iter_mru(),
            vec![d2, d1]
        );

        // Send a request that exceeds burst_max_entropy_bits (60 > 50) while staying below
        // persistent limits (not locked), attempting to insert `d_new` and touch `d1`.
        let (r_burst, _) = store
            .evaluate_and_charge_budget_with_dedup(
                workload,
                dest,
                1_100,
                128,
                15,
                60,
                1,
                40,
                0,
                0,
                &["burstfrag".to_string()],
                &[d_new],
                &[d1],
            )
            .unwrap();
        let err = r_burst.expect_err("burst limit must deny");
        assert!(err.starts_with("burst_entropy_budget_exceeded:"));
        assert!(!store.is_persistent_locked(workload, dest));
        assert_eq!(
            store
                .exempt_dedup_lru_for(workload, dest)
                .unwrap()
                .iter_mru(),
            vec![d2, d1],
            "burst-denied request must NEVER insert new digests or mutate MRU order"
        );
        drop(store);

        // Verify across WAL reopen as well!
        let reopened = PersistentStateStore::open(dir.path(), policy).unwrap();
        assert_eq!(
            reopened
                .exempt_dedup_lru_for(workload, dest)
                .unwrap()
                .iter_mru(),
            vec![d2, d1]
        );
    }

    // Part B: Request stuffing >4 ALREADY-CACHED artifacts or >4 ALREADY-CACHED UUIDs
    // must charge the excess (5th+) as covert entropy (429)!
    {
        let dir = tempdir().unwrap();
        let sink = IndependentHttpSink::spawn().await.unwrap();
        let workload = "r1-03-stuff-agent";
        let upstream = "r1-03-stuff-upstream";
        let store = PersistentStateStore::open(dir.path(), BudgetPolicy::default()).unwrap();
        let gw = spawn_gateway(GatewayState::new(
            GatewayConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                upstream_base_url: format!("http://{}", sink.addr),
                upstream_id: upstream.to_string(),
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
            AntiEsrChain::new("r1-03-stuff-chain").unwrap(),
        ))
        .await
        .unwrap();
        let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();

        // Warm LRU with 6 distinct valid Git SHAs (1 per request -> all 6 cached).
        let shas: Vec<String> = (1..=6u64).map(|i| synth_git_sha1(70_000 + i)).collect();
        for (idx, sha) in shas.iter().enumerate() {
            let body = format!(r#"{{"commit":"{sha}","branch":"main"}}"#);
            let (st, resp) =
                post_json(&client, gw.addr, "/v1/git/warm", body, 1_000 + idx as u64).await;
            assert_eq!(st, 200, "warmup sha {idx} failed: {resp}");
        }
        // 4 cached SHAs in one request -> allowed HTTP 200!
        let four_cached = serde_json::json!({
            "commit": shas[0],
            "parents": [&shas[1], &shas[2], &shas[3]],
            "branch": "main"
        })
        .to_string();
        let (st4, resp4) = post_json(&client, gw.addr, "/v1/git/4", four_cached, 2_000).await;
        assert_eq!(st4, 200, "4 cached SHAs in one request must pass: {resp4}");

        // 5 cached SHAs in one request -> 5th SHA exceeds per-request cap (4) -> covert entropy -> 429!
        let five_cached = serde_json::json!({
            "commit": shas[0],
            "parents": [&shas[1], &shas[2], &shas[3], &shas[4]],
            "branch": "main"
        })
        .to_string();
        let (st5, resp5) = post_json(&client, gw.addr, "/v1/git/5", five_cached, 3_000).await;
        assert_eq!(
            st5, 429,
            "5 cached SHAs in a single request must charge excess as covert entropy (429): {resp5}"
        );
        gw.shutdown().await;

        // Repeat the same check for >4 cached UUIDs on a fresh destination.
        let dir_u = tempdir().unwrap();
        let store_u = PersistentStateStore::open(dir_u.path(), BudgetPolicy::default()).unwrap();
        let gw_u = spawn_gateway(GatewayState::new(
            GatewayConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                upstream_base_url: format!("http://{}", sink.addr),
                upstream_id: upstream.to_string(),
                local_auth_token: None,
                require_json: true,
                enable_stealth_and_budget: true,
                workload_id: "r1-03-uuid-stuff-agent".to_string(),
                allow_synthetic_clock_for_tests: true,
                ..Default::default()
            },
            build_scanner(),
            CredentialBroker::new(),
            store_u,
            AntiEsrChain::new("r1-03-uuid-chain").unwrap(),
        ))
        .await
        .unwrap();

        let uuids: Vec<String> = (1..=6u64)
            .map(|i| format!("550e8400-e29b-41d4-a716-44665544{i:04x}"))
            .collect();
        for (idx, u) in uuids.iter().enumerate() {
            let body = format!(r#"{{"trace_id":"{u}","status":"ok"}}"#);
            let (st, _) = post_json(
                &client,
                gw_u.addr,
                "/v1/uuid/warm",
                body,
                1_000 + idx as u64,
            )
            .await;
            assert_eq!(st, 200);
        }
        let four_uuids = serde_json::json!({
            "ids": [&uuids[0], &uuids[1], &uuids[2], &uuids[3]]
        })
        .to_string();
        let (stu4, _) = post_json(&client, gw_u.addr, "/v1/uuid/4", four_uuids, 2_000).await;
        assert_eq!(stu4, 200);

        let five_uuids = serde_json::json!({
            "ids": [&uuids[0], &uuids[1], &uuids[2], &uuids[3], &uuids[4]]
        })
        .to_string();
        let (stu5, respu5) = post_json(&client, gw_u.addr, "/v1/uuid/5", five_uuids, 3_000).await;
        assert_eq!(
            stu5, 429,
            "5 cached UUIDs in one request must charge excess as covert entropy (429): {respu5}"
        );

        gw_u.shutdown().await;
        sink.shutdown().await;
    }
}

#[test]
fn r1_08_and_r1_16_dest_key_collision_flock_audit_atomicity_newline_key_id_and_cli_config() {
    let dir = tempdir().unwrap();

    // 1. Prevent `dest_key` collision: reject `"::"` inside `workload_id` in Config and UnlockGrant.
    let colliding_toml = r#"
[server]
listen_addr = "127.0.0.1:18080"
workload_id = "agent::evil"
[upstream]
base_url = "https://127.0.0.1:19443"
"#;
    assert!(
        ProxyConfigFile::parse_toml(colliding_toml).is_err(),
        "workload_id containing `::` must be rejected in config validation"
    );

    let rng = SystemRandom::new();
    let mut seed = [0u8; 32];
    rng.fill(&mut seed).unwrap();
    let kp = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
    let pub_hex = hex::encode(kp.public_key().as_ref());
    let seed_hex = hex::encode(seed);

    assert!(
        UnlockDestinationGrantV1::sign_new(
            "grant-collide".to_string(),
            "a::b".to_string(),
            "c".to_string(),
            "0".repeat(64),
            1,
            1_700_000_000,
            300,
            "Attempting dest_key delimiter collision".to_string(),
            "ops-key-1".to_string(),
            &kp,
        )
        .is_err(),
        "workload_id containing `::` must be rejected in UnlockDestinationGrantV1"
    );

    // 2. Exclusive advisory `flock` on `.veil-proxy-wal.lock` (Unix) + symlink rejection.
    #[cfg(unix)]
    {
        let lock_dir = dir.path().join("flock-test");
        let store1 = PersistentStateStore::open(&lock_dir, BudgetPolicy::default()).unwrap();
        let second_err = PersistentStateStore::open(&lock_dir, BudgetPolicy::default())
            .err()
            .expect("concurrent open on locked state_dir must fail closed");
        assert!(
            second_err.to_string().contains("WAL lock"),
            "unexpected flock error: {second_err}"
        );
        drop(store1);
        // Re-opening after drop succeeds immediately.
        let store2 = PersistentStateStore::open(&lock_dir, BudgetPolicy::default()).unwrap();
        drop(store2);

        // Symlink `.veil-proxy-wal.lock` fails closed.
        let sym_dir = dir.path().join("flock-symlink");
        fs::create_dir(&sym_dir).unwrap();
        let decoy = dir.path().join("decoy-lock");
        fs::write(&decoy, b"untouched").unwrap();
        std::os::unix::fs::symlink(&decoy, sym_dir.join(".veil-proxy-wal.lock")).unwrap();
        assert!(PersistentStateStore::open(&sym_dir, BudgetPolicy::default()).is_err());
        assert_eq!(fs::read(&decoy).unwrap(), b"untouched");
    }

    // 3. Audit-before-unlock atomicity (`R1-08`) + leading newline (`R1-16`).
    let atom_dir = dir.path().join("atomicity-state");
    let workload = "r1-08-atom-agent";
    let dest = "https://api.example.invalid";
    let now_unix = 1_700_000_500u64;
    let mut store = PersistentStateStore::open(&atom_dir, BudgetPolicy::default()).unwrap();
    let (lock_res, _) = store
        .evaluate_and_charge_budget(workload, dest, 1_000, 64, 40, 160, &["blob".to_string()])
        .unwrap();
    assert!(lock_res.is_err());
    assert!(store.is_persistent_locked(workload, dest));
    let seq_before = store.seq();
    let head_before = store.head_hash().to_string();

    let grant1 = UnlockDestinationGrantV1::sign_new(
        "grant-atom-1".to_string(),
        workload.to_string(),
        dest.to_string(),
        head_before.clone(),
        seq_before,
        now_unix - 10,
        300,
        "Verified false positive incident INC-8001".to_string(),
        "ops-key-1".to_string(),
        &kp,
    )
    .unwrap();

    // (a) Audit ledger is a symlink -> fails closed AND destination stays LOCKED, WAL unchanged!
    #[cfg(unix)]
    {
        let outside = dir.path().join("outside-audit.txt");
        fs::write(&outside, b"do-not-write").unwrap();
        let symlink_ledger = dir.path().join("symlink-audit.jsonl");
        std::os::unix::fs::symlink(&outside, &symlink_ledger).unwrap();
        assert!(store
            .unlock_destination(
                &grant1,
                kp.public_key().as_ref(),
                Some("ops-key-1"),
                now_unix,
                Some(&symlink_ledger),
            )
            .is_err());
        assert!(store.is_persistent_locked(workload, dest));
        assert_eq!(store.seq(), seq_before);
        assert_eq!(store.head_hash(), head_before);
        assert_eq!(fs::read(&outside).unwrap(), b"do-not-write");

        // (b) Audit ledger in a read-only directory (cannot open/create) -> fails closed, stays LOCKED!
        let ro_dir = dir.path().join("ro-audit-dir");
        fs::create_dir(&ro_dir).unwrap();
        fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o500)).unwrap();
        let ro_ledger = ro_dir.join("unlock-audit.jsonl");
        let ro_res = store.unlock_destination(
            &grant1,
            kp.public_key().as_ref(),
            Some("ops-key-1"),
            now_unix,
            Some(&ro_ledger),
        );
        // Restore permissions so tempdir cleanup succeeds.
        fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(ro_res.is_err(), "unwritable audit dir must fail closed");
        assert!(
            store.is_persistent_locked(workload, dest),
            "destination MUST remain locked when audit write fails"
        );
        assert_eq!(store.seq(), seq_before);
        assert_eq!(store.head_hash(), head_before);
    }

    // (c) Valid unlock #1 succeeds, then strip trailing `\n` from audit ledger and perform
    // re-lock + unlock #2 -> leading `\n` is prepended cleanly and both records verify (`R1-16`)!
    let ledger_nl = dir.path().join("nl-unlock-audit.jsonl");
    store
        .unlock_destination(
            &grant1,
            kp.public_key().as_ref(),
            Some("ops-key-1"),
            now_unix,
            Some(&ledger_nl),
        )
        .unwrap();
    assert!(!store.is_persistent_locked(workload, dest));

    let mut raw_audit = fs::read(&ledger_nl).unwrap();
    assert_eq!(raw_audit.last(), Some(&b'\n'));
    raw_audit.pop(); // Remove trailing newline to simulate prior non-newline-terminated ledger
    fs::write(&ledger_nl, &raw_audit).unwrap();

    // Re-lock and perform unlock #2
    let (relock_res, _) = store
        .evaluate_and_charge_budget(
            workload,
            dest,
            (now_unix + 2) * 1_000,
            64,
            40,
            160,
            &["blob2".to_string()],
        )
        .unwrap();
    assert!(relock_res.is_err());
    let grant2 = UnlockDestinationGrantV1::sign_new(
        "grant-atom-2".to_string(),
        workload.to_string(),
        dest.to_string(),
        store.head_hash().to_string(),
        store.seq(),
        now_unix,
        300,
        "Second verified false positive incident INC-8002".to_string(),
        "ops-key-1".to_string(),
        &kp,
    )
    .unwrap();
    store
        .unlock_destination(
            &grant2,
            kp.public_key().as_ref(),
            Some("ops-key-1"),
            now_unix + 5,
            Some(&ledger_nl),
        )
        .unwrap();
    let verified_recs = verify_unlock_audit_ledger(&ledger_nl).unwrap();
    assert_eq!(verified_recs.len(), 2);
    assert_eq!(verified_recs[0].grant_id, "grant-atom-1");
    assert_eq!(verified_recs[1].grant_id, "grant-atom-2");
    drop(store);

    // 4. CLI `--config` prevents silent LRU truncation on compaction + CLI `key_id` cross-check (`R1-08` + `R1-16`).
    let cfg_dir = dir.path().join("cli-config-test");
    fs::create_dir(&cfg_dir).unwrap();
    let cfg_state_dir = cfg_dir.join("state");
    let cfg_path = cfg_dir.join("veil-proxy.toml");
    fs::write(
        &cfg_path,
        format!(
            r#"
[server]
listen_addr = "127.0.0.1:18080"
workload_id = "r1-08-cfg-agent"
[upstream]
base_url = "https://127.0.0.1:19443"
[persistence]
state_dir = "{}"
exempt_dedup_lru_capacity = 512
max_wal_entries = 256
"#,
            cfg_state_dir.display()
        ),
    )
    .unwrap();

    let loaded_cfg = ProxyConfigFile::load_from_path(&cfg_path).unwrap();
    let (cfg_policy, _) = loaded_cfg.persistence.effective_budget_policy();
    assert_eq!(cfg_policy.exempt_dedup_lru_capacity, 512);
    assert_eq!(cfg_policy.max_wal_entries, 256);

    {
        let mut s = PersistentStateStore::open(&cfg_state_dir, cfg_policy.clone()).unwrap();
        // Populate 300 distinct digests on `dest_keep` (> default 256 cap, <= configured 512 cap)
        // in batches of 3 per WAL entry (100 entries) so WAL has >256 total entries only when unlocked.
        let mut all_digests = Vec::new();
        for i in 0..300u64 {
            all_digests.push(compute_exempt_token_digest(
                EXEMPT_KIND_ARTIFACT,
                format!("cfg-art-{i}").as_bytes(),
            ));
        }
        for (chunk_idx, chunk) in all_digests.chunks(3).enumerate() {
            let (r, _) = s
                .evaluate_and_charge_budget_with_dedup(
                    "r1-08-cfg-agent",
                    "dest-keep",
                    1_000 + chunk_idx as u64,
                    64,
                    0,
                    0,
                    chunk.len() as u64,
                    (chunk.len() * 40) as u64,
                    0,
                    0,
                    &[],
                    chunk,
                    &[],
                )
                .unwrap();
            assert!(r.is_ok());
        }
        assert_eq!(s.exempt_dedup_lru_len("r1-08-cfg-agent", "dest-keep"), 300);

        // Lock `dest-locked`, and push enough benign records so next unlock triggers compaction (256 entries).
        let (r_lock, _) = s
            .evaluate_and_charge_budget(
                "r1-08-cfg-agent",
                "dest-locked",
                5_000,
                64,
                40,
                160,
                &["lockme".to_string()],
            )
            .unwrap();
        assert!(r_lock.is_err());
        for i in 0..154u64 {
            let (r, _) = s
                .evaluate_and_charge_budget(
                    "r1-08-cfg-agent",
                    "dest-keep",
                    6_000 + i,
                    32,
                    0,
                    0,
                    &[],
                )
                .unwrap();
            assert!(r.is_ok());
        }
        assert_eq!(s.exempt_dedup_lru_len("r1-08-cfg-agent", "dest-keep"), 300);
    }

    let sec_path = cfg_dir.join("ops.sec.json");
    let pub_ok_path = cfg_dir.join("ops.pub.json");
    let pub_wrong_kid_path = cfg_dir.join("ops-wrong-kid.pub.json");
    fs::write(
        &sec_path,
        format!(r#"{{"key_id":"ops-key-1","secret_key_hex":"{seed_hex}"}}"#),
    )
    .unwrap();
    #[cfg(unix)]
    fs::set_permissions(&sec_path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(
        &pub_ok_path,
        format!(r#"{{"key_id":"ops-key-1","verifying_key_hex":"{pub_hex}"}}"#),
    )
    .unwrap();
    fs::write(
        &pub_wrong_kid_path,
        format!(r#"{{"key_id":"ops-key-WRONG","verifying_key_hex":"{pub_hex}"}}"#),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_veil-proxy");
    let grant_file = cfg_dir.join("cfg-grant.json");
    let sign_out = Command::new(bin)
        .args([
            "sign-unlock-grant",
            "--state-dir",
            cfg_state_dir.to_str().unwrap(),
            "--config",
            cfg_path.to_str().unwrap(),
            "--workload-id",
            "r1-08-cfg-agent",
            "--destination",
            "dest-locked",
            "--grant-id",
            "grant-cfg-001",
            "--reason",
            "Verified false positive with custom LRU config",
            "--key-id",
            "ops-key-1",
            "--secret-key",
            sec_path.to_str().unwrap(),
            "--ttl-secs",
            "300",
            "--out",
            grant_file.to_str().unwrap(),
            "--now-unix",
            &(now_unix - 5).to_string(),
        ])
        .output()
        .expect("run sign-unlock-grant --config");
    assert!(
        sign_out.status.success(),
        "sign-unlock-grant --config failed: {}",
        String::from_utf8_lossy(&sign_out.stderr)
    );

    // Mismatched key_id in public key JSON MUST fail closed in CLI!
    let wrong_kid_out = Command::new(bin)
        .args([
            "unlock-destination",
            "--state-dir",
            cfg_state_dir.to_str().unwrap(),
            "--config",
            cfg_path.to_str().unwrap(),
            "--grant",
            grant_file.to_str().unwrap(),
            "--public-key",
            pub_wrong_kid_path.to_str().unwrap(),
            "--now-unix",
            &now_unix.to_string(),
        ])
        .output()
        .expect("run unlock-destination wrong key_id");
    assert!(
        !wrong_kid_out.status.success(),
        "mismatched key_id in public key JSON must fail closed"
    );

    // Matching key_id + `--config` succeeds, triggers compaction at 256 entries, AND preserves all 300 LRU entries!
    let ok_out = Command::new(bin)
        .args([
            "unlock-destination",
            "--state-dir",
            cfg_state_dir.to_str().unwrap(),
            "--config",
            cfg_path.to_str().unwrap(),
            "--grant",
            grant_file.to_str().unwrap(),
            "--public-key",
            pub_ok_path.to_str().unwrap(),
            "--now-unix",
            &now_unix.to_string(),
        ])
        .output()
        .expect("run unlock-destination --config");
    assert!(
        ok_out.status.success(),
        "unlock-destination --config failed: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );

    let reopened = PersistentStateStore::open(&cfg_state_dir, cfg_policy).unwrap();
    assert!(!reopened.is_persistent_locked("r1-08-cfg-agent", "dest-locked"));
    assert_eq!(
        reopened.exempt_dedup_lru_len("r1-08-cfg-agent", "dest-keep"),
        300,
        "--config must preserve configured 512 LRU capacity across compaction instead of truncating to 256"
    );
}
