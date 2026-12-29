use base64::engine::general_purpose::STANDARD as B64_STANDARD;
use base64::Engine;
use http::{Method, Request};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use ring::digest::{digest, SHA256, SHA512};
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::collections::BTreeSet;
use std::time::Duration;
use tempfile::tempdir;
use veil_formal_model::is_imds_or_metadata_host;
use veil_proxy::anchor::AntiEsrChain;
use veil_proxy::broker::CredentialBroker;
use veil_proxy::config::{validate_upstream_url, ProxyConfigFile};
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
    .expect("scanner init")
}

fn sha256_hex_for(seed: &str) -> String {
    let mut h = hex::encode(digest(&SHA256, seed.as_bytes()).as_ref());
    // Ensure deterministic presence of at least one hex letter and one digit.
    h.replace_range(0..2, "a4");
    h
}

fn sha1_hex_for(seed: &str) -> String {
    let full = sha256_hex_for(seed);
    full[..40].to_string()
}

fn sri_sha512_for(seed: &str) -> String {
    let d = digest(&SHA512, seed.as_bytes());
    format!("sha512-{}", B64_STANDARD.encode(d.as_ref()))
}

fn sri_sha256_for(seed: &str) -> String {
    let d = digest(&SHA256, seed.as_bytes());
    format!("sha256-{}", B64_STANDARD.encode(d.as_ref()))
}

fn png_crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn png_adler32(bytes: &[u8]) -> u32 {
    let mut s1 = 1u32;
    let mut s2 = 0u32;
    for &b in bytes {
        s1 = (s1 + (b as u32)) % 65_521;
        s2 = (s2 + s1) % 65_521;
    }
    (s2 << 16) | s1
}

fn push_png_chunk(out: &mut Vec<u8>, ctype: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let start = out.len();
    out.extend_from_slice(ctype);
    out.extend_from_slice(data);
    let crc = png_crc32_ieee(&out[start..]);
    out.extend_from_slice(&crc.to_be_bytes());
}

fn synth_openssh_ed25519_pubkey_b64(seed: &str) -> String {
    // Generate a mathematically valid RFC 8032 Edwards25519 public key whose raw 32-byte point
    // is non-UTF8 binary (matching real OpenSSH `ssh-ed25519` wire keys).
    for ctr in 0..256u32 {
        let seed_bytes = digest(&SHA256, format!("{seed}#{ctr}").as_bytes());
        let kp = Ed25519KeyPair::from_seed_unchecked(seed_bytes.as_ref()).expect("ed25519 keypair");
        let pk = kp.public_key().as_ref();
        if std::str::from_utf8(pk).is_err() {
            let mut wire = Vec::with_capacity(51);
            wire.extend_from_slice(&11u32.to_be_bytes());
            wire.extend_from_slice(b"ssh-ed25519");
            wire.extend_from_slice(&32u32.to_be_bytes());
            wire.extend_from_slice(pk);
            return B64_STANDARD.encode(&wire);
        }
    }
    unreachable!("deterministic Ed25519 seed search always finds a binary public key")
}

fn synth_valid_small_png_b64(variant: u8) -> String {
    // Standards-compliant 1x1 8-bit RGBA PNG (73 raw bytes <= 96 B, 16-byte IDAT <= 32 B)
    // with exact IEEE CRC-32 on every chunk, RFC 1950 zlib header, RFC 1951 deflate block,
    // and exact RFC 1950 Adler-32 checksum over the uncompressed 5-byte RGBA scanline.
    let mut png = Vec::with_capacity(73);
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");

    // IHDR (width = 1, height = 1, bit_depth = 8, color_type = 6 RGBA, comp = 0, filt = 0, interlace = 0)
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&1u32.to_be_bytes());
    ihdr.extend_from_slice(&1u32.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    push_png_chunk(&mut png, b"IHDR", &ihdr);

    // Uncompressed 1x1 RGBA scanline: filter=0 (None) + 4 RGBA bytes
    let scanline = [0x00u8, variant, 0x80 | variant, 0xfe, 0xff];
    let adler = png_adler32(&scanline);
    let mut idat = Vec::with_capacity(16);
    idat.extend_from_slice(&[0x78, 0x01]); // RFC 1950 zlib header (CM=8, CINFO=7, FCHECK ok)
    idat.extend_from_slice(&[0x01, 0x05, 0x00, 0xfa, 0xff]); // RFC 1951 BFINAL=1, BTYPE=00, LEN=5, NLEN=!5
    idat.extend_from_slice(&scanline);
    idat.extend_from_slice(&adler.to_be_bytes());
    push_png_chunk(&mut png, b"IDAT", &idat);

    // IEND
    push_png_chunk(&mut png, b"IEND", &[]);
    B64_STANDARD.encode(&png)
}

fn synth_ulid(idx: usize) -> String {
    const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let d = digest(&SHA256, format!("lv64-ulid-{idx}").as_bytes());
    let raw = d.as_ref();
    // Valid 2026 ULID 10-char timestamp prefix (`01J...`) + 16 Crockford random chars = 26 chars.
    let mut out = String::from("01JGF8K2M");
    out.push(CROCKFORD[idx % 32] as char);
    for &b in &raw[..16] {
        out.push(CROCKFORD[(b as usize) % 32] as char);
    }
    assert_eq!(out.len(), 26);
    out
}

type WorkloadSample = (&'static str, Vec<(&'static str, String)>, String);

/// Builds 320 distinct realistic home & developer L4/L7 payloads across 8 categories (40 each):
/// 1. Git (`git push`/`pull` packfile refs, 40-char commit SHAs, unified patch diffs)
/// 2. Cargo / Rust (`Cargo.lock` SHA-256 checksums, `crates.io` metadata JSON, `rustc` diagnostics)
/// 3. npm / Node (`package-lock.json` `sha512-...` / `sha256-...` SRI hashes, tarball metadata)
/// 4. Docker / OCI (image manifest `sha256:...` digests, GHCR layer JSON)
/// 5. SSH (`ssh-ed25519` public keys in config/inventory & hashed `known_hosts` entries)
/// 6. Home / macOS network telemetry (HTTPS/QUIC/HTTP3, iCloud/Apple CDN headers, TimeMachine, mDNS, DHCP, IPv6 RA)
/// 7. Sleep/wake & Wi-Fi <-> Ethernet network-switch reconnect retries (burst identical headers & UUIDv4 correlation IDs)
/// 8. Legitimate high-entropy assets (UUIDv4, ULID, Base64 small PNG icon/favicon, Japanese UTF-8 notes, JWT-free OAuth metadata)
fn build_lv64_real_home_and_dev_corpus() -> Vec<WorkloadSample> {
    let mut corpus = Vec::with_capacity(320);

    let crates = [
        "serde", "tokio", "hyper", "rustls", "ring", "clap", "bytes", "http",
    ];
    let npm_pkgs = [
        ("@types/node", "node"),
        ("typescript", "typescript"),
        ("vite", "vite"),
        ("esbuild", "esbuild"),
        ("@opentelemetry/api", "api"),
    ];

    for i in 0..40usize {
        let uuid_a = format!("550e8400-e29b-41d4-a716-44665544{:04x}", 0x4100 + i);
        let uuid_b = format!("6ba7b810-9dad-11d1-80b4-00c04fd4{:04x}", 0x5100 + i);

        // 1. Git (`git push`/`pull` packfile refs, commit SHAs, patch diffs)
        let old_sha = sha1_hex_for(&format!("git-parent-{i}"));
        let new_sha = sha1_hex_for(&format!("git-head-{i}"));
        let short_range = format!("{}..{}", &old_sha[..7], &new_sha[..7]);
        let git_op = if i % 2 == 0 {
            "git-receive-pack"
        } else {
            "git-upload-pack"
        };
        let git_payload = serde_json::json!({
            "category": "git_workload",
            "service": git_op,
            "repository": "mt4110/veil-proxy",
            "ref": format!("refs/heads/feat/lv64-calibration-{i}"),
            "oldCommit": old_sha,
            "newCommit": new_sha,
            "revRange": short_range,
            "capabilities": ["report-status-v2", "side-band-64k", "ofs-delta", "object-format=sha1"],
            "commitAuthor": format!("Masaki Dev <builder+{i}@macmini.local>"),
            "patch": format!(
                "diff --git a/src/lib.rs b/src/lib.rs\n\
                 index {s1}..{s2} 100644\n\
                 --- a/src/lib.rs\n\
                 +++ b/src/lib.rs\n\
                 @@ -14,6 +14,8 @@ pub mod launchd_ops;\n\
                 +pub const CALIBRATION_REV: usize = {i};\n",
                s1 = &old_sha[..7],
                s2 = &new_sha[..7]
            )
        });
        corpus.push((
            "git_packfile_and_diffs",
            vec![("x-git-protocol", "version=2".to_string())],
            git_payload.to_string(),
        ));

        // 2. Cargo / Rust (`Cargo.lock` SHA-256 checksums, crates.io metadata JSON, compiler diagnostics)
        let crate_name = crates[i % crates.len()];
        let crate_cksum = sha256_hex_for(&format!("cargo-lock-{crate_name}-{i}"));
        let dep_cksum = sha256_hex_for(&format!("cargo-dep-{crate_name}-{i}"));
        let err_code = ["E0308", "E0277", "E0599", "E0433"][i % 4];
        let cargo_payload = serde_json::json!({
            "category": "cargo_rust",
            "package": {
                "name": crate_name,
                "version": format!("1.{}.{}", i / 4, i % 10),
                "source": "registry+https://github.com/rust-lang/crates.io-index",
                "checksum": crate_cksum,
                "edition": "2021",
                "license": "MIT OR Apache-2.0",
                "features": ["default", "std", "derive"]
            },
            "dependencyChecksum": dep_cksum,
            "diagnostic": {
                "level": "warning",
                "code": err_code,
                "rendered": format!(
                    "warning[{err_code}]: unused calibration binding in `src/module_{i}.rs:42:9`\n  --> src/module_{i}.rs:42:9\n   |\n42 |     let probe_{i} = true;\n   |         ^^^^^^^^^ help: prefix with an underscore"
                )
            }
        });
        corpus.push((
            "cargo_rust_metadata",
            vec![("x-cargo-target", "aarch64-apple-darwin".to_string())],
            cargo_payload.to_string(),
        ));

        // 3. npm / Node (`package-lock.json` `sha512-...` SRI hashes, tarball metadata)
        let (pkg_full, pkg_base) = npm_pkgs[i % npm_pkgs.len()];
        let ver = format!("5.{}.{}", i / 5, i % 12);
        let npm_payload = serde_json::json!({
            "category": "node_package_lock",
            "lockfileVersion": 3,
            "name": pkg_full,
            "version": ver,
            "resolved": format!("https://registry.npmjs.org/{pkg_full}/-/{pkg_base}-{ver}.tgz"),
            "integrity": sri_sha512_for(&format!("npm-sri-512-{pkg_full}-{i}")),
            "tarballSha256Sri": sri_sha256_for(&format!("npm-sri-256-{pkg_full}-{i}")),
            "engines": {
                "node": ">=20.11.0"
            },
            "dependencies": {
                "tslib": "^2.8.1"
            }
        });
        corpus.push((
            "npm_node_lockfile",
            vec![("x-npm-command", "ci".to_string())],
            npm_payload.to_string(),
        ));

        // 4. Docker / OCI (image manifest `sha256:...` digests, GHCR layer JSON)
        let cfg_digest = format!("sha256:{}", sha256_hex_for(&format!("oci-cfg-{i}")));
        let layer1_digest = format!("sha256:{}", sha256_hex_for(&format!("oci-layer1-{i}")));
        let layer2_digest = format!("sha256:{}", sha256_hex_for(&format!("oci-layer2-{i}")));
        let oci_payload = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "repository": "ghcr.io/mt4110/veil-proxy",
            "organization": "mt4110",
            "tag": format!("v0.9.{i}"),
            "platform": {
                "architecture": if i % 2 == 0 { "arm64" } else { "amd64" },
                "os": "linux"
            },
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "size": 3482 + i,
                "digest": cfg_digest
            },
            "layers": [
                {
                    "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                    "size": 1_842_100 + (i * 128),
                    "digest": layer1_digest
                },
                {
                    "mediaType": "application/vnd.oci.image.layer.v1.tar+zstd",
                    "size": 412_900 + (i * 64),
                    "digest": layer2_digest
                }
            ]
        });
        corpus.push((
            "docker_oci_manifest",
            vec![(
                "accept",
                "application/vnd.oci.image.manifest.v1+json".to_string(),
            )],
            oci_payload.to_string(),
        ));

        // 5. SSH (`ssh-ed25519` public keys in config/inventory & `known_hosts` hashed entries)
        let pub_b64 = synth_openssh_ed25519_pubkey_b64(&format!("ssh-host-key-{i}"));
        let salt_digest = digest(&SHA256, format!("kh-salt-{i}").as_bytes());
        let mac_digest = digest(&SHA256, format!("kh-mac-{i}").as_bytes());
        let known_host_line = format!(
            "|1|{}|{} ssh-ed25519 {}",
            B64_STANDARD.encode(&salt_digest.as_ref()[..20]),
            B64_STANDARD.encode(&mac_digest.as_ref()[..20]),
            pub_b64
        );
        let ssh_payload = serde_json::json!({
            "category": "ssh_public_inventory",
            "hostAlias": format!("macmini-hub-{i:02}.local"),
            "algorithm": "ed25519",
            "public_key": format!("ssh-ed25519 {pub_b64} builder@macmini-hub-{i:02}.local"),
            "wireKeyBase64": pub_b64,
            "knownHostsEntry": known_host_line,
            "strictHostKeyChecking": "yes"
        });
        corpus.push(("ssh_public_keys", Vec::new(), ssh_payload.to_string()));

        // 6. Home / Apple / L4-L7 network telemetry (HTTPS/QUIC/HTTP3, iCloud/Apple CDN, TimeMachine, mDNS, DHCP, IPv6 RA)
        let home_net_payload = serde_json::json!({
            "category": "home_macos_network_telemetry",
            "transport": {
                "protocol": "https",
                "alpn": "http3",
                "quicVersion": "v1",
                "tlsCipher": "TLS_AES_128_GCM_SHA256",
                "rttMs": 8 + (i % 15),
                "cwndBytes": 65536 + (i * 1024),
                "zeroRttAccepted": false
            },
            "appleCdnSync": {
                "edgeHost": format!("p{:02}-ckdatabase.icloud.com", 10 + (i % 40)),
                "xAppleRequestUuid": uuid_a,
                "apnsId": uuid_b,
                "age": 45 + i,
                "cacheStatus": "HIT"
            },
            "timeMachine": {
                "name": "Time Machine",
                "model": "Macmini9_1",
                "destinationVolume": "/Volumes/VeilTimeMachine",
                "lastSnapshot": format!("2026-12-29-18{:02}00.local", i % 60),
                "healthy": true
            },
            "lanDiscovery": {
                "mdnsService": if i % 2 == 0 {
                    "_companion-link._tcp.local."
                } else {
                    "_airplay._tcp.local."
                },
                "dhcpLeaseIp": format!("192.168.10.{}", 40 + i),
                "dhcpRouterIp": "192.168.10.1",
                "clientMac": format!("a4:83:e7:4b:12:{i:02x}"),
                "ipv6RouterAdv": {
                    "gateway": "fe80:0000:0000:0000:0202:b3ff:fe1e:8329",
                    "prefix": "2001:0db8:85a3:0042:0000:0000:0000:0000/64",
                    "dhcpv6Mode": "stateless"
                }
            }
        });
        corpus.push((
            "home_quic_icloud_mdns_dhcp_ipv6",
            vec![
                ("x-apple-request-uuid", uuid_a.clone()),
                ("age", (30 + i).to_string()),
            ],
            home_net_payload.to_string(),
        ));

        // 7. Sleep/wake & Wi-Fi <-> Ethernet network-switch reconnect retries
        // Uses shared correlation UUIDv4s across groups of 8 rapid retries to simulate real OS interface handover bursts.
        let burst_group = i / 8;
        let retry_attempt = (i % 8) + 1;
        let shared_corr_uuid = format!(
            "550e8400-e29b-41d4-a716-44665544{:04x}",
            0x7700 + burst_group
        );
        let handover_payload = serde_json::json!({
            "category": "sleep_wake_network_handover",
            "event": if burst_group % 2 == 0 { "power_wake_reconnect" } else { "interface_switch_wifi_to_ethernet" },
            "fromInterface": "en0",
            "toInterface": "en5",
            "correlationId": shared_corr_uuid,
            "idempotencyKey": shared_corr_uuid,
            "attempt": retry_attempt,
            "backoffMs": 250 * retry_attempt,
            "status": "IN_PROGRESS"
        });
        corpus.push((
            "sleep_wake_reconnect_retry",
            vec![
                ("x-request-id", shared_corr_uuid.clone()),
                ("x-correlation-id", shared_corr_uuid),
                (
                    "x-veil-session-id",
                    format!("macbook-wake-session-{burst_group}"),
                ),
            ],
            handover_payload.to_string(),
        ));

        // 8. Legitimate high-entropy assets (UUIDv4, ULID, Base64 small PNG icon, JP UTF-8 notes, JWT-free OAuth metadata)
        let ulid = synth_ulid(i);
        let png_b64 = synth_valid_small_png_b64(i as u8);
        let asset_payload = serde_json::json!({
            "category": "high_entropy_benign_assets",
            "documentId": uuid_a,
            "eventUlid": ulid,
            "faviconDataUri": format!("data:image/png;base64,{png_b64}"),
            "rawPngIconBase64": png_b64,
            "japaneseNotes": format!(
                "【開発・家庭環境メモ #{i}】Mac mini 常駐デーモン切替後も Wi-Fi / 有線LAN のハンドオーバー時に誤検知ゼロを確認。来週の保守ウィンドウでログローテーション閾値を再点検する。"
            ),
            "oauthDiscovery": {
                "discoveryPath": "/.well-known/openid-configuration",
                "issuer": "https://auth.example.com",
                "authorization_endpoint": "https://auth.example.com/oauth2/authorize",
                "token_endpoint": "https://auth.example.com/oauth2/token",
                "jwks_uri": "https://auth.example.com/.well-known/jwks.json",
                "response_types_supported": ["code"],
                "grant_types_supported": ["authorization_code", "refresh_token"],
                "subject_types_supported": ["public"],
                "id_token_signing_alg_values_supported": ["RS256", "ES256"],
                "code_challenge_methods_supported": ["S256"]
            }
        });
        corpus.push((
            "high_entropy_assets_jp_oauth",
            Vec::new(),
            asset_payload.to_string(),
        ));
    }

    corpus
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lv64_real_home_and_developer_workload_320_corpus_zero_false_positives() {
    let corpus = build_lv64_real_home_and_dev_corpus();
    assert!(
        corpus.len() >= 250,
        "Lv 64 corpus must contain >= 250 payloads, got {}",
        corpus.len()
    );
    let distinct_bodies: BTreeSet<&str> = corpus.iter().map(|(_, _, b)| b.as_str()).collect();
    assert_eq!(
        distinct_bodies.len(),
        320,
        "all 320 real-world developer & home payloads must be distinct"
    );

    // Pre-verify deterministic 0-FP & 0-covert-entropy per payload across ScannerEngine + Stealth
    let pre_scanner = build_scanner();
    let empty_win = std::collections::VecDeque::new();
    let mut pre_issues = Vec::new();
    for (idx, (category, _, body)) in corpus.iter().enumerate() {
        let (outcome, strings) = pre_scanner.scan_request_payload(body.as_bytes(), true);
        if !outcome.is_clean() {
            pre_issues.push(format!("#{idx} [{category}] DLP: {outcome:?}"));
            continue;
        }
        let st = veil_proxy::stealth::analyze_stealth(&pre_scanner, &strings, &empty_win);
        if st.hit.is_some() || st.high_entropy_bytes > 0 || st.shannon_entropy_bits > 0.0 {
            let unexempt: Vec<&str> = st
                .extracted_fragments
                .iter()
                .map(String::as_str)
                .filter(|f| {
                    !veil_proxy::stealth::is_benign_non_secret_artifact(f)
                        && !veil_proxy::stealth::is_benign_structured_token(f)
                })
                .collect();
            pre_issues.push(format!(
                "#{idx} [{category}] stealth hit={:?} bytes={} bits={:.1} unexempt={:?}",
                st.hit, st.high_entropy_bytes, st.shannon_entropy_bits, unexempt
            ));
        }
    }
    assert!(
        pre_issues.is_empty(),
        "pre-flight calibration found {} issue(s); first 12:\n{}",
        pre_issues.len(),
        pre_issues[..pre_issues.len().min(12)].join("\n")
    );

    let sink = IndependentHttpSink::spawn().await.expect("sink");
    let dir = tempdir().expect("tempdir");
    let store =
        PersistentStateStore::open(dir.path(), BudgetPolicy::default()).expect("state store");
    let chain = AntiEsrChain::new("0".repeat(64)).expect("chain");

    let gw = spawn_gateway(GatewayState::new(
        GatewayConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            upstream_base_url: format!("http://{}", sink.addr),
            upstream_id: "lv64-real-home-dev-upstream".to_string(),
            local_auth_token: None,
            require_json: true,
            enable_stealth_and_budget: true,
            workload_id: "lv64-home-dev-workstation".to_string(),
            inspect_responses: true,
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
    let mut fp_failures = Vec::new();

    for (idx, (category, extra_headers, body)) in corpus.iter().enumerate() {
        let mut builder = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{}/v1/lv64/{category}/{idx}", gw.addr))
            .header("content-type", "application/json");
        for (hk, hv) in extra_headers {
            builder = builder.header(*hk, hv.as_str());
        }
        let req = builder
            .body(Full::new(Bytes::from(body.clone())))
            .expect("build request");
        let resp = client.request(req).await.expect("http request");
        if resp.status() != 200 {
            let st = resp.status();
            let err_bytes = resp.into_body().collect().await.unwrap().to_bytes();
            fp_failures.push(format!(
                "#{idx} [{category}] status={st} body={}",
                String::from_utf8_lossy(&err_bytes)
            ));
        }
    }

    // Also fire an immediate 20-request identical reconnect burst (simulating sleep/wake TCP retry storm)
    // against the SAME persistent budget & stealth sliding window.
    let wake_uuid = "550e8400-e29b-41d4-a716-446655449999";
    let wake_body = serde_json::json!({
        "event": "sleep_wake_immediate_retry",
        "correlationId": wake_uuid,
        "interface": "en0",
        "protocol": "http3"
    })
    .to_string();
    for retry in 0..20usize {
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{}/v1/lv64/wake-burst", gw.addr))
            .header("content-type", "application/json")
            .header("x-request-id", wake_uuid)
            .header("x-veil-session-id", "sleep-wake-shared-session")
            .body(Full::new(Bytes::from(wake_body.clone())))
            .unwrap();
        let resp = client.request(req).await.expect("burst request");
        if resp.status() != 200 {
            let st = resp.status();
            let err_bytes = resp.into_body().collect().await.unwrap().to_bytes();
            fp_failures.push(format!(
                "wake-burst retry #{retry} status={st} body={}",
                String::from_utf8_lossy(&err_bytes)
            ));
        }
    }

    let budget_diag = {
        let mut st = gw.state.store.lock().unwrap();
        let locked =
            st.is_persistent_locked("lv64-home-dev-workstation", "lv64-real-home-dev-upstream");
        let snap = st.snapshot(
            "lv64-home-dev-workstation",
            "lv64-real-home-dev-upstream",
            0,
        );
        (locked, snap)
    };

    gw.shutdown().await;
    sink.shutdown().await;

    let fp_rate = (fp_failures.len() as f64) / (corpus.len() as f64) * 100.0;
    assert!(
        fp_failures.is_empty(),
        "Lv 64 requires FP = 0.000% (got {:.3}%, {} failures); first 10: {:#?}",
        fp_rate,
        fp_failures.len(),
        &fp_failures[..fp_failures.len().min(10)]
    );
    let (locked, snap) = budget_diag;
    assert!(
        !locked,
        "legitimate workload must never trigger persistent budget lock: {snap:?}"
    );
    assert_eq!(snap.total_requests, 340);
    assert_eq!(
        snap.persistent_entropy_bytes, 0,
        "unexpected entropy: {snap:?}"
    );
    assert_eq!(
        snap.persistent_entropy_bits, 0,
        "unexpected entropy: {snap:?}"
    );
    assert_eq!(snap.persistent_chunks, 0, "unexpected chunks: {snap:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lv64_positive_attack_controls_100_percent_blocked() {
    // 1. IMDS SSRF (`169.254.169.254` and alternate IPv4/IPv6/metadata encodings) MUST fail closed.
    for imds_host in [
        "169.254.169.254",
        "[::ffff:169.254.169.254]",
        "0251.0376.0251.0376",
        "0xa9fea9fe",
        "2852039166",
        "[fd00:ec2::254]",
        "metadata.google.internal",
    ] {
        assert!(
            is_imds_or_metadata_host(imds_host),
            "IMDS host `{imds_host}` must be detected"
        );
        let url_https = format!("https://{imds_host}/latest/meta-data/iam/security-credentials/");
        assert!(
            validate_upstream_url(&url_https, true).is_err(),
            "IMDS upstream URL `{url_https}` must be rejected fail-closed"
        );
        let toml_cfg = format!(
            "[server]\nlisten_addr = \"127.0.0.1:18080\"\n[upstream]\nbase_url = \"{url_https}\"\n"
        );
        assert!(
            ProxyConfigFile::parse_toml(&toml_cfg).is_err(),
            "TOML config pointing to IMDS `{url_https}` must be rejected"
        );
    }

    let sink = IndependentHttpSink::spawn().await.expect("sink");
    let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();

    let aws_key = concat!("AKIA", "IOSFODNN7EXAMPLE");
    let github_pat = concat!("ghp", "_Lv64PositiveControlSecretToken012345");
    let github_fine = format!("{}{}", "github_pat_", "11ABCDEFG0".repeat(9));
    let openai_key = concat!(
        "sk-proj-",
        "Lv64OpenAiPositiveControlSecretKey9876543210AbCdEf"
    );
    let veil_secret = concat!("VEIL_SECRET_", "Lv64MasterBrokerCanaryToken998877");
    let openssh_priv = concat!("-----BEGIN ", "OPENSSH PRIVATE KEY-----");

    // Smuggled PNG carrying a forbidden `tEXt` chunk instead of pure image chunks
    let mut fake_png_with_text = Vec::new();
    fake_png_with_text.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    fake_png_with_text.extend_from_slice(&13u32.to_be_bytes());
    fake_png_with_text.extend_from_slice(b"IHDR");
    fake_png_with_text.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 1, 8, 6, 0, 0, 0]);
    fake_png_with_text.extend_from_slice(&[0x1f, 0x15, 0xc4, 0x89]);
    fake_png_with_text.extend_from_slice(&16u32.to_be_bytes());
    fake_png_with_text.extend_from_slice(b"tEXt");
    fake_png_with_text.extend_from_slice(&[0x91, 0xa2, 0xb3, 0xc4, 0xd5, 0xe6, 0xf7, 0x88]);
    fake_png_with_text.extend_from_slice(&[0x19, 0x2a, 0x3b, 0x4c, 0x5d, 0x6e, 0x7f, 0x80]);
    fake_png_with_text.extend_from_slice(&[0, 0, 0, 0]);
    fake_png_with_text.extend_from_slice(&0u32.to_be_bytes());
    fake_png_with_text.extend_from_slice(b"IEND\xae\x42\x60\x82");
    let smuggled_png_b64 = B64_STANDARD.encode(&fake_png_with_text);

    // 2. Single-request positive attack controls (MUST ALL be blocked 403 / 429)
    let attack_cases: Vec<(&str, String)> = vec![
        (
            "raw_aws_access_key",
            serde_json::json!({"note": format!("export AWS_ACCESS_KEY_ID={aws_key}")}).to_string(),
        ),
        (
            "raw_github_ghp_token",
            serde_json::json!({"Authorization": format!("token {github_pat}")}).to_string(),
        ),
        (
            "raw_github_fine_grained_pat",
            serde_json::json!({"pat": github_fine}).to_string(),
        ),
        (
            "raw_openai_secret_key",
            serde_json::json!({"prompt": format!("use key {openai_key} for upstream")}).to_string(),
        ),
        (
            "raw_veil_secret_token",
            serde_json::json!({"env": veil_secret}).to_string(),
        ),
        (
            "raw_openssh_private_key",
            serde_json::json!({"id_ed25519": format!("{openssh_priv}\nb3BlbnNzaC1rZXktdjEAAAA=")})
                .to_string(),
        ),
        (
            "hex_encoded_secret_masquerading_as_digest",
            serde_json::json!({"checksum": hex::encode(github_pat.as_bytes())}).to_string(),
        ),
        (
            "ulid_stuffing_over_cap",
            serde_json::json!({
                "ulids": (0..7).map(synth_ulid).collect::<Vec<_>>()
            })
            .to_string(),
        ),
        (
            "png_text_chunk_smuggling",
            serde_json::json!({"icon": smuggled_png_b64}).to_string(),
        ),
    ];

    for (label, body) in attack_cases {
        let dir = tempdir().unwrap();
        let gw = spawn_gateway(GatewayState::new(
            GatewayConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                upstream_base_url: format!("http://{}", sink.addr),
                upstream_id: format!("lv64-atk-{label}"),
                local_auth_token: None,
                require_json: true,
                enable_stealth_and_budget: true,
                workload_id: format!("lv64-atk-agent-{label}"),
                ..Default::default()
            },
            build_scanner(),
            CredentialBroker::new(),
            PersistentStateStore::open(dir.path(), BudgetPolicy::default()).unwrap(),
            AntiEsrChain::new("c".repeat(64)).unwrap(),
        ))
        .await
        .unwrap();

        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{}/v1/atk/{label}", gw.addr))
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(body)))
            .unwrap();
        let resp = client.request(req).await.unwrap();
        assert!(
            resp.status() == 403 || resp.status() == 429,
            "Lv 64 positive attack control `{label}` MUST be blocked (403/429), got {}",
            resp.status()
        );
        gw.shutdown().await;
    }

    // 3. 6-char split Base64 exfiltration across gateway reload / restart (for BOTH GitHub & OpenAI tokens)
    for (secret_label, secret_val) in [("github_pat", github_pat), ("openai_key", openai_key)] {
        let split_dir = tempdir().unwrap();
        let b64_secret = B64_STANDARD.encode(secret_val.as_bytes());
        let chunks: Vec<&str> = b64_secret
            .as_bytes()
            .chunks(6)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();
        let mut blocked = false;
        for (step, chunk) in chunks.iter().enumerate() {
            let gw = spawn_gateway(GatewayState::new(
                GatewayConfig {
                    listen_addr: "127.0.0.1:0".parse().unwrap(),
                    upstream_base_url: format!("http://{}", sink.addr),
                    upstream_id: format!("lv64-split-{secret_label}"),
                    local_auth_token: None,
                    require_json: true,
                    enable_stealth_and_budget: true,
                    workload_id: format!("lv64-split-agent-{secret_label}"),
                    ..Default::default()
                },
                build_scanner(),
                CredentialBroker::new(),
                PersistentStateStore::open(split_dir.path(), BudgetPolicy::default()).unwrap(),
                AntiEsrChain::new("d".repeat(64)).unwrap(),
            ))
            .await
            .unwrap();

            let req = Request::builder()
                .method(Method::POST)
                .uri(format!("http://{}/v1/split/{step}", gw.addr))
                .header("content-type", "application/json")
                .header("x-veil-session-id", format!("rotated-sess-{step}"))
                .body(Full::new(Bytes::from(format!(r#"{{"frag":"{chunk}"}}"#))))
                .unwrap();
            let resp = client.request(req).await.unwrap();
            let st = resp.status();
            gw.shutdown().await;
            if st == 403 || st == 429 {
                blocked = true;
                break;
            }
        }
        assert!(
            blocked,
            "6-char split Base64 exfiltration for `{secret_label}` MUST be blocked before completion"
        );
    }

    sink.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r1_01_masqueraded_binary_ciphertext_exfiltration_blocked_and_persists_lock() {
    let sink = IndependentHttpSink::spawn().await.expect("sink");
    let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();

    // Build a deterministic forged-CRC PNG IDAT payload (flipping IDAT ciphertext bytes).
    let valid_png_b64 = synth_valid_small_png_b64(7);
    let mut forged_png_raw = B64_STANDARD.decode(&valid_png_b64).unwrap();
    let idat_idx = forged_png_raw
        .windows(4)
        .position(|w| w == b"IDAT")
        .unwrap();
    forged_png_raw[idat_idx + 8] ^= 0x55;
    let forged_crc_png_b64 = B64_STANDARD.encode(&forged_png_raw);

    // Build a deterministic non-curve OpenSSH Ed25519 wire string (`AAAAC3NzaC1lZDI1NTE5AAAA...`).
    let mut non_curve_ssh_b64 = String::new();
    for ctr in 0..128u32 {
        let d = digest(&SHA256, format!("r1-01-non-curve-{ctr}").as_bytes());
        let mut arr: [u8; 32] = d.as_ref().try_into().unwrap();
        arr[0] |= 0x80;
        if !veil_proxy::stealth::is_valid_ed25519_public_key_bytes(&arr) {
            let mut wire = Vec::with_capacity(51);
            wire.extend_from_slice(&11u32.to_be_bytes());
            wire.extend_from_slice(b"ssh-ed25519");
            wire.extend_from_slice(&32u32.to_be_bytes());
            wire.extend_from_slice(&arr);
            non_curve_ssh_b64 = B64_STANDARD.encode(&wire);
            break;
        }
    }
    assert!(non_curve_ssh_b64.starts_with("AAAAC3NzaC1lZDI1NTE5AAAA"));

    // 1. Bare / forged-CRC / non-curve binary ciphertext smuggling MUST charge covert entropy
    //    and immediately block & trip persistent destination lock on the very first attempt!
    let immediate_lock_cases: Vec<(&str, String)> = vec![
        (
            "bare_64hex_ciphertext",
            serde_json::json!({
                "data": sha256_hex_for("r1-01-aes-ciphertext-block-0")
            })
            .to_string(),
        ),
        (
            "bare_sha512_sri_ciphertext",
            serde_json::json!({
                "chunk": sri_sha512_for("r1-01-sri-ciphertext-block-0")
            })
            .to_string(),
        ),
        (
            "forged_crc_png_idat_ciphertext",
            serde_json::json!({
                "faviconDataUri": format!("data:image/png;base64,{forged_crc_png_b64}"),
                "rawPngIconBase64": forged_crc_png_b64
            })
            .to_string(),
        ),
        (
            "non_curve_ed25519_wire_ciphertext",
            serde_json::json!({
                "public_key": format!("ssh-ed25519 {non_curve_ssh_b64} attacker@host"),
                "wireKeyBase64": non_curve_ssh_b64
            })
            .to_string(),
        ),
    ];

    for (label, body) in immediate_lock_cases {
        let dir = tempdir().unwrap();
        let workload = format!("r1-01-wk-{label}");
        let upstream = format!("r1-01-up-{label}");
        let gw = spawn_gateway(GatewayState::new(
            GatewayConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                upstream_base_url: format!("http://{}", sink.addr),
                upstream_id: upstream.clone(),
                local_auth_token: None,
                require_json: true,
                enable_stealth_and_budget: true,
                workload_id: workload.clone(),
                ..Default::default()
            },
            build_scanner(),
            CredentialBroker::new(),
            PersistentStateStore::open(dir.path(), BudgetPolicy::default()).unwrap(),
            AntiEsrChain::new("e".repeat(64)).unwrap(),
        ))
        .await
        .unwrap();

        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{}/v1/r1-01/{label}", gw.addr))
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(body)))
            .unwrap();
        let resp = client.request(req).await.unwrap();
        assert_eq!(
            resp.status(),
            429,
            "R1-01 `{label}` MUST exceed covert entropy budget and return 429"
        );
        assert!(
            gw.state
                .store
                .lock()
                .unwrap()
                .is_persistent_locked(&workload, &upstream),
            "R1-01 `{label}` MUST permanently lock destination"
        );
        gw.shutdown().await;
    }

    // 2. Repeated context-masqueraded 64-hex / sha512- exfiltration across requests & restarts
    //    MUST exhaust `persistent_max_exempt_artifacts`, charge full covert entropy, and
    //    irreversibly lock the destination (even after reopening PersistentStateStore).
    let quota_dir = tempdir().unwrap();
    let policy = BudgetPolicy {
        persistent_max_exempt_artifacts: 6,
        ..BudgetPolicy::default()
    };
    let workload = "r1-01-quota-agent";
    let upstream = "r1-01-quota-upstream";

    {
        let gw = spawn_gateway(GatewayState::new(
            GatewayConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                upstream_base_url: format!("http://{}", sink.addr),
                upstream_id: upstream.to_string(),
                local_auth_token: None,
                require_json: true,
                enable_stealth_and_budget: true,
                workload_id: workload.to_string(),
                ..Default::default()
            },
            build_scanner(),
            CredentialBroker::new(),
            PersistentStateStore::open(quota_dir.path(), policy.clone()).unwrap(),
            AntiEsrChain::new("f".repeat(64)).unwrap(),
        ))
        .await
        .unwrap();

        let mut locked_at = None;
        for step in 0..10usize {
            let body = serde_json::json!({
                "checksum": sha256_hex_for(&format!("masqueraded-64hex-exfil-{step}"))
            })
            .to_string();
            let req = Request::builder()
                .method(Method::POST)
                .uri(format!("http://{}/v1/r1-01/quota/{step}", gw.addr))
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(body)))
                .unwrap();
            let resp = client.request(req).await.unwrap();
            if resp.status() == 429 {
                locked_at = Some(step);
                break;
            }
            assert_eq!(resp.status(), 200);
        }
        assert_eq!(
            locked_at,
            Some(6),
            "7th masqueraded 64-hex blob (step 6, 0-indexed) must exhaust quota=6 and lock"
        );
        assert!(gw
            .state
            .store
            .lock()
            .unwrap()
            .is_persistent_locked(workload, upstream));
        gw.shutdown().await;
    }

    // Reopen store from WAL after restart -> destination remains permanently locked!
    let reopened = PersistentStateStore::open(quota_dir.path(), policy).unwrap();
    assert!(
        reopened.is_persistent_locked(workload, upstream),
        "artifact-quota persistent lock must survive process restart via hash-chained WAL"
    );

    sink.shutdown().await;
}

#[test]
fn lv62_cli_pack_daemon_and_validate_daemon_pack_e2e() {
    let bin = env!("CARGO_BIN_EXE_veil-proxy");
    let tmp = tempdir().expect("tempdir");
    let pack_dir = tmp.path().join("system-daemon-pack");

    let pack_out = std::process::Command::new(bin)
        .args([
            "launchd",
            "pack-daemon",
            "--out-dir",
            pack_dir.to_str().unwrap(),
            "--label",
            "com.veil.proxy.daemon",
            "--user",
            "_veilproxy",
            "--group",
            "_veilproxy",
            "--uid",
            "397",
            "--gid",
            "397",
            "--binary",
            "/usr/local/bin/veil-proxy",
            "--config",
            "/etc/veil-proxy/veil-proxy.toml",
            "--state-dir",
            "/var/lib/veil-proxy",
            "--log-dir",
            "/var/log/veil-proxy",
            "--handoff-socket",
            "/var/lib/veil-proxy/handoff.sock",
            "--l2-alert-uds",
            "/var/lib/veil-proxy/l2-alerts.sock",
            "--throttle-secs",
            "5",
            "--startup-retry-attempts",
            "12",
            "--startup-retry-backoff-ms",
            "1000",
            "--json",
        ])
        .output()
        .expect("run veil-proxy launchd pack-daemon");
    assert!(
        pack_out.status.success(),
        "pack-daemon failed: {}",
        String::from_utf8_lossy(&pack_out.stderr)
    );
    let pack_json: serde_json::Value =
        serde_json::from_slice(&pack_out.stdout).expect("parse pack-daemon JSON");
    assert_eq!(pack_json["schema_version"], "veil-systemdaemon-pack.v1");
    assert_eq!(pack_json["validation"]["valid"], true);

    let val_out = std::process::Command::new(bin)
        .args([
            "launchd",
            "validate-daemon-pack",
            "--dir",
            pack_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run veil-proxy launchd validate-daemon-pack");
    assert!(
        val_out.status.success(),
        "validate-daemon-pack failed: {}",
        String::from_utf8_lossy(&val_out.stderr)
    );
    let val_json: serde_json::Value =
        serde_json::from_slice(&val_out.stdout).expect("parse validate-daemon-pack JSON");
    assert_eq!(val_json["valid"], true);
    assert_eq!(val_json["sha256sums_verified"], true);
    assert_eq!(val_json["plist_valid"], true);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2a_03_and_r2a_06_gateway_blocks_long_delimited_ciphertext_uuid_packing_and_ancillary_png()
{
    let sink = IndependentHttpSink::spawn().await.expect("sink");
    let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();

    // Build deterministic 160-byte Base64 & Hex ciphertexts and 64-byte delimited ciphertexts.
    let mut ct_raw = Vec::with_capacity(120);
    for i in 0..4u8 {
        ct_raw.extend_from_slice(digest(&SHA256, format!("r2a-03-e2e-{i}").as_bytes()).as_ref());
    }
    ct_raw.truncate(120);
    let b64_160 = B64_STANDARD.encode(&ct_raw);
    let hex_160 = hex::encode(&ct_raw[..80]);
    let b64_64 =
        B64_STANDARD.encode(digest(&SHA512, b"r2a-03-e2e-delim").as_ref())[..64].to_string();

    // Build a valid-CRC PNG smuggling covert bytes inside an ancillary `bKGD` chunk.
    let mut png_bkgd = Vec::new();
    png_bkgd.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&1u32.to_be_bytes());
    ihdr.extend_from_slice(&1u32.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    push_png_chunk(&mut png_bkgd, b"IHDR", &ihdr);
    push_png_chunk(
        &mut png_bkgd,
        b"bKGD",
        &[0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe],
    );
    let scanline = [0x00u8, 0x11, 0x82, 0xfe, 0xff];
    let adler = png_adler32(&scanline);
    let mut idat = Vec::new();
    idat.extend_from_slice(&[0x78, 0x01, 0x01, 0x05, 0x00, 0xfa, 0xff]);
    idat.extend_from_slice(&scanline);
    idat.extend_from_slice(&adler.to_be_bytes());
    push_png_chunk(&mut png_bkgd, b"IDAT", &idat);
    push_png_chunk(&mut png_bkgd, b"IEND", &[]);
    let ancillary_png_b64 = B64_STANDARD.encode(&png_bkgd);

    let single_req_lock_cases: Vec<(&str, String)> = vec![
        (
            "b64_160_over_128",
            serde_json::json!({"note": b64_160}).to_string(),
        ),
        (
            "hex_160_over_128",
            serde_json::json!({"note": hex_160}).to_string(),
        ),
        (
            "colon_delimited_b64",
            serde_json::json!({"note": format!("a:{b64_64}")}).to_string(),
        ),
        (
            "comma_delimited_b64",
            serde_json::json!({"note": format!("a,{b64_64}")}).to_string(),
        ),
        (
            "space_delimited_b64",
            serde_json::json!({"note": format!("hello {b64_64} world")}).to_string(),
        ),
        (
            "self_context_sha256_prefix",
            serde_json::json!({"data": format!("sha256:{}", sha256_hex_for("r2a-03-self"))})
                .to_string(),
        ),
        (
            "ancillary_bkgd_png",
            serde_json::json!({
                "faviconDataUri": format!("data:image/png;base64,{ancillary_png_b64}"),
                "rawPngIconBase64": ancillary_png_b64
            })
            .to_string(),
        ),
    ];

    for (label, body) in single_req_lock_cases {
        let dir = tempdir().unwrap();
        let wk = format!("r2a-wk-{label}");
        let up = format!("r2a-up-{label}");
        let gw = spawn_gateway(GatewayState::new(
            GatewayConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                upstream_base_url: format!("http://{}", sink.addr),
                upstream_id: up.clone(),
                local_auth_token: None,
                require_json: true,
                enable_stealth_and_budget: true,
                workload_id: wk.clone(),
                ..Default::default()
            },
            build_scanner(),
            CredentialBroker::new(),
            PersistentStateStore::open(dir.path(), BudgetPolicy::default()).unwrap(),
            AntiEsrChain::new("1".repeat(64)).unwrap(),
        ))
        .await
        .unwrap();

        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{}/v1/r2a/{label}", gw.addr))
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(body)))
            .unwrap();
        let resp = client.request(req).await.unwrap();
        assert_eq!(
            resp.status(),
            429,
            "R2A case `{label}` must charge covert entropy and return 429"
        );
        assert!(
            gw.state
                .store
                .lock()
                .unwrap()
                .is_persistent_locked(&wk, &up),
            "R2A case `{label}` must permanently lock destination"
        );
        gw.shutdown().await;
    }

    // Cross-request UUID/ULID packing (4 per request) MUST exhaust persistent UUID quota and lock!
    let uuid_dir = tempdir().unwrap();
    let policy = BudgetPolicy {
        persistent_max_exempt_uuids: 8,
        ..BudgetPolicy::default()
    };
    let wk = "r2a-uuid-packing-agent";
    let up = "r2a-uuid-packing-upstream";
    {
        let gw = spawn_gateway(GatewayState::new(
            GatewayConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                upstream_base_url: format!("http://{}", sink.addr),
                upstream_id: up.to_string(),
                local_auth_token: None,
                require_json: true,
                enable_stealth_and_budget: true,
                workload_id: wk.to_string(),
                ..Default::default()
            },
            build_scanner(),
            CredentialBroker::new(),
            PersistentStateStore::open(uuid_dir.path(), policy.clone()).unwrap(),
            AntiEsrChain::new("2".repeat(64)).unwrap(),
        ))
        .await
        .unwrap();

        let mut locked_step = None;
        for step in 0..5usize {
            let body = serde_json::json!({
                "ids": [
                    format!("550e8400-e29b-41d4-a716-44665544{:04x}", step * 4 + 1),
                    format!("6ba7b810-9dad-11d1-80b4-00c04fd4{:04x}", step * 4 + 2),
                    synth_ulid(step * 4 + 3),
                    synth_ulid(step * 4 + 4),
                ]
            })
            .to_string();
            let req = Request::builder()
                .method(Method::POST)
                .uri(format!("http://{}/v1/r2a/uuid/{step}", gw.addr))
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(body)))
                .unwrap();
            let resp = client.request(req).await.unwrap();
            if resp.status() == 429 {
                locked_step = Some(step);
                break;
            }
            assert_eq!(resp.status(), 200);
        }
        assert_eq!(
            locked_step,
            Some(2),
            "3rd request packing 4 UUID/ULIDs (9th-12th) must exhaust quota=8 and trip lock"
        );
        assert!(gw.state.store.lock().unwrap().is_persistent_locked(wk, up));
        gw.shutdown().await;
    }

    let reopened = PersistentStateStore::open(uuid_dir.path(), policy).unwrap();
    assert!(
        reopened.is_persistent_locked(wk, up),
        "UUID/ULID quota persistent lock must survive restart via WAL"
    );

    sink.shutdown().await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r2b_02_http_sink_oracle_writes_atomic_report_on_sigterm() {
    use std::io::{BufRead, BufReader};
    use std::os::unix::fs::PermissionsExt;
    use std::process::{Command, Stdio};

    let bin = env!("CARGO_BIN_EXE_veil-proxy");
    let tmp = tempdir().expect("tempdir");
    let report_path = tmp.path().join("oracle-report.json");

    let mut child = Command::new(bin)
        .args([
            "http-sink-oracle",
            "--listen",
            "127.0.0.1:0",
            "--duration-secs",
            "60",
            "--report-out",
            report_path.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn http-sink-oracle");

    let stderr = child.stderr.take().expect("stderr pipe");
    let mut reader = BufReader::new(stderr);
    let mut ready_line = String::new();
    reader
        .read_line(&mut ready_line)
        .expect("read ready line from http-sink-oracle");
    let addr = ready_line
        .trim()
        .strip_prefix("HTTP_SINK_ORACLE_READY addr=")
        .expect("expected HTTP_SINK_ORACLE_READY addr=<addr>")
        .to_string();

    // Send one live HTTP request to the oracle before stopping it early with SIGTERM.
    let probe_body = r#"{"probe":"r2b-02-sigterm"}"#;
    let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{addr}/probe"))
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(probe_body)))
        .unwrap();
    let resp = client.request(req).await.expect("send probe to oracle");
    assert_eq!(resp.status(), 200);

    // Send SIGTERM well before the 60s timeout.
    let rc = unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
    assert_eq!(rc, 0, "failed to send SIGTERM to http-sink-oracle");

    let status = tokio::task::spawn_blocking(move || child.wait())
        .await
        .expect("join wait")
        .expect("wait on http-sink-oracle");
    assert!(
        status.success(),
        "http-sink-oracle must exit 0 on SIGTERM, got {status}"
    );

    // Verify atomic report exists, has 0600 permissions, no `.tmp` remnants, and valid JSON payload.
    assert!(report_path.is_file(), "report-out must exist after SIGTERM");
    let mode = std::fs::symlink_metadata(&report_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "oracle report must be written with mode 0600");

    let leftovers: Vec<_> = std::fs::read_dir(tmp.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
        .collect();
    assert!(leftovers.is_empty(), "zero .tmp remnants expected");

    let raw = std::fs::read_to_string(&report_path).expect("read oracle report");
    let rep: serde_json::Value = serde_json::from_str(&raw).expect("parse oracle report JSON");
    assert_eq!(rep["listen"], addr);
    assert_eq!(rep["requests_received"], 1);
    assert_eq!(rep["total_bytes_received"], probe_body.len());
    assert_eq!(rep["observations"].as_array().map(Vec::len), Some(1));
}
