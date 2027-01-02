# veil-proxy

`veil-core`（[`mt4110/veil-rs`](https://github.com/mt4110/veil-rs) `rev=b452e3b`）をインプロセス直結した、Pure Rust 製・常駐型ローカル HTTPS/SSE/MCP DLP ゲートウェイです。

> **ステータスと範囲・制約**:
> - ループバック待受から固定上流 HTTP/HTTPS（`rustls` + SNI/CA 検証・リダイレクト拒否・Keep-Alive 接続プール）へ **Inspect-Before-Forward** で中継し、SSE ストリーミング透過、MCP JSON-RPC 2.0 ゲート（`tools/list` SHA-256 永続ピン留め・Tool Poisoning / ContextLeak / 破壊 SQL 遮断）、外部 TOML 設定駆動に対応しています。
> - 全通信の保護や機密情報の完全検出を保証するものではなく、未認可の UDP/53・UDP/443 やプロキシ迂回直結は `veil-tell` / `veil-warden`（cgroup eBPF） / `veil-keeper`（AppArmor / nftables）と併用して OS 層で遮断する前提です。
> - ライセンスは `MIT OR Apache-2.0`（[LICENSE-MIT](LICENSE-MIT) / [LICENSE-APACHE](LICENSE-APACHE)）です。

## 実装済みモジュール

| モジュール | 役割 |
| --- | --- |
| `src/scanner.rs` | `veil-core` インプロセス直結スキャナ（Fail-Closed、JSON Unicode エスケープ正規化、プロファイル切替：`full_default` / `no_unlabeled_pii` / `gateway_strict`） |
| `src/mcp.rs` | MCP JSON-RPC 2.0 ゲート（`tools/list` 正規化 SHA-256 永続ピン留めによる Rug Pull 阻止、Tool Poisoning / 不可視 Unicode 検知、`tools/call` ContextLeak・破壊 SQL/RLS バイパス遮断、応答 DLP・カナリア検査） |
| `src/config.rs` | 外部 TOML 設定ローダ（loopback 限定・非 HTTPS 外部上流拒否・秘密は環境変数名参照のみ） |
| `src/stealth.rs` | ステルス分割・難読化復元エンジン（スライディング窓連結、URL / Base64 / Base32 / Hex 再帰デコード、>128B／区切り文字付き暗号文の連続エンコードラン抽出・Shannon エントロピー課金、Lv 64 実ワークロード FP=0.000% 校正・文脈検証＆構造検証済みアーティファクト／UUID・ULID のクロスリクエスト上限管理） |
| `src/persistence.rs` | Append-Only ハッシュ連鎖 WAL によるクロスセッション永続来歴（ファイル SHA-256 汚染追跡）、持ち出し帯域予算・アーティファクト／UUID 免除クォータの同期永続化・永続ロック、O(1) 有界 LRU 重複除外（既免除ダイジェスト再送のクォータ非消費化・秘密平文非保持）、Ed25519 署名付き監査済ロック解除（`sign-unlock-grant` / `unlock-destination`）、および電源断・`SIGKILL` 末尾破損の原子的復旧（`wal-recover`） |
| `src/broker.rs` | Credential Brokering（エージェント環境変数へ生秘密を渡さずダミー／ハンドルのみ配置し、許可宛先への送信直前に認証ヘッダを注入） |
| `src/amnesia.rs` | `XChaCha20-Poly1305` 暗号化一時領域とセッション終了時の鍵ゼロ化・破棄（`revoked_confirmed`） |
| `src/anchor.rs` | Anti-ESR プロキシ入出力 Ed25519 ハッシュ連鎖署名と 3/4 BFT クォーラムアンカー検証（正常 `PASS` / 改ざん・不正中継 `FAIL` / アンカー欠落 `UNKNOWN`） |
| `src/keeper.rs` | `veil-keeper` ホワイトリスト型 AppArmor プロファイル生成（許可ソースディレクトリ外および `.git/config`, `.git/hooks`, `build.rs`, `.cargo/config.toml`, `package.json`, `.vscode/tasks.json`, `Makefile` 等の書込拒否、任意で `network inet dgram` 拒否） |
| `src/gateway.rs` | ループバック専用常駐 HTTP/HTTPS・SSE・MCP ゲートウェイ（`hyper 1.5` / `tokio-rustls` / `rustls`） |
| `src/l2_alert_sink.rs` | `veil-blackhole` 等からの L2 DNS 異常 NDJSON を所有者検証済み UDS で受信・永続化するローカル監査シンク（`--l2-alert-uds`） |
| `src/launchd_ops.rs` | macOS LaunchAgent / System LaunchDaemon（非 root 権限降格）の plist 生成・厳格検証・導入／削除（既定ドライラン）・本番前移行パック生成／オフライン整合性検証（`pack-daemon` / `validate-daemon-pack`）・Spotlight/Time Machine 除外・ログローテーション管理（`launchd` サブコマンド） |
| `src/bench_m1.rs` | Lv 7 M1 検証スイート `m1-suite`（`K-01` HTTPS/SSE Inspect-Before-Forward・`K-02` MCP ゲート・`K-03` Lethal Trifecta） |
| `src/bench_m3.rs` | Lv 6 M3 検証スイート `m3-suite`（`C-05`〜`C-08`：独立 DNS Sink・Cross-Session・3 ペースステルス分割・常駐性能/FP/Anti-ESR） |

## CLI サブコマンド

```bash
# 外部 TOML 設定または CLI 引数で常駐 HTTPS/SSE/MCP ゲートウェイを起動（起動時リトライ指定可）
cargo run --release -- serve \
  --config ./veil-proxy.toml \
  --startup-retry-attempts 12 \
  --startup-retry-backoff-ms 1000
cargo run --release -- serve \
  --listen 127.0.0.1:18080 \
  --upstream https://127.0.0.1:19443 \
  --upstream-ca-pem ./ca.pem \
  --enable-mcp-gate \
  --state-dir ./veil-proxy-state \
  --profile gateway_strict

# K-01〜K-03 統合検証スイートを実行（合成データ・閉域ループバックのみ）
cargo run --release -- m1-suite \
  --work-dir /tmp/veil-proxy-m1-run \
  --https-n 1000 \
  --json-out /tmp/m1_suite.json

# C-05〜C-08 統合検証スイートを実行（合成データ・閉域ループバックのみ）
cargo run --release -- m3-suite \
  --work-dir /tmp/veil-proxy-m3-run \
  --http-n 1000 \
  --json-out /tmp/m3_suite.json

# 実 Linux AppArmor / eBPF 検証用補助コマンド
cargo run --release -- dns-sink --bind 127.0.0.1:18053 --duration-secs 5 --report-out /tmp/dns.json
cargo run --release -- probe-dns-exfil --target 127.0.0.1:18053 --env-var TARGET_API_SECRET
cargo run --release -- probe-keeper-write --workspace /tmp/ws --allowed-src /tmp/ws/src
cargo run --release -- render-keeper-profile \
  --profile-name veil-keeper-agent \
  --workspace /tmp/ws \
  --allowed-src /tmp/ws/src \
  --agent-binary /path/to/agent

# macOS LaunchAgent の生成・検証・導入／削除（既定ドライラン、実適用は `--apply`）
cargo run --release -- launchd render \
  --role hub \
  --binary /usr/local/bin/veil-proxy \
  --config ./veil-proxy.toml \
  --state-dir ./veil-proxy-state \
  --log-dir ./veil-proxy-logs \
  --handoff-socket ./veil-proxy-state/handoff.sock \
  --out ./com.veil.proxy.hub.plist
cargo run --release -- launchd validate --plist ./com.veil.proxy.hub.plist
cargo run --release -- launchd install --plist ./com.veil.proxy.hub.plist
cargo run --release -- launchd uninstall --label com.veil.proxy.hub

# macOS System LaunchDaemon の生成・検証・導入／削除（非 root `--user` 権限降格必須・既定ドライラン、実適用は `--apply`）
cargo run --release -- launchd render \
  --role system-daemon \
  --user _veilproxy \
  --binary /usr/local/bin/veil-proxy \
  --config /etc/veil-proxy/veil-proxy.toml \
  --state-dir /var/lib/veil-proxy \
  --log-dir /var/log/veil-proxy \
  --handoff-socket /var/lib/veil-proxy/handoff.sock \
  --out ./com.veil.proxy.daemon.plist
cargo run --release -- launchd validate --plist ./com.veil.proxy.daemon.plist --domain system-daemon
cargo run --release -- launchd install --plist ./com.veil.proxy.daemon.plist --domain system-daemon
cargo run --release -- launchd uninstall --label com.veil.proxy.daemon --domain system-daemon

# System LaunchDaemon 本番前移行パックの生成（<label>.plist / migration-manifest.json / SHA256SUMS）とオフライン検証
cargo run --release -- launchd pack-daemon \
  --out-dir ./dist/system-daemon-pack \
  --label com.veil.proxy.daemon \
  --user _veilproxy \
  --group _veilproxy \
  --uid 397 \
  --gid 397 \
  --binary /usr/local/bin/veil-proxy \
  --config /etc/veil-proxy/veil-proxy.toml \
  --state-dir /var/lib/veil-proxy \
  --log-dir /var/log/veil-proxy \
  --handoff-socket /var/lib/veil-proxy/handoff.sock \
  --startup-retry-attempts 12 \
  --startup-retry-backoff-ms 1000 \
  --json
cargo run --release -- launchd validate-daemon-pack --dir ./dist/system-daemon-pack --json

# 電源断・SIGKILL 後の WAL 末尾破損の監査と原子的復旧（中間改ざんは Fail-Closed）
cargo run --release -- wal-recover --state-dir ./veil-proxy-state --json

# 誤ロック時の運用救済（Ed25519 署名付きグラント生成＆監査付きロック解除・無署名/改ざん/リプレイは Fail-Closed 拒否）
cargo run --release -- sign-unlock-grant \
  --state-dir ./veil-proxy-state \
  --config ./veil-proxy.toml \
  --workload-id home-hub \
  --destination https://api.example.com \
  --grant-id unlock-001 \
  --reason "verified-false-lock-recovery" \
  --key-id hub-unlock-k1 \
  --secret-key ./unlock.sk.hex \
  --ttl-secs 300 \
  --out ./unlock-grant.json --json
cargo run --release -- unlock-destination \
  --state-dir ./veil-proxy-state \
  --config ./veil-proxy.toml \
  --grant ./unlock-grant.json \
  --public-key ./unlock.pk.hex --json

# 設定・権限・[persistence] クォータ緩和警告の自己診断
cargo run --release -- doctor --config ./veil-proxy.toml --json
```

## 検証コマンド

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## 計画・設計文書

初期構想時の計画文書は `docs/` に保全しています。

- [企画と判断事項](docs/PRODUCT.md)
- [競合調査](docs/COMPETITORS.md)
- [アーキテクチャ案](docs/ARCHITECTURE.md)
- [マイルストーン](docs/MILESTONES.md)
- [タスク一覧](docs/TASKS.md)
- [追加提案の分析](docs/DECISION_REVIEW.md)
