# veil-proxy (`v0.1.0-alpha.1`)

`veil-core`（[`mt4110/veil-rs`](https://github.com/mt4110/veil-rs) `rev=b452e3b`）をインプロセス直結した、Pure Rust 製・常駐型ローカル DLP ゲートウェイおよび Lv 6 検証リファレンスです。

> **ステータス（`v0.1.0-alpha.1`）と範囲・制約**:
> - 本リリースは **ローカル HTTP/1.1 ループバック専用 MVP および Lv 6 検証リファレンス実装** です。
> - 上流への HTTPS/TLS クライアント終端、SSE ストリーミング透過、外部設定ファイル駆動は現時点では未実装であり、本番 AI API へのドロップイン代替ではありません。
> - 全通信の保護や機密情報の完全検出を保証するものではなく、未認可の UDP/53・UDP/443 等は `veil-warden`（cgroup eBPF）や `veil-keeper`（AppArmor）と併用してカーネル層で遮断する前提です。
> - ライセンスは `MIT OR Apache-2.0`（[LICENSE-MIT](LICENSE-MIT) / [LICENSE-APACHE](LICENSE-APACHE)）です。

## 実装済みモジュール

| モジュール | 役割 |
| --- | --- |
| `src/scanner.rs` | `veil-core` インプロセス直結スキャナ（Fail-Closed、JSON Unicode エスケープ正規化、プロファイル切替：`full_default` / `no_unlabeled_pii` / `gateway_strict`） |
| `src/stealth.rs` | ステルス分割・難読化復元エンジン（スライディング窓連結、URL / Base64 / Base32 / Hex 再帰デコード、高エントロピー短片検知） |
| `src/persistence.rs` | Append-Only ハッシュ連鎖 WAL によるクロスセッション永続来歴（ファイル SHA-256 汚染追跡）と持ち出し帯域予算・永続ロック |
| `src/broker.rs` | Credential Brokering（エージェント環境変数へ生秘密を渡さずダミー／ハンドルのみ配置し、許可宛先への送信直前に認証ヘッダを注入） |
| `src/amnesia.rs` | `XChaCha20-Poly1305` 暗号化一時領域とセッション終了時の鍵ゼロ化・破棄（`revoked_confirmed`） |
| `src/anchor.rs` | Anti-ESR プロキシ入出力 Ed25519 ハッシュ連鎖署名と 3/4 BFT クォーラムアンカー検証（正常 `PASS` / 改ざん・不正中継 `FAIL` / アンカー欠落 `UNKNOWN`） |
| `src/keeper.rs` | `veil-keeper` ホワイトリスト型 AppArmor プロファイル生成（許可ソースディレクトリ外および `.git/config`, `.git/hooks`, `build.rs`, `.cargo/config.toml`, `package.json`, `.vscode/tasks.json`, `Makefile` 等の書込拒否、任意で `network inet dgram` 拒否） |
| `src/gateway.rs` | ループバック専用常駐 HTTP/1.1 ゲートウェイ（`hyper 1.5` / `tokio`） |
| `src/bench_m3.rs` | `C-05`〜`C-08` 検証スイート（独立 DNS Sink・Cross-Session・3 ペースステルス分割・常駐性能/FP/Anti-ESR） |

## CLI サブコマンド

```bash
# 常駐ループバック DLP ゲートウェイを起動
cargo run --release -- serve \
  --listen 127.0.0.1:18080 \
  --upstream http://127.0.0.1:19000 \
  --state-dir ./veil-proxy-state \
  --profile gateway_strict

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
