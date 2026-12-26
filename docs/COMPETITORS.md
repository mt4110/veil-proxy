# veil-proxy 競合と代替の調査

調査日：2026年10月8日。公式ドキュメントと所有者の公開リポジトリを確認した机上比較。動作・性能・検出精度の比較試験はM0で行う。

## 比較

| 候補 | 公式資料で確認できた機能・状態 | veil-proxyとの関係と評価点 |
| --- | --- | --- |
| [PasteGuard](https://github.com/sgasser/pasteguard)（旧llm-shield） | ローカル・セルフホストのプライバシープロキシ。秘密とPIIのマスキング、機密入力のローカルLLMへのRoute Mode、API接続先変更。Apache-2.0 | 最も近い直接競合。独自開発前に代替評価する。対象クライアント、ログ設定、導入資源、遮断動作を調べる |
| [LiteLLM Guardrails](https://docs.litellm.ai/docs/proxy/guardrails/quick_start) | AIゲートウェイへのガードレール統合。[秘密検出・マスキング](https://docs.litellm.ai/docs/proxy/guardrails/secret_detection)はEnterprise-onlyと明記 | ルーティング基盤を自作する必要があるかを比較する。必要機能ごとのOSS／Enterprise境界を確認する |
| [LiteLLM Sensitive Data Routing](https://docs.litellm.ai/docs/proxy/guardrails/sensitive_data_routing) | ローカルの正規表現・キーワード検査でオンプレミスモデルへ振り分け。検出後のセッション固定も提供 | 機密入力の振り分けも既存機能。公式説明では遮断・マスキングではなくrerouteなので、Ollamaなしの遮断要求は別に評価する |
| [Cloudflare AI Gateway DLP](https://developers.cloudflare.com/ai-gateway/features/dlp/) | リクエストと応答のテキスト検査。AI Gateway方式ではTLS復号設定不要。[設定資料](https://developers.cloudflare.com/ai-gateway/features/dlp/set-up-dlp/)にFlag／Blockを記載 | 管理型の代替。Cloudflareへ到達する前の端末内検査とは信頼境界が異なる。応答DLP時はSSE全体をバッファするため待ち時間も評価する |
| [LLM Guard](https://github.com/protectai/llm-guard) | Secrets、Anonymizeなどのスキャナを持つPythonツールキット。2026年7月9日にアーカイブされ、保守終了と明記。MIT | 実装の参考候補。新規製品の中核依存には保守リスクがある。現在も保守中の製品として扱わない |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | Git、ファイル、stdinの秘密検出。ルール、ログのredact、タイムアウトの設定。MIT | 完成したAIゲートウェイではない。Go側で既存検知を使う候補。利用API・ライセンス・完全検査の判定・誤検知を別途確認する |
| [Presidio](https://github.com/data-privacy-stack/presidio) | PIIの検出・匿名化を行うSDK。NER、正規表現、カスタム認識器。旧Microsoft URLから新組織へ移転。MIT | 汎用PII拡張の部品候補。APIキー中心の初期範囲には導入しない。公式資料も全機密情報の検出を保証しないと明記 |

機能の有無だけでは採用判断できない。競合自身の安全・速度の表現を、実測やセキュリティ保証として引用しない。プラン料金、全OSの配布、最新バージョンの脆弱性、対象クライアントの動作はこの比較では確定していない。

## 調査からの判断

追加調査では[LiteLLMのPresidio連携](https://docs.litellm.ai/docs/proxy/guardrails/pii_masking_v2)にBLOCK、言語設定、カスタム認識器があることを確認した。PasteGuardも多言語PIIを掲げている。両者の日本語性能は未測定。「英語ベースなので日本語には弱い」を結論にせず、日本語の標準設定と実用的な設定追加を別々に比較する。詳しい方法は[追加提案の分析](DECISION_REVIEW.md)を参照する。

独自性の中心を「ローカルAIとクラウドAIを振り分ける」に置くのは弱い。PasteGuardとLiteLLMの公式資料がその機能を既に示している。開発を続けるなら、低い導入負担、検査失敗時の遮断、対応クライアントでの安定動作に具体的な不足があることを示す必要がある。

Cloudflareは必須インフラではない。端末外へ送る前に検査する要件では、ローカルゲートウェイが候補になる。一方、組織の一元管理を優先する利用者には管理型サービスが代替になる。

## M0で比較する方法

最初の比較対象はPasteGuardとLiteLLM。まず文書・構成レビューで絞り、必要なら利用者の許可範囲でローカル評価する。大量の候補を同時に導入しない。

検知部品とゲートウェイの価値を分離する。日本語検知だけに不足がある場合は、veil検査を既存ゲートウェイへ統合する案も代替に含める。M0の上限案は最大1作業日で、未完了は未判定とする。

| 評価項目 | 残す証拠 |
| --- | --- |
| 日常のクライアントに接続できるか | 製品・拡張・API・版、変更した設定、戻す手順、合成入力の結果 |
| ローカルLLMなしで遮断できるか | 検出・検査エラー・未対応入力の送信先と結果 |
| 検査前に上流へ届いていないか | ローカル受信スタブの本文・受信件数・時間、必要なら通信記録 |
| ログに原文やキーが残るか | アプリ、コンテナ、DB、エラー出力の保存設定と合成マーカーの確認 |
| 軽いPCで常用できるか | 実行環境、導入依存、メモリ、入力条件別の追加待ち時間 |
| 誤検出後に作業へ戻れるか | 通常コード／ダミー値での結果、修正・再送の手順 |
| 日常で維持したいか | 手作業との差、迂回したくなる場面、継続利用理由 |

比較結果には候補の版・設定・OS・入力セットを固定して記載する。受入可能な待ち時間と導入負担は、対象の利用場面から評価前に決める。任意の閾値やテスト数で製品価値を代用しない。

## 関連する一次資料

- [Ollama OpenAI compatibility](https://docs.ollama.com/api/openai-compatibility)：対象エンドポイントとフィールドの互換性を確認する入口。
- [Go httputil ReverseProxy](https://pkg.go.dev/net/http/httputil#ReverseProxy)：Go標準機能のリバースプロキシ候補。

上記資料の確認は、veil-proxyとの統合確認や依存採用を意味しない。
