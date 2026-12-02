# NetworkISPR Mac

[English](README.md)

<img src="Resources/Branding/NetworkISPR-Icon.png" width="128" alt="NetworkISPR Macのアプリアイコン">

MacBookとiPhone USB上流回線で持ち運べるネットワーク解析・セキュリティ検証環境を作るmacOSネイティブアプリ。Swift/SwiftUIで開発し、ブラウザやElectronは使用しません。

## 製品のゴール

Phase0〜7を完成させ、MacBook Air M2/16GB・macOS14以降で使える署名・公証済みアプリとして配布します。Phase1 Gateway/Captureは中間到達点です。完成条件の正本は[G01〜G22](Docs/GOAL.md)。

目標トポロジーであり、一連の実機検証はまだ完了していません。

```text
許可された検証機器 → MacのWi-Fi AP → MacのDHCP/NAT・解析 → iPhone USB → Internet
```

主要用途は、IoTブラックボックス解析、AIとソースコードを照合する開発・セキュリティ検証、持ち運べる独立検証ネットワークです。後続フェーズにはHTTP/HTTPS解析、通信編集、セキュリティ機能、クラウド/ローカルAI、機器別の通信学習・異常候補、MCP ServerとClientの両方を含みます。

## 現在の開発版（Phase 1〜7 コア機能実装済み・実機受入/署名待ち）

- **Phase 1（Gateway/Capture 基盤）**: 読取専用の回線検出、4段階の設定案内、USB候補の明示選択、回線指定IPv4 HTTPS試験、classic PCAP読込・保存・ローテーション（32MiB / 256MiB上限）、特権ヘルパー実行ファイル・XPC/署名検証、日本語/英語/OS言語の即時切替。
- **Phase 2（SQLite + mitmproxy + HAR/CA）**: スレッドセーフなSQLiteフロー保存（WAL・検索・保持期限・容量上限）、既定機密マスク付きHAR 1.2入出力、専用CA証明書の検査/書き出し、`mitmdump` ブリッジ＆**HTTP Flows**画面（`mitmproxy 12.3.1` でのローカルHTTP・Rewrite・CA自動生成を実疎通確認済み）。
- **Phase 3（トラフィック操作）**: **Sequence / Structure** 階層ツリー切替、優先順位付き **Rewrite**、**Map Local**、**Map Remote**（自己ループ・最大ホップ防止付き）、**Breakpoints**、**Throttling** プリセット（**Traffic Rules**画面）。
- **Phase 4（セキュリティ検証ツール）**: **Repeater**（履歴付き）、**Intruder**（承認Host限定・件数/RPS上限・緊急停止）、**Decoder**（URL/Base64/Hex/HTML/SHA-256/JWT）、**Comparer**（行差分）、**Site Map**、**Passive Scanner**（根拠Flow ID付き）。
- **Phase 5 & G20（AI・機器ベースライン）**: Cloud 4系統（OpenAI/Anthropic/Gemini/互換）＋Local 4系統（Ollama/LM Studio/MLX/llama.cpp）、Keychain APIキー保存、Cloud送信承認ゲート・機密マスク、機器別正常通信ベースライン学習（学習不足の明示・無断更新禁止）＆異常候補検出、根拠ID付き日英レポート（**AI & Baseline**画面）。
- **Phase 6（MCP Server/Client・Agent）**: JSON-RPC 2.0 `stdio` MCP Server（`stdout`/`stderr`厳密分離、注入対策の出力分離、Flow ID単位の単発/時限アンマスク承認、Read-Only/Active境界、JSONL監査ログ）および外部MCPクライアント許可リスト/承認ゲート（**MCP & Agent**画面）。
- **Phase 7（Active Scanner・プロキシ層障害シミュレーション・QUIC）**: 初期無効の **Active Scanner**（承認スコープ限定・リダイレクト自動追従禁止・レート/件数上限・緊急停止）、対象Host/Path限定＆一発全解除付きのプロキシ層 **障害シミュレーション**（遅延ジッター・502ドロップ・RST/フロー終了）、QUIC v1/v2ヘッダー解析および対応範囲表。

### 現状の未検証事項（Batch B8 残件）

全コア機能・SwiftUI画面・単体テスト（**147件 GREEN**）と `.app` バンドルビルドは完了していますが、最終リリース受入は**未完了**です：
- `BLK-01` / `BLK-03`: Developer ID署名、特権ヘルパーのSMAppService登録、公証済み配布は署名証明書準備後に実施。
- `BLK-02`: 対象端末 → Mac Wi-Fi AP → iPhone USB の実機E2E疎通（IPv6プロキシバイパス・DoH/DoT検知含む）は未検証。
- `BLK-04`: `mitmdump` のローカルHTTP疎通・Rewrite・CA生成は確認済み。CA信頼済み実端末でのHTTPS/WebSocket実疎通が残件。
- 後回し項目およびM2長時間負荷試験（`TD-01`〜`TD-10`）は [Technical Debt & Blocker Backlog](Docs/TECHNICAL_DEBT_BACKLOG.md) で管理しています。OpenVPNは不要とし、組込み予定はありません。

## ビルドと起動

Xcodeを用意し、以下を実行します。

```sh
bash Scripts/build-app.sh
open 'build/NetworkISPR Mac.app'
swift test --enable-code-coverage
```

言語とアイコンの確認には梱包した.appを使用してください。SwiftPM実行ファイルの直接起動はメインバンドルが異なるため、一部の固定UIが翻訳されない場合があります。ビルドは開発用ad hoc署名で、公証済み配布物ではありません。ヘルパーを梱包しても、登録・有効化は行いません。

対象はApple Silicon・macOS14以降です。DockerやVPNクライアントは必須ではありません。ホストのネットワーク変更、ヘルパー導入、CA信頼変更は明示承認の対象です。管理または検証許可のある機器のみを対象とします。

## ドキュメント

仕様書の多くは現在日本語です。ユーザーガイドと一部の設計判断には日英両版があります。

- [ユーザーガイド — 日本語](Docs/USER_GUIDE.md) / [English](Docs/USER_GUIDE.en.md)
- [ゴールと完成条件](Docs/GOAL.md)
- [ユーザー提供の原仕様](Docs/MASTER_PROMPT.md)
- [要件](Docs/REQUIREMENTS.md)、[アーキテクチャ](Docs/ARCHITECTURE.md)、[実装計画](Docs/IMPLEMENTATION_PLAN.md)
- [セキュリティ](Docs/SECURITY.md)、[テスト計画](Docs/TEST_PLAN.md)、[検証結果](Docs/TEST_RESULTS.md)
- [環境の証拠](Docs/PHASE0_EVIDENCE.md)、[承認済み実機変更](Docs/LOCAL_ENVIRONMENT_CHANGES.md)
- [USB試験](Docs/UPLINK_VERIFICATION.md)、[ヘルパー署名](Docs/HELPER_TRUST.md)、[取得サービス](Docs/HELPER_CAPTURE.md)、[クライアント](Docs/HELPER_CLIENT.md)
- [通信学習 — 日本語](Docs/BEHAVIOR_BASELINE.ja.md) / [English](Docs/BEHAVIOR_BASELINE.md)
- [VPN判断 — 日本語](Docs/DECISIONS/0001-vpn-ingress.ja.md) / [English](Docs/DECISIONS/0001-vpn-ingress.md)
- [UI調査](Docs/UI_DESIGN.md)、[アプリアイコン](Docs/APP_ICON.md)

README.mdとREADME.ja.mdを同時に更新することを開発ルールにしています。
