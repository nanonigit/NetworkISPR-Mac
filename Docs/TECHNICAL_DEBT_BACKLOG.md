# Technical Debt & Blocker Backlog

基本機能を一通り動かすことを最優先とし、時間のかかるブロッカーや軽微な未解決事項・後回し可能な品質改善をここに集約する。
必須機能の実装残件と受入証拠は [Feature Completion Matrix](FEATURE_COMPLETION_MATRIX.md) を正とし、本書では外部条件と後回し可能な改善を追跡する。

## 1. External / Environment Blockers（解決待ち・独立機能の実装は継続）

| ID | 関連 | 内容 | 現状・ブロッカー理由 | 再開条件 / 次のアクション |
| --- | --- | --- | --- | --- |
| BLK-01 | G01, G15 (Phase 1/7) | 特権ヘルパーの実署名・SMAppService登録・実機ライブ取得 | Developer ID / 有効な署名証明書が未準備（ad hoc署名は設計通り拒否）。コード・IPC・クライアントパイプライン・単体テストは実装済み | 署名証明書の準備後に署名・登録・実機ライブ取得とpf共存を検証 |
| BLK-02 | G02, G04, G22 (Phase 1) | 対象端末 → Mac Wi-Fi AP → iPhone USB の実機エンドツーエンド疎通・停止後継続確認 | Mac単体でのiPhone USB IPv4 HTTPS疎通は確認済み。対象端末込みのAP経路と実機キャプチャ検証が残件 | 対象端末・iPhone接続環境で実機受入試験を実施（**IPv6プロキシバイパス/リーク確認**および**DoH/DoTバイパス検知**を受入項目に含める） |
| BLK-03 | G01, G19 (Phase 7) | 公証（Notarization）・配布物検証・対応OS別起動確認 | Developer ID未準備および基本機能未完のため後回し | 全コア機能完成・署名準備後に一括実施 |
| BLK-04 | G06 (Phase 2) | `mitmdump` による実端末HTTPS/WSプロキシ統合試験 | `mitmproxy 12.3.1`（`~/.local/bin/mitmdump`）導入済み。ローカルでの **HTTP/Rewrite、HTTPS復号（`tls_state=decrypted`）、WebSocketフレーム取得、プロキシ層障害シミュレーション（502ドロップ＆即時Off復帰）、CA自動生成** まで実機スモーク確認済み。外部実端末（iOS/IoT）にCAを導入してのAP経由実疎通のみ残件 | 外部許可端末にCAを導入しAP経由でHTTPS/WS実疎通を確認 |

## 2. Deferred Technical Debt & Polish（基本機能完成後に実施）

| ID | 関連 | 内容 | 優先度（完成後） | メモ |
| --- | --- | --- | --- | --- |
| TD-01 | G05 | IPv6拡張ヘッダー・DNS/TLS/QUIC詳細メタデータ・TCPフロー再構築の拡充 | 中 | 現在の基本パース・PCAP読み書きは稼働済み |
| TD-02 | G05, G17 | PCAPファイル選択の初回ディレクトリ改善・隠しフォルダ遷移・キーボード操作改善 | 低 | 通常フォルダ選択での読込は確認済み |
| TD-03 | G17, G21 | 全画面のUI/UX微調整（Simple/Advanced切替・ダークモード・翻訳抜け監査） | 完了 | Simple/Advanced切替・外観切替（System/Light/Dark）・日英翻訳キー同期・DevelopmentView最新化を実装・テスト済み |
| TD-04 | G16 | M2 / 16GBでの8時間連続動作・CPU/メモリ/ドロップ率の実測とチューニング | 高（リリース前） | 基本機能完成後に再現可能な負荷条件で計測 |
| TD-05 | G18 | 高度なQUIC解析およびパケットレベル障害シミュレーションの対応範囲拡張 | 低 | 実現可能範囲の整理と未対応制約の明示を優先 |
| TD-06 | G03 | iPhone識別の曖昧性エッジケース改善・DHCP/NAT接続機器一覧の精緻化 | 中 | 手動選択とUSB疎通試験は実装済み |
| TD-07 | G18 | QUIC（UDP/443）遮断によるTCP/HTTPSフォールバック強制トグル | 中 | 基本機能完成後にpf/プロキシ層と連携して追加 |
| TD-08 | G06 | TLSハンドシェイク失敗（`bad_certificate` / `unknown_ca` 等）からの「TLS Pinning疑いホスト」自動抽出 | 完了 | `TLSPinningDetector`＋HTTP Flows画面の疑いホスト一覧シートを実装・テスト済み |
| TD-09 | G05, G06 | PCAP（B1）↔ HTTP Flows（B2）の 5-tuple＋UTC時刻による相互リンク | 完了 | `TrafficCorrelator`＋HTTP Flows概要タブから該当Packetへのワンクリックジャンプを実装・テスト済み |
| TD-10 | G05, G16 | PCAP 256MiB上限の「停止／リングバッファ上書き」モード切替 | 完了 | `PCAPStorageLimitMode`（`stopAtLimit` / `ringBufferOverwrite`）を `CaptureEngine`・Dashboard UIへ実装・テスト済み |

## 3. Security Exit Criteria（B8を閉じる前に必須）

| ID | 関連 | 内容 | 現状・理由 | 再開条件 / 次のアクション |
| --- | --- | --- | --- | --- |
| SEC-01 | G25, G26 | 同一ユーザーの別プロセスからのポリシー改ざん防止 | 現在の保管はApplication Support内のJSON。0700/0600権限とflockは他ユーザーのアクセスと並行更新を制御するが、同じUIDのMCPプロセスがファイルを直接変更することを防がない。 | 署名済みXPC管理サービスまたは同等のOS保護領域へ保管を移し、呼び出し元検証・改ざん拒否・復旧の受入テストを行う。Developer ID署名準備（BLK-01）も必要。 |
| SEC-02 | G23, G27 | 管理画面と全Decision Pointへの反映 | 日英の概要・ルール・承認・監査画面、プロファイル編集、承認追加/編集/取消しを実装。Flow削除、期限切れFlow/PCAPリングバッファ削除、HAR/CA出力、ライブ取得とPCAP/HAR読込に加え、Traffic Rules/機器別ベースライン保存、ProxyのTLS/初回CA生成、USB HTTPS検証を共通ポリシーへ接続。保存は既存の`trafficAnalysis`設定を使い、Ask/Denyで既存データを保持する。Fault Simulation緊急解除を常時利用可能にし、保存失敗時のProxy停止も実装。複数前提のAsk/Denyは実行前に止まり、単発承認を消費しない。実画面・実OS認証は未検証で、ネットワーク、ヘルパー、隔離、保存時暗号化、一部監査操作への接続が残る。HTTPフロー保持設定と受信時の自動整理は実装済みで、実データを使った管理者認証と削除の受入が残る。MCP監査ログの追記は共通の記録設定、0600の保存権限、失敗通知に接続済み。MCP監査履歴は更新時にログ末尾を再読込する。既定MCP監査ログの個別削除をCLIに接続し、macOS管理者認証・操作別ポリシー・明示確認を要求する。指定日数による期限切れ削除もCLIから個別の認可スコープで実行可能。保持期間は管理者がCLIで保存でき、既定ログへの追記時にAllowであれば24時間ごとに適用する。管理画面に保持日数設定、期限切れ削除、個別履歴の削除を実装し、日本語画面で入力と削除確認を検証済み。概要画面の接続状況表示には今回のDecision Point追加を反映していない文言が残る。 | 管理者認証プロンプトと日英画面を実操作で検証し、一覧の未接続操作へ機能単位で判定を接続して、Allow/Ask/Deny・失敗・復旧を試験する。MCP監査ログの管理画面で、英語表示、自動整理、実ログ削除と管理者認証を実機で確認する。削除確認に対象を明記し、既存のポリシー履歴専用の確認操作でMCPログを消さない。Lazywebの利用可能な調査根拠を得てから概要画面の古い適用状況文言を更新する。 |
