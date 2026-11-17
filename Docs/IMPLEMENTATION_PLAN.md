# 実装計画

最終到達点: Phase 7を含む[完成条件G01〜G19](GOAL.md)。Phase 1は最初の中間到達点。

| Phase | 実装対象 | フェーズの合格条件 | 状態 |
| --- | --- | --- | --- |
| 0 | 公式仕様調査、USB/AP/NAT/pf/特権・署名・libpcap/mitmproxyの技術検証 | 実現方式と制約、実機で確認済み／未確認の証拠が揃う | 調査開始 |
| 1 | SwiftUI、Setup Wizard、動的Discovery、Gateway/Capture、PCAP、安全停止 | 実機の疎通・取得・保存・停止後共有と障害復旧 | 基盤を実装中・実機ゲート未達 |
| 2 | mitmproxy、透過HTTP/HTTPS、CA、WebSocket、Flow/HAR | 許可端末の実通信解析・保存・復号不能時の表示 | 未着手 |
| 3 | Structure/Sequence、Breakpoints、Rewrite、Map、Throttle | 条件適用・中断・編集・優先順位・ループ防止・帯域/遅延試験 | 未着手 |
| 4 | Repeater、Decoder、Comparer、Site Map、Intruder、Passive Scanner | 履歴・変換・比較・レート制限・停止・検出根拠 | 未着手 |
| 5 | Cloud/Local AI、Assistant、Traffic Analysis、Reports | 各Provider接続、マスキングと送信承認、根拠付き出力と評価 | 未着手 |
| 6 | MCP Server/Client、Tool Permissions、Audit、Agent | クライアント相互接続、外部ツール分離、操作承認、注入対策 | 未着手 |
| 7 | Active Scanner、QUIC、パケット障害、性能・復旧・配布 | 安全スコープ、M2長時間実測、対応OS確認、署名公証・文書 | 未着手 |

## 直近のタスク

- [x] 開発環境を調べる: macOS 27.2.1 / arm64 / Xcode 27.2 / Swift 6.4.2 / Python 3.11.3。
- [x] 既存フォルダを調べ、既存アプリが存在しないことを確認。
- [x] 原仕様、完成ゴール、要件、設計方針、実装計画を保存。
- [x] NetworkISPR-Mac専用ローカルGit（main）と非公開GitHub `nanonigit/NetworkISPR-Mac` を接続し、初回pushを確認。
- [x] Apple・mitmproxy・libpcap・pfの一次資料を整理し、Phase 0の検証表を作る（PHASE0_EVIDENCE.md）。
- [x] Lazywebでネットワーク状態表示の参考を調べ、UI_DESIGN.mdへ反映。ネイティブウィザードの直接的な証拠は弱いことも記録。
- [x] Core/SwiftUIアプリのSwift Packageと最初のDiscoveryテストを作る。
- [x] 読み取り専用の環境検出と初回ウィザードをビルド・起動する。
- [ ] キャプチャ、PCAP保存、権限・安全停止・復旧を実装する。
- [ ] 実機変更内容をレビュー可能にし、必要な承認を得て実機統合試験を行う。

## 現在の残件

- 取得処理のドライバーを分離し、保存・ドロップ・停止・ローテーション・エラーの自動テストを追加する。現状のCaptureEngineの行カバレッジは低い。
- iPhone識別の曖昧性と手動選択、USB経路を指定した疎通試験、DHCP/NAT・接続機器の観測を実装する。
- 特権ヘルパーの署名検証・狭いXPC・権限・所有状態ジャーナルを実装する。Developer IDが未設定。
- ファイル選択からのPCAP読込も確認済み。自動操作でGo Toから隠しフォルダへ移動する操作は確認できず、通常のフォルダ選択で検証した。初回選択先・キーボード操作を引き続き改善する。
- IPv6拡張ヘッダー、DNS/TLS/QUICメタデータ、TCPフロー、SQLiteを追加する。

## 各フェーズの進め方

調査 → 要件 → 設計 → 実装タスク → 実装 → テスト → 改善の順に進める。実装後はレビュー、対象テスト、ビルドを行い、証拠と残件を記録する。原仕様に挙げた未実装機能を完成扱いにしない。
