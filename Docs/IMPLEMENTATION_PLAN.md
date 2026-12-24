# 実装計画

最終到達点: Phase 7を含む[完成条件G01〜G27](GOAL.md)。Phase 1は最初の中間到達点。3用途の実機検証と機器別の通信学習・異常候補検出、日本語/英語を含む。必須機能ごとの現在地・検証証拠・加重進捗は[Feature Completion Matrix](FEATURE_COMPLETION_MATRIX.md)を参照。

## 最短完成ロードマップ（Fast-Track実行順）

基本方針: 既存資産を最大限再利用し、署名待ち等のブロッカー（[TECHNICAL_DEBT_BACKLOG.md](TECHNICAL_DEBT_BACKLOG.md)）で止めずに、**独立して実装・検証できる主要機能をバッチ単位で一気に通し、一通り動く完成版を最短で作る**。

| Batch | 対象フェーズ / ゴール | まとめて実装する主要機能 | 完了ライン（基本動作確認） | 状態 |
| --- | --- | --- | --- | --- |
| B1 | Phase 1 (済分整理) | Discovery / PCAP / Helper IPC / JP-EN基盤 | 単体テストGREEN・アプリ起動・PCAP読込保存（実署名/実APは `BLK-01/02` へ分離） | 基盤完了（実機待ち分離済） |
| B2 | Phase 2 + G14基盤 | **SQLite永続化 + mitmproxy統合**（HTTP/HTTPS・HTTP/2・WebSocket、CA管理、Flow保存・HAR入出力） | ローカルテストサーバー/許可クライアント経由のHTTP/HTTPS/WS取得・Flow保存・HAR出力・復号制約表示 | コア・UI・単体テスト＋`mitmdump`ローカルHTTP/Rewrite/CA生成実疎通済み（HTTPS/WS実端末は `BLK-04`） |
| B3 | Phase 3 | **トラフィック操作一式**（Structure/Sequence、Breakpoints、Rewrite、Map Local/Remote、Throttling） | 条件適用・中断/編集・ループ防止・遅延の基本動作テストGREEN | G07は分離版UI・実mitmdumpで受入済み（TEST_RESULTS） |
| B4 | Phase 4 | **検証ツール一式**（Repeater、Decoder、Comparer、Site Map、Intruder、Passive Scanner） | 履歴・変換・比較・レート上限/緊急停止・根拠付きPassive検出の基本テストGREEN | コア・UI・単体テスト実装済み |
| B5 | Phase 5 + G20 | **AIプロバイダ + 正常通信学習/異常候補 + レポート**（Cloud 4系統 + Local 4系統、Keychain/送信承認/マスキング、機器別ベースラインと差分、根拠ID付き日英レポート） | モック/実接続の基本疎通、送信承認ゲート、基準作成と差分検出、根拠ID付き出力 | コア・UI・単体テスト実装済み |
| B6 | Phase 6 | **MCP Server/Client + AI Agent**（stdio/外部連携、注入対策の出力分離［要約とマスク済み生ボディ分離］、Read-Only/Active境界＋人間承認、セッション×Flow ID監査ログ） | stdio相互接続、出力分離・権限拒否・承認フロー・監査ログ記録のテストGREEN | コア・UI・単体テスト実装済み |
| B7 | Phase 7 (機能部) | **Active Scanner（初期無効・承認スコープ制）+ QUIC/障害シミュレーション基本対応**（障害シミュレーションは `BLK-01` と疎結合にしプロキシ層の遅延・ドロップ・RST模倣で先行実現） | スコープ逸脱拒否・レート上限・緊急停止、プロキシ層障害シミュレーションとQUIC対応範囲表の基本テストGREEN | コア・UI・単体テスト＋日英README中間同期完了 |
| B8 | Security Policy Foundation (G23-G27) | **管理者制御のポリシー・プロファイル・共通評価/監査・設定画面**。概要/ルール/承認/監査画面まで実装。UI/API/MCP/AI経路のDecision Pointを段階移行 | 非管理者変更拒否、プロファイル保持、Allow/Ask/Deny、範囲/期限付き承認、判断履歴、OS拒否の区別。実機でプロファイル保持・承認管理を確認。共通認可・低権限拒否の基本試験済み。設置版の別UID・復旧、全経路とOS設定連携の受入が残る | **進行中** |
| B9 | Polish / Release | **UI/UX仕上げ・性能実測・実機受入・ローカル導入**（`TECHNICAL_DEBT_BACKLOG.md` の解消、`G01/G16/G17/G19/G22`） | 実機3用途E2E、M2負荷実測、個人版更新・日英README/ガイド最終同期 | B8後に承認待ち |

---

## フェーズ別サマリー（G01〜G22対応）

この表は工程の対象と合格条件を示す。以下の状態欄と直近タスクはPhase 1時点の履歴であり、現在の状態は上のバッチ表とFeature Completion Matrixで管理する。

| Phase | 実装対象 | フェーズの合格条件 | 状態 |
| --- | --- | --- | --- |
| 0 | 公式仕様調査、USB/AP/NAT/pf/特権・署名・libpcap/mitmproxyの技術検証 | 実現方式と制約、実機で確認済み／未確認の証拠が揃う | 調査開始 |
| 1 | SwiftUI、Setup Wizard、動的Discovery、Gateway/Capture、PCAP、安全停止 | 実機の疎通・取得・保存・停止後共有と障害復旧 | 基盤を実装中・実機ゲート未達 |
| 2 | mitmproxy、透過HTTP/HTTPS、CA、WebSocket、Flow/HAR | 許可端末の実通信解析・保存・復号不能時の表示 | 未着手 |
| 3 | Structure/Sequence、Breakpoints、Rewrite、Map、Throttle | 条件適用・中断・編集・優先順位・ループ防止・帯域/遅延試験 | G07のローカル受入合格 |
| 4 | Repeater、Decoder、Comparer、Site Map、Intruder、Passive Scanner | 履歴・変換・比較・レート制限・停止・検出根拠 | 未着手 |
| 5 | Cloud/Local AI、Assistant、Traffic Analysis、機器別の正常通信学習・異常候補検出、Reports | 各Provider接続、送信承認、基準プロファイルと差分、根拠付き出力・誤検知/見逃し評価 | 未着手 |
| 6 | MCP Server/Client、Tool Permissions、Audit、Agent | クライアント相互接続、外部ツール分離、操作承認、注入対策 | 未着手 |
| 7 | Active Scanner、QUIC、パケット障害、性能・復旧・個人利用 | 安全スコープ、M2長時間実測、対応OS確認、ローカル導入・文書 | 未着手 |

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

- 取得元と保存先を分離し、保存・ドロップ・停止・ローテーション・失敗時クローズを検証済み。libpcap/tcpdumpによるPCAPWriter出力の独立検証も追加。最新116テストは成功し、Core行カバレッジ82.3%。ライブ取得の権限・負荷は別途検証が必要。
- iPhone識別の曖昧性と手動選択、USB経路を指定した疎通試験、DHCP/NAT・接続機器の観測を実装する。
- 特権ヘルパーの署名検証・狭いXPC・権限・所有状態ジャーナルを実装する。個人版での権限分離はBLK-01参照。
- ファイル選択からのPCAP読込も確認済み。自動操作でGo Toから隠しフォルダへ移動する操作は確認できず、通常のフォルダ選択で検証した。初回選択先・キーボード操作を引き続き改善する。
- IPv6拡張ヘッダー、DNS/TLS/QUICメタデータ、TCPフロー、SQLiteを追加する。
- 日本語/英語/システム設定・翻訳・切替と保持は実装し、梱包.appで確認済み。全画面の外観・対応OS・後続機能の翻訳は残件。
- 機器ごとの学習プロファイル、時系列特徴量、差分エンジン、根拠付きAI説明はPhase 5、長時間の学習品質・性能・実機受入はPhase 7へ追加する。

## 各フェーズの進め方

調査 → 要件 → 設計 → 実装タスク → 実装 → テスト → 改善の順に進める。実装後はレビュー、対象テスト、ビルドを行い、証拠と残件を記録する。原仕様に挙げた未実装機能を完成扱いにしない。

- iPhone USB指定のIPv4 HTTPS疎通を実機で確認。対象端末→Wi-Fi→Macの経路は残件。アプリ内USB試験は実装し、実機USB再接続後の確認を待つ。
- 日英切替、再起動後の保持、英語エラーをネイティブアプリで確認。詳細はTEST_RESULTS.md。

- アプリ内でUSB候補を手動選択しIPv4 HTTPSを試験する機能と失効表示を追加。Gateway全体の合格と分離。UPLINK_VERIFICATION.mdを参照。

- ヘルパー相互署名ポリシー・自己署名検査・開発用preflightを追加。ad hocを拒否する実行結果を確認。有効な署名identityは0件。ヘルパー本体は梱包済み。UI接続は実装済み。導入・有効な署名での相互接続は残件。HELPER_TRUST.mdを参照。

- ヘルパーの取得ブローカー、IPC入力制約、接続所有者分離、切断/リース停止、launchd plistを実装し梱包。UI受信接続は実装済み。実署名・登録・実取得は次の段階。利用者は署名アカウント/証明書が未準備と回答。

- 通常権限のヘルパークライアント・5秒期限/キャンセル・返答検証・PCAP保存パイプラインを実装。テスト用RPCで保存と停止/再開始競合を確認。UIのStartからの経路選択は実装済み。登録/署名実機受入は残件。HELPER_CLIENT.mdを参照。

- Phase 2の設計前に[VPN依存の判断](DECISIONS/0001-vpn-ingress.md)を参照する。標準構成にOpenVPNを追加しない。VPN対応端末向けに具体的な必要性がある場合だけWireGuard候補を検証し、OpenVPN互換性が必要かを判断する。任意VPNの成功をG02/G04/G06のAP経路の実機成功へ転用しない。

### B8 SEC-01 保護版の移行・復旧

以下は従来の署名版の検証手順。個人版は `bash Scripts/build-app.sh --personal` で作成する。署名版の準備・登録・移行を個人版の起動条件にしない。

- Releaseと `bash Scripts/build-app.sh --protected-policy` は共通エンジンの読み書きを専用XPCへ送る。通常のDebug版は移行前の開発用。保護版は障害時に旧JSONへ切り替えない。ビルドスクリプトだけではアドホック署名のため利用不可。
- 既存の取得用サービスはMacアプリ限定。追加のPolicyサービスでは同じAppleチームのアプリと同梱MCPの識別子を許可し、クライアントもヘルパーを検証する。サーバーが接続元の実効UIDで `/private/var/db/com.nanonigit.NetworkISPRMac.Policy/<uid>` を決定する。root所有のディレクトリ0700、ファイル0600。プロファイル・設定・承認追加等は[Authorization Servicesの外部形式](https://developer.apple.com/documentation/security/authorizationmakeexternalform(_:_:))で既存の管理者認証を転送し、ヘルパー側で非対話検証する。通常動作の差分は単発承認の消費、判定履歴の追記、許可された監査整理時刻に限定。保存時はロック内で読込時のSHA-256と照合し、競合なら上書きしない。
- 初回は署名済みの管理対象パッケージ、保護された設置先、別途承認したヘルパー登録が必要。未登録状態では保護版の通常の登録操作も共通判定ができないため、先に新しいMachサービス定義を含む署名済み移行元ビルドで登録する。実機手順は未検証。移行中は旧版とMCPを停止し、既存設定、外部サーバー、承認、DB参照先の正当性を管理者が確認する。ハッシュだけでは移行前の改ざんを検出できない。
- 対象利用者として保護版の `Contents/MacOS/NetworkISPR --policy-preview` で件数・指紋を照合する。旧JSONがない場合はSecure初期値の指紋を返す。別途承認後のみ `--policy-import <SHA256> --confirm` で初回取込。元ファイルは変更せず、保護領域のoriginal.jsonを先に保存し、policy.jsonを原子的に公開して再読込する。旧データが別の場所にある場合は初期化しない。
- 公開前の中断はバックアップ未作成または承認が空の場合だけ同じ指紋で再試行。バックアップに承認があれば復旧を使い、必要な承認を再登録する。応答喪失時は先に状態を再確認。既存の正常な設定には再取込・復旧不可。対応版を超えるschemaVersionは上書きせず、対応する版で開く。欠損・破損時のみ管理者が `--policy-recover --confirm` で初回保存時点に復旧。承認は再利用防止のため空にし、移行後の変更・履歴は戻らない。ファイル所有者やリンクの異常は操作を中止し、管理者による別途復旧が必要。

B8 2026-12-18 — 個人版の保護は既存XPCの相互認証に役割別CDHashを採用。初回登録とデータ移行を分離。共有はポリシー判定後にOS設定へ誘導し、上流の観測と子機のDHCP・NAT試験を分ける。

B8 G27 2026-12-20 承認変更。直接構成2件を標準共有の再利用2件に置換し、固定15件を維持。動的選択と状態確認、分離試験、保護版更新、初回設定と再起動時の再利用、子機のDHCP・外部疎通・停止後の維持の順で受け入れる。変更理由はREQUIREMENTS.md参照。
