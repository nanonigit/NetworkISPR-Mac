# NetworkISPR Mac

[English](README.md)

<img src="Resources/Branding/NetworkISPR-Icon.png" width="128" alt="NetworkISPR Macのアプリアイコン">

MacBookとiPhone USB上流回線で持ち運べるネットワーク解析・セキュリティ検証環境を作るmacOSネイティブアプリ。Swift/SwiftUIで開発し、ブラウザやElectronは使用しません。

## 製品のゴール

Phase0〜7を完成させ、MacBook Air M2/16GB・macOS14以降で使える個人用のネイティブアプリとして、このMacでビルド・利用します。Phase1 Gateway/Captureは中間到達点です。完成条件の正本は[G01〜G27](Docs/GOAL.md)。

目標トポロジーであり、一連の実機検証はまだ完了していません。

```text
許可された検証機器 → MacのWi-Fi AP → MacのDHCP/NAT・解析 → iPhone USB → Internet
```

主要用途は、IoTブラックボックス解析、AIとソースコードを照合する開発・セキュリティ検証、持ち運べる独立検証ネットワークです。後続フェーズにはHTTP/HTTPS解析、通信編集、セキュリティ機能、クラウド/ローカルAI、機器別の通信学習・異常候補、MCP ServerとClientの両方を含みます。

## 現在の開発版

- **Phase 1（Gateway/Capture 基盤）**: 読取専用の回線検出、4段階の設定案内、USB候補の明示選択、選択したUSB回線に結果を紐づけるIPv4 HTTPS試験（ダッシュボードの「ゲートウェイのみ」からも実行可）、classic PCAP読込・保存・ローテーション（32MiB / 256MiB上限）、特権ヘルパー実行ファイル・XPC/署名検証、日本語/英語/OS言語の即時切替。
- **Phase 2（SQLite + mitmproxy + HAR/CA）**: スレッドセーフなSQLiteフロー保存（WAL・検索・保持期限・容量上限）、既定機密マスク付きHAR 1.2入出力、専用CA証明書の検査/書き出し、`mitmdump` ブリッジ＆**HTTP Flows**画面（`mitmproxy 12.3.1` でのローカルHTTP・Rewrite・CA自動生成を実疎通確認済み）。
- **Phase 3（トラフィック操作）**: **Sequence / Structure** 階層ツリー切替、優先順位付き **Rewrite**、**Map Local**、**Map Remote**（自己ループ・最大ホップ防止付き）、**Breakpoints**、**Throttling** プリセット（**Traffic Rules**画面）。
- **Phase 4（セキュリティ検証ツール）**: **Repeater**（履歴付き）、**Intruder**（承認Host限定・件数/RPS上限・緊急停止）、**Decoder**（URL/Base64/Hex/HTML/SHA-256/JWT）、**Comparer**（行差分）、**Site Map**、**Passive Scanner**（根拠Flow ID付き）。
- **Phase 5 & G20（AI・機器ベースライン）**: Cloud 4系統（OpenAI/Anthropic/Gemini/互換）＋Local 4系統（Ollama/LM Studio/MLX/llama.cpp）、Keychain APIキー保存、Cloud送信承認ゲート・機密マスク（マスク付きのAI送信ではパッシブ診断の生の証拠を含めず、根拠IDを保持）、機器別正常通信ベースライン学習（学習不足の明示・無断更新禁止）＆異常候補検出、根拠ID付き日英レポート（**AI & Baseline**画面）。 再学習しても以前の基準を保持します。機器ごとの正常通信は指定時間（既定30分）の直近データから学習し、その後の通信だけを比較します。頻度の増加は根拠となる通信ID付きの候補として報告します。アプリとMCPはDBで対象機器を絞ってから500件の上限を適用し、全件を学習・評価できない場合は明示します。保存済み通信の比較前に共通の通信解析ポリシーを確認し、本文を開かずにメタデータとバイト数を使います。
- **Phase 6（MCP Server/Client・Agent）**: JSON-RPC 2.0 `stdio` MCP Server（`stdout`/`stderr`厳密分離、注入対策の出力分離、URLの機密値を除外した通信メタデータとパッシブ診断の要約、公式Python SDKで確認した読み取りツールの引数一覧とping、Flow ID単位の単発/時限アンマスク承認、Read-Only/Active境界、JSONL監査ログ）および外部MCPクライアントの許可リストと接続設定・ツールに紐付けた承認（**MCP & Agent**画面）。
- **Phase 7（Active Scanner・プロキシ層障害シミュレーション・QUIC）**: 初期無効の **Active Scanner**（承認スコープ限定・リダイレクト自動追従禁止・レート/件数上限・緊急停止）、対象Host/Path限定＆一発全解除付きのプロキシ層 **障害シミュレーション**（遅延ジッター・502ドロップ・RST/フロー終了）、QUIC v1/v2ヘッダー解析および対応範囲表。
- **B8 Security Policy Foundation（G23〜G27、開発中）**: Secure/Testing/Customプロファイル、Allow/Ask/Denyと、日英対応のSecurity Settings画面（概要・ルール・承認・監査）を追加しました。管理者はプロファイル/ルールを切り替え・編集し、対象範囲・有効期限・単発/再利用を指定した承認を追加・編集・取消しできます。本文を記録しない監査履歴の記録設定も管理できます。設定変更時はmacOS管理者認証を要求します。共通判定は選択インターフェースでのライブ取得、オフラインPCAP・HAR読込（HARは新しいIDを付けて追加保存）、両ProxyモードのTLS復号、透過Proxy共有、初回CA生成、USB HTTPS疎通確認（検証データ生成と選択回線の許可を一括評価）、Repeater/Intruder・Active Scanner・AI・MCP、HTTP Flow削除・期限切れFlow/PCAPリングバッファ削除・HAR/CA出力に接続済みです。複数の前提を一括評価し、Ask/Denyでは処理を止め、先に適用可能な単発承認も消費しません。Secure Modeでは検証用データ生成を拒否し、管理者が明示的に許可できます。PCAP読込の監査にはローカルのファイル名・パスを残しません。Ask/Denyでは期限切れFlowとリングバッファPCAPを保持します。AskではHAR出力の承認範囲をマスク付きの `HAR export` とマスクなしの `unmasked HAR export` に分けます。マスク付きHAR出力では既知のクエリ機密値を伏せ、URLの資格情報とフラグメントを削除し、UTF-8として読めない本文とWebSocketのペイロードプレビューをマーカーに置換します。プロキシ開始時に「ネットワーク設定の変更」を判定します。承認範囲は `proxy regular 127.0.0.1:8080` のモード・ホスト・ポートを実際の設定に合わせます。Denyへの変更で稼働中の待受も停止します。OSのネットワーク設定、ヘルパー、隔離、保持期間の設定・自動実行、保存時暗号化、複数のデータ操作は未接続です。英語画面でmacOS管理者認証後に保存したSecureの待受ルールを日本語での再起動後に確認しました。TestingとCustomの切替後も、再起動後にそれぞれのルールが保持されることを確認しました。単発承認の登録・編集・取消しと監査履歴を実機で照合しました。非管理者の拒否は未検証です。通常のDebug版はユーザー領域のJSONを使います。Releaseと `bash Scripts/build-app.sh --protected-policy` は既存ヘルパーの専用XPC経由でポリシーを管理します。同一チームのApple署名、サービス登録、[明示的な移行](Docs/IMPLEMENTATION_PLAN.md#b8-sec-01-保護版の移行復旧)が必要です。アドホック版では保護先への接続を拒否します。署名済み環境での動作は未検証です。
- MCPサーバーのアクセス承認は、一覧が `list_flows:*`、個別概要が `get_flow_summary:<flow_id>` です。操作要求にも `request_active_action:*` のアクセス判定を適用します。承認を取り消すと接続中でも次の呼び出しから反映されます。
- MCP検証コンソールは通信DBを開く前に「認証と認可」を確認します。Allowで利用可能、Askでは単発承認または対象範囲 `MCP verification console` の有効な事前承認を利用でき、Denyで拒否します。サーバーとツールのルールも引き続き適用されます。
- **MCP・エージェント → 外部MCPクライアント** で実行ファイルの絶対パス、任意の起動引数（文字列のJSON配列）、環境変数・APIキー（文字列のJSONオブジェクト）、許可ツール名（カンマ区切り）を登録します。起動引数と環境変数はKeychainに保存します。有効化後に「接続テスト」でstdioを初期化し、一覧からツールを選び、JSONオブジェクトを入力して「ツールを実行」を押します。Askでは接続とツールを別々に判定します。キャンセル・切断でプロセスが終了し、応答待ちは20秒でタイムアウトします。 通信中にDenyへの変更、登録内容の変更、ポリシーの読込失敗を検出すると、接続を終了して応答の表示を止めます。サーバー側で実行済みの処理は取り消せません。
- **MCP & Agent** のツール権限は管理者認証後に保存され、全プロファイルでアプリと同一ユーザーのstdioサーバーの次回呼び出しから有効になります。設定が読めない場合は両グループを拒否します。操作要求は承認判定のみを行い、成功時の応答を `approved_and_executed` から `approval_granted` に変更しました。
- 「操作の承認」をDenyにすると事前承認の追加・編集を停止します。既存の承認は範囲・期限内で有効で、管理者は引き続き取り消せます。Askでは管理者による明示的な承認操作を使い、Allowでも管理者認証が必要です。 MCPのマスク解除やツール利用の一時承認にも管理者認証が必要です。一括取消しは認証待ちの発行にも適用されます。
- **登録済み特権ヘルパーの使用（B8）**。Macアプリは、特権ヘルパーでパケット取得を始める前に、選択したインターフェースの取得ルールと「登録済みの特権ヘルパーを使用」を一括判定します。既定値はAskで、管理者はAllow、Ask、Denyを設定できます。macOSによる登録とコード署名の検証も適用します。
- セキュリティ設定 → 概要でアプリのポリシー、署名の確認結果、macOSの登録状態を確認できます。署名済みビルドで取得を停止し、登録を明示的に確認します。Askの範囲は `NetworkISPR helper registration` です。OSの承認待ちの場合はログイン項目を開き、承認後に状態を再読込してください。
- **Traffic Rules保存のポリシー制御（B8の一部）**: アプリとProxyサービスの保存経路で共通の`trafficAnalysis`ポリシーを評価し、Ask/Denyでは既存ファイルを保持します。ルールの保存先は0700ディレクトリ・0600ファイルで保護します。Fault Simulationの緊急解除は通常の解析設定とは別に`automaticStopAndRecovery`で判定します。破損データを上書きせず、安全に解除を保存できない場合は稼働中Proxyを停止します。
- 機器別ベースラインの保存・削除にも同じ`trafficAnalysis`ポリシーを適用し、Ask/Denyや破損時は既存データを保持します。保存先は共通の0700/0600権限で保護します。

監査設定の変更・履歴削除では、管理者認証に失敗しても単発承認は残ります。認証後にポリシーを再確認し、Denyに変更されていた場合は操作を中止します。

「セキュリティ設定 → 監査」から、MCPの保持日数の設定、期限切れのMCP監査記録の削除、MCP履歴の消去を操作できます。MCP監査履歴を更新すると、同梱stdioサーバーが追記した記録も共有ログから読み込みます。読込対象は末尾4 MiBです。同梱CLIの `--clear-mcp-audit --confirm` で既定のMCP監査履歴を削除できます。macOSの管理者認証と、`manageAuditLog` の `MCP audit history` スコープでの許可が必要です。`--prune-mcp-audit DAYS --confirm`（1〜3650日）では、指定日数より古い記録だけを削除します。期限切れ削除にも管理者認証が必要で、承認範囲は `MCP audit retention` です。自動整理は初期設定でオフです。`--mcp-audit-retention DAYS --confirm` で有効化し、`--mcp-audit-retention off --confirm` で無効化できます。自動整理の設定変更には管理者認証と `MCP audit retention configuration` スコープの許可が必要です。ポリシーがAllowの場合、既定ログへの追記時に24時間に一度まで整理します。

ダッシュボードの「HTTP/HTTPS解析」と「HTTPフロー」で、同じプロキシを開始・停止できます。通常モードでは許可済みの検証機器にプロキシを指定します。透過モードには別途設定した転送経路が必要です。ローカルのHTTP/HTTPS/WebSocket、マスク付きHAR、ポリシー変更による停止の試験は、`NETWORKISPR_SMOKE_MITMDUMP` にmitmdumpのパスを設定し、`swift test --filter ProxyLoopbackSmokeTests` で再現できます。`NETWORKISPR_SMOKE_NODE` にNode.jsの実行ファイルを設定すると、HTTP/2専用TLSサーバーでの検証も実行します。試験には一時CA・一時ポリシーファイル・一時SQLite DBを使います。

「HTTPフロー → フローの保持期間…」では、日数を指定して削除対象の基準日時と件数を確認できます。確認後に対象件数が変わった場合は再確認を求めます。管理者はデータベースごとに保持日数を保存し、自動整理を有効にできます。初期設定はオフです。削除ポリシーが許可していれば、新しいHTTPフローの受信時に24時間に一度まで整理します。

Macアプリの **AI & Baseline** 画面では、ループバック接続のOllamaから届いた応答を順次表示します。停止や通信エラーが発生すると下書きを破棄し、前回の完了済みレポートがあれば再表示します。他のプロバイダーやループバック以外の接続先では、受信完了後に応答を表示します。

Ollamaの実接続試験では、ローカル専用サーバーからモデル一覧を取得し、短い応答を順次受信します。合成した通信から生成した日英レポートに想定のFlow IDが含まれることを確認し、最初の文字が届くまでと完了までの時間を計測します。`NETWORKISPR_SMOKE_OLLAMA_PORT` にループバックのポートを指定し、`swift test --filter testInstalledOllamaListsAndRunsQuantizedModel` を実行します。既定の試験モデルは `qwen3:4b` で、試験には数分かかることがあります。

AIリクエストの自動再試行は、接続確立の失敗とHTTP 429・503に限ります。再送前にポリシーを再確認します。リダイレクトへの自動追従は無効で、タイムアウトやキャンセルでリクエストは終了します。応答待ちの間はAI解析画面の停止ボタンで処理を取り消せます。

### 現状の未検証事項（Batch B8 残件）
Core APIでのライブ取得には `CaptureService.start(interface:directory:authorized:)` を使用してください。下位の開始処理とヘルパー要求処理は非公開になりました。


開発版は**単体テスト202件**に合格し、ローカルで `.app` をビルドできました。現在は管理者制御のSecurity Policy Foundationを実装しています。SQLiteの通信データベースと関連ファイルは所有者だけが読み書きできます。DB本体の容量を超える保存は取り消し、保存済みの通信は自動削除しません。WALにより総ディスク使用量は一時的に増える場合があります。保存処理は、鍵を指定したDBで、ヘッダー・本文・WebSocketプレビューに加え、新規保存や更新時のURLクエリとフラグメントを暗号化します。パス検索はクエリを除いた部分で行い、スキーマ更新だけでは既存の平文クエリは消去されません。鍵をmacOSのデータ保護キーチェーンで管理する保存APIを追加しました。元のDBを保持したまま、既存データを別の暗号化DBにコピーできます。共有権限を設定した署名済みビルドでは、アプリとMCPが起動設定で同じ暗号化DBを選べます。署名済み実行ファイル間の鍵共有は未検証です。DashboardからのGateway Only・Intercept開始、通信ベースラインの比較、保存時の機密データ暗号化など、残る実装と検証証拠は[Feature Completion Matrix](Docs/FEATURE_COMPLETION_MATRIX.md)に記録しています。アプリとMCPコマンドライン版は共通の監査記録設定を使い、保存失敗を通知します。MCP監査ログの保持・削除設定は未統合です。実機と配布物の確認も残っています。
- 個人版にはApple Developer Programへの加入、Developer ID証明書・秘密鍵、公証は不要です。特権ヘルパーと保護版XPCは個人版では利用できません。暗号化DBについては下記の個人版手順を参照してください。

**個人保護版（試験中）** は `bash Scripts/build-app.sh --personal-protected` で別のアプリと3つの署名ハッシュを生成します。管理者による設置とmacOSでのヘルパー承認が別途必要です。[設置と制約](Docs/HELPER_TRUST.md)を参照してください。初回セットアップでシステム設定を開く操作とUSBのIPv4方式・Wi-Fi AP・ブリッジの確認にポリシーを適用します。DHCP配布とNATは子機で確認してください。

**1台に限定する場合**は「パケット取得」で子機側の回線を選び、現在の子機IPv4を入力します。空欄は全端末が対象です。指定時はそのIPv4を送信元または宛先とする通信だけを取得します。アドレスは再割り当てされるため、取得前に確認してください。アプリとヘルパーは一緒に更新してください。
- 保護版のポリシー復旧は、ヘルパーより新しい形式の設定を上書きしません。その形式に対応した版で開いてください。
- `BLK-02`: 対象端末 → Mac Wi-Fi AP → iPhone USB の実機E2E疎通（IPv6プロキシバイパス・DoH/DoT検知含む）は未検証。
- `BLK-04`: `mitmdump` のローカル試験でHTTP/Rewrite、HTTPS復号、WebSocket取得、CA生成を確認済み。MacのWi-Fi APを通した許可端末のHTTPS/WebSocket実疎通が残件。
- B8完了に必要なセキュリティ残件（`SEC-01`〜`SEC-02`）、後回し項目、M2長時間負荷試験（`TD-01`〜`TD-10`）は [Technical Debt & Blocker Backlog](Docs/TECHNICAL_DEBT_BACKLOG.md) で管理しています。OpenVPNは不要とし、組込み予定はありません。

## ビルドと起動

Xcodeを用意し、以下を実行します。

```sh
bash Scripts/build-app.sh --personal
open 'build/Personal/NetworkISPR Mac.app'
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

### HARとcURLの出力

HTTPフロー画面では、HAR保存とcURLコピーに共通のマスキング設定を使います。有効時は既知の機密クエリ値を伏せ、URLの資格情報とフラグメントを取り除きます。cURLは「通信データの出力」ポリシーが許可した場合にクリップボードに書き込みます。Askの場合、マスク付きは `cURL export`、マスクなしは `unmasked cURL export` を承認範囲に指定します。

解析レポートのコピーには、Askの場合は `traffic report copy` の承認が必要です。MCPの `get_flow_body` は、マスク付きで `MCP body export`、マスクなしで `unmasked MCP body export` を使います。マスクなしでは、既存のセッション・フロー単位の承認も必要です。

CAの書き出しでは、検証済みの公開X.509証明書1件をPEM形式で保存します。秘密鍵などのデータが混在するファイルや、プロキシ設定フォルダ内への書き出しは拒否します。Askの場合は「証明書管理」の `CA certificate export` スコープを承認します。

プロキシ起動時に専用のCA保管フォルダを0700とし、PEMとPKCS #12の秘密鍵ファイルを所有者だけが読み書きできるようにします。リンクされたCAファイルは拒否します。起動承認中に鍵ファイルの有無が変わった場合は起動を中止し、次回の起動操作でCA生成の許可を判定し直します。

プロキシ停止中に **CA証明書 → 現在のCAを退避** を選ぶと、使用中のCAファイルをプロキシ設定内の非公開フォルダに移します。Askの場合は `CA certificate archive` を承認します。次回の起動では新規生成に `CA certificate generation` が適用されます。新しい証明書を使う際は、許可済みの検証機器で信頼設定を更新してください。退避が中断された場合は `.ca-archive-in-progress` が残っている間は起動を止めます。管理者は記録された退避先と元のファイルを確認・整理した後で、この記録を解除してください。

プロキシ停止中に現行CAがない状態で **CAを復元…** を選び、プロキシ設定直下の `ca-archive-<UUID>` を指定します。Askの場合は `CA certificate restore` を承認します。復元するとCAファイルが元に戻り、空になった退避フォルダは削除されます。別のCAがある場合は先に退避してください。端末の信頼設定は別途管理します。

### 暗号化DBの選択と移行

**個人版**では保存先を分離した実機試験で、合成データを使ってアプリとMCPの双方向の鍵利用、管理画面での選択、再起動後の読込を確認しました。保存先が見つからない場合はリセットせずキャンセルしてください。DBパスと共有グループの環境変数を指定せず、セキュリティ設定 → 概要で暗号化コピーを保存し、そのコピーを選択してアプリとMCPを再起動します。暗号化対象は通信データの保護対象項目です。元DBは変更しません。鍵はMacのログインキーチェーンに保存します。アプリとMCPの一方で作成したコピーをもう一方で開く際や再ビルド後に、macOSがアクセス許可を求める場合があります。要求元と対象を確認してから今回のみ許可してください。両方で確認できるまで元DBを保持してください。鍵を失うとコピーは開けません。
鍵の確認中にDB切替の許可が取り消された場合、元の選択を維持します。

アプリとMCPバンドルが、同じデータ保護キーチェーンのアクセスグループを許可するプロファイルと権限を持つ署名済みビルドで、以下を起動時に指定できます。同梱のMCP実行ファイルはMacアプリ内の `Contents/Helpers/NetworkISPRMCP.app/Contents/MacOS/NetworkISPRMCP` にあり、従来の `Contents/MacOS/NetworkISPRMCP` からも起動できます。MCPのプロファイルに使うバンドルIDは `com.nanonigit.NetworkISPRMac.MCP` です。

- `NETWORKISPR_FLOW_DB` でDBを指定します。両方に同じ絶対パスを指定してください。
- `NETWORKISPR_FLOW_KEYCHAIN_GROUP` で署名に含まれるグループを指定します。通常起動では、この指定があると平文DBを開きません。

既存DBを移行する場合は、キャプチャを停止し、両項目を設定して `NETWORKISPR_FLOW_DB` に既存DBを指定します。Macアプリの **セキュリティ設定 → 概要 → HTTPフローの暗号化** で、コピーを新しいファイルに保存します。CLIでは `NetworkISPRMCP --copy-to-encrypted /absolute/new.sqlite` を実行できます。どちらも出力ポリシーの `encrypted flow database copy` スコープを使います。新しいファイルの保存前にコピーが失敗した場合は、そのコピー用に作成した鍵を削除し、削除にも失敗した場合はエラーを表示します。成功後に切り替える場合は、`NETWORKISPR_FLOW_DB` を新しいDBに変更してアプリとMCPを再起動します。元のDBは元の場所に残ります。コピーに必要な共有キーチェーン権限は開発ビルドに含まれていません。

`NETWORKISPR_FLOW_DB` を指定しない場合は、同じ設定画面で管理者が既存の暗号化DBを選択・解除できます。macOSの管理者認証と「HTTPフローの暗号化ストレージ設定」の許可が必要で、承認範囲は `encrypted flow database selection` です。アプリとMCPは次回起動時に保存したDBを使います。ファイルや鍵を利用できない場合は、選択したDBを開かずにエラーを返します。起動時の `NETWORKISPR_FLOW_DB` がある場合はそちらが優先されます。

### パッシブ診断の権限

保存済みHTTPフローのパッシブ診断には、MacアプリとMCPが共通の「通信解析」ルールと `passive HTTP flow analysis` スコープを使います。オフラインレポートとAIレポートの生成時にも適用します。MCPのアクセス権限とAI送信のポリシーも引き続き適用します。HTTPプロキシの起動前には待受アドレスを対象に「通信解析」を判定します。

外部AIへの送信・再試行・モデル一覧取得ではネットワーク隔離も判定します。承認範囲は `AI api.openai.com` のように、AIの後に半角スペースと接続先ホスト名を指定します。送信時の同意はクラウドAI送信のみに適用します。ループバックのローカルプロバイダーにはローカルLLMルールを適用します。

USBのHTTPS疎通確認では、検証ログ生成・インターフェース選択・ネットワーク隔離を一括判定します。生成と隔離の承認範囲は `USB uplink HTTPS verification`、回線選択は選択したインターフェース名です。拒否または承認不足の場合は通信せず、他の単発承認も消費しません。

ループバックIPアドレス以外でプロキシを待ち受ける場合は「ネットワーク隔離」も判定します。ホスト名や全アドレス指定も対象です。Secureプロファイルの既定値はAskで、承認範囲は例として `proxy listener 192.0.2.5:8080` です。稼働中は約1秒ごとに関連ルールを確認し、適用対象がDenyになった場合やポリシーを読み込めない場合にアプリのプロキシを停止します。確認時に承認を消費せず、Askで承認済みの処理は継続します。システム全体の隔離は別の残件です。

パケット取得中も、選択したインターフェース、取得、通信解析、使用中の特権ヘルパーのルールを同じ方法で確認します。Denyまたはポリシー読込不能の場合は、通常のPCAPクローズ処理を通して取得を停止します。この停止はインターネット共有とは独立しています。

ローカルのポリシー保管では、リンクで置かれたポリシーファイルやロックファイルを拒否します。ポリシーを読み込めない場合は管理対象の操作を停止し、緊急停止は引き続き使えます。ポリシーの更新は所有者だけが読み書きできる一時ファイルを作ってから反映します。同じmacOSユーザーで動く別プロセスの直接変更を防ぐには、OSの保護を受ける署名済みの管理サービスが引き続き必要です。

### 通信ログの保持期間

`NETWORKISPR_FLOW_RETENTION_DAYS` に正の整数で日数を指定できます（既定30日）。`NetworkISPRMCP --retention-preview` は期限切れ件数を確認し、`NetworkISPRMCP --prune-expired` は期限切れの通信を削除します。両コマンドには同じDBとキーチェーンを指定してください。削除には通信データ削除ポリシーの `expired HTTP flow retention` スコープの許可が必要です。削除時には、その時点の期限を改めて判定します。

### 分離した検証環境

`bash Scripts/build-app.sh --verification` でアプリとMCPの専用識別子、保存先 `Application Support/NetworkISPR Verification`、ログインキーチェーン内の専用サービス名を確認します。検証版は常駐ヘルパーの登録ファイルを含みません。`bash Scripts/test-isolated.sh --filter PolicyAuthorityTests` は保存先を先に確認し、試験前後で通常版データのハッシュを比較します。同時書き込みを避けるため、通常版を終了してから実行してください。

共有・隔離の判定後、ウィザードからmacOSの「共有」を開きます。直接開けない場合はシステム設定の「一般」→「共有」→「インターネット共有」に進んでください。Wi-Fi AP・DHCP・NATの設定はmacOSで行います。暗号化コピーには `encrypted flow database copy` の範囲で出力と暗号化ストレージ設定の両方の許可が必要です。前提条件が満たされない場合、他の単発承認は消費しません。

個人保護版の更新前に `bash Scripts/check-personal-update.sh` で確認します。終了78の場合は入れ替えを止め、[登録条件](Docs/HELPER_TRUST.md)を確認してください。このチェックは設置操作を行いません。

[ヘルパー更新手順](Docs/HELPER_TRUST.md)は更新準備機能を搭載した設置版が対象です。`0b5d721` は対応済みです。更新後はバックグラウンド実行がオンでも、MCPから実際にポリシーを読み取れることを確認してください。

HTTP再送と一括送信でネットワーク隔離がAskの場合、承認範囲は `HTTP <ホスト名>` です。リダイレクトは自動追跡せず応答を返します。Denyに変更すると次の送信前に一括処理を停止します。

初回設定のiPhone USBで、選択した回線のDHCP再試行をmacOSに要求できます。USB接続が一時的に変わる場合があります。回線選択の範囲は回線名、ネットワーク設定と隔離の範囲は `USB DHCP <回線名>` です。要求後は再検出して疎通を確認してください。固定IP設定や子機へのDHCP配布は変更しません。

取得開始前に回線を再確認します。種類・サービス名・USB情報が変わった場合は対象を確認し直してください。同じ識別情報の機器の入れ替えまでは判別できません。

個人保護版の更新登録後は `bash Scripts/check-personal-update.sh --verify-live` を実行します。起動ジョブがない場合やアプリ・MCPのポリシー読取に失敗した場合は更新未確認です。バックアップを保持して[復旧手順](Docs/HELPER_TRUST.md)を確認してください。

USBのIPv4設定では回線選択・設定変更・隔離の判定後にmacOSのネットワーク設定を開きます。別画面が開いた場合は「ネットワーク」→「iPhone USB」→「詳細」→「TCP/IP」を選びます。画面を開くだけでは設定を変更しません。別操作の「USBのIPv4をDHCPに切り替える」は、確認後に手動アドレス・マスク・ルーターを置き換えます。先に元の値を控えてください。設定変更と隔離の対象は `USB IPv4 DHCP <回線名>` です。再試行の承認は流用しません。実機検証待ちです。
