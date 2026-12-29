# アーキテクチャ方針

状態: 初期案。Phase 0の証拠に基づいて確定する。

## 現在の実装構成

`Package.swift`はmacOS 14以降を対象とするSwift 6パッケージ。`NetworkISPRCore`ライブラリ、`NetworkISPR`ネイティブ実行ファイル、`CPcap`システムライブラリ、Unitテストで構成する。`Scripts/build-app.sh`がSwiftUI/AppKitバイナリを`.app`へ梱包し、開発用ad hoc署名を行う。

Coreは`Sources/Core`に集約し、責務別のSwiftファイルに分離している。`NetworkDiscovery`はSystemConfiguration/getifaddrsを読み取る。`CaptureEngine` actorがlibpcapハンドル・保存ファイル・停止状態を所有し、20 ms間隔の有界取得処理を実行する。UIは500 ms間隔で有界プレビューを取得し、5秒間隔でネットワークを再検出する。

`.app`は単一ウインドウのSwiftUI Sceneで、WebView・Electron・ブラウザのランタイムを含まない。AppKitはファイル選択・ファイル受渡し・Finder表示・安全な終了を仲介する。公開される開発者向け`--diagnostics`は読取専用で、製品利用に必須ではない。

ヘルパーの実行対象・署名認証・取得ブローカー・狭いXPCを実装して梱包済み。UI側の受信接続は実装済み。登録と実署名での相互接続は未完了。pf書換え、Proxy、SQLite、AI、MCPは未実装。Coreの実装済み基盤と今後のモジュール案を区別する。

### Discoveryの次の実装

iPhone USB候補の発見はサービス表示名だけに依存させない。読み取り専用IOKitでIOEthernetInterfaceのBSD名を取得し、そのIOService祖先のIOUSBHostDeviceからvendor IDと製品名だけを関連付ける。Appleのvendor IDとiPhone/iPadの製品名はUSB候補の根拠として保持するが、機器認証やテザリング疎通の証明には使わない。USBプロパティは偽装・上書きされ得る。シリアル、UDID、MACはこの目的では取得・保存しない。

該当メタデータがない場合は表示名のヒントへ戻り、IOKitの列挙エラーは未検出と同一視せず警告へ残す。任意のen番号、bridge番号、IPレンジは判定条件にしない。接続実機での相関検証は別途必要。

## モジュール

| モジュール | 責務 |
| --- | --- |
| App / UI | SwiftUI、ウィザード、Simple/Advanced、状態表示、明示承認 |
| Network | 公開APIによるサービス・インターフェース・アドレス発見、疎通、状態遷移 |
| Helpers | SMAppService方式を候補とする署名済み特権ヘルパー、狭いXPC操作 |
| Capture | libpcap取得、バッファ、パーサー、ドロップ計測、PCAP入出力 |
| Proxy | 専用mitmproxyプロセス、Flowイベント、CA管理、HAR |
| Security | Rewrite/Breakpoints/Map/Throttle、Repeater/Intruder/Scannerとスコープ検証 |
| AI | Providerアダプター、集約・マスキング、根拠追跡、承認されたAgent実行 |
| MCP | stdio Server、外部Client、Tool Permissions、監査 |
| Storage | SQLiteメタデータ、PCAP/Flowファイル、容量・保持期間・暗号化 |

## 状態と権限

ネットワーク共有の状態と解析エンジンの状態を別々に管理する。解析Stopやアプリ終了は、アプリ所有のキャプチャ・プロキシ・pf差分のみを停止・解除する。共有停止は独立した明示操作とする。

UIは管理者として動かさない。ヘルパーは呼び出し元署名・権限・入力・対象インターフェースを検証し、型付き操作のみ公開する。LLMやMCPが生成した文字列をコマンドとして実行しない。

ネットワーク変更は、事前状態記録→検証→所有範囲への適用→疎通確認→確定のトランザクションとする。失敗時は所有差分だけ戻し、クラッシュ復旧用のジャーナルを保持する。

## 実装の進め方

まずSwift Package構成でCoreとSwiftUI実行対象を分離する。ヘルパーと署名付き配布の段階でアプリバンドル・Xcode構成を整備する。UI表示をCoreの実測状態に接続し、仮の機器や成功状態を混在させない。

高速パスはパケット取得・保存・メタデータ集約までとし、UI更新とAI処理は間引き・集約した非同期経路に分離する。採用ライブラリ、イベント形式、SQLiteスキーマ、鍵管理は各フェーズ前に設計を確定する。

### Helper取得境界

NetworkISPRHelperはrootとApple署名を必須とし、固定Mach serviceでData/NSErrorのみのXPC契約を公開する。actorが単一のlibpcap取得元を所有し、接続ごとのサーバー生成UUIDで隔離。最大128件/1 MiBの取得バッチを返し、保存ファイルは作らない。接続中断/切断または30秒リース期限で取得を閉じる。詳細と未検証事項はHELPER_CAPTURE.md。

### VPN取込の位置付け

必須のWi-Fi APゲートウェイ経路にOpenVPNは不要。明示プロキシ・透過プロキシ・VPNトンネルは別の責務として扱う。任意のVPN入力が必要になった場合はmitmproxyのWireGuardを先に評価し、OpenVPNは互換性要求が確認されてから検討する。どちらも未実装で、AP構成の受入を代替しない。詳細は[判断0001](DECISIONS/0001-vpn-ingress.md)。

AppModelはCaptureServiceへStart/Stop/statusを委譲する。OS登録enabledだけでヘルパー経路を選び、接続時の相互署名検証を省略しない。停止は進行中の開始を待ち、その後もう一度閉じて遅い開始による取得残留を防ぐ。


## 共通Security Policy Engine（設計追加 2026-12-02）

UI操作、Capture/Proxy/Network API、MCP Server/Client、AI Agentは、実行直前に同じSecurity Policy Engineへ操作と正規化した対象範囲を渡す。EngineはSecure / Testing / Customの管理者設定と、範囲・期限付きの承認を照合してAllow / Ask / Denyを返す。未登録操作はAskへ倒す。永続化失敗・破損時に許可へフォールバックしない。

ポリシー設定と事前承認の変更は管理者認証サービスを通す。macOS Authorization Servicesはアプリ内ポリシーを編集する管理者確認に用いる。特権ヘルパーやネットワーク設定に必要なOS権限・署名・利用者承認は別に評価し、Policy EngineのAllowをOS権限として使わない。外部Agent/MCPに管理者認証オブジェクトやポリシー変更関数を公開しない。

操作ごとのDecision Pointは UI/Start/Stop、Flow/PCAPの読み書き・出力、mitmproxy/TLS/証明書、ネットワーク構成と共有、特権ヘルパー、AI送信、MCPツール、Active Scanner。全経路の統合は段階的に移行し、未接続の経路は完成扱いにしない。ポリシーの判断とOSが拒否した理由を別々にUI・監査へ表示する。

CaptureServiceは同じPolicy Engineを通常取得とヘルパー取得の保存エンジンへ注入する。PCAPリングバッファが古い完了ファイルを削除するたびに`deleteTrafficData`を対象インターフェースの範囲で評価し、Ask/Denyまたは監査保存失敗時はファイルを削除せず取得を停止する。許可後のファイル削除にも失敗を握りつぶさず、取得を止めてエラーを表示する。

CaptureServiceはバックエンドを選ぶ前に`selectNetworkInterface`、`packetCapture`、`trafficAnalysis`を同じ対象インターフェースで評価する。PCAP読込はAppModelのファイル選択・macOSのファイルオープン両方が通る`PCAPAnalysisService`で`trafficAnalysis`を評価し、許可後だけバックグラウンドでファイルを開く。オフライン解析の監査スコープは固定値とし、ユーザーのファイル名やパスを残さない。

Traffic Rulesの保存も`TrafficRuleStore`を通し、固定スコープ`traffic rule configuration`で`trafficAnalysis`を評価してから原子的に保存する。Ask/Denyでは既存ルールを保持する。設定ディレクトリは0700、ファイルは0600とし、低レベルの`TrafficRuleSet.save`はCore内部に限定する。Fault Simulationの緊急解除は通常の`trafficAnalysis`とは別に`automaticStopAndRecovery`で判定し、破損したルールファイルを既定値で上書きしない。解除を安全に永続化できない場合は稼働中Proxyを停止する。

機器別ベースラインの生成・編集・削除は`DeviceBaselineStore`に保存し、`trafficAnalysis`の固定スコープ`device baseline profile configuration`で許可を得る。Ask/Denyでは既存プロファイルを保持し、破損ファイルも通常保存で上書きしない。Traffic Rulesと共通の`SecureJSONFileWriter`で0700/0600を設定する。

複数の開始前提は`requireAll`で同じポリシー状態から評価し、いずれかがAsk/Denyなら開始せず単発承認も消費しない。同一操作が異なるスコープで重複する要求も拒否する。Proxyは通常/透過の両モードで`tlsDecryption`、透過モードでは加えて`networkSharing`を確認する。mitmproxyの秘密鍵付きCAバンドルがない初回生成では`manageCertificates`も同時評価し、許可より先に設定ディレクトリやmitmproxy設定を作成しない。USB HTTPS疎通試験は固定スコープの`generateTestEvidence`をcurl起動・インターフェース探索より前に評価する。

期限切れFlowを削除する`FlowDatabase.pruneExpired`も`deleteTrafficData`を評価し、Ask/Denyで行を保持する。ポリシーは削除メソッドの境界で適用するが、保持期間の管理UIと定期実行は未接続。

### Security Policy Foundationの実装範囲と制約

`SecurityPolicyEngine`はSecure / Testing / Custom、Allow / Ask / Deny、スコープ・期限付き事前承認、単発承認、取消しを保持する。更新時の管理者確認はmacOS Authorization Servicesを要求し、変更先はCoreの内部認証依存に限定する。JSONは専用0700ディレクトリ・0600ファイルへ保存し、flockでプロセス間の再読込・更新・単発消費を直列化する。監査履歴は同じファイルに最大512件のメタデータを保存し、URL対象はoriginへ正規化する。監査の停止・再開・消去にも管理者認証が必要。アプリ内のCapture、Proxy、Repeater/Intruder、Active Scanner、AI、MCP Server/Clientに加え、Flow削除、HAR出力、CA証明書出力は同じEngineを評価する。別プロセスのMCP CLIもFlowDatabaseとMCP Serverへ単一Engineを注入する。

この保存方式は同一ログインユーザー権限の別プロセスによる直接編集を防止しない。特にローカルMCPプロセスを敵対的・侵害済みコードとして扱う完全な耐改ざん境界ではない。G25/G26の完了前に、署名検証付きXPCで接続する特権管理サービスまたは同等のOS保護されたポリシー保管先へ移行し、非管理クライアントによる直接変更を試験する。現行の署名証明書が未準備のため、この境界は設計・実機検証が残っている。

### B8 共有の再利用
直接設定の代わりにOSがAP・下流DHCP/NATを所有する（承認経緯はREQUIREMENTS.md）。起動・回線変化・設定復帰時に既存の共通認可と読み取り処理を利用。上流候補が一意の場合に限り選択を補助。APモード、ブリッジのIPv4ネットワーク、既定経路は観測値とし、DHCP取得と下流の転送確認は子機の証拠と区別する。取得許可の自動付与はしない。停止は取得と試験だけに限定。

### G07 プロキシの通信操作

要求は既存の障害判定、Map Local優先（成立時はMap Remoteを省略）、Map Remote、Rewrite（優先順位の数値が小さい順）、Breakpoint、帯域待機の順。応答はRewrite、Breakpoint、帯域待機、既存フロー記録の順。判定には各段階のホストとパスを使用する。自己転送と3ホップ以上の再マップを抑止する。

停止したメッセージごとにIDを発行し、既存の標準出力でアプリに通知する。再開・編集・中止は子プロセス専用の標準入力へ返し、停止内容の受け渡しに一時ファイルは使わない。待機中はイベントループを解放し、設定解除または期限到達時は編集を破棄して停止時点の内容で再開する。ルール保存はTrafficRuleStore、実行中の拒否判定は既存の共通ポリシーを使う。

### G08 保存済み通信と検証結果

SecurityToolsViewはHTTP Flowsと同じ検索条件の最大500件を使用。RepeaterはHTTPExecutionRequest.fromで読込み、宛先と長さなど転送用ヘッダーを再利用せず、明示送信で既存の認可を通す。セッション内に詳細、再起動用には直近200件の時刻・メソッド・結果コードのみを保持。Comparerは要求と応答のテキストを既存の行差分に渡す。Site MapのsampleFlowIDと診断のflowIDはAppModelの選択IDを介してHTTP Flowsを開く。

FlowDatabaseのtool_resultsは既存DBのペイロード保護を使用。診断は共通trafficAnalysis認可後、指定IDの保存済みレコードから計算し、一括保存。各フローの更新・削除で旧結果を無効化し、全消去時に実行記録も削除する。診断結果の再読込は再解析しない。

### ダッシュボード統合設計（独立工程で実装・部分受入）

参照元はNetworkPNTR-MacのSources/NetworkPNTRMacとWave Mの保存画像。既存のNavigationSplitViewとAppModel.destinationを残す。SwiftUIのネイティブ配色、SF Symbolsと文字を併用し、成功は緑、警告・推定は橙、異常・緊急停止は赤、選択・処理中はアクセント色、未接続・未確認は異なる記号と灰色を使う。上から状態と最終更新、警告、操作・絞り込み、接続図、KPI、グラフ、解析状況、端末、エンジン、AI、最近のイベント。KPIは最小170pt、パネルは340ptを出発点に2列から1列へ折り返す。文字拡大時も操作を隠さない。

| 分類 | 適用方針 |
| --- | --- |
| そのまま利用 | RootViewのサイドバー、モード選択、Gateway Only/Capture/Interceptの開始・停止、ProxyLifecycleButton、既存の認可経路 |
| 変更して利用 | DashboardViewのtopology、StatusRowと共有観測、警告、手動更新。操作ボタンと読み取り更新を分離し、停止対象を明記 |
| PNTRから再利用 | DashboardSummaryCardの値・補足・アイコン、DesignSystemのAppCard、AppStatusBadge、AppPageHeader、AppFilterBarの表示部分。AppEmergencyStopBannerは外観のみ。DashboardChartsSectionViewの選択処理、DashboardActivityPanel、DashboardSystemPanel、DashboardTokensView、進捗バーは構成を参照 |
| 新規実装 | ISPR用の集計値、状態と根拠、フィルター、詳細画面への選択条件引渡し。Swift Chartsの円・棒・折れ線と凡例 |
| バックエンド待ち | 未計測の方向別速度、確定した端末帰属、全サービスの応答・資源使用量、操作適用イベント、課金・予算台帳。データ取得までは未取得とする |

PNTRのDashboardStoreは認証済みバックエンドに依存する。NetworkPNTRCoreの型・文言・停止解除処理を持ち込まない。ARTEX、ScopeSentry、PostgreSQLも不要。共通ライブラリは作らず、表示要素をISPRのローカライズと状態に合わせる。

| 領域 | 取得元、集計と遷移 |
| --- | --- |
| 上部 | NetworkSnapshot、CaptureStatus、ProxyStatus、保存済みTrafficRuleSet、障害設定、Security Policyの選択プロファイル、対象別の緊急停止と最終更新。重大な警告は単一バナー。停止状態が取れないときは解除済みと推定しない |
| 経路 | Internet ↔ iPhone USB ↔ Mac ↔ Wi-Fi AP/DHCP/NAT ↔ 検証端末。上流、USB、IPv4方式、ブリッジ、共有観測と対象指定をSetup/Interfacesへ。AP検出、DHCP取得、NAT経由、実疎通の証拠を独立表示。観測・推定・実測・利用者確認を区別 |
| KPI | 接続数と対象数→端末、取得パケット数・方向別バイト数と速度→Packets、HTTPフロー数→HTTP Flows、異常候補数→AI & Baseline、有効ルール数→Traffic Rules、クラウド費用→利用明細。FlowDatabaseStatsの全件数と画面検索件数を区別 |
| グラフ | 期間・単位・母数・更新時刻を表示。送受信量、速度、異常候補は時系列。端末別バイト、ホスト順位、HTTPステータスは棒。パケットはTCP/UDP等を排他的に分類しDNS/QUIC候補は別内訳。HTTPはFlow ID単位でWebSocket、HTTP/2、その他HTTPS、その他HTTPの順で一度だけ分類。操作・障害は適用記録のみを数え、有効ルール数で代用しない |
| 解析状況 | パケット、HTTP、HTTPS、HTTP/2、WebSocket、QUICヘッダー、TLS復号、PCAP保存、Flow保存、異常分析について対応可否・稼働/停止・検証有無を別軸にする。根拠のない比率を表示しない |
| 端末 | 名前、IP、取得できたMAC、接続、解析対象、件数・バイト・Flow数・異常候補・最終通信。セッションと時間内で帰属を確認できた通信だけを集計。詳細は該当端末のPackets、Flows、Baselineへ |
| サービス | Capture Engine、mitmproxy、ヘルパー、XPC、SQLite、MCP Server/Client、ローカル/クラウドAIを個別表示。許可状態と稼働状態を分離。応答時刻、メモリ、処理数、モデル、エラーは既存観測がある場合のみ。設定または実行環境へ |
| AI | AIProviderConfigは設定情報。ローカルとクラウドを分け、プロバイダー・モデル別呼出数、入力・キャッシュ入力・出力・推論トークン、日/月額、上限と残額、送信許可は計測済みのみ。内数を重複加算せず、不明額から残額を算出しない |
| 最近のイベント | 接続・切断、取得・プロキシ開始停止、ルール・障害適用、異常、AI、MCP、設定変更、承認・拒否、緊急停止・復旧、エラーを既存履歴から時刻順に。監査とログの同一イベントはIDで重複排除し元記録へ |

端末、期間、プロトコル、方向、セッション、更新間隔は対応データのみ選択可能にする。カード、グラフ、凡例、順位、イベントは対応する詳細に選択条件を渡す。未実装の遷移先を操作可能に見せない。可視時だけ集計し、非同期の期間別・差分集計、上限付き時間バケット、同一更新の統合を使用。DB全件取得、画面表示に伴う外部プローブやモデル起動を避ける。速度は同一セッションの単調時計の差分で算出し、初回やカウンターリセットは未取得に戻す。

### G20 — 機器別の比較と説明
保存順で同じクライアント識別子の直前版と比較する。ALLは混在する集計で、IPは機器の恒久IDではない。判定は既存のHTTPメタデータから行い、詳細表示時にFlow IDと機器を照合する。説明は利用者が選んだ候補のID・観測事実・基準だけを既存AIClient経由でMac内のモデルに渡す。AI出力は判定に戻さない。

### G12 機器別レポート
G20の保存済み基準を選び、学習終了と指定開始の遅い方を超え、終了以下の同一機器のHTTPメタデータを新しい順に最大500件取得する。判定と表示を同じ集合に固定。AIには先頭20候補のIDと種別だけを渡す。ローカル限定、停止・失敗時は元の判定を保持する。保存はexportTrafficData、再読込はtrafficAnalysis、AIはlocalLLMUseで認可。専用設定領域のReports/latest.json（最新1件、平文）にスナップショットを保持し、Markdownコピーは既存の出力認可を通す。

### G14 既存ダッシュボードへの対応（設計のみ）
DB稼働は選択先のオープン結果、HTTP/WS件数・DB容量はFlowDatabase.statistics()、保持日数はflowRetentionSettings()を参照。暗号化は選択設定と実際の鍵付きオープン成功を区別する。直近コピーの作成をバックアップ成功扱いしない。最終バックアップ日時、累積AI解析数は未取得。Reports/latest.jsonの読込成功で最新1件と解釈の有無だけを表示できる。保存・復旧エラーは対象操作のエラーを使用。未取得を0件や正常に置き換えない。

### ダッシュボード統合（2026-12-26）

FlowDatabase.dashboardは時刻範囲内の行をSQLiteから順次読み、端末条件適用後の本文長、分類、時系列、候補Flow IDを同時集計する。空期間でもDB全体の範囲を取得する。本文とヘッダーは読み込まない。暗号化本文長は現形式の付加分28バイトを除く。Liveは直近60秒。DB更新は5秒間隔、回線は表示中に1/2/5/10秒間隔でIFMIBを差分計測し最大120点。回線変更・カウンタ逆行でリセットする。稼働情報は15秒間隔でlaunchdと所有プロセスのTCP状態を参照し、XPCは検証済みキャプチャ応答時刻を使う。接続確認のための起動やAI送信は行わない。

### 2026-12-26 ブロック配置と緊急操作
UIPreferencesがモードごとにID順、12分割幅、最小高さ、非表示、折りたたみ、ロックを保存。旧設定を変更せず初期値へ展開する。不正値は旧設定または標準値に戻し、新IDを末尾へ補う。位置は順序・幅から再計算し、幅不足時は1列にする。ドロップ確定まで配列を変更しない。取り消し履歴は編集セッション内30件。プリセットとユーザー保存分も同じデータ構造。NetworkPNTRの14pt間隔を参照し既存カード・バッジとSwift Chartsを使用。固定操作はグリッド外。HTTP件数に範囲詳細を集約。
緊急停止はAppModelで既存停止処理を束ね、多重操作を抑制。開始待ちの識別子を無効化し、AIビューは世代変更時に自身のTaskを取り消す。停止指示と実停止を区別。言語切替で古いビューの終了通知が回線更新を止める問題は、ダッシュボードの表示期間に紐づく単一の回線更新タスクで修正。非表示時に解除し、旧画面から共有フラグを変更しない。

### G17 カードと監視の境界
既存のカードが見出しの位置を親に伝え、配置を所有するボードが操作を同じ高さに描画する。複合カードは先頭の見出しだけを使用。KPI遷移ボタンと配置操作を兄弟に保つ。速度、PPSの表示需要に応じてボード単位で標本取得を制御し、アプリ非表示時はダッシュボードだけを休止する。

「…」と右クリックはブロックIDで同じポップオーバーを開く。幅と高さの展開は明示的なクリックで切り替え、ポインター移動で別の候補に切り替えない。右クリックとControlクリックに限りNSViewが処理し、通常の選択とドラッグはSwiftUIに残す。ボードの識別子はモード、ブロックの識別子は既存ID。集計値を識別子に使わない。

### 言語変更と監視通知 2026-12-27
言語はルートの識別子に含めず、環境ロケールと既存の翻訳カタログから表示を更新する。キャプチャのポーリングと画面への通知を分離し、件数だけでなくプレビュー、失敗、警告、ドロップ統計を含むスナップショットを比較する。USB疎通証拠の有効期限を評価する時だけ時刻更新を通知する。DB統計・接続集計・サービス観測値も同値の再代入を省く。取得周期、保存、認可処理は維持する。

G21の言語名は InterfaceLanguage.menuName(using:) に集約し、具体的な言語名を翻訳辞書から除外する。アプリ生成のエラーや判定理由は表示時に翻訳する。G16では観測時刻の通知とネットワーク内容の変更通知を分け、同一内容でも最新の観測値は保存する。

### 2026-12-27 既存経路の統合

- MCPのフロー条件をSQLiteへバインドしLIMITの前に評価。stdioでは実行中1件のIDが一致した取消通知を処理し、後続要求は直列化する。レポートはアプリ指定のReports/latest.jsonのみ。MCP権限とdevice report readを一括判定し、保存されたサンプルのIDに限定する。任意ファイル名は受け取らない。
- 機器レポートと候補説明のローカルモデルには変化の種別のみ渡す。update / sync / configuration / unknown から確認先を選択させ、アプリで完全一致を検査して日英文とIDを構成。既存の自由記述を自動変換しない。
- 停止後は既存監査に automaticStopAndRecovery の範囲 emergency-stop.requested または emergency-stop.unconfirmed を保存。承認IDや許可判定を生成しない。
- FlowDatabaseの集計再利用は接続ごとに直近1件。書込総数・外部コミット版・区間両端・端末・候補ID集合が一致したときだけ再利用する。新しい観測時刻、パケット、基準、ルール、監査は再結合する。移動窓の境界が変われば再計算する。

### 通信経路と保存証拠の境界（56c96f1後）

- UIPreferencesは手順番号とモード名を保存。観測結果・取得許可は保存しない。USB候補、Wi-Fi、ブリッジ、既定回線とルーターを比較し、経路変更・観測失敗・復帰時に以前の確認を破棄。取得前に選択回線の観測内容を再照合する。共有設定には書き込まない。
- TLSInspectionStateの復号記録に上流提示順のsubject、issuer、SHA-256、有効期限を任意で保持。旧形式は証明書なしで読める。HARの復号記録欠落は未確認。JSON整形は64 KiB以内のオブジェクト・配列に限る表示用変換。元データを再送・出力の正本とする。
- 退避版の照合は独立保全した署名記録を信頼の起点とする。アプリ・MCP・ヘルパーの識別子とCDHash、署名、ジョブラベルを確認する。異なる製品のビルド番号を直接比較しない。実行中のサービスとの互換性、登録、実通信は別判定。

### USB IPv4変更の境界とHTTPの証拠

既存認可とSCPreferencesのロック下で手動設定からDHCPへ切り替える。変更前にRuntimeStorage配下のRecovery/usb-ipv4.jsonへサービスID、変更ID、変更前plistとそのSHA-256、日時、段階を保存。ハッシュは破損検査用。書込み・適用・失敗時の復旧で対象と期待値を再照合し、不一致なら上書きしない。成功は設定として維持。中断、破損、復旧不確実時は次の変更を止め、ウィザードで確認を促す。最新一件の記録であり、署名や監査履歴全体を代替しない。

TLS開始日がない旧データも読める。接続エラーは理由区分のみ保存。HTTPとPCAPは時刻、プロトコル、方向別の既知端点とサーバーポートで候補を照合する。クライアントポートを欠く場合に接続の一意性を保証しない。

USB変更は復旧記録の保存後、コミット直前にも期待値を照合。変更IDと結果区分のみを既存の自動停止・復旧監査へ渡す。監査設定に従い、保存失敗は変更結果と区別して確認を促す。異常終了時は監査が残らない場合があり復旧記録を先に確認する。証明書の一部属性が取得不能でも提示順と他属性を残す。

### UAT 2026-12-29

G06 uses TrafficCorrelator in both directions. A one-use packet number selects a loaded row on entry. Reverse navigation uses loaded flow IDs and the existing evidence detail fallback. Correlation uses time, transport, port and available addresses. A match is a candidate, not a session identity. No automatic capture, trust change or transparent forwarding occurs.

G15 USB reads and validates the previous journal before checking the service, then compares the entire decoded record again before saving prepared state. A changed record blocks the configuration write and leaves the other record in place. This check is not an atomic cross-process lock. A previous record never authorizes replay. Dedicated pf anchor ownership, original destination lookup and rollback remain open.
