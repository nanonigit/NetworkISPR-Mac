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
