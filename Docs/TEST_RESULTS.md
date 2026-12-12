# 検証結果

実施日: 2026-11-17〜18。環境: macOS 27.2.1 / arm64 / Xcode 27.2 / Swift 6.4.2。Phase 1基盤の途中結果であり、Phase 1や完成版の合格記録ではない。

## 自動テスト

`swift test --enable-code-coverage`: **116件、失敗0**。

NetworkReadiness 7、PacketParser 14、PCAP 9、DiscoveryCapture 4、CapturePipeline 10、PcapSource 3、USBHardwareEvidence 8、Localization 7、UplinkProbe 10、HelperTrust 6、HelperCapture 9、HelperIPC 5、HelperClient 11、HelperPipeline 7、CaptureService 6。

取得元・保存先を分離し、上限に全ヘッダーを含める計算、ローテーション、停止・取得・保存失敗、統計取得失敗、プレビュー上限を検証。PCAPWriter出力を実libpcapと独立したtcpdumpで読めることを確認。ライブ取得成功の証拠とは分ける。USBの非Appleベンダーと表示名の矛盾もテストした。言語解決・設定保持・カタログキー/書式一致を検証。

未実装によるcompile REDと実行時REDを履歴に保存し、実装・修正後GREENを確認した。

### 行カバレッジ

Swift生成のcodecov JSONでCoreのみ集計。UIの手動確認は加算しない。

| 対象 | 実行行 / 対象行 |
| --- | --- |
| CaptureEngine | 125 / 148 |
| CaptureService | 81 / 109 |
| CaptureSource | 36 / 58 |
| HelperTrust | 78 / 108 |
| HelperCapture | 63 / 64 |
| HelperIPC | 72 / 74 |
| HelperClient | 115 / 192 |
| HelperErrorLocalization | 11 / 32 |
| HelperCapturePipeline | 173 / 194 |
| Localization | 55 / 58 |
| NetworkDiscovery | 89 / 94 |
| NetworkModels | 99 / 100 |
| PCAP | 108 / 114 |
| PacketParser | 128 / 133 |
| USBRegistryDiscovery | 33 / 43 |
| UplinkProbe | 87 / 123 |
| Core合計 | **1353 / 1644 (82.3%)** |

通常権限でのライブ取得成功と長時間負荷は未検証。

## ビルドと梱包

- `bash Scripts/build-app.sh`: 成功。`build/NetworkISPR Mac.app`を生成。
- `codesign --verify --strict`: 成功。ad hoc署名であり、Developer ID署名・公証の成功ではない。
- `plutil -lint`によるInfo.plist検証: 成功。
- `otool -L`: SwiftUI / AppKit / SystemConfiguration / system libpcapをリンク。Web/Electronランタイムは使用していない。
- 実行ファイルの`--diagnostics`: 成功。現在のインターフェースとIPv4経路、libpcap 1.10.1を取得。環境固有のIPアドレスや生の診断結果はGitへ保存していない。

## 実アプリのUI確認

CUAでネイティブ`.app`を起動し、以下を観測した。

| 操作 | 結果 |
| --- | --- |
| Dashboard表示 | iPhone USB未検出、Wi-FiとIPv4経路を表示。共有成功を捏造しない |
| Setup Wizard | USB、Wi-Fi共有、解析準備、検証機器の4画面を移動できる |
| Interfaces | 現在の回線・種別・アドレス・稼働フラグを表示 |
| Packets空状態 | 次の操作と未取得のドロップ数を表示 |
| 合成PCAPのファイル受渡し | 1パケットを読込。送受信IP・ポート・UDP・42/42 bytesを表示 |
| 合成PCAPのファイル選択 | アプリ内の標準ファイル選択でOpenし、1パケットを表示 |
| パケット選択 | 42 bytesのHexを表示 |
| 検索 | 不一致文字列で表示件数0、消去後は1件に戻る |
| 不正PCAP受渡し | 「PCAPが途中で切れています」を表示し、直前のデータを保持 |
| 外観 | 現在のdark外観でレイアウトを視認。light/high contrastは未検証 |

合成PCAPは文書用IP `192.0.2.1` と `198.51.100.2` を使った82 bytesの人工データで、実通信の証拠ではない。独立した`tcpdump -nn -r`で同じUDPのエンドポイント・時刻・長さを確認した。PCAPWriterが生成したファイルの独立検証もPcapSourceTestsで追加した。

標準ファイル選択のGo Toを自動操作した際、隠しビルドフォルダへ移動できなかった。フォルダを順に選択すると読込できた。原因は未確定で、アプリ内ファイル選択全体の失敗とは扱わない。テストで変更した隠しファイルの表示は戻した。

## 未実施・未達

Wi-Fi AP、対象端末のDHCP/DNS/NAT、全モード切替、ライブキャプチャ、停止後の共有継続、pf適用・競合・復旧、ヘルパー登録・署名認証、実ディスク枯渇、実環境での256 MiB上限・32 MiBローテーション、8時間負荷、macOS 14、M2/16GB、Developer ID署名・公証は未検証。

本ビルドの通常実行経路はpf・ルート・Internet Sharing・sudoers・CA信頼を変更しない。クラッシュ復旧や変更後の安全な復元を実証したという意味ではない。現在の環境不足はPHASE0_EVIDENCE.mdに記録。

## 追加の実機確認

- iPhone USB: 承認済み設定変更後にDHCP取得。USBを指定したIPv4 HTTPSがHTTP 200、TLS検証0、接続元がUSBのアドレスと一致。詳細はLOCAL_ENVIRONMENT_CHANGES.md。対象端末からの経路は未検証。
- 日英: 日本語から英語へ即時切替しDashboard、Setup Wizard、Packetsを観測。再起動後も英語を保持。不正PCAPで英語のエラーを表示。最後に日本語へ戻した。ウインドウタイトルも選択言語になることを確認。OS標準メニュー・外部診断文はOS・ライブラリ側の言語。
- 言語設定専用ウインドウ、全画面のlight/high contrast、macOS 14での日英表示は未検証。

コードレビュー: 高優先度の指摘なし。SwiftPM実行ファイル直接起動では固定UI翻訳が揃わない制約をREADMEへ記載。日英UIの検証対象はbuild-app.shで梱包した.app。

## アプリ内USB疎通試験の追加

UplinkProbeの判定7件と実プロセス3件を追加。固定HTTPS・明示的回線指定、HTTP/TLS/送信元の照合、試験中の回線変化、60秒の失効を検証。OSのcurlを外部通信なしで起動し、起動前キャンセルと、127.0.0.1の無応答テストサーバーへ接続中のキャンセルを確認。キャンセル後の回収を3秒以内とし、curlの自然な10秒タイムアウトで誤って合格しない。

CUAで梱包.appの新しい試験選択・説明・未接続時の無効ボタンを日英で確認。darkの日本語画面を視認。今回はUSB候補がなく、macOSもiPhone USB「未接続」を表示しているため、アプリ内での実iPhone HTTPS成功、UIの試験中キャンセル・終了は未検証。以前の手動USB HTTPS成功は履歴として保持し、現在の成功表示へ転用しない。

共有設定は読み取りのみ確認: Internet Sharingオフ、共有元Wi-Fi、共有先全て未選択。iPhone USBは共有元の候補に存在。変更なし。

追加コードレビューで確実な本番不具合の指摘なし。キャンセルテストの時間制約不足を指摘され、3秒以内の検証を追加して71件GREENを確認した。

## ヘルパー相互署名検証の追加

HelperTrust 6件: 固定identifierとApple anchorの要件構文、Team ID不正入力、別のApple署名実行ファイル拒否、欠落/不正ファイル拒否、一時コピーをad hoc署名して拒否、稼働中テストプロセスがUI/helperのどちらの役割にもなれないことを確認。

コードレビューで、単体実行ヘルパーにBundle.main.bundleURLを使うとディレクトリまたは外側アプリを識別する問題が見つかった。SecCodeCopySelfで現在の実プロセスを取得し、動的署名検証・固定identifier・Team IDで判定する方式へ修正した。修正後77件成功。

梱包済み実行ファイルの`--helper-preflight`を実行し、ad hoc署名を理由に終了78で拒否することを確認。`security find-identity -v -p codesigning`は有効なidentity 0件。これは安全な拒否の証拠であり、有効な署名付き相互XPC接続やヘルパー導入の成功ではない。この時点ではヘルパー本体・登録・BPF権限付き取得は未実装だった。後続の実行対象追加は次節を参照。

## 2026-11-18 ヘルパー実行対象とIPC

`NetworkISPRHelper`実行対象、署名制限付き固定Mach service、4接続上限、入力4 KiB・同時要求1件、start/next/stop、サーバー生成UUIDの所有者、切断停止、1秒ごとのリース監視を実装して.app内へ梱包。ヘルパーは保存先パス・任意コマンド・pf操作を受け付けない。アプリ側CaptureEngineとのXPC受信接続・サービス登録・実署名取得は未完了。

92件成功。HelperCapture/IPCはテスト用取得元で、バッチ1 MiB/128件と持越し、別接続からの取得/停止拒否、切断クローズ、期限切れ、統計取得失敗、入力契約、同時要求ゲート、JSON往復を確認。リース監視の常駐サービス実行は未検証で、actorの期限判定と閉じる処理を検証している。

コードレビューで、裸のヘルパーのリソース探索と、中断時に接続枠だけを解放する問題を検出。親.appのResources探索と、中断時の所有接続invalidateへ修正した。再レビューで追加指摘なし。

- appとhelperのビルド、plist、内側helper/外側appのstrict署名検証: 成功。
- .appを別のパスへコピーし、作業場所を/private/tmp、環境をenv -iにしてhelper単体を実行。パッケージ用環境変数なし。
- `--check-signature`: 翻訳されたad hoc拒否を出し終了78。リソース不足の異常終了なし。
- 通常ユーザーで引数なし実行: root必須のメッセージで終了77。リスナーは起動しない。
- `launchctl print system/com.nanonigit.NetworkISPRMac.Helper`: serviceなし。登録/インストールは未実行。

UIのライブ取得は引き続き現在の利用者権限の経路のみ。実署名XPC接続、rootでの実取得、停止後の対象機器疎通、macOS 14/M2受入の成功を意味しない。利用者はApple Developerアカウント・証明書が未準備と回答している。

## 2026-11-18 ヘルパークライアントと通常権限PCAP経路

NativeHelperRPCは自分と相手の署名要件を必須とし、同時1要求・5秒期限・一度だけ完了するreply latchを実装。HelperCaptureClientは版・容量・件数・時刻・連番・リンク形式・統計状態を検証する。HelperCapturePipelineは既存CaptureEngineを再利用し、メモリからPCAPを保存する。UIのStartはまだ通常権限の旧経路のみで、ヘルパー切替は未接続。

- HelperClient 10件: 要求順序、権限拒否、版/容量/件数/連番/リンク不正、署名拒否、二重完了、期限切れ、開始中停止と遅い成功通知、二重開始の状態保持。
- HelperPipeline 7件: テスト用RPC→所有者つきブローカー→JSON→クライアント→通常権限PCAPの往復、既存保存上限、開始中停止時のファイル作成防止、自動取得の後続失敗、古い停止と新規開始の分離、二次flush失敗の伝播。
- 保存終了エラーの黙殺を実行時REDで再現し、修正後109件GREENを確認。
- Core行カバレッジ83.9%。NativeHelperRPCの実署名での相互接続は未検証。テスト用RPCは本番XPC接続の成功ではない。
- Dock画像はビルド2で明示設定し、利用者が濃紺/シアンへ戻ったことを確認。Coreテストからの推論ではなく利用者による目視確認。

## 2026-11-18 Start/Stopへの接続

CaptureServiceをAppModelへ接続。SMAppServiceの読取専用登録状態がenabledの時だけ署名必須ヘルパーへ進み、それ以外は現在の利用者権限で取得する。ヘルパー失敗を通常取得へ黙って切り替えない。6件の経路/停止テストと、サービスエラーを型付きに戻す11件のクライアントテストを含む全116件成功、Core82.3%。停止/キャンセル後の遅い開始で取得が残る2件をRED再現して修正した。

日英カタログの新しい登録状態・エラー・案内を梱包し、strict署名とplist検証は成功。README.md（英語）とREADME.ja.md（日本語）を更新し、各25リンクを検査済み。今回の新しい日英状態文の実画面確認、実署名ヘルパー取得は未検証。登録API・ネットワーク変更は実行していない。

## 2026-12-02 必須機能の棚卸し

対象コミット `fbef3ad`。macOS 27.2.1のApple Silicon / 16GB環境で `swift test` は151件、失敗0。 `bash Scripts/build-app.sh`、梱包.appのad hoc署名のstrict検証、Info.plistと同梱launchd plistの検証に成功。

今回は現行コード・既存記録・テストを照合した。対象端末込みのWi-Fi AP → USB経路、実署名ヘルパー、実機HTTPS/WS、長時間動作、公証は引き続き受入未完了。キーチェーンに無関係なローカル署名identityはあるが、NetworkISPRの配布および署名済みヘルパーの受入に使えるDeveloper IDは確認できなかった。機能別の実装残件、受入証拠、外部条件は [Feature Completion Matrix](FEATURE_COMPLETION_MATRIX.md) に記録した。

## 2026-12-02 Security Policy Foundation

ポリシーのサイズ上限・プロファイル、管理者認証、Allow/Ask/Deny、範囲・期限付きの再利用/単発承認、承認の差替え・取消し、複数プロセス間の単発承認消費、破損設定のフェイルクローズを追加し、Capture、Proxy、Repeater/Intruder、Active Scanner、AI、MCPの主要入口へ共通判定を接続。`127.attacker.test`のようなDNS名がLoopback扱いでAI送信ポリシーを回避しないこと、および外部MCPのDeny監査を追加確認。`swift test`: **163件、失敗0**。`bash Scripts/build-app.sh`、梱包.appの `codesign --verify --strict --deep`、Info.plistとlaunchd plistの `plutil -lint` に成功。

梱包物の静的確認では、調査対象の9テキスト構成要素に認証情報マーカーは見つからず、デバッグ用隣接ファイルも観測されなかった。これは評価対象外の条件を含むため安全性全体の証明ではない。Main executableはad hoc署名でTeam ID・entitlementsなし、Hardened Runtime無効。PIE有効、実行可能スタック無効。Developer ID署名と公証は未達のまま。

G25/G26の完了を妨げる同一macOSユーザー権限の別プロセスによるポリシーJSON直接改ざん、管理画面、未接続のDecision Pointは `SEC-01` / `SEC-02` に記録。管理者認証の実際のmacOSプロンプト、非管理者拒否、OS権限不足案内は未実機検証。Lazyweb連携が利用できず管理画面の着手条件を満たしていない。Codex Security差分スキャンは、作業ツリーとHEADの確認が取れているにもかかわらず「non-bare Git worktree with a resolvable HEADが必要」と返り完了しなかった。スキャン合格として扱わない。

### 2026-12-02 Security Policy監査履歴

共通Policy Engineに最大512件の監査履歴、有効/無効切替、消去、Allow/Ask/Deny結果、スコープ、プロファイル、承認IDを追加。MCPとクラウドAIの利用者承認を実IDで記録し、URLの認証情報・パス・クエリは監査記録および承認スコープに保存しない。旧形式のポリシー読込時も既存承認スコープを正規化する。監査/ポリシー保存先が読めない場合は通常操作を拒否し、安全停止の評価は許可する。

`swift test`: **171件、失敗0**。`SecurityPolicyTests`: 17件、失敗0。`bash Scripts/build-app.sh` と `codesign --verify --strict --deep 'build/NetworkISPR Mac.app'` に成功。Info.plistと同梱launchd plistの検証も成功。

Codex Security差分スキャンは、事前の設定確認でHEADと作業ツリーを正常に確認した後も「Review changes requires a non-bare Git worktree with a resolvable HEAD」と拒否され、完了できなかった。合格扱いにせず、手動差分レビューとテスト結果を分けて記録する。管理画面、署名済みポリシーサービス、同一UID別プロセスからの改ざん防止は引き続き未達。

### 2026-12-02 破壊/出力操作のPolicy Decision Point

FlowDatabaseの個別/一括削除、HAR書き出し、CA証明書書き出しに共通Policy Engineの判定を追加。既定Ask・Denyでは削除やファイル作成に進まず、各判定が監査に記録される。AppModelおよびMCP CLIから共有Engineを注入する。

`swift test --filter Phase2FlowAndProxyTests`: **9件、失敗0**。`swift test`: **174件、失敗0**。`bash Scripts/build-app.sh` と梱包.appの `codesign --verify --strict --deep` に成功。承認UI、ネットワーク構成/共有、ヘルパー、隔離、保持期間は未接続で、G23〜G27の完了証拠には含めない。

### 2026-12-02 Security Settings管理画面

日英の「概要・ルール・承認・監査」画面を追加。Secure/Testing/Customの切替、プロファイルごとのAllow/Ask/Deny編集、対象・期限・単発/再利用を指定した承認の追加/編集/取消し、監査履歴の有効/無効・消去を管理できる。承認の編集はポリシーを一回で置き換え、監査に旧設定の取消し・新設定の追加を記録する。承認の期限と単発/再利用属性は管理画面の監査表示にも保存する。読み込み障害や保存失敗は固定の日英メッセージで示し、内部パスなどの生エラーを画面へ表示しない。画面上でmacOS権限境界、接続済み/一部/未接続のDecision Pointを示す。

`SecurityPolicyTests`: **19件、失敗0**。日英カタログ照合を含む`swift test`: **176件、失敗0**。`bash Scripts/build-app.sh`、`.app`の`codesign --verify --strict --deep`、同梱Info.plistとlaunchd plist検証に成功。実画面操作、実際のmacOS管理者認証プロンプト、非管理者アカウントでの拒否、OS権限不足の実機表示は未検証。SEC-01の同一UID別プロセスからの設定改ざん防止とSEC-02の未接続Decision Pointも未完了。

## 2026-12-02 PCAPリングバッファ削除ポリシー

通常取得・ヘルパー取得の保存エンジンへ同じSecurity Policy Engineを注入。リングバッファが完了済みPCAPを削除する直前に、対象インターフェースを範囲として`deleteTrafficData`を評価する。Ask/Denyやポリシー・監査の保存失敗ではファイル削除を行わず、取得を停止する。許可された削除のファイルシステムエラーも握りつぶさない。リングバッファモードは通常取得とヘルパー取得の両方へ伝播する。

`CapturePipelineTests`、`CaptureServiceTests`、`HelperPipelineTests`、`Phase8BacklogFeaturesTests`の関連試験は**33件、失敗0**。Ask/Denyでの保持と停止、Allowでの削除、対象インターフェースに対する単発承認のID監査記録、両取得経路への上限モード伝播を確認。承認要求・拒否のエラーは日英表示を追加した。`swift test`: **183件、失敗0**。`bash Scripts/build-app.sh`、梱包`.app`の`codesign --verify --strict --deep`に成功。判定は合成パケットとテスト用保存先で確認した。実署名ヘルパー経由の長時間取得、実機キャプチャ、macOSの実管理者認証、アプリ画面での承認操作は未検証。

## 2026-12-02 PCAP解析ポリシー

CaptureServiceは通常取得/ヘルパー取得の開始前に`trafficAnalysis`も評価する。オフライン読込を`PCAPAnalysisService`へまとめ、AppModelとファイルオープン経路が共通で使うよう変更。Ask/Denyではバックエンド開始やPCAPファイルアクセスに到達しない。監査のオフライン解析スコープには固定説明を使い、ファイル名・パスを保存しない。

`CaptureServiceTests`と`PCAPTests`: **19件、失敗0**。Ask/Denyでの開始拒否、監査結果、Ask/Deny時に存在しないPCAPより先にポリシー判断となる順序、Allow時の読込を確認。全`swift test`: **186件、失敗0**。`bash Scripts/build-app.sh`、梱包`.app`の`codesign --verify --strict --deep`、Info.plistとlaunchd plistの`plutil -lint`に成功。実画面からの承認操作、実機キャプチャ、実macOS認証は未検証。

## 2026-12-02 Proxy/TLSと疎通検証のPolicy Decision Point

複数の開始前提をSecurity Policy Engineで一括評価し、Ask/Deny時に一部の単発承認を消費しないようにした。同一操作の異なるスコープが重複する要求も拒否する。通常/透過ProxyのTLS復号、透過Proxyのネットワーク共有、秘密鍵付きmitmproxy CAバンドルがない場合の証明書管理を起動前に確認する。公開CA証明書だけが残る部分状態も試験した。USB HTTPS疎通試験は`generateTestEvidence`で制御し、Secure ModeのDenyをインターフェース探索・curl起動より先に返す。期限切れHTTP Flowの削除にも`deleteTrafficData`を追加し、Ask/Denyでは保存行を維持する。ライブ取得では選択インターフェースの`selectNetworkInterface`も実処理前に評価する。

関連テスト: **56件、失敗0**。全`swift test`: **195件、失敗0**。`bash Scripts/build-app.sh`、梱包`.app`の`codesign --verify --strict --deep`、Info.plistとlaunchd plistの`plutil -lint`に成功。期限切れFlowのAsk/Deny保持と選択インターフェースのDenyを確認した。保持期間の設定・定期実行、TLS実端末の復号、OS管理者認証、管理画面の接続状況表示は未検証。SEC-02に表示文言の更新を記録した。

## 2026-12-02 Traffic Rules保存ポリシー

AppModelとProxyサービスのTraffic Rules保存を共通`TrafficRuleStore`へ集約し、固定スコープ`traffic rule configuration`の`trafficAnalysis`判定を保存前に適用。Ask/Denyでは既存ファイルを維持し、承認は単発/再利用の既存ルールに従う。保存領域を0700、JSONを0600とし、未承認の直接保存APIをCore内部に限定した。Fault Simulation緊急解除は`automaticStopAndRecovery`で利用可能にし、破損したルールデータを既定値で上書きしない。解除の永続化に失敗した場合は稼働中Proxyを停止する。

関連する`Phase3TrafficRulesTests`: **11件、失敗0**。Ask/Denyのファイル保持、期限付き単発承認、権限設定、解析拒否中の緊急解除、通常保存での破損データ保護を確認。全`swift test`: **202件、失敗0**。`bash Scripts/build-app.sh`、梱包`.app`の`codesign --verify --strict --deep`、Info.plistとlaunchd plistの`plutil -lint`、`git diff --check`に成功。実macOS画面操作、管理者認証プロンプト、実機通信は未検証。

## 2026-12-02 ベースライン保存ポリシー

機器別ベースラインの生成・編集・削除を`DeviceBaselineStore`へ集約し、固定スコープ`device baseline profile configuration`の`trafficAnalysis`判定を保存前に適用。Ask/Denyでは既存データを保持し、再利用可能な範囲・期限付き承認のうち単発承認も一度だけ消費する。Traffic Rulesと共通のJSON保存処理で0700ディレクトリ・0600ファイルを設定し、破損ファイルは通常保存で上書きしない。

関連する`Phase5AIAndBaselineTests`: **7件、失敗0**。全`swift test`: **202件、失敗0**。`bash Scripts/build-app.sh`、梱包`.app`の`codesign --verify --strict --deep`、Info.plistとlaunchd plistの`plutil -lint`に成功。実機でのベースライン長時間学習・比較、Security Settingsからの承認操作、実macOS認証は未検証。

## 2026-12-02 MCP監査ログの共通設定

`Phase6MCPAndAgentTests` 6件と `LocalizationTests` 7件が成功。独立したポリシーインスタンス間で監査の無効化と再有効化を確認し、無効中のファイル未作成・既存ログ保持、0600の保存権限、シンボリックリンクへの追記拒否と失敗通知をテストした。ローカルのアプリビルドとアドホック署名検証にも成功。実際の管理画面からの切替と外部MCPクライアントを通した受入は未検証。

## 2026-12-02 HAR読込の共通ポリシー

`Phase2FlowAndProxyTests` は14件成功。実ファイルを使ったHAR往復で許可時の読み込みを確認し、Ask/Denyでは存在しないファイルを開く前にポリシー判定が返り、監査記録は固定スコープになることを確認した。アプリのビルド、plist検証、ローカル署名検証に成功。実画面からの読み込みと承認操作は未検証。

## 2026-12-02 HAR出力のマスキング

`Phase2FlowAndProxyTests` 15件が成功。URL資格情報、フラグメント、重複/エンコード済みの機密クエリ、UTF-8として読めない本文、WebSocketプレビューがマスク付き出力に含まれないことを確認した。再読み込みでフレームのメタデータを確認し、マスクを指定しない出力も回帰試験した。アプリビルドとローカル署名検証に成功。実画面での書き出しと外部HARビューアーでの確認は未実施。

## 2026-12-02 HAR出力の承認範囲

`Phase2FlowAndProxyTests` 16件が成功。マスク付き出力への単発承認がマスクなし出力を許可せず、拒まれた試行で消費されないことを確認した。マスクなし出力への承認で当該操作のみが許可され、監査にその承認IDが残る。アプリビルド、plist、ローカル署名検証に成功。実画面での承認操作は未検証。

## 2026-12-02 SQLite通信データのファイル権限

`Phase2FlowAndProxyTests` と `Phase6MCPAndAgentTests` の計24件が成功。新規ディレクトリ0700、DB・WAL・共有メモリ0600、既存ファイルの権限修正とデータを保った再オープン、リンク先の内容・権限を変えずにDBと関連ファイルのシンボリックリンクおよびDBのハードリンクを拒否することを確認した。初回試験でmacOSの `/var` 経由の一時パスがSQLiteに拒否されたため、親ディレクトリを実体パスに解決し再試験した。アプリビルド、plist、ローカル署名検証に成功。テストデータを使用し、保存時暗号化と鍵管理は未実装。

## 2026-12-02 SQLite通信ペイロード暗号化

`Phase2FlowAndProxyTests` と `Phase6MCPAndAgentTests` の計26件が成功。明示的な鍵で新規DBを初期化し、HTTPヘッダー・本文とWebSocketプレビューの試験値がSQLite本体・WALに平文で残らず、元の鍵で復元できることを確認。鍵なし・別の鍵・暗号文の項目間移し替えを拒否し、既存平文DBは変換要求を拒否した後も読み直せた。アプリビルド、plistとローカル署名検証に成功。製品入口での有効化、鍵管理と既存データの移行は未実装。

## 2026-12-02 通信DBの管理鍵

`Phase2FlowAndProxyTests` と `Phase6MCPAndAgentTests` の計27件が成功。テスト用鍵ストアで、新規DBの鍵生成、DB名変更後の再オープン、鍵欠落時の再生成なしの停止、既存平文DBを開いても鍵を生成しないことを確認した。アプリビルド、plist、ローカル署名検証に成功。データ保護キーチェーンを使う製品向けAPIはビルド済み。署名済みアプリとMCPの共有グループを使った実キーチェーン受入は未実施。

## 2026-12-02 既存SQLite通信DBの暗号化コピー

関連29件が成功し、途中失敗の検証追加後に対象2件を再実行して成功。テスト用の鍵で130行を複数バッチに分け、移行先のSQLite本体に本文の試験値が平文で含まれないこと、再オープン時の全行と元データの保持、既存移行先の上書き拒否を確認した。承認不足、平文の移行先、一部書き込み後の元行デコード失敗でも最終ファイルが公開されない。失敗時にDBは公開されないが、生成済みの鍵の削除は未実装。アプリビルドとローカル署名検証に成功。実データの移行と製品の切替は未実施。

## 2026-12-02 暗号化DBの起動設定

関連30件が成功。既定の保存先、実行時の上書き指定、無効な設定と、管理鍵指定時の既存平文DBの拒否を確認。MCP実行ファイルを一時DBで起動し、通常の初期化応答、管理鍵を指定した平文DBの起動拒否、共有グループ未指定のコピーコマンドがファイルを作らず停止することを確認した。アプリビルドとローカル署名検証に成功。実ユーザーデータは移行しておらず、署名済み実行ファイル間の鍵共有と暗号化コピーの製品受入は未検証。

## 2026-12-02 暗号化DBのURLクエリ保護

関連31件が成功。新規保存時にクエリとフラグメントがSQLite本体・WALに平文で含まれず、正しい鍵で完全なリクエスト先を復元できることを確認。クエリを除いたパスでの検索、同じIDへの更新、暗号文なしの旧式更新の拒否、旧スキーマの既存行を読めることを確認した。DBの旧行に既に保存された平文クエリの消去は範囲外。アプリビルド、plist、ローカル署名検証に成功。

## 2026-12-02 通信DBの容量上限

関連39件が成功。ファイルDBとメモリDBの両方で、小さい既存行の更新と容量超過の行を同一バッチに入れ、全体のロールバック、既存値の保持、新規挿入の拒否、小さい更新の再試行を確認した。日英カタログ、アプリビルドとローカル署名検証に成功。SQLite本体のページ容量を制限し、WAL込み総量の厳密な上限と実画面での通知は未検証。

## 2026-12-02 HAR取込時の既存記録保護

関連33件が成功。重複する通信・WebSocketフレームIDを含むHARを暗号化DBの保存経路へ渡し、既存記録の保持、異なるローカルIDの割り当て、各フレームの親通信への付け直しを確認した。不正なフレームサイズを含むバッチは一括でロールバックした。初回試験の日時比較は永続化後の値同士に修正した。アプリビルドとローカル署名検証に成功。実画面での取り込みは未確認。

## 2026-12-02 通信DBの保持期間コマンド

関連34件が成功。保持日数の指定、プレビューの件数と記録の保持、期限ちょうどの行の除外、削除ポリシーAsk/Denyでの保持、Allowでの期限切れ削除を確認した。MCP実行ファイルのヘルプと、存在しないDBを指定した両コマンドがファイルや親ディレクトリを作らず失敗することも確認した。アプリビルドとローカル署名検証に成功。実データの削除は未実施。

## 2026-12-02 機器別通信の学習期間と頻度

関連14件とMCPの別機器プロファイルを返さない重点テスト1件が成功。学習窓より前の通信の除外、学習終了時刻以前の通信の評価除外、後続の頻度増加の根拠ID、短い観測での頻度判定抑制、候補の説明にクエリを含めないことを確認した。アプリビルドとローカル署名検証に成功。実機の精度、機器同定、取りこぼしの評価は未実施。

## 2026-12-02 機器別評価の保存済みデータ抽出

Phase 2、5、6の関連テストが成功。別機器の新しい510件に埋もれていた対象機器の後続通信を抽出し、学習終了時刻ちょうどの行は除外した。対象機器による後続通信が500件を超える場合は評価が一部であることを示し、頻度増加を判定しないことを確認した。アプリビルドとローカル署名検証に成功。実機、アプリ画面でのDB抽出、観測の完全性は未検証。

## 2026-12-02 Macアプリの保存済みフロー学習と評価

AI／ベースライン、MCP、日英カタログの関連23件が成功。DB内の他機器データを学習対象から除外し、学習窓が500件を超えた場合に学習不足となることを確認した。アプリの既存ボタンからDBを使用する経路をビルドし、ローカル署名を検証した。実画面操作、実機、観測欠損の測定は未実施。

## 2026-12-02 機器別評価の共通承認

ベースライン、MCP、セキュリティポリシーの関連39件が成功。MCPのサーバーアクセスが単発承認済みでも通信解析がAskなら評価を止め、当該承認を維持すること、両方の承認後に評価できて単発承認が消費されることを確認した。対象機器のスコープに無関係なFlow IDを使わないことも確認した。アプリビルドとローカル署名検証に成功。実画面の承認操作は未検証。

## 2026-12-02 機器別比較に必要なメタデータの抽出

通信DB、ベースライン、MCPの関連45件が成功。暗号化DBのサイズ集計から暗号化形式の付加分が除かれること、本文の認証に失敗する行でもサイズのみの集計には本文を開かないことを確認した。対象機器と学習終点での抽出、学習・評価の上限と頻度候補、共通ポリシーの回帰試験が通った。アプリビルドとローカル署名検証に成功。メモリ・CPUの実測と実機検証は未実施。

## 2026-12-02 AI送信レポートの機密データ保護

AI、ベースライン、MCPの関連17件が成功。日英のローカルレポートに診断証拠が残り、マスク付きの送信レポートとモック送信本文にはエンコードされたクエリキーに対応する値や未知のクエリ値が含まれないことを確認した。根拠Flow IDと質問中のBearerトークンの既存マスクは保持した。アプリビルドとローカル署名検証に成功。本物のAIプロバイダへの送信は実施していない。

## 2026-12-02 MCPの通信メタデータ保護

MCP、AI、ベースラインの関連18件が成功。通信一覧、通信概要、パッシブ診断の各JSON-RPC応答にURL資格情報、クエリ、フラグメント、URIヘッダー内の機密値、TLSの生診断理由が含まれず、Flow IDと診断名を保持することを確認した。パッシブ診断は生の evidence フィールドを返さない。アプリビルドとローカル署名検証に成功。外部MCPクライアントの受入は未実施。

## 2026-12-02 公式SDKとのMCP stdio相互接続

関連18件、アプリビルド、ローカル署名検証に成功。公式Python SDK `mcp==1.23.1` から同梱のMCP実行ファイルを別プロセスで起動し、2024-11-05での初期化、ping、読み取りツールの引数スキーマ、通信一覧・概要、本文のマスキング、未承認アンマスクの拒否を確認した。SDKが読み取る標準出力と診断ログが分離され、隔離した一時ホームにポリシーと監査記録が作られた。単体試験で別セッションの承認をツール引数から借用できないことを確認した。実ユーザーデータと外部ネットワークは使用していない。アプリ側MCPクライアントから外部サーバーを呼ぶ受入は別途必要。

## 2026-12-02 外部MCPクライアントの承認範囲

MCPと共通ポリシーの関連31件、アプリビルド、ローカル署名検証に成功。接続の起動引数や要求引数を変更すると単発承認が使われず、元の要求はその後に一度だけ許可されることをテスト用通信先で確認した。管理者のAllowとDenyが既存の許可リストと併用されることも確認。実際の外部サーバーやアプリ画面との相互接続は未検証。

## 2026-12-12 再学習後のベースラインの比較

ベースラインとMCPの関連20件が成功。合成データで同じ機器を再学習し、旧版と新版の両方がファイルから再読み込みできることを確認した。同一の後続通信は旧版で新規宛先となり、新版では既知の宛先となった。同梱MCPの単体試験で、最新の既定選択と明示的な旧版選択、他機器の版を拒否することも確認。アプリビルド、plistとローカル署名検証に成功。実画面と外部MCPの受入は未実施。
