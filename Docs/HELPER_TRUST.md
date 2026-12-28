# 特権ヘルパーの相互署名検証

状態: 相互認証部品に加えてヘルパー実行対象と取得IPCを梱包済み。登録・UIとの接続・実署名での権限付き取得は未完了。ネットワーク変更は行わない。証明書未準備を理由にad hoc署名を許可する代替経路を作らない。

## Team ID版の要件と設計

- UIとヘルパーはAppleが信頼する署名チェーン、同じTeam ID、個別の固定署名identifierを必須とする。名前・PID・パス・UIDのみでは認証しない。
- identifierはUI `com.nanonigit.NetworkISPRMac`、helper `com.nanonigit.NetworkISPRMac.Helper`、Mach serviceもhelperのidentifierとする。任意のidentifier・要件文字列をIPC入力から受け付けない。
- Team IDは10文字のASCII英大文字/数字に限定する。挿入文字・引用符・空文字などを拒否する。
- 要件は `anchor apple generic` と固定identifier、leaf証明書のOUによるTeam IDをANDする。構文はSecurity.frameworkのSecRequirementCreateWithStringで先に検証する。未検証の文字列をNSXPCの設定APIへ渡してプロセスを異常終了させない。
- 外部アプリのTeam IDを読み、そのまま信頼対象とすることは禁止。自分自身をSecCodeCopySelfで取得し、生成した役割別要件による動的検証を成功させてから、接続用configurationを生成する。ヘルパーの配置によってBundle.mainが異なるため、bundleURLから稼働中の自己を推測しない。
- 静的なファイル検査は稼働中peerの認証の代用ではない。NSXPCConnectionとNSXPCListenerのコード署名要件をresumeより前に設定し、OSに実際のpeer検証を任せる。
- ここでの署名受入条件は相互認証用。個人版の起動条件には含めない。外部配布と公証は対象外。

## 一次資料

- [Apple: NSXPCConnection.setCodeSigningRequirement](https://developer.apple.com/documentation/foundation/nsxpcconnection/setcodesigningrequirement(_:))
- [Apple: NSXPCListener.setConnectionCodeSigningRequirement](https://developer.apple.com/documentation/foundation/nsxpclistener/setconnectioncodesigningrequirement(_:))
- [Apple: SecCodeCopySigningInformation](https://developer.apple.com/documentation/security/seccodecopysigninginformation(_:_:_:))
- [Apple: SecRequirementCreateWithString](https://developer.apple.com/documentation/security/secrequirementcreatewithstring(_:_:_:))
- ローカルmacOS SDKの公開NSXPCConnection.h・SecCode.h・SecStaticCode.h・CSCommon.h。

## 検証手順

要件構文、Team ID入力、UI/helper identifierの分離、別アプリ拒否、欠落/不正ファイル拒否、テスト用ad hoc署名の検出と拒否をテストする。テスト用の署名は一時コピーだけに行い、Appleの原本やホスト設定を変更しない。有効な証明書がないため、実署名アプリ同士の接続受入・署名改変・ヘルパー登録は未検証として残す。

## 現在の実行結果

`build/Apps.noindex/NetworkISPR Mac.app/Contents/MacOS/NetworkISPR --helper-preflight`は現行ad hocビルドを終了78で拒否する。終了0になっても相互署名の前提だけであり、ヘルパー導入・公証・キャプチャ権限の成功とは扱わない。コマンドは読み取り専用で、listenerの起動やSMAppService登録を行わない。

## 個人保護版の設置と制約 / Personal protected build

`bash Scripts/build-app.sh --personal-protected` creates a separate bundle and pins.json in build/Apps.noindex/PersonalProtected. Verify the bundle and all three role identifiers and CDHashes before installing as administrator. Keep the installation and pins root-owned and read-only to users. Recheck hashes after every rebuild. Never substitute new pins automatically.

通常個人版はローカルJSONを使用する。個人保護版はTeam ID版と同じXPC・認可処理を使い、固定識別子と管理者が確認したアプリ・MCP・ヘルパー別のCDHashを照合する。署名照合失敗時の切替はない。管理者がアプリを /Library/Application Support/NetworkISPR-Protected 配下、pins.json を /private/var/db/com.nanonigit.NetworkISPRMac.pins.json（root所有、0644、通常ファイル）に設置し、親を含め利用者の書込不可を確認する。

設置済み実行ファイルで `--helper-preflight` と `--policy-preview` を確認し、初回のみ `--policy-register <SHA256> --confirm` を実行する。管理者認証後に登録状態を再確認し、OS承認待ちならログイン項目で対象を確認する。登録では設定を取り込まない。移行は別承認とバックアップが必要。登録済みの更新時は先に旧版を登録解除し、旧アプリとピンを一組で保管する。

### 個人保護版の更新前確認

設置済み環境ではビルド後、ファイルを変更する前に `bash Scripts/check-personal-update.sh` を実行する。候補の既定値は build/Apps.noindex/PersonalProtected。別の候補は絶対パスでディレクトリを渡す。現在と候補のアプリ、MCP、ヘルパーの署名・識別子・個別のピンを照合し、サービス定義を比較する。チェックは候補の実行、登録、置換を行わない。

署名が変わる場合は終了78。現在の登録を残したまま入れ替えず、対象サービスの登録切替とmacOS承認を含む更新手順を準備する。終了0は同一構成を示すだけで、OSの許可とサービスの稼働は別途、設置版MCPの設定照会で確認する。

### 登録解除を伴う更新準備（個人保護版、実機未検証）

macOS SDK の SMAppService.h は実行ファイルやplistの変更時に再登録を求め、実行ファイル変更時には先に登録を解除することを推奨している。

この機能を含むビルドが既に管理者設置済みの場合に限り、旧版・ピンの退避と復旧手順を確認し、取得とアプリ・MCPを終了してから、更新の明示承認の下で設置済みアプリの実行ファイルに `--prepare-helper-update --confirm` を渡す。旧版 4707c86 は非対応。0b5d721 は対応済み。候補を先に上書きしない。

署名・設置先・OS登録と同一識別子の別アプリの起動状態を確認し、既存ポリシーの installPrivilegedHelper（範囲 `NetworkISPR helper update`）を事前評価。管理者認証後に再確認してから単発承認を消費し、対象デーモンの非同期登録解除を待つ。OS呼び出し後の失敗では単発承認を再発行しない。終了0は登録解除のみを示す。失敗時は状態を再確認して停止する。

解除後は保護版の操作が停止する。管理者設置・登録・OS許可・実XPCの再確認は別途必要。登録のためにポリシーの再取込や復旧は実行しない。

### 更新後の合格条件と起動ジョブ欠落時の復旧

登録後は `bash Scripts/check-personal-update.sh --verify-live` を必ず実行する。更新に使った候補が別の場所にあれば末尾に絶対パスを付ける。署名一致、launchdジョブ、設置済みMCPの読取、設置済みアプリのServiceManagement有効状態と署名検証付きポリシー読取、稼働PIDをすべて確認する。失敗時は更新未確認として停止する。0b5d721 はアプリ側の専用照会がないため、MCP成功後もアプリで既存設定の読取を別途確認する。

1. 退避済みアプリとピンを保持し、通常版ハッシュと保護設定・監査履歴の更新前記録を確保する。バックグラウンド実行の許可だけで起動済みと判定しない。
2. 利用者の復旧承認後、システム設定で対象だけを一度オフ・オンし、ジョブと設置済みMCPの読取を再確認する。他の登録のリセットやファイルの再配置は行わない。
3. 欠落が続けば停止する。初回登録は未登録または未検出に限定され、更新準備は稼働中のポリシーが必要。登録済みで通信不能なまま両者を繰り返さない。別途承認の上で対象の正式な再登録を検討する。
4. 復旧後はアプリとMCPの読取、既存履歴、承認された試験設定の保存と再起動後の保持を確認。旧版復旧が必要なら LOCAL_ENVIRONMENT_CHANGES.md の退避先と対応ピンを照合する。ポリシーの再取込や自動復元は行わない。

### G26 別UIDの試験手順（実施済み）
.build/g26/NetworkISPRMCP.app は専用ビルド（NETWORKISPR_UID_PROBE、NETWORKISPR_PERSONAL_PINNED、NETWORKISPR_PROTECTED_POLICY）。MCP識別子、アドホック署名、runtimeを確認する。fixture.json は改行なしの合成設定、SHA256 1a2f2156b297e5aa1efb109f1e42488c8bbc4e0cb8884554975f1a7722959fa7。通常の配布物に含めない。

管理者立会い時に通常版ハッシュ、設置済み署名・ピンとバックアップを確認。別途承認された場合だけnobodyの専用領域が空であることを確認し、合成設定と検証済み専用バンドルをroot管理下に設置。既存ファイルがあれば停止。署名要件を無効にせずMCPピンのみ一時切替しヘルパーを再起動。nobodyで --check-uid-policy を実施。成功・失敗の双方で退避したピンへ戻し、ヘルパーの稼働と正規アプリ・MCPの読取確認。作成した合成物だけを照合後撤去。想定外の差分があれば上書きせず停止。最新版の更新は通常ピン復帰確認後に別途実施。

### G25 設置版の試験準備（専用環境への切替は別途承認）

製品ターゲット外の Tests/Acceptance/G25RouteProbe.swift は一時コピーの Sources/MCP/main.swift と差し替えて使用。保護版と同じ NETWORKISPR_PROTECTED_POLICY と NETWORKISPR_PERSONAL_PINNED を指定して NetworkISPRMCP をビルドし、専用バンドルの署名を照合する。通常アプリには同梱しない。

- 正規MCPの別プロセス試験を切替前に行う。空の専用DBで list_flows を実行し、list_flows:* の判定と監査を照合する。
- APIとAIはG26と同じ退避・復旧手順で試験用MCPの署名だけを一時指定。nobodyで引数 api または ai、deny/allow/ask、ローカルOllamaのポートを指定。各回は新しい合成Secure設定でクラウド拒否、監査0件、対象操作を指定した判定にする。askのみID G25-api（trafficAnalysis、fixture）または G25-ai（localLLMUse、127.0.0.1）の有効な単発承認を1件設定する。2回目の承認要求まで照合する。
- 試験終了時は署名指定と実サービスを復旧して通常版・保護版の整合性を照合する。試験用クライアントのビルド成功だけでは設置版合格にしない。

### G27 取得直前の拒否（専用環境で合格、復旧済み）
一時コピーの Sources/MCP/main.swift を Tests/Acceptance/G27HelperProbe.swift に差し替え、G25と同じフラグでDebugビルド。取得用XPCはアプリ署名だけを受け付けるため、Resources/Info.plist と実行名 NetworkISPR の専用バンドルで署名する。通常版・設置版には同梱しない。

承認後、G26と同じ退避・復旧手順でアプリの署名指定だけを一時変更。nobodyの空領域にSecure合成設定を用意し、selectNetworkInterface、trafficAnalysis、usePrivilegedHelper はAllow。packetCapture だけ deny / allow と切り替えて同名の引数で各1回実行する。試験用の存在しない回線名で、拒否時は permissionRequired、対照時は invalidInterface が必要。通信障害は不合格。実キャプチャ成功や共有動作の証拠には使わない。

## 開発用アプリの管理 / Development bundles

- 正式版は `/Applications/NetworkISPR Mac.app` のみ。保護版のサービス用パスと署名指定は変更しない。
- ビルドは `build/Apps.noindex/` の種別別固定パスへ出力する。試験は必ず `--verification` を指定し、起動前に識別子・保存先・鍵の分離を確認する。検索除外だけではデータは分離されない。
- 試験後は対象の終了を確認し、作業用コピーだけを個別に登録解除する。復旧用は ditto の ZIP 形式で保管し、別の検索対象外領域で展開して内容と署名を照合する。起動中のコピーや復旧元は削除しない。
- Keep only the standard release in /Applications. Leave the protected service path and signature pins intact. Use the fixed per-variant directories under build/Apps.noindex. For tests use --verification and check identity, storage and key isolation before launch. After exit unregister only disposable copies. Archive backups as ZIP with ditto and verify restored contents and signatures in a separate excluded directory. Preserve live bundles and recovery sources.
