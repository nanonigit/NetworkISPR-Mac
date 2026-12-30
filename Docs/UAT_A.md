# UAT-A 開発者実機記録 / Developer acceptance

2026-12-29 MacBook Air M2。本人最終受入は別。基準395b8a6。各行の対象・時刻は下記グループに対応。時刻はMac現地時間。
- A01 正式版0.1.0 (2) 12:41–43、署名済み保護版は別の実XPC確認。正式版実行ファイル d919a113f9343a7bf9f533728e170e725b60998219ef91cceb890a198ae15057。正式版は再実行禁止、設定分離の確認まで保留。
- A02 G13 / A03 共通認可 12:31–42。V0 065df755068cb1e60a2331c3f1ad3438970c562a7d037c2314f09f23b85388d8。復元先での接続・実行・ID再照合はV1 b33fb9a0f640d6a5be91900280bd2918d11dce9f0e382101d9e061dfcb9b6cea。検証版GUIとmacOS管理者認証、専用ローカルポリシーを使用。保護サービスへの登録変更は未確認。A02の合格は検証版に限定。拒否はGUI操作制限と実stdio子プロセスを使った自動試験の組合せ。test2の管理者判定と経過時間は模擬。
- A04 G17 V0 12:36–39。実Proxyのみ、外部通信なし。A05 G15 V0 12:33の停止中ZIP、別途保護版の署名検証用コピー、復元後V1、12:43まで。通常版を復元していない。
- 証跡はローカル build/uatA.noindex/ 内。表は実画面・端末出力の観察記録を兼ねる。ファイル欄は関連証跡。summaryは両検証ポリシー・DB、before/after/end/finalは通常版、test2は補助自動試験。— は再試験なし。形式検査は手動判定と証跡ハッシュの確認のみ。56 PASS、2 FAIL、5 BLOCKED、7 NOT TESTED。全体未合格。

|ID|期待結果|実測・制約|判定|証跡|再試験|
|---|---|---|---|---|---|
|A01-01 | 正式アプリの実行パスが正しいこと | /Applications/NetworkISPR Mac.app PID40724 | PASS | expanded.png | —|
|A01-02 | Bundle Identifierが一致すること | com.nanonigit.NetworkISPRMac | PASS | expanded.png | —|
|A01-03 | コード署名検証に成功すること | codesign strict deep 成功・正式版ハッシュ一致 | PASS | expanded.png | —|
|A01-04 | 新しい正式アイコンが表示されること | シアンの波形を確認 | PASS | expanded.png | —|
|A01-05 | 左上の共通製品識別ヘッダーが表示されること | 左上にNetworkISPR | PASS | expanded.png | —|
|A01-06 | サイドバー収納時も製品を識別できること | 収納時にも識別可能 | PASS | compact.png | —|
|A01-07 | 保護版アプリから実XPC通信が成功すること | アプリのポリシー取得成功 | PASS | live | —|
|A01-08 | 保護版MCPから実XPC通信が成功すること | MCPのポリシー取得成功 | PASS | live | —|
|A01-09 | Secure設定が保持されていること | Secure・監査512件、ポリシーSHA一致 | PASS | before | —|
|A01-10 | 通常版と検証版が分離されていること | DB分離、通常版plistのSHA変更 | FAIL | end | —|
|A02-01 | 管理者認証による検証専用MCP登録 | macOS認証後UAT-Aを無効状態で登録 | PASS | registered | —|
|A02-02 | 登録内容の保存 | 登録名保持 | PASS | restart | —|
|A02-03 | 許可ツールの保存 | list_flows限定 | PASS | reconnected | —|
|A02-04 | 登録内容の変更 | 無効から有効へ変更 | PASS | summary | —|
|A02-05 | アプリ再起動後の設定保持 | 再起動後UAT-Aあり | PASS | restart | —|
|A02-06 | 許可済みローカルMCPへの実接続 | 検証MCP子プロセスへstdio接続 | PASS | connected | —|
|A02-07 | ツール一覧の取得 | tools/list 7件 | PASS | rpc | —|
|A02-08 | 読み取り専用ツールの実行 | list_flows 合成1件 | PASS | fixed | —|
|A02-09 | 許可対象外ツールの拒否 | 許可追加が必要、実行不可。test2でも拒否 | PASS | excluded | —|
|A02-10 | 登録無効化後の呼び出し拒否 | 無効化後UI実行不可、test2旧登録拒否 | PASS | disabled | —|
|A02-11 | 再有効化後の正常動作 | 再接続でlist_flows表示 | PASS | reconnected | —|
|A02-12 | 登録削除後の呼び出し拒否 | 削除後選択不可、test2旧登録拒否 | PASS | removed | —|
|A02-13 | 認証キャンセル時の変更防止 | 2回とも変更保存、取消操作成立の証拠なし | NOT TESTED | summary | —|
|A02-14 | 秘密情報の平文保存防止 | 分離Keychain未確保、秘密値不使用 | BLOCKED | diag | —|
|A02-15 | 試験終了後の検証用登録の原状復帰 | 両環境登録0 | PASS | summary | —|
|A03-01 | Allowによる許可 | mcpServerAccess allowed | PASS | summary | —|
|A03-02 | Askによる承認要求 | approvalRequired | PASS | summary | —|
|A03-03 | Denyによる拒否 | 代替認証のみ、実管理画面未確認 | NOT TESTED | test2 | —|
|A03-04 | 単発承認の登録 | 単発発行1件を照合 | PASS | idcheck | —|
|A03-05 | 単発承認による実行成功 | 合成フロー1件返却 | PASS | fixed | —|
|A03-06 | 単発承認の再利用拒否 | 二度目は承認要求 | PASS | second | —|
|A03-07 | 期限付き承認の登録 | TLSと構成変更を期限付き許可 | PASS | grants | —|
|A03-08 | 有効期間内の再利用 | 2起動で同一ID使用 | PASS | summary | —|
|A03-09 | 有効期限経過後の拒否 | 模擬時計のみ | NOT TESTED | test2 | —|
|A03-10 | 承認取消し後の拒否 | TLS取消後、再承認要求 | PASS | revoked | —|
|A03-11 | 登録時・実行時の承認ID一致 | 発行と実行のID・範囲が1件一致 | PASS | idcheck | V1 PASS|
|A03-12 | 操作結果と監査履歴の一致 | 許可と実行応答fixedが一致 | PASS | summary | —|
|A03-13 | 再起動後の監査履歴保持 | 復元起動後にも登録時履歴あり | PASS | summary | —|
|A03-14 | 未実行操作による承認の誤消費防止 | 複合条件の自動試験のみ | NOT TESTED | test2 | —|
|A03-15 | 試験終了時のポリシー原状復帰 | 原状一致・残存承認0 | PASS | summary | —|
|A04-01 | 検証専用ローカルProxyの起動 | loopback 18082 PID37242 | PASS | advanced | —|
|A04-02 | Proxy稼働状態の正確な表示 | 待受確認と実LISTEN一致 | PASS | advanced | —|
|A04-03 | 稼働中のSimple／Advanced切替 | Advanced→Simple→Advanced | PASS | simple | —|
|A04-04 | モード切替後の実行状態維持 | 両画面で稼働、PID維持 | PASS | advanced | —|
|A04-05 | 緊急停止ボタンによる停止 | 固定ボタンで停止 | PASS | stopped | —|
|A04-06 | キーボードによる緊急停止 | 再開後⌘⇧.で停止、待受消失 | PASS | summary | —|
|A04-07 | 二重停止要求の安全な処理 | 連続2操作で初回停止記録1件 | PASS | summary | —|
|A04-08 | アプリ所有プロセスの終了確認 | PID37242と37572の終了を確認 | PASS | stopped | —|
|A04-09 | 待受ポートの解放確認 | 18082待受消失 | PASS | stopped | —|
|A04-10 | 停止結果の監査記録 | poll後の判定requestedが2件、終了成功の明示なし | NOT TESTED | summary | —|
|A04-11 | 保存済みデータの保持 | DB integrity ok、1件、復元側とSHA一致 | PASS | summary | —|
|A04-12 | 停止後の正常な再開 | 再開PID37572、再停止成功 | PASS | advanced | —|
|A04-13 | AI生成との同時停止 | Ollama接続不可、同時実行なし | BLOCKED | simple | —|
|A04-14 | 停止失敗時の適切な表示 | 実停止失敗を安全に誘発できず | BLOCKED | stopped | —|
|A04-15 | 他アプリ・既存ネットワークへの影響なし | 8080他社PID2176維持、ネットワーク全体の比較なし | NOT TESTED | advanced | —|
|A05-01 | 検証専用バックアップの作成 | 停止時にbackup.zip作成 | PASS | manifest | —|
|A05-02 | 保存ファイルの整合性確認 | SHA256検査OK | PASS | manifest | —|
|A05-03 | 署名記録の一致確認 | 保護版コピーの3署名記録一致 | PASS | verified | —|
|A05-04 | バックアップ先のアクセス権確認 | ディレクトリ700、ZIP600 | PASS | manifest | —|
|A05-05 | 分離環境への復元 | 別ディレクトリ展開、diff -rq差分なし | PASS | restored.ax | —|
|A05-06 | 復元後のDB整合性 | integrity_check ok、1件 | PASS | summary | —|
|A05-07 | 復元後の設定一致 | 復元直後全ファイル一致、登録表示 | PASS | restored.ax | —|
|A05-08 | 復元後の監査履歴一致 | 復元直後監査含めdiff差分なし | PASS | restored.ax | —|
|A05-09 | 破損バックアップの拒否 | 署名対象リソース破損を拒否 | PASS | broken.log | —|
|A05-10 | 不一致のあるバックアップの拒否 | 退避時の署名記録差異で拒否 | PASS | mismatch.log | —|
|A05-11 | 外部変更の上書き防止 | 実環境の外部変更を伴う復旧は未確認 | BLOCKED | test2 | —|
|A05-12 | 未完了復旧記録の保持 | 未完了復旧の実機試験なし | BLOCKED | summary | —|
|A05-13 | 復旧結果の監査記録 | 手動展開の製品監査未確認 | NOT TESTED | summary | —|
|A05-14 | 復旧後のアプリ・MCP正常性 | 復元後アプリ登録表示と7ツール・1件応答 | PASS | rpc | —|
|A05-15 | 通常版データへの影響なし | 通常版plistのSHA差異、他14件一致 | FAIL | end | —|

## 差異と後続条件

- P1 修正済み。外部MCPの人手による単発承認発行時に戻り値を破棄し、実行時IDに対応する発行記録がなかった。承認時点でMCP監査にIDとスコープを記録。引数本文は追加しない。V1で同一ID・範囲の許可が1件。認証対象操作は登録状態変更7、接続承認3、ツール承認2、Proxy関連の発行3・取消2。OS認証画面回数は未計測。
- 設定保護の問題はP0相当として停止。正式版を一時HOMEとCFFIXED_USER_HOMEで起動。12:41:36には15件一致、12:41:44更新の通常版Preferences plistのみ12:42:54に差異判明。先頭ハッシュ568fe60f→076168e5。ウィンドウ保存キーは存在するが旧内容がなく原因・変更キー未確定。別ユーザー等で設定ドメインも隔離するまで同条件で再起動しない。復元・削除なし。過去の事故への影響判定には使わない。
- A06 14/22維持。14・15・19はProxyで部分確認、17・21は部分確認のみ。11・12・13は実機待ち。MCP管理画面の接続表示はダッシュボード判定に代用しない。実Capture同時停止、VoiceOver・OS文字拡大、VPN・Docker共存、pf復旧は未確認。

## UAT-A.1 — 2026-12-29

[14件の台帳](UAT_A1/ledger.json)の判定を上記履歴に重ねる。元の不合格2件は検証専用起動で今回合格。56件を引継ぎ、6件追加で62/70。4 BLOCKED、4 NOT TESTED。全体保留。台帳時刻は現地での証跡採取・照合時刻。checks.jsonのbuildは監査セットの修正リビジョン。実行バイナリと試験コードの識別は台帳参照。証跡の形式検査6/14、未達8件。部分試験は合格に算入しない。

- A02-13 18:16頃の検証用登録有効化で認証画面とAPI成功(0)、ruleChangedを確認。取消成立なし。変更前の承認0、変更後0、DB/WAL/SHM一致。無効化で復旧。認証失敗時の保存は確認していない。
- A03-03 GUIでDeny設定、同じ保存先の製品SecurityPolicyEngine.requireが拒否。実ツールは起動せず。Askへ復帰。設定は監査追記を除き退避時と一致。検証プロセス1件が通常終了せず、対象パス・DB・子プロセスなしを確認してTERM。復元DB integrity_check ok、1件。
- A04-10/15 実画面は待機状態のため未達。未加工の経路表全体とプロセス一覧のハッシュ差分だけで影響有無を判断しない。A05-12 検証Coreを適用直前で終了（42）、別プロセスで同一・異なるサービスの再実行が拒否された。記録を専用Recoveryに置いてアプリの再起動後、ウィザードの要確認表示と記録SHA一致を確認。
- 検証の起動は専用homeに Library/Application Support/NetworkISPR Verification を作り、bash Scripts/run-verification.sh "$PWD/build/試験専用ディレクトリ" を使用。正式版に一時HOMEを指定して代用しない。UAT-B未開始。

## UAT-A.2 — 2026-12-30

開発者再受入。A.1の62件を継承し、[差分台帳](UAT_A2/ledger.json)を優先する。固定70件中64 PASS、0 FAIL、2 BLOCKED、4 NOT TESTED。本人受入は別。前回の設定差分原因は未確定。

- A02-14 実Keychainの検証専用サービスとランダムな専用アカウントで製品MCPLaunchSettingsを使用。合成値2種を標準入力で渡し、書込みごとに別プロセスで再読込。入力と読出しのSHAを比較。専用DB、WAL（空）、SHM、監査を含むpolicy JSON、復旧ファイル等の原本7件とZIP内7件、検証Preferences、起動ログの計16対象で新旧値の平文一致なし。専用項目削除後の照会は−25300。再起動対象はKeychainクライアント。GUIの登録変更と認証取消しは別試験。
- A05-11 分離設定で製品guardedDHCPを実行。別プロセスが保存直前と復旧直前に書いた External を維持。自アプリの書込み0回と1回。保存した監査を再読込し変更IDとconflictを確認。同じ機能の別の中断記録で検証版再起動後に[復旧案内](UAT_A2/usb.png)を実画面確認。実SCPreferences変更やpf復旧の証明には使用しない。
- A02-13 本人の取消しなし。前回の成功コード0を流用せず、今回の認証API呼出しなし。A04-10 実待受の停止と模擬異常・監査単体は別試験。A04-13 実mitmdumpと専用Ollama qwen3:4bの生成を2回同時稼働。毎回生成取消しとPID消滅、ポート解放を照合。サービス直接呼出し、試験用認可。GUIと保存内容・監査の同一操作での照合は未達。A04-14 日英の異常画面は未確認。
- A04-15 既存待受消失0。IF一覧、サービス、DNS、VPN、共有・Docker関連プロセス一致。経路先頭4列の削除/追加はIPv4 19/15、IPv6 2/3。差分全件にWフラグあり。原因の確定には使わない。A05-13 製品Coreの成功・失敗・競合を確認。監査は試験から記録APIを呼び、製品操作の要求IDと再実行は未照合。

[再計算](UAT_A2/recheck.py) はledgerの判定を入力にせず機密情報を除いた実測抜粋を使う。checksのbuildは検査対象ソース一式。個々の実行物は各JSONのbinary_sha256、対応ソースはsource_commit（試験時の変更を収録したコミット）。時刻は主証跡の更新時刻。A02-13は起動ログのみ。未達6件は部分証跡を保持し合格不可。旧62件の再実行なし。

## UAT-A.3
[70件の累積台帳](UAT_A3/ledger.json)。64件引継ぎ、A05-13追加で65 PASS、0 FAIL、2 BLOCKED、3 NOT TESTED。開発者受入。本人確認・UAT-B未実施。

- A05-13 製品configureDHCPと同じauditedUSBChange → guardedDHCPに隔離設定を供給。製品側が監査を保存し別エンジンで再読込。成功時Manual復元、失敗時review、競合時External保持。各変更IDで要求・開始・結果を照合。競合は開始前に中止。未完了時の再実行は更新を拒否し記録不変。実OS復旧ではない。
- A04-14 検証版だけで待機中のGUIに模擬結果を入力。日英で失敗・一部停止・未確認・時間切れ・再試行正常の10表示と30監査イベントを照合。GUI重複操作は未確認。A04-10/13/15の実稼働GUI同時試験には流用しない。専用MCP無効、承認0。A02-13は本人の都合で認証未実行。
- A04-15 前回IPv4削除19追加15、IPv6削除2追加3。緊急停止なしの比較期間でも12/10、3/4、双方とも全差分W。プロセス削除/追加77/41対32/43。比較期間には検証アプリ起動も含む。動的変動の可能性はあるがOS・他社・自製品への個別帰属は未確定。除外なし。
- python3 Docs/UAT_A3/recheck.py build/A3.noindex で実画面原本と記録を検査。原本は通信速度等を含み非公開。SHA不一致、欠落、別ビルド、別要求、要求のみ、模擬を実通信とする変更を拒否。旧証跡は判定元の参照を継承、全原本の再鑑定はしていない。
