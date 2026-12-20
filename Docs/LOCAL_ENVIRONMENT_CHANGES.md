# 実機設定変更と検証記録

日付: 2026-11-17。パスワード・シリアル・UDID・生パケット・グローバルIPv6アドレスは記録しない。

## 承認済みの変更

ユーザーはこのチャットで、macOSの「iPhone USB → 詳細 → 必要ない場合は無効にする」をオフにして保存する変更を明示的に許可した。保存時の管理者認証は利用者本人が完了した。

- 変更前: 「必要ない場合は無効にする」オン。サービス自体はEnabledだがリンクはinactive、DHCP StateはINACTIVE / media inactive、IPv4なし。
- 変更後: 同項目オフを再度画面で確認。省データモードはオンのまま。iPhone USBがDHCPでIPv4・ルーター・DNS情報を取得し、稼働状態になった。
- 戻す手順: 同じ設定画面で「必要ない場合は無効にする」をオンへ戻す。今回の変更を承認なく自動で元に戻す処理は実行していない。

Wi-Fi、Internet Sharing、pf、ルート優先順位、CA信頼、sudoers、ヘルパー導入の変更は行っていない。

## USB上流の疎通

動的に検出したiPhone USBのBSD名を使用し、`curl -4 --noproxy '*' --interface <検出したUSB名>`でAppleのHTTPS成功ページへ接続した。接続元IPがUSB回線のDHCP取得アドレスと一致し、HTTP 200、TLS証明書検証結果0を確認した。

これは **Mac → USB → iPhone → InternetのIPv4 HTTPS疎通** の証拠。名前解決がUSBのDNSへ限定されたという証拠、Wi-Fi AP経由の対象機器の疎通、ライブキャプチャ、IPv6疎通、アプリ内の自動疎通検証が完了した証拠にはしない。

## 後続の再確認

同日の後続検証ではiPhone USBがmacOSで未接続、アプリでも候補なしだった。以前のHTTPS成功はその時点の証拠であり現在の疎通を保証しない。利用者へ再接続を依頼中。Internet Sharingはオフ、共有元Wi-Fi、共有先未選択を読み取り確認し、変更しなかった。

2026-12-18 — 許可を受け、/Library/Application Support/NetworkISPR-Protected/NetworkISPR Mac.app と /private/var/db/com.nanonigit.NetworkISPRMac.pins.json を新設（root所有）。通常版の移行なし。撤去時は登録済みなら先に該当サービスを登録解除し、管理者が今回の設置物だけを退避する。共有の元設定はオフ、経路Wi-Fi、共有先なし。

2026-12-18 — 初版とピンは設置先のv1配下へ退避し、4707c86の修正版と対応するピンを設置。ヘルパーはOS承認待ち。インターネット共有をiPhone USBからWi-Fiのみへ有効化。既存のWPA2/WPA3設定を維持。元に戻す場合は共有を停止し、Wi-Fiの共有先指定を外して共有元をWi-Fiに戻す。

2026-12-18 — ヘルパー登録有効化後、利用者の明示承認で個人保護版を空のSecure設定から初期化。/private/var/db/com.nanonigit.NetworkISPRMac.Policy はroot所有0700。通常版の初回取込は以後不可。撤去時も保護データを削除しない。共有は引き続き有効。

2026-12-18 夜 — 再開時はUSB未接続、AP未稼働。接続設定に変更なし。テストの通常版監査履歴への混入はTEST_RESULTS記載のとおり復旧。Time Machineの読取専用マウントは解除済み。保護版は既存のアプリとピンを維持。保持設定の変更なし。

2026-12-18 B8 — 個人保護版の監査保持を一時的に3650日にし、オフに復帰。通常版の保存ファイルに差分なし。nobodyの試験は一時領域で1回。ヘルパー更新、データ移行、回線変更なし。

### 2026-12-19 個人保護版 23bf567 の更新失敗と復旧

対象は /Library/Application Support/NetworkISPR-Protected/NetworkISPR Mac.app と /private/var/db/com.nanonigit.NetworkISPRMac.pins.json のみ。旧版とピンを同設置先の rollback-23bf567 に退避し、署名を照合。before-23bf567 は最初の準備中断時の一時領域で復旧には使わない。両版ともアプリ0.1.0 (2)、MCPビルド1、取得IPC応答版1。ヘルパー独自のバージョン表示なし。アドホック署名のCDHashは以下の通り。

| 対象 | 旧版 | 23bf567 |
|---|---|---|
| アプリ | fd12ad0b89959038dbeb0ce6a6b969df88bed8f6 | 4ce86e2498c935a458e0718b6b42c58d2d96c7ed |
| MCP | a0f3ff429ed921e53537d9e9b65241f0302d1c20 | e7694c4b9ae64a4849b9b0cc2c8b2453dcb1edae |
| Helper | 1997909f48e4a6b34ef54873c860d3076c4021a2 | cdec8f2dfaa253b593ffea7cd8db5a154c656409 |

旧登録のまま再起動するとLaunch Constraint Violation。新旧で同じMachサービス名・plistでも署名変更後の起動許可は保証されない。検証を中断し旧版のContentsとピンのみ復元。保護ポリシーを移行・復元せず、ネットワーク設定は変更していない。再試行では対象サービスの登録状態とOS承認を確認し、実行中のプロセスとMCPの読み戻しが両方成功するまで更新成功にしない。

2026-12-19 10:59 — 復旧完了。最初の許可後は旧実行ファイルの起動も署名条件不一致で拒否された。その後macOSが新たに作成した登録を利用者が許可。旧版のまま設置済みMCPからXPCを起動し、稼働中のヘルパーと保持設定offの再読込を確認。23bf567の設置は再試行していない。

### 2026-12-19 個人保護版の初回切替
管理者承認で NetworkISPR のみ停止し、4707c86 のアプリ（ヘルパー同梱）とピンを /Library/Application Support/NetworkISPR-Protected/rollback-0b5d721 に退避。0b5d721 を同じ設置先に配置。両方とも 0.1.0 (2)、MCP 1、IPC 1、アドホック署名。CDHash 先頭は app fd12ad0b → 9f2f3b66、MCP a0f3ff42 → d1f38fcf、helper 1997909f → f7d403c2。
旧登録 FC20 は署名変更で起動失敗。失敗した旧ジョブのみ解除。新登録 B60E は許可済みだがジョブ未ロード。保護ポリシーは移行・復元していない。復旧時はサービス停止を確認し、退避アプリと対応するピンを対で検証して戻し、再登録・OS許可・MCP読取を確認する。保護データを上書きしない。

2026-12-19 18:13 個人保護版0b5d721の登録B60Eを対象にバックグラウンド実行をオフ・オンして復旧。アプリ・ピンの入替えなし。管理者による更新用単発承認の追加・取消しのみ実施し承認0件に復帰。監査履歴は保持。sfltoolの照会で認証が出たため以降はlaunchctlと実XPCで確認する。

2026-12-20 G26の承認範囲でMCPピンのみ一時切替、対象ヘルパー再起動、試験後に元のピンへ復帰し再起動。退避先 NetworkISPR-Protected/G26-backup.dc1kwm。試験クライアント・別UIDの合成設定を撤去。ネットワーク変更なし。

2026-12-20 G25。管理者認証1回。保護設定と署名指定を NetworkISPR-Protected/G25-backup.BhB7ln に退避。API・AI試験時だけMCP署名指定を一時切替。切替・復帰時に対象ヘルパーを再起動。試験用クライアント設置分と専用UIDの合成設定を撤去し、専用Ollama停止。復旧確認済み。

2026-12-20 G27。退避先 NetworkISPR-Protected/G27-backup.hw7TP9。保護版を終了し、専用試験中のみヘルパーが照合するアプリのCDHashを変更。切替と復帰時に対象ヘルパーを再起動。MCP・ヘルパー自身の署名指定とOSの検証設定は変更なし。試験用設置物と合成設定を撤去し、正規版に復帰。

2026-12-20 16:15 G27 個人保護版更新。退避先 /Library/Application Support/NetworkISPR-Protected/update-5696796.2d8xlY。old.app、old.json、before（監査20件）と登録解除後のafter-approval（監査22件・承認0件）を保持。NetworkISPR helper update だけを単発承認し、設置版から正式に登録解除。旧版実体はprevious.app。アプリ・MCP・ヘルパーの署名先頭は旧9f2f3b66/d1f38fcf/f7d403c2、新97c97875/387abca8/e3050af1。plist一致。新規登録は既存ポリシーを移行せず実施。復旧時はサービス停止を確認し旧版と旧指定の組を検証すること。保護ポリシーを上書きしない。

2026-12-20 16:33 更新復旧完了。旧ジョブが終了78・spawn failed・PIDなしであることを確認し対象のみ解除。利用者によるバックグラウンド設定の切替後に再ロード。新版5696796を維持。保護ポリシー再取込・通常版変更・ネットワーク再設定なし。旧版退避物を保持。
