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
