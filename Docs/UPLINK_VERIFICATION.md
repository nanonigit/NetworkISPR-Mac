# USB上流疎通の要件と設計

利用者がUSB候補を明示的に選び「USBの疎通を確認」を実行すると、その回線だけを指定してIPv4 HTTPSを1回試す。起動・再検出・言語変更では外部通信しない。Appleの固定HTTPS成功ページへ接続し、本文・リモートIP・環境変数・生の診断ログを保存しない。携帯回線の通信を使用することをボタン付近に表示する。

USBのHTTPS疎通確認では、検証ログ生成・インターフェース選択・ネットワーク隔離を一括判定します。生成と隔離の承認範囲は `USB uplink HTTPS verification`、回線選択は選択したインターフェース名です。拒否または承認不足の場合は通信せず、他の単発承認も消費しません。

## 実現方式

同梱OSの `/usr/bin/curl` を引数配列で実行。シェルなし。`--disable`を先頭にしてcurlrcを無効化し、最小環境、プロキシなし、IPv4、HTTPS限定、TLS検証あり、リダイレクトなし、接続8秒・全体15秒・本文最大64 KiB。`--interface if!<BSD名>`はインターフェース名以外へ解釈しない。[curl公式仕様](https://curl.se/docs/manpage.html#--interface)。既定経路へのフォールバックは認めない。DNSがUSB経由で解決されたという証明にはしない。

成功条件は終了0、HTTP200、TLS検証0、送信元IPv4が選択回線の観測値と一致し、前後で回線情報が一致すること。回線は最新snapshotのiPhone候補から選び、稼働・使用可能IPv4とBSD名を検証する。名前やUSB記述子は認証ではない。切断・アドレス変更・60秒経過で結果は現状の成功表示から外す。結果はメモリのみ、Gateway全体の合格とはしない。キャンセル時は所有するcurlだけ停止する。

## UIの根拠

Lazywebの `network connection diagnostics status` (desktop) は関連する[Measurement Labのテスト説明](https://www.measurementlab.net/tests/)とOpsRampの監視画面を返したが、coverageはweak (0.442)。macOS固有の根拠ではない。診断の対象・実行ボタン・結果・限界を明示する構成だけを参考にし、既存ウィザード内に標準Picker/Buttonを追加する。

## 実装と検証順序

1. 不正な候補、誤った送信元、TLS/HTTP失敗、前後変化、期限切れをテストしREDを確認。
2. 引数生成・結果判定・有界プロセスを実装してGREEN。
3. 日英ウィザードと結果表示を接続し、実iPhoneで成功・再実行・設定不変を確認。
4. USB成功を対象端末のDHCP/DNS/NAT合格へ流用しない。
