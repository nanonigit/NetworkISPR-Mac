# Phase 0 技術検証記録

調査日: 2026-11-17。読み取り専用調査。ホストのネットワーク設定変更は行っていない。

## 現在の観測

| 対象 | 実行・観測 | 判定 |
| --- | --- | --- |
| 開発環境 | sw_vers、uname、xcodebuild、swift、python3 | macOS 27.2.1 / arm64 / Xcode 27.2 / Swift 6.4.2 / Python 3.11.3 |
| iPhone USB | 初回は未検出。その後SC/IOKitと実機設定画面で再確認 | 承認済み設定変更後にDHCP取得・USB指定IPv4 HTTPSのHTTP 200を確認。対象端末経由は未検証 |
| Wi-Fi | hardwareportsにWi-Fi、現在のIPv4経路もWi-Fi | 検出済み。AP動作とは別 |
| ブリッジ | Thunderbolt Bridgeが存在 | Internet Sharingの証拠にはならない |
| IPv4 forwarding | sysctl -n net.inet.ip.forwarding → 0 | 現状は転送無効 |
| libpcap | Xcode SDKにpcapヘッダーあり | ビルド可能性を確認。実取得は未検証 |
| BPFアクセス | /dev/bpf0、/dev/bpf1 は root:wheel / 0600 | 通常権限では取得不可。権限分離が必要 |
| mitmdump | PATH上の実行ファイルなし | 依存環境の準備が必要 |
| pf | /etc/pf.confとmanを読取 | com.apple/*の参照あり。稼働中ルールは未取得 |
| 署名 | security find-identity -v -p codesigning → 0 valid identities | Developer IDによる署名・公証・ヘルパー導入は未検証 |

## 公式資料と採用方針

### Internet Sharing

[Apple: Macのインターネット共有](https://support.apple.com/en-au/guide/mac-help/mchlp1540/27/mac/27)は「システム設定 → 一般 → 共有」で上流と下流を選ぶ手順を示す。[iPhoneからMacへの共有](https://support.apple.com/ja-jp/guide/mac-help/mchl7403f0ee/27/mac/27)はUSB接続経路を説明する。

今回確認した公開資料では、SSID・Internet Sharingを第三者アプリから安全に一括設定する公開APIは確認できていない。「存在しない」と断定せず、初期実装は設定アプリを開く案内と実測検出を採用する。信頼確認・共有ON・CA信頼は利用者の操作として明示する。

### 特権ヘルパー

[Apple: SMAppService](https://developer.apple.com/documentation/servicemanagement/smappservice)はmacOS 13以降でアプリ同梱のLoginItems/LaunchAgents/LaunchDaemonsを登録・制御する方式を説明する。LaunchDaemonと狭いXPCプロトコルを候補とする。署名認証・承認・クラッシュ復旧を検証するまでは登録処理を実行しない。

### Discovery

[Apple: SCNetworkInterfaceCopyAll](https://developer.apple.com/documentation/systemconfiguration/scnetworkinterfacecopyall())とSCNetworkService、SCDynamicStore、getifaddrsで、型・BSD名・サービス名・アドレス・経路を関連付ける。表示名にiPhoneが含まれるEthernetは候補扱いに留め、改名・誤判定に備えて手動確認経路を用意する。Wi-Fiや任意ブリッジの存在だけで共有成功と判定しない。

### mitmproxy透過モード

[公式Transparent Proxying](https://docs.mitmproxy.org/stable/howto/transparent/)はmacOSでpfのTCPリダイレクトと元宛先の取得を必要とする。文書の全体ルール読込・sudoers例は製品要件と両立しないため、そのまま実行しない。専用anchorと最小権限の元宛先照会を実証することがPhase 2の前提。

[Proxy Modes](https://docs.mitmproxy.org/stable/concepts/modes/)のlocal captureは同じMac上のアプリが対象であり、Wi-Fi接続した外部機器からの転送通信を捕捉できるという根拠にはしない。WireGuardは対象機器でクライアント設定が必要なため、必須トポロジーの代替成功とは扱わない。UDP/QUICはTCP転送とは別に対応する。

### libpcapとpf

[libpcap公式pcap_open_live](https://github.com/the-tcpdump-group/libpcap/blob/master/pcap_open_live.3pcap)とSDKヘッダーを確認。取得ハンドルの警告・失敗を表示し、ドロップ数をpcap_statsで観測する。初期取得は非promiscuous、対象インターフェースを明示して開始する。

ローカルman pf.confのANCHORS節はnat/rdr/filterの別参照とワイルドカードの評価順を示す。/etc/pf.confのコメントは全体flushを避け、pf有効化の参照を所有者単位で扱うことを要求する。libpcapは観測、pfは転送制御として分離する。専用anchorを作るだけではルートから評価される保証はないため、参照・順序・稼働状態を承認後に検証する。既存com.apple配下への便乗や全体置換は行わない。

## 未検証の実機ゲート

- M2/16GBとmacOS 14上でのUSB上流・Wi-Fi AP・DHCP/NAT・IPv6。
- 署名済みヘルパーの登録・認証・拒否・削除、キャプチャ開始・停止。
- pfの最小変更とInternet Sharing/VPN/Docker共存、クラッシュ後の差分復旧。
- mitmproxyとの元宛先照会連携、CA導入・復号・ピンニング時の表示。
- 8時間連続動作と性能閾値。

読み取り専用のDiscovery、オフラインPCAP解析、ウィザードUI、狭い権限操作の設計は、これらの実機ゲートを待たず進められる。

追加の実機記録・承認範囲・復元手順は[LOCAL_ENVIRONMENT_CHANGES.md](LOCAL_ENVIRONMENT_CHANGES.md)。USB指定HTTPSの成功は、Wi-Fi AP・DNS経路・IPv6・アプリ内疎通判定の成功を意味しない。
