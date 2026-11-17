# 検証結果

実施日: 2026-11-17。環境: macOS 27.2.1 / arm64 / Xcode 27.2 / Swift 6.4.2。Phase 1基盤の途中結果であり、Phase 1や完成版の合格記録ではない。

## 自動テスト

`swift test --enable-code-coverage`を実行。**26件、失敗0**。

- NetworkReadinessTests: 7件。名前固定を避けた分類、USB候補・任意ブリッジを共有成功としない判定、リンクローカル、不正・空アドレス、サービス名の誤判定防止。
- PacketParserTests: 9件。Ethernet/IPv4/IPv6/UDP/VLAN、短いフレーム、不正IPv4長、初期以外の断片、Ethernetパディング、未対応リンク・IPv6拡張ヘッダーの明示。
- PCAPTests: 6件。時刻・元長・バイト列の往復、不正入力、PCAPNG未対応、読込上限、既存ファイル保護、取得長と元長の検証。
- DiscoveryCaptureTests: 4件。現在のインターフェースの重複なし検出、停止の冪等性、存在しない回線の拒否、検証許可なしの拒否。

新規Core型とDiscovery/Capture型の未実装によるcompile REDを記録し、各実装後にGREENを確認。レビュー中に見つかった空アドレスの添字クラッシュも実行でREDを再現し、修正後のGREENを確認した。履歴は開発ブランチに保持。

### 行カバレッジ

Swiftが生成した`.build/out/Products/Debug/codecov/NetworkISPR.json`を確認。テストでリンクしたCoreファイルのみ集計し、UIの手動操作をこの数値に加算していない。

| 対象 | 実行行 / 対象行 | 割合 |
| --- | --- | --- |
| NetworkDiscovery | 84 / 88 | 95.5% |
| NetworkModels | 73 / 74 | 98.6% |
| PCAP | 103 / 114 | 90.4% |
| PacketParser | 103 / 133 | 77.4% |
| CaptureEngine | 28 / 151 | 18.5% |
| Core合計 | 391 / 560 | 69.8% |

80%目標は未達。ライブ取得の成功、統計、ローテーション、容量・書込・取得エラーはドライバー分離による自動テストと、権限を備えた実機の両方で追加検証する必要がある。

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

合成PCAPは文書用IP `192.0.2.1` と `198.51.100.2` を使った82 bytesの人工データで、実通信の証拠ではない。独立した`tcpdump -nn -r`で同じUDPのエンドポイント・時刻・長さを確認した。これはUI読込用フィクスチャの照合であり、PCAPWriterが生成したファイルの独立検証は今後追加する。

標準ファイル選択のGo Toを自動操作した際、隠しビルドフォルダへ移動できなかった。フォルダを順に選択すると読込できた。原因は未確定で、アプリ内ファイル選択全体の失敗とは扱わない。テストで変更した隠しファイルの表示は戻した。

## 未実施・未達

実iPhone USB回線、Wi-Fi AP、対象端末のDHCP/DNS/NAT、全モード切替、ライブキャプチャ、停止後の共有継続、pf適用・競合・復旧、ヘルパー登録・署名認証、ディスク枯渇、256 MiB上限・32 MiBローテーション、8時間負荷、macOS 14、M2/16GB、Developer ID署名・公証は未検証。

本ビルドの通常実行経路はpf・ルート・Internet Sharing・sudoers・CA信頼を変更しない。クラッシュ復旧や変更後の安全な復元を実証したという意味ではない。現在の環境不足はPHASE0_EVIDENCE.mdに記録。
