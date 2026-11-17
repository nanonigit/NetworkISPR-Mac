# 検証結果

実施日: 2026-11-17。環境: macOS 27.2.1 / arm64 / Xcode 27.2 / Swift 6.4.2。Phase 1基盤の途中結果であり、Phase 1や完成版の合格記録ではない。

## 自動テスト

`swift test --enable-code-coverage`: **77件、失敗0**。

NetworkReadiness 7、PacketParser 14、PCAP 9、DiscoveryCapture 4、CapturePipeline 10、PcapSource 3、USBHardwareEvidence 8、Localization 6、UplinkProbe 10、HelperTrust 6。

取得元・保存先を分離し、上限に全ヘッダーを含める計算、ローテーション、停止・取得・保存失敗、統計取得失敗、プレビュー上限を検証。PCAPWriter出力を実libpcapと独立したtcpdumpで読めることを確認。ライブ取得成功の証拠とは分ける。USBの非Appleベンダーと表示名の矛盾もテストした。言語解決・設定保持・カタログキー/書式一致を検証。

未実装によるcompile REDと実行時REDを履歴に保存し、実装・修正後GREENを確認した。

### 行カバレッジ

Swift生成のcodecov JSONでCoreのみ集計。UIの手動確認は加算しない。

| 対象 | 実行行 / 対象行 |
| --- | --- |
| CaptureEngine | 125 / 148 |
| CaptureSource | 36 / 58 |
| HelperTrust | 78 / 108 |
| Localization | 42 / 45 |
| NetworkDiscovery | 89 / 94 |
| NetworkModels | 99 / 100 |
| PCAP | 108 / 114 |
| PacketParser | 127 / 133 |
| USBRegistryDiscovery | 33 / 43 |
| UplinkProbe | 87 / 123 |
| Core合計 | **824 / 966 (85.3%)** |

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

梱包済み実行ファイルの`--helper-preflight`を実行し、ad hoc署名を理由に終了78で拒否することを確認。`security find-identity -v -p codesigning`は有効なidentity 0件。これは安全な拒否の証拠であり、有効な署名付き相互XPC接続やヘルパー導入の成功ではない。ヘルパー本体・登録・BPF権限付き取得は未実装。
