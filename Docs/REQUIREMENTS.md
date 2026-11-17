# 要件定義

原仕様: [MASTER_PROMPT.md](MASTER_PROMPT.md)。拡張後の完成条件: [GOAL.md](GOAL.md)。

## 最優先の利用体験

1. iPhoneをUSB接続し、信頼確認とテザリングを有効にする。
2. アプリの初回ウィザードで上流回線、Wi-Fi共有、解析権限、対象機器を確認する。
3. 設定完了後はStartで準備確認と解析を開始する。
4. Stopは解析を停止し、共有を維持する。共有そのものの停止と区別する。

## 全フェーズ共通の必須制約

- SwiftUI、macOS 14以降、Apple Silicon、Docker不要。
- BSDインターフェース名、共有ブリッジ、IP、サブネットは実機から動的に検出。
- 全パケット取得とTLS復号を区別する。QUIC/HTTP3の対応範囲を別に管理する。
- 公開APIを優先し、非公開API、脆弱なGUI自動化、権限回避を採用しない。
- 特権処理を専用ヘルパーへ分離し、任意コマンド実行を許可しない。
- pf全体置換、広範なNOPASSWD追加、既存NAT/VPN/Docker設定の破壊は禁止。
- ネットワーク変更、ヘルパー導入、アクティブ検証、クラウド送信は必要な明示承認を得る。
- 機密情報をKeychainと保護された保存領域で管理し、マスキング・削除・監査を実装。
- 未実装、モック、未検証、観測済みを区別する。

## 機能グループ

Gateway・Capture・Proxy・Rules・Security・AI・MCP・Storage・UIの全グループを対象とする。詳細な機能列挙は原仕様の5〜18章、受入確認はGOAL.mdのG01〜G19を参照する。MVPに合わせて原仕様の機能を削除しない。

## 事前に検証する不確定事項

- AppleのInternet Sharingを公開APIでどこまで操作・確認できるか。
- iPhone USBを他のUSB Ethernetから識別できるシグナルと誤判定時の選択UI。
- 現行mitmproxyのmacOS透過モードに必要な元宛先照会と最小権限の仲介方式。
- macOSのpfにおけるanchor評価順、Appleの共有NATとの共存、IPv6の扱い。
- Developer IDと実機・対象機器を用いた配布・復旧・性能の検証条件。
