# 日本語・英語対応の設計

対象: 現在のSwiftUIアプリ、ウィザード、メニュー、アプリ固有エラー。OSの認証・システム設定やlibpcap等の外部診断文はOS/ライブラリの言語を保持する。

## 方針

- 設定は「システムに合わせる / 日本語 / English」。既定はシステム。アプリのUserDefaultsに選択のみ保存し、macOSの言語設定は変更しない。
- 標準のen/ja Localizable.stringsをCoreのSwiftPMリソースとして管理する。ビルドスクリプトはCoreリソースバンドルとメインアプリのlprojを梱包する。
- SwiftUIの固定文字列はLocalizable.stringsとlocale環境で切り替える。動的なラベル、状態文、エラー、ファイル選択タイトルは同じ翻訳表を使うLocalization経由で構築する。
- 保存済み通信本文、ホスト名、インターフェース名、外部エラー本文は翻訳しない。通信の事実と表示言語を分ける。
- 言語変更で解析の開始・停止やネットワーク設定変更を行わない。表示の再構築のみ実施する。
- 後続のAIレポートは表示言語とは別に出力言語を選択できるようにする。

## UIの事前調査

Lazywebで`application settings language selection`をdesktop検索した。結果は[Amazonの言語設定](https://www.amazon.com/customer-preferences/edit)のように選択肢を明示する画面で、macOS固有の証拠ではない。製品では標準SettingsとPickerを使用し、「日本語」「English」は各言語の表記で表示する。再起動後の保持とシステム追従を別々に検証する。

## 検証

言語解決、未知設定のフォールバック、UserDefaultsの保存、翻訳表のキー一致・空値・書式引数の対応を自動確認する。実アプリで日本語と英語へ切り替え、Dashboard、ウィザード、パケット、エラー、再起動保持を確認する。表示テストの成功を、英語レポートなど未実装機能の完成と扱わない。
