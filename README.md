# NetworkISPR Mac

MacBookをWi-Fiルーター兼ネットワーク解析・セキュリティ検証装置として利用するmacOSネイティブアプリ。

```text
許可された検証機器 → Wi-Fi → MacBook → USB → iPhone → Internet
```

## 開発ゴール

**Phase 0〜7を完成させ、MacBook Air M2 / 16GBで日常の検証作業に使えるアプリとして配布できる状態にする。**

Gateway／Capture MVPは中間到達点。HTTP/HTTPS解析、通信編集、セキュリティ検証、Cloud AI／Local LLM、機器別の正常通信学習と異常候補検出、MCP Server／Client、日英対応と3用途の実機検証までが最終スコープです。完了条件の正本は [Docs/GOAL.md](Docs/GOAL.md)。

## 現在の状態

Phase 1の基盤を実装中です。SwiftUIのネイティブ`.app`をビルド・起動し、実インターフェース検出、4ステップの設定案内、合成PCAPの読込・パケット一覧・Hex・フィルタ・不正ファイルのエラー表示を確認しています。ブラウザやElectronは使っていません。

通常権限でのlibpcap取得、PCAP保存・ローテーション・上限停止も実装しましたが、このMacのBPF取得権限が不足しているためライブ取得は未検証です。iPhone USBを指定したIPv4 HTTPS疎通（HTTP 200）は実機で確認しました。対象機器からWi-Fi AP経由の疎通、署名済みヘルパーの登録とUI接続、Gateway Onlyの開始判定、Intercept以降の機能、Developer ID署名・公証は残っています。Phase 1完了ではありません。

ウィザードからUSB候補を選択しIPv4 HTTPSを試験する機能を追加しました。アプリ内の実iPhone成功は、現在のUSB未接続が解消後に確認します。以前の手動試験とは区別します。

日本語／英語／システムに合わせる表示切替を実装し、即時反映・再起動後の保持・英語エラー表示を実アプリで確認しました。OS標準メニューや外部ライブラリの診断文はOS・ライブラリ側の言語です。

ヘルパー実行対象と取得IPCは梱包済みですが、現在のad hocビルドは権限付きサービスとしての起動を拒否します。登録は実行していません。MCP ServerとMCP Clientは両方ともPhase 6の計画に含み、現時点では未実装です。

## 開発版を起動する

日英UIを含む動作確認には、以下のスクリプトでリソースを梱包した`.app`を起動してください。Xcodeで`Package.swift`を開くとコードの開発・テストはできますが、SwiftPM実行ファイルの直接起動ではメインバンドルの翻訳リソースが揃わず、一部の固定ラベルが日本語のままになります。完成版の利用者にターミナル操作を要求する設計ではありません。

```sh
bash Scripts/build-app.sh
open 'build/NetworkISPR Mac.app'
swift test
```

出力は`build/NetworkISPR Mac.app`です。ローカル開発用のad hoc署名であり、公証済み配布物ではありません。ファイルの「このアプリケーションで開く」からclassic PCAPを読み込めます。PCAPNG読込は未対応です。

## 対象環境

- macOS 14以降、Apple Silicon arm64
- Swift / SwiftUI / Xcode、必要に応じてPython
- iPhone USBテザリングを上流回線として使用
- Dockerは必須としない

## ドキュメント

- [開発ゴールと完成条件](Docs/GOAL.md)
- [ユーザー提供の原仕様](Docs/MASTER_PROMPT.md)
- [要件](Docs/REQUIREMENTS.md)
- [USB上流疎通試験の設計](Docs/UPLINK_VERIFICATION.md)
- [ヘルパー相互署名検証](Docs/HELPER_TRUST.md)
- [アーキテクチャ方針](Docs/ARCHITECTURE.md)
- [実装計画](Docs/IMPLEMENTATION_PLAN.md)
- [セキュリティ方針](Docs/SECURITY.md)
- [テスト計画](Docs/TEST_PLAN.md)
- [ユーザーガイドの作成方針](Docs/USER_GUIDE.md)
- [Phase 0の調査と実機の未検証項目](Docs/PHASE0_EVIDENCE.md)
- [Lazywebの参考調査とUI方針](Docs/UI_DESIGN.md)
- [テストと起動の確認結果](Docs/TEST_RESULTS.md)

ネットワークの設定変更、証明書の信頼設定、特権ヘルパー導入は事前承認の対象です。対象機器の管理権限または検証許可を前提に開発します。
