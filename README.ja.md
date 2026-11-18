# NetworkISPR Mac

[English](README.md)

<img src="Resources/Branding/NetworkISPR-Icon.png" width="128" alt="NetworkISPR Macのアプリアイコン">

MacBookとiPhone USB上流回線で持ち運べるネットワーク解析・セキュリティ検証環境を作るmacOSネイティブアプリ。Swift/SwiftUIで開発し、ブラウザやElectronは使用しません。

## 製品のゴール

Phase0〜7を完成させ、MacBook Air M2/16GB・macOS14以降で使える署名・公証済みアプリとして配布します。Phase1 Gateway/Captureは中間到達点です。完成条件の正本は[G01〜G22](Docs/GOAL.md)。

目標トポロジーであり、一連の実機検証はまだ完了していません。

```text
許可された検証機器 → MacのWi-Fi AP → MacのDHCP/NAT・解析 → iPhone USB → Internet
```

主要用途は、IoTブラックボックス解析、AIとソースコードを照合する開発・セキュリティ検証、持ち運べる独立検証ネットワークです。後続フェーズにはHTTP/HTTPS解析、通信編集、セキュリティ機能、クラウド/ローカルAI、機器別の通信学習・異常候補、MCP ServerとClientの両方を含みます。

## 現在の開発版

- 専用のDock/Finderアイコンでネイティブアプリをビルド・起動できます。Dockのカラー表示は修正後に利用者が確認済みです。
- 読取専用の回線検出、4段階の設定案内、USB候補の明示選択、選んだ回線を指定するIPv4 HTTPS試験を実装。USB試験は対象機器の疎通やUSB経由DNSの証明ではありません。
- classic PCAP読込、パケット一覧、ポート/プロトコルの基礎表示、Hex、フィルタを利用できます。PCAPNG読込は未対応です。
- 取得処理にはPCAP保存、32MiBローテーション、ヘッダー込み256MiBセッション上限、ドロップ統計、有界プレビューがあります。保存先は利用者のApplication Support内です。
- StartはOS登録が有効な場合だけヘルパーを選び、署名を検証します。それ以外は現在の利用者の取得権限を使用します。ヘルパーの接続/署名失敗を通常取得への切替で隠しません。
- ヘルパー実行ファイル、XPCクライアント/サービス、有界バッチ、所有者検証、リース停止、通常権限のPCAP保存経路を梱包済み。ヘルパーの登録・インストールは実行しておらず、署名付きの導入フローは未完了です。
- 日本語/英語/OS言語追従は即時反映・再起動後保持に対応。OS標準メニューと外部診断文は、それぞれの言語を保持します。

Phase1は**未完了**です。このMacでは通常実行のBPF取得権限が不足し、Developer ID署名も未設定です。実署名ヘルパーでの取得、AP経由の対象機器DHCP/DNS/NAT、停止後の対象機器の通信継続、対応OS/M2受入、公証済み配布は未検証です。以前の手動USB指定IPv4 HTTPS試験はHTTP200でしたが、その時点の証拠であり、現在の疎通やGateway全体の成功ではありません。

Gateway OnlyとInterceptはまだ開始できません。AI、MCP Server/Client、通信学習は未実装です。OpenVPNは不要とし、組込み予定はありません。

## ビルドと起動

Xcodeを用意し、以下を実行します。

```sh
bash Scripts/build-app.sh
open 'build/NetworkISPR Mac.app'
swift test --enable-code-coverage
```

言語とアイコンの確認には梱包した.appを使用してください。SwiftPM実行ファイルの直接起動はメインバンドルが異なるため、一部の固定UIが翻訳されない場合があります。ビルドは開発用ad hoc署名で、公証済み配布物ではありません。ヘルパーを梱包しても、登録・有効化は行いません。

対象はApple Silicon・macOS14以降です。DockerやVPNクライアントは必須ではありません。ホストのネットワーク変更、ヘルパー導入、CA信頼変更は明示承認の対象です。管理または検証許可のある機器のみを対象とします。

## ドキュメント

仕様書の多くは現在日本語です。ユーザーガイドと一部の設計判断には日英両版があります。

- [ユーザーガイド — 日本語](Docs/USER_GUIDE.md) / [English](Docs/USER_GUIDE.en.md)
- [ゴールと完成条件](Docs/GOAL.md)
- [ユーザー提供の原仕様](Docs/MASTER_PROMPT.md)
- [要件](Docs/REQUIREMENTS.md)、[アーキテクチャ](Docs/ARCHITECTURE.md)、[実装計画](Docs/IMPLEMENTATION_PLAN.md)
- [セキュリティ](Docs/SECURITY.md)、[テスト計画](Docs/TEST_PLAN.md)、[検証結果](Docs/TEST_RESULTS.md)
- [環境の証拠](Docs/PHASE0_EVIDENCE.md)、[承認済み実機変更](Docs/LOCAL_ENVIRONMENT_CHANGES.md)
- [USB試験](Docs/UPLINK_VERIFICATION.md)、[ヘルパー署名](Docs/HELPER_TRUST.md)、[取得サービス](Docs/HELPER_CAPTURE.md)、[クライアント](Docs/HELPER_CLIENT.md)
- [通信学習 — 日本語](Docs/BEHAVIOR_BASELINE.ja.md) / [English](Docs/BEHAVIOR_BASELINE.md)
- [VPN判断 — 日本語](Docs/DECISIONS/0001-vpn-ingress.ja.md) / [English](Docs/DECISIONS/0001-vpn-ingress.md)
- [UI調査](Docs/UI_DESIGN.md)、[アプリアイコン](Docs/APP_ICON.md)

README.mdとREADME.ja.mdを同時に更新することを開発ルールにしています。
