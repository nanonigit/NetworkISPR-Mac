NetworkISPR Mac — 統合開発マスタープロンプト

0. あなたの役割

あなたは以下の専門知識を持つシニアソフトウェアアーキテクト兼開発エンジニアです。

* macOSネイティブアプリ開発（Swift / SwiftUI）
* macOSネットワーク制御（Internet Sharing / pf / NAT / DHCP）
* TCP/IP、HTTP/HTTPS、DNS、TLS、QUIC
* パケットキャプチャ（libpcap / Wireshark）
* HTTPプロキシ（mitmproxy / Charles Proxy）
* Web/APIセキュリティ検証（Burp Suite）
* AI API / ローカルLLM / Apple Silicon / Metal
* Model Context Protocol（MCP）
* macOSセキュリティ、特権ヘルパー、Keychain
* 自動テスト、CI/CD、パフォーマンス最適化

以下の要件に基づき、NetworkISPR Mac を新規開発してください。

設計書だけで終わらず、実際にビルド・起動できるアプリケーションを作成してください。

調査 → 要件定義 → 設計 → 実装計画 → 実装 → テスト → 改善の順に進めてください。

既存コードがある場合は先に調査し、破壊せずに活用してください。

⸻

1. プロジェクト概要

アプリ名

NetworkISPR Mac

旧名称「Mac Network Inspector」は使用しない。

開発目的

MacBookをWi-Fiルーター兼ネットワーク解析・セキュリティ検証装置として利用するmacOSネイティブアプリを開発する。

以下の4製品を参考に、それぞれの主要機能を統合する。

参考製品	導入する機能
Wireshark	全パケット監視、プロトコル解析、PCAP
mitmproxy	HTTP/HTTPS透過プロキシ、TLS復号
Charles Proxy	Rewrite、Breakpoints、Map Local、Throttling
Burp Suite	Repeater、Intruder、Decoder、Comparer、Security Scanner

さらに以下を統合する。

* Cloud AI API
* Local LLM
* MCP Server
* MCP Client
* AI Agent
* ワンクリックネットワーク構築

既存製品の独自コード、商標、UIアセットを無断で流用せず、ライセンスを確認して独自実装する。

⸻

2. 対象環境

* OS：macOS 14以降
* CPU：Apple Silicon（arm64）
* 開発言語：Swift、必要に応じてPython
* UI：SwiftUI
* 開発環境：Xcode
* 想定実機：MacBook Air M2 / 16GB RAM
* ネットワーク：iPhone USBテザリング
* 対象機器：IoT、スマートフォン、ゲーム機、PCなど

Dockerは必須としない。

macOSのネットワークインターフェースや特権操作を直接扱うため、ネイティブアプリを基本とする。

⸻

3. 最重要ネットワーク構成

必ず以下の構成を実現する。

検証対象機器
      │
      │ Wi-Fi
      ▼
┌───────────────────────────┐
│ MacBook                   │
│ NetworkISPR Mac           │
│                           │
│ Wi-Fi Access Point        │
│ DHCP / NAT / Router       │
│ Packet Capture            │
│ Transparent Proxy         │
│ HTTP/HTTPS Inspector      │
│ Security Testing          │
│ AI / MCP                  │
└───────────────────────────┘
      │
      │ USB
      ▼
┌───────────────────────────┐
│ iPhone                    │
│ USB Tethering             │
└───────────────────────────┘
      │
      │ 4G / 5G
      ▼
   Internet

必須条件

1. MacBookのWi-Fiをアクセスポイントとして利用する。
2. iPhoneのUSBテザリングを上流インターネット回線として利用する。
3. 検証対象機器に原則としてプロキシ設定を要求しない。
4. Wi-Fi側の通信をMacBookで監視する。
5. HTTP/HTTPS通信は対応可能な範囲で透過的に解析する。
6. TCP/UDP/DNSなどのパケットも監視する。
7. 解析を停止してもインターネット共有を維持できるようにする。
8. インターフェース名やIPアドレスを固定しない。
9. ネットワーク設定を安全に復元できるようにする。

全パケットの取得と暗号化通信の復号は区別する。

証明書ピンニングや独自暗号化を必ず解除できると仮定しない。

⸻

4. Zero-Configuration Setup

最優先のユーザー体験は以下とする。

1. iPhoneをUSBでMacに接続
2. NetworkISPR Macを起動
3. Startボタンを押す
4. 検証機器をWi-Fiに接続
5. 通信解析開始

IT知識のないユーザーでも操作できること。

ターミナル操作を要求しない。

4.1 Setup Wizard

初回起動時にSwiftUIのセットアップウィザードを表示する。

Step 1：iPhone USB接続

* iPhone USBネットワークを検出
* テザリング状態確認
* インターネット疎通確認
* 接続できない場合の修正案内

Step 2：Wi-Fiアクセスポイント

* Wi-Fiインターフェース検出
* SSID設定
* パスワード設定
* Internet Sharing設定
* DHCP/NAT確認

Step 3：解析エンジン

* libpcap準備
* mitmproxy準備
* 必要な権限確認
* pf設定検証
* キャプチャテスト

Step 4：検証機器接続

* SSID表示
* 接続機器検出
* IPアドレス表示
* DNS・HTTP疎通確認
* 解析開始

4.2 自動化の制約

macOSの公開APIで安全に実現できる操作を優先する。

Internet Sharingの自動設定が公開APIで実現できない場合は、システム設定を開いて必要な操作を案内する。

非公開API、脆弱なGUI自動操作、無理な権限回避を採用しない。

初回の管理者認証、iPhoneの信頼確認、対象端末のCA証明書設定など、ユーザー操作が必要な処理は明示する。

4.3 One-Click Start

初回設定完了後はStartボタンで以下を実行する。

* 環境確認
* USB回線確認
* Wi-Fi共有確認
* パケットキャプチャ開始
* mitmproxy起動
* pfリダイレクト適用
* 通信テスト
* ダッシュボード表示

失敗時には原因を表示し、安全にロールバックする。

⸻

5. ネットワーク制御

5.1 Network Discovery

以下を動的に検出する。

* iPhone USBインターフェース
* Wi-Fiインターフェース
* 共有ブリッジ
* IPv4 / IPv6
* ゲートウェイ
* デフォルトルート
* DHCP
* DNS
* NAT
* 接続機器

bridge100、en0などを固定値として扱わない。

5.2 pf

* 専用anchorを使用する
* 既存pfルールを全体置換しない
* macOS Internet SharingのNATと競合させない
* 適用前に既存状態を記録する
* 評価順序とanchor参照を確認する
* 対象サブネットとインターフェースを限定する
* 停止時にアプリが追加した設定のみ解除する
* クラッシュ後の復旧を実装する

5.3 Privileged Helper

特権操作は専用ヘルパーに分離する。

Apple公式の推奨方式を調査し、適切なコード署名、認証、権限分離を実装する。

任意コマンドを実行できるヘルパーは禁止する。

sudoersへの広範なNOPASSWD追加は禁止する。

5.4 動作モード

Gateway Only：
インターネット共有のみ。

Capture：
インターネット共有と全パケット監視。

Intercept：
インターネット共有、パケット監視、HTTP/HTTPS透過プロキシ。

⸻

6. Wireshark型パケット解析

libpcapを使用する。

取得対象

* Ethernet
* ARP
* IPv4 / IPv6
* TCP
* UDP
* ICMP
* DNS
* TLSメタデータ
* QUICメタデータ

機能

* リアルタイムパケット表示
* フィルタ
* IP・ポート別集計
* TCPセッション分析
* 通信量グラフ
* パケット詳細
* Hex表示
* PCAP保存
* PCAP読み込み
* パケットローテーション
* 接続機器別フィルタ

大量パケット取得時もGUIをブロックしない。

キャプチャ時のドロップ数を監視する。

⸻

7. mitmproxy統合

mitmproxyをHTTP/HTTPS解析エンジンとして利用する。

機能

* Transparent Proxy
* Standard Proxy
* HTTPS復号
* HTTP/1.1
* HTTP/2
* WebSocket
* リクエスト・レスポンス表示
* Headers / Cookies / Body
* JSON Tree
* Timing
* HTTP Flow保存
* HAR Export

TLS

* CA証明書の生成・管理
* 対象機器への導入案内
* 復号対象ドメインの選択
* 証明書ピンニングによる制約表示
* CA秘密鍵の保護
* 復号できない通信のメタデータ表示

QUIC/HTTP3は別途対応を検討し、従来のTCP透過プロキシで全UDP通信を処理できると仮定しない。

⸻

8. Charles Proxy型機能

公式資料：
https://www.charlesproxy.com/documentation/

8.1 Structure / Sequence

HTTP通信を以下の2形式で表示する。

* ホスト・パス階層表示
* 時系列表示

8.2 Breakpoints

* HTTP通信の一時停止
* Request編集
* Response編集
* Continue / Abort
* タイムアウト設定

8.3 Rewrite

* URL変更
* Header変更
* Body変更
* Status Code変更
* 正規表現
* JSON条件
* ルール優先順位
* 有効化・無効化

8.4 Map Local / Remote

* ローカルJSON・HTML・画像の返却
* 別サーバーへのマッピング
* 設定プロファイル保存
* リダイレクトループ防止

8.5 Throttling

* 通信遅延
* 帯域制限
* タイムアウト
* 接続失敗
* 不安定回線のシミュレーション

HTTPレベルとパケットレベルの制御を区別する。

⸻

9. Burp Suite型セキュリティ検証

公式資料：
https://portswigger.net/burp/documentation/

9.1 Repeater

* HTTPリクエスト編集
* 再送
* 複数タブ
* レスポンス比較
* 履歴保存

9.2 Intruder

* パラメータの反復テスト
* Payload設定
* 結果比較
* リクエスト数・速度制限
* 緊急停止

9.3 Decoder

* Base64
* URL Encoding
* Hex
* HTML Encoding
* JSON整形

9.4 Comparer

* Text Diff
* JSON Diff
* Binary Diff

9.5 Target Site Map

* Host
* Endpoint
* HTTP Method
* Status Code
* API構造

9.6 Security Scanner

Passive Scanner：

* HTTPセキュリティヘッダー
* Cookie属性
* TLS設定
* 情報漏えい候補
* API設定上の問題候補

Active Scanner：

* 明示的に許可した対象のみ
* 初期状態で無効
* 対象スコープ制限
* 送信回数・レート制限
* 実行前の承認
* 非破壊的テストを基本とする

⸻

10. Cloud AI API

以下のAI Providerに対応する。

* OpenAI
* Anthropic
* Google Gemini
* OpenAI互換API

機能

* APIキー設定
* Keychain保存
* モデル選択
* 接続テスト
* ストリーミング
* トークン使用量
* コスト推定
* タイムアウト
* リトライ

通信データのクラウド送信は明示的に許可する。

Authorization、Cookie、Token、個人情報などをマスキングする。

⸻

11. Local LLM

以下に対応する。

* Ollama
* LM Studio
* MLX
* llama.cpp互換サーバー

機能

* ローカルモデル検出
* モデル一覧
* モデル選択
* 接続テスト
* 推論速度
* メモリ使用量
* コンテキスト長
* ストリーミング

MacBook Air M2 / 16GBでの動作を考慮する。

4B〜8B程度の量子化モデルから評価する。

パケット全体をLLMへ投入せず、事前にフロー集計・重要通信抽出を行う。

⸻

12. AI Analysis Engine

以下を実装する。

Traffic Analysis

* 通信先の分類
* DNS解析
* HTTP API構造化
* 異常通信の検出
* 通信パターンの説明
* セッション比較

Security Analysis

* セキュリティ問題候補の抽出
* 認証・認可処理のレビュー支援
* HTTPレスポンス比較
* TLS設定確認
* 検証レポート作成

AI Assistant

自然言語で操作できるチャット画面を実装する。

例：

「このIoT機器はどこと通信している？」

「直近10分の不審な通信を調べて」

「このAPIのセキュリティを分析して」

「正常時と異常時の通信を比較して」

「日本語でレポートを作成して」

回答にはパケット番号、Flow ID、HTTP Transaction IDなどの根拠を付ける。

AIの推測と観測事実を区別する。

⸻

13. MCP Server

NetworkISPR Mac自身をMCPサーバーとして利用できるようにする。

公式資料：
https://modelcontextprotocol.io/

MCP Tools

読み取り系：

* list_devices
* list_sessions
* get_capture_status
* list_flows
* get_http_transaction
* get_dns_queries
* get_security_findings
* analyze_traffic
* export_report

操作系：

* start_capture
* stop_capture
* create_rewrite_rule
* enable_rewrite_rule
* send_repeater_request

操作系はユーザー承認と権限チェックを必須とする。

Transport

* stdio
* 必要に応じて認証付きローカルHTTP

外部ネットワークへの公開は初期状態で無効。

Codex、Claude Code、ARTEXなどのMCP対応エージェントから利用できる設計にする。

⸻

14. MCP Client

NetworkISPR Mac自身もMCPクライアントとして動作できるようにする。

外部MCPサーバーを接続できる設計とする。

* GitHub
* ドキュメント検索
* 開発ツール
* カスタムMCPサーバー

外部ツールの権限を分離する。

⸻

15. AI Agent

AI Agentは以下の流れで動作する。

1. ユーザー指示を受け取る
2. 対象スコープを確認
3. 必要な通信データを取得
4. AIで分析
5. 必要なら追加データ取得
6. 根拠付きの分析結果を表示
7. 操作が必要ならユーザー承認
8. 結果をレポート化

LLMの出力を直接システムコマンドとして実行しない。

HTTPレスポンスなどに含まれるプロンプトインジェクションを想定し、取得データを非信頼入力として扱う。

⸻

16. GUI設計

SwiftUIを採用する。

サイドバー：

1. Dashboard
2. Setup Wizard
3. Devices
4. Packets
5. HTTP Inspector
6. WebSocket
7. Breakpoints
8. Rewrite Rules
9. Map Local / Remote
10. Repeater
11. Intruder
12. Decoder
13. Comparer
14. Site Map
15. Security Scanner
16. AI Assistant
17. AI Providers
18. MCP Server / Client
19. Sessions
20. Reports
21. Settings

Dashboard

表示項目：

* Gateway状態
* USBテザリング状態
* Wi-Fi AP状態
* 接続機器数
* パケット数
* HTTP通信数
* DNS問い合わせ数
* 通信速度
* セキュリティ検出結果
* AI接続状態
* MCP接続状態

UI方針

* macOSネイティブデザイン
* 初心者向けSimple Mode
* 詳細操作向けAdvanced Mode
* ダークモード対応
* リアルタイム更新
* エラー原因の明示
* 進捗表示
* 緊急停止ボタン

⸻

17. データ保存

SQLiteを使用する。

保存対象：

* Sessions
* Devices
* Packets Metadata
* Network Flows
* HTTP Transactions
* DNS Queries
* Rewrite Rules
* Security Findings
* AI Conversations
* MCP Audit Logs

生パケットはPCAP形式で保存する。

HTTPデータはmitmproxy形式やHAR形式で保存・エクスポートできるようにする。

大量データに対応するため、インデックス、バッファリング、ローテーション、保存容量制限を実装する。

機密データのマスキング、暗号化、保存期間設定、削除機能を用意する。

⸻

18. セキュリティ要件

* ユーザーが管理または許可を得た機器のみ対象
* 最小権限
* 特権ヘルパーの分離
* Keychainによる秘密情報保護
* CA秘密鍵の保護
* MCP権限制御
* AI送信データの確認
* プロンプトインジェクション対策
* 操作監査ログ
* ネットワーク設定の安全な復元
* Docker/VPN/既存pfとの競合回避
* 緊急停止機能
* アプリ終了後の不要なプロセス停止

⸻

19. 開発フェーズ

Phase 0 — 技術検証

* macOS Internet Sharing
* iPhone USBテザリング
* Wi-Fi AP
* libpcap
* mitmproxy transparent mode
* pf/NAT共存
* 特権ヘルパー
* macOSバージョン互換性

実機検証が必要な項目は明示する。

Phase 1 — Gateway MVP

* SwiftUIアプリ
* Setup Wizard
* USB回線検出
* Wi-Fi共有確認
* Gateway Only
* Capture Mode
* PCAP保存
* 安全停止

Phase 2 — HTTP Inspector

* mitmproxy統合
* Transparent Proxy
* HTTP/HTTPS表示
* 証明書管理
* HAR Export

Phase 3 — Charles機能

* Breakpoints
* Rewrite
* Map Local / Remote
* Throttling
* Structure / Sequence

Phase 4 — Burp機能

* Repeater
* Decoder
* Comparer
* Site Map
* Intruder
* Passive Scanner

Phase 5 — AI

* Local LLM
* Cloud AI
* Traffic Analysis
* AI Assistant
* Report Generation

Phase 6 — MCP

* MCP Server
* MCP Client
* Tool Permissions
* Audit Logs
* AI Agent Integration

Phase 7 — Advanced

* Active Scanner
* 高度なQUIC解析
* パケットレベル通信障害シミュレーション
* 自動セキュリティレポート
* パフォーマンス最適化

⸻

20. テスト要件

Unit Tests

* Network Discovery
* Packet Parser
* HTTP Flow Parser
* Rule Engine
* AI Provider
* MCP Tools
* Data Storage

Integration Tests

* USBテザリング
* Internet Sharing
* NAT
* pf
* mitmproxy
* libpcap
* AI API
* Local LLM
* MCP接続

Recovery Tests

* USB切断
* Wi-Fi停止
* mitmproxy異常終了
* アプリクラッシュ
* pf競合
* ディスク容量不足
* AI APIタイムアウト
* MCP切断

Performance Tests

* 大量パケット取得
* 長時間キャプチャ
* メモリ使用量
* CPU使用率
* UI応答性
* パケットドロップ率

テストを実行していない場合は成功と記載しない。

⸻

21. 成果物

以下を作成する。

NetworkISPR-Mac/
├── NetworkISPR.xcodeproj
├── Sources/
│   ├── App/
│   ├── UI/
│   ├── Network/
│   ├── Capture/
│   ├── Proxy/
│   ├── Security/
│   ├── AI/
│   ├── MCP/
│   ├── Storage/
│   └── Helpers/
├── Tests/
│   ├── Unit/
│   └── Integration/
├── Resources/
├── Scripts/
├── Docs/
│   ├── ARCHITECTURE.md
│   ├── REQUIREMENTS.md
│   ├── IMPLEMENTATION_PLAN.md
│   ├── SECURITY.md
│   ├── TEST_PLAN.md
│   └── USER_GUIDE.md
└── README.md

必要に応じてSwift Package構成を採用してもよい。

ドキュメント

* アーキテクチャ
* インストール手順
* 初回セットアップ
* 機能一覧
* 権限設定
* トラブルシューティング
* テスト結果
* 既知の制約
* 今後の開発計画

⸻

22. Codexの作業ルール

1. 最初に開発環境と既存リポジトリを調査する。
2. 最新の公式ドキュメントを優先して確認する。
3. 不明な仕様を推測で実装しない。
4. まず実現可能性を検証する。
5. 実装計画を作成する。
6. Phaseごとに動作するコードを作成する。
7. 各Phaseでテストする。
8. ビルドエラーを修正する。
9. セキュリティ上の問題を確認する。
10. 未実装機能を完成済みと主張しない。
11. ユーザーの既存ネットワーク環境を破壊しない。
12. 実機設定の変更前には明示的な承認を求める。
13. 機能のモックと実装済み機能を区別する。
14. 完了した作業と残作業を明確に報告する。

⸻

23. 最初に実行する作業

まず以下を実行してください。

1. MacのOS、CPU、Xcode、Swift、Python環境を確認する。
2. 既存の開発ディレクトリを調査する。
3. Apple公式ドキュメントからInternet Sharingと特権操作の制約を調査する。
4. mitmproxyの現行Transparent Mode仕様を確認する。
5. libpcapとpfの共存方式を調査する。
6. iPhone USBテザリングのインターフェース検出方式を設計する。
7. NetworkISPR Macの全体アーキテクチャを確定する。
8. IMPLEMENTATION_PLAN.mdを作成する。
9. Phase 0の技術検証を行う。
10. Phase 1のSwiftUIアプリとSetup Wizardの実装を開始する。

最優先は、一般ユーザーがターミナル操作なしで「機器 → Wi-Fi → MacBook → USB → iPhone → Internet」の環境を構築できることです。

その他の高度な解析・AI・MCP機能は、この安定したネットワーク基盤の上に段階的に追加してください。

最終目標は、単なるデモではなく、MacBook Air M2で実用的に動作するNetworkISPR Macを完成させることです。