# NetworkISPR Mac

MacBookをWi-Fiルーター兼ネットワーク解析・セキュリティ検証装置として利用するmacOSネイティブアプリ。

```text
許可された検証機器 → Wi-Fi → MacBook → USB → iPhone → Internet
```

## 開発ゴール

**Phase 0〜7を完成させ、MacBook Air M2 / 16GBで日常の検証作業に使えるアプリとして配布できる状態にする。**

Gateway／Capture MVPは中間到達点。HTTP/HTTPS解析、通信編集、セキュリティ検証、Cloud AI／Local LLM、MCP Server／Clientまでが最終スコープです。完了条件の正本は [Docs/GOAL.md](Docs/GOAL.md)。

## 現在の状態

開発準備段階です。原仕様、完成条件、設計方針、実装計画を管理しています。動作するアプリ、ネットワーク共有、キャプチャ、署名付き配布はまだ実装・検証していません。

## 対象環境

- macOS 14以降、Apple Silicon arm64
- Swift / SwiftUI / Xcode、必要に応じてPython
- iPhone USBテザリングを上流回線として使用
- Dockerは必須としない

## ドキュメント

- [開発ゴールと完成条件](Docs/GOAL.md)
- [ユーザー提供の原仕様](Docs/MASTER_PROMPT.md)
- [要件](Docs/REQUIREMENTS.md)
- [アーキテクチャ方針](Docs/ARCHITECTURE.md)
- [実装計画](Docs/IMPLEMENTATION_PLAN.md)
- [セキュリティ方針](Docs/SECURITY.md)
- [テスト計画](Docs/TEST_PLAN.md)
- [ユーザーガイドの作成方針](Docs/USER_GUIDE.md)

ネットワークの設定変更、証明書の信頼設定、特権ヘルパー導入は事前承認の対象です。対象機器の管理権限または検証許可を前提に開発します。
