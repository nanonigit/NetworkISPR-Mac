import Foundation

extension HelperClientError: LocalizedError {
    public var errorDescription: String? {
        let key: String
        switch self {
        case .invalidReply: key = "ヘルパーの返答を検証できませんでした。"
        case .timedOut: key = "ヘルパーが応答しないため接続を閉じました。"
        case .connectionClosed: key = "ヘルパーとの接続は終了しています。"
        case .busy: key = "ヘルパーの要求を処理中です。"
        case .notRunning: key = "キャプチャは停止しています。"
        }
        return Localization.current.text(key)
    }
}

extension HelperCaptureError: LocalizedError {
    public var errorDescription: String? {
        let key: String
        switch self {
        case .permissionRequired: key = "管理権限または検証許可のある対象であることを確認してください。"
        case .invalidInterface: key = "選択したインターフェースが見つかりません。再検出してください。"
        case .busy: key = "別の取得セッションが使用中です。"
        case .notOwner: key = "この接続は取得セッションの所有者ではありません。"
        case .inactive: key = "キャプチャは停止しています。"
        case .malformedFrame: key = "キャプチャ長が不正なため停止しました。"
        }
        return Localization.current.text(key)
    }
}

extension HelperIPCError: LocalizedError {
    public var errorDescription: String? {
        let key: String
        switch self {
        case .invalidRequest: key = "ヘルパー要求の形式が不正です。"
        case .connectionClosed: key = "ヘルパーとの接続は終了しています。"
        case .requestInProgress: key = "ヘルパーの要求を処理中です。"
        }
        return Localization.current.text(key)
    }
}
