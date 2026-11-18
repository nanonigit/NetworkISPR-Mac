# ヘルパークライアントと保存経路

通常アプリは自身のApple署名を検証してから固定Mach serviceへ接続し、ヘルパーの固定identifierとTeam IDをOSのXPC機構で検証する。登録や昇格を接続処理から暗黙に実行しない。

## 通信と検証

RPCは同時1件、5秒の期限を設ける。要求キャンセル・接続中断・無効化・期限切れでは所有する接続を閉じ、待機中continuationを一度だけ完了する。遅いreplyや二重通知でクラッシュしない。同期的な待機やDispatchSemaphoreでUIを止めない。

返答は2 MiB以内でJSONとして解析し、版1、操作に合うack/batchを要求する。バッチは最大128件・生データ1 MiB、フレーム最大262144 bytes、wireLength以上を取得しない、時刻がPCAPで表現可能、パケット番号連続、リンク形式不変を検証する。未確認の統計を0に変換しない。不正な返答は保存前に拒否して接続を閉じる。

保存は既存CaptureEngineの通常権限の経路を共用する。取得バッチを有界のメモリ取得元へ渡し、既存のPCAP/容量上限/ローテーション/プレビュー/失敗時クローズを使用する。ヘルパーにファイル保存先は渡さない。停止・開始競合ではセッション世代を照合し、前の取得の返答を新しい保存先へ混入させない。

## 検証と残件

まずテストで要求と返答の境界、完了競合、停止中返答を確認する。テスト用RPCと実ヘルパー用NSXPC transportを区別する。テスト用取得元から実PCAPへ保存できても、署名付きroot取得・実機の成功にはしない。有効な証明書が未準備のため、実署名接続の確認は残件とする。

## 現在の結果

クライアント10件、保存パイプライン7件を含む全109件成功。Core83.9%。テスト用RPCはCoreのHelperConnectionSessionへ直接つなぎ、実PCAPのバイト列を照合した。NativeHelperRPCの有効な署名での実接続やBPF取得の成功ではない。アプリのStart/StopはCaptureServiceへ接続済み。OS登録がenabledの場合だけ署名を検証したヘルパー、それ以外は通常権限のCaptureEngineを選ぶ。登録・実署名接続・実機受入は未完了。

## Start/Stop routing design

CaptureService selects the signed helper only when the read-only SMAppService status is enabled. Other statuses retain direct capture with current permissions. A helper connection/signature failure is returned without silent downgrade. The service never calls register/unregister. Cancellation invalidates a start generation, closes its chosen backend, and joins startup before allowing another capture.

The UI displays OS registration state, not a claim that XPC capture succeeded. Lazyweb's desktop service registration permission search returned an adjacent Lusha permission-completion modal with weak0.381 coverage. It is not evidence of macOS behavior; retain standard status rows and distinguish registration, approval, and connection proof. Primary status semantics: https://developer.apple.com/documentation/servicemanagement/smappservice/status-swift.enum .
