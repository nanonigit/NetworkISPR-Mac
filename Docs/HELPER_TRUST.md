# 特権ヘルパーの相互署名検証

状態: 相互認証部品に加えてヘルパー実行対象と取得IPCを梱包済み。登録・UIとの接続・実署名での権限付き取得は未完了。ネットワーク変更は行わない。証明書未準備を理由にad hoc署名を許可する代替経路を作らない。

## 要件と設計

- UIとヘルパーはAppleが信頼する署名チェーン、同じTeam ID、個別の固定署名identifierを必須とする。名前・PID・パス・UIDのみでは認証しない。
- identifierはUI `com.nanonigit.NetworkISPRMac`、helper `com.nanonigit.NetworkISPRMac.Helper`、Mach serviceもhelperのidentifierとする。任意のidentifier・要件文字列をIPC入力から受け付けない。
- Team IDは10文字のASCII英大文字/数字に限定する。挿入文字・引用符・空文字などを拒否する。
- 要件は `anchor apple generic` と固定identifier、leaf証明書のOUによるTeam IDをANDする。構文はSecurity.frameworkのSecRequirementCreateWithStringで先に検証する。未検証の文字列をNSXPCの設定APIへ渡してプロセスを異常終了させない。
- 外部アプリのTeam IDを読み、そのまま信頼対象とすることは禁止。自分自身をSecCodeCopySelfで取得し、生成した役割別要件による動的検証を成功させてから、接続用configurationを生成する。ヘルパーの配置によってBundle.mainが異なるため、bundleURLから稼働中の自己を推測しない。
- 静的なファイル検査は稼働中peerの認証の代用ではない。NSXPCConnectionとNSXPCListenerのコード署名要件をresumeより前に設定し、OSに実際のpeer検証を任せる。
- ここでの署名受入条件は相互認証用。Developer ID配布・hardened runtime・公証の合格は別途必要。Apple Development証明書の許可を配布合格と扱わない。

## 一次資料

- [Apple: NSXPCConnection.setCodeSigningRequirement](https://developer.apple.com/documentation/foundation/nsxpcconnection/setcodesigningrequirement(_:))
- [Apple: NSXPCListener.setConnectionCodeSigningRequirement](https://developer.apple.com/documentation/foundation/nsxpclistener/setconnectioncodesigningrequirement(_:))
- [Apple: SecCodeCopySigningInformation](https://developer.apple.com/documentation/security/seccodecopysigninginformation(_:_:_:))
- [Apple: SecRequirementCreateWithString](https://developer.apple.com/documentation/security/secrequirementcreatewithstring(_:_:_:))
- ローカルmacOS SDKの公開NSXPCConnection.h・SecCode.h・SecStaticCode.h・CSCommon.h。

## 検証手順

要件構文、Team ID入力、UI/helper identifierの分離、別アプリ拒否、欠落/不正ファイル拒否、テスト用ad hoc署名の検出と拒否をテストする。テスト用の署名は一時コピーだけに行い、Appleの原本やホスト設定を変更しない。有効な証明書がないため、実署名アプリ同士の接続受入・署名改変・ヘルパー登録は未検証として残す。

## 現在の実行結果

`build/NetworkISPR Mac.app/Contents/MacOS/NetworkISPR --helper-preflight`は現行ad hocビルドを終了78で拒否する。終了0になっても相互署名の前提だけであり、ヘルパー導入・公証・キャプチャ権限の成功とは扱わない。コマンドは読み取り専用で、listenerの起動やSMAppService登録を行わない。
