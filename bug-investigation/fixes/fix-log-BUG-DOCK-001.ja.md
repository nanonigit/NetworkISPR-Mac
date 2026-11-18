# 修正記録: BUG-DOCK-001

MainActorの起動デリゲートで梱包ICNSを読み、isTemplate=false、NSApp.applicationIconImage、Dockタイル再描画を設定。ファイル不足時は固定の診断文をログへ記録する。

CFBundleVersionを2へ更新。署名/plist検証後に.appディレクトリの更新時刻を変更する。全体のアイコンキャッシュ、Dock設定、ネットワーク設定は変更していない。

ビルドとstrict署名検証は成功し、修正版を起動した。Dockの濃紺/シアン表示は利用者が確認済み。Core自動テストは別の回帰確認であり、Dock表示の証拠ではない。
