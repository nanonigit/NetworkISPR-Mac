# NetworkISPR Mac app icon

2026-11-18。利用者のISPR.png参照画像はプレビューでほぼ黒く見えたため、その暗色の印象を取り入れて新規制作した。元画像の判別できない細部を正確に再現したとは扱わない。

濃紺のタイル、銀色の虫眼鏡、4つの通信ノードとシアンのN形経路で、ネットワークを調査する用途を表す。文字は入れず、外周は透過。

- マスター: `Resources/Branding/NetworkISPR-Icon.png`（1254×1254、alphaあり）。imagegenで生成した画像をプロジェクト内へ保存。
- 変換: `Scripts/build-icon.sh`。macOSのsips/iconutilで16〜1024 pxの標準iconsetを生成しICNSへ梱包。
- 組込: `Scripts/build-app.sh`がContents/Resources/AppIcon.icnsを生成。Info.plistのCFBundleIconFileから参照する。
- ロゴ以外のUI・ネットワーク設定・キャプチャ動作は変更しない。

Appleの[App icons](https://developer.apple.com/design/human-interface-guidelines/app-icons)を参照し、小さい表示でも識別できる単純な中心モチーフを採用。macOS 14以降の現在の配布構成ではICNSを使用する。Icon Composerのレイヤー別外観は未実装。

## 確認結果

ビルド成功、codesign --verify --strict成功、plist検証成功。梱包したICNSをiconsetへ再展開し、標準/Retinaの全10ファイルのピクセル寸法を確認。空白を含む出力先への変換も確認した。アプリを再起動し、Finderの「情報を見る」の小アイコンと大きいプレビューが新ロゴになったことをCUAで目視確認。Dock自体の自動取得はタイムアウトしたため、Dockの実画面を確認したとは扱わない。

## Dock表示の修正

利用者から白く見えるとの報告があり、起動時にAppIcon.icnsを非テンプレート画像としてNSApp.applicationIconImageへ設定し、Dockを再描画する処理を追加した。ビルド番号2とバンドル更新時刻で更新を知らせる。2026-11-18、再起動後に利用者が濃紺とシアンのDock表示を確認した。詳細は[BUG-DOCK-001](../bug-investigation/reports/bug-report-BUG-DOCK-001.md)。根本のキャッシュ機序は未確定だが、表示症状は解消確認済み。
