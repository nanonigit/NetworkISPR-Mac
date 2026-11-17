# 初期UI設計

2026-11-17、実装前にLazyweb healthと`network monitoring dashboard setup wizard`のdesktop検索を実施。

## 証拠と適用

- [NetdataのNetwork Monitoring](https://www.netdata.cloud/solutions/use-cases/network-monitoring/): 検索結果は速度・遅延・エラー・状態を分けた実時間可視化を説明。速度・取得数・ドロップと接続状態を混同せず、未取得時は実測値を捏造しない設計に反映する。
- [OpsRampのNetwork Observability](https://www.opsramp.com/solutions/network-observability/): 検索結果は可用性、パケット損失、遅延などの観測項目を分けている。初期画面では機器・USB・共有・解析の準備状態を別行にし、原因と修正操作を隣接させる。
- [dash0](https://www.dash0.com/observability-as-code): 検索結果に開発者向け監視画面の参照が返った。ウィザードの直接的な参考としての証拠は弱く、画面固有の主張は採用しない。

検索はランディングページ中心であり、macOSネイティブウィザードの操作性を証明しない。ビジュアルの複製や有料レポート生成は行わず、製品の状態表示に適合する観点を取り入れる。

Lazyweb経由で取得した[Anthropic frontend-design](https://github.com/anthropics/skills/blob/main/skills/frontend-design/SKILL.md)の、目的に合った構造・控えめな装飾・具体的な操作ラベル・空状態での次の行動、という指針を適用する。Web固有のヒーローやCSSの指示はSwiftUIへ持ち込まない。

## 画面方針

- NavigationSplitViewと標準サイドバー。初期実装はDashboard / Setup Wizard / Interfaces / Packets / Development Status。
- 完成版の全21画面は実装順に追加し、未実装を操作できるように見せない。
- 4ステップのウィザード: iPhone USB → Wi-Fi共有 → 解析準備 → 検証機器。
- 右側を本文、下部を戻る・次への操作領域とする。ブロック中も必要な修正手順へ移動できる。
- 状態を「観測済み」「利用者確認」「未確認」「未対応」で区別。ブリッジ検出だけを共有正常と表示しない。
- 既定のシステム色を採用。参考light: window #F5F5F5 / text #1C1C1E / secondary #6E6E73 / blue #007AFF / caution #A15C00。実際は意味色でdark/high contrastへ追従する。
- SF標準フォント。見出しtitle2、本文body、データのみmonospacedDigit。行間と余白は標準コントロールを優先。
- トポロジーを一つの特徴とし、USBとWi-Fiの各区間が未確認でも成功色にしない。
- 実測データがないときのパケット数・速度・機器数はダッシュまたは説明を表示する。
- キャプチャ権限不足は具体的な理由と今後必要な手順を示す。sudo実行や権限変更を促すターミナルは表示しない。

## レンダリング確認

ビルド後に実アプリで初期画面、サイドバー、ウィザード4ステップ、空状態、エラー表示、キーボード操作、dark modeを確認する。確認結果はTEST_RESULTS.mdへ記録する。
