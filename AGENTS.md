# NetworkISPR Mac development

## Core Delivery Policy (Fast-Track to Working Complete Version)
- Reuse existing requirements, design, implementation, and test assets in `Docs/`, `Sources/`, and `Tests/` to the maximum extent.
- Prioritize porting core features and verifying basic end-to-end operation over perfection.
- Maintain functional compatibility with the existing browser version (features, data formats, and outputs; pixel-identical UI is not required).
- Build vertical slices from the normal user entry point through the backend and basic verification. Reuse the existing design, findings, code, and tests before adding alternatives.
- Timebox repeated attempts. After three consecutive unsuccessful fixes for the same issue, change approach. If it remains unresolved, record it and continue independent work within the approved milestone.
- Minimize repeated reads, broad investigations, duplicate tests, and long interim reports.
- Do not over-fragment tasks; execute closely related implementation and tests in cohesive batches.
- If a problem blocks progress (e.g., signing/certificate prerequisites or deep OS quirks), record it in `Docs/TECHNICAL_DEBT_BACKLOG.md` and continue implementing independent features.
- Do not repeat already-verified investigations or passing tests unnecessarily; run targeted tests for changed areas plus a build check.
- Track G01–G27 in `Docs/FEATURE_COMPLETION_MATRIX.md`, including status, importance, acceptance evidence, and gaps. Use its weighted score for progress reports. Record changes in the existing implementation, design, verification, and backlog files.
- Never mark unimplemented or unverified mandatory features as complete.
- Treat authentication, authorization, secret handling, network isolation, certificates, privileges, and data protection as mandatory acceptance conditions. Stop the affected operation when there is a credible risk of serious security failure or data corruption.
- Defer fine-grained UI/UX polish, performance tuning, exhaustive test matrices, and extra quality refinements until after core functionality is working end-to-end.
- Record minor unresolved items and polish tasks in `Docs/TECHNICAL_DEBT_BACKLOG.md`.

## Milestone Reporting & Pause Protocol
- After completing each major milestone (Batch B1–B8), report in Japanese using the following 6 items:
  1. 全体の進捗率（概算）
  2. 今回の実装内容
  3. 実装済み・未実装の機能
  4. テスト・実機確認の結果
  5. 発生した問題、残存課題、Technical Debt Backlogへの追加事項
  6. 次の工程と作業予定
- After presenting the milestone report, ALWAYS pause and wait for the user's next instruction. Do not autonomously start the next major milestone.
- Do not pause for individual files or unit tests within a milestone. Stop for approval before destructive changes to existing assets, irreversible changes, or major design changes. If the user requests an interim report, stop at a safe boundary and report.

## Scope & Non-Negotiable Guardrails
- Read `Docs/GOAL.md` and `Docs/IMPLEMENTATION_PLAN.md` before planning work. Final scope covers Phase 0–7 and security-policy acceptance (G01–G27), including JP/EN + system-language UI (G21), device-specific normal-traffic baseline & anomaly candidates (G20), the three product use cases (G22), and administrator-controlled security policy (G23–G27).
- Preserve existing user files and network configuration. Obtain explicit approval before changing host network settings or installing a privileged helper.
- Use SwiftUI and public APIs. Discover interfaces and addresses dynamically. Keep privileged operations narrowly typed and isolated from the UI.
- Distinguish live observations, user confirmations, unknown states, test doubles, and unimplemented features.
- Stop analysis independently of Internet Sharing. Remove only app-owned processes and network changes.
- Do not commit traffic captures, credentials, CA private keys, signing materials, personal data, or runtime databases.
- Run relevant build/tests and review the diff before pushing. Report tests that were not run and hardware or signing prerequisites honestly.

## Deferred / Milestone-Batched Overhead
- Before designing or changing product UI, use the connected Lazyweb tools or matching skill and record relevant evidence. If Lazyweb is unavailable, defer the affected UI work, record the blocker, and continue independent backend work in the approved milestone.
- Update `README.md` (EN) and `README.ja.md` (JA) together at milestone boundaries (when a feature batch or phase lands) rather than on every minor intermediate commit, keeping reciprocal links and factual status consistent.
