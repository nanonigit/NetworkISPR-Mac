# NetworkISPR Mac development

- Read `Docs/GOAL.md` and `Docs/MASTER_PROMPT.md` before planning work. The user expanded the final goal to Phase 0–7; Phase 1 is an intermediate milestone and must not be reported as final completion.
- Additional user requirements are Japanese/English UI with system-language support, device-specific normal-traffic learning and anomaly candidates, and the three product use cases recorded in `Docs/GOAL.md` (G20–G22). Keep these in the final scope.
- Follow investigation → requirements → design → implementation plan → implementation → tests → improvement. Keep phase status and evidence current.
- Preserve existing user files and network configuration. Obtain explicit approval before changing host network settings or installing a privileged helper.
- Use current official documentation for platform constraints. Use Lazyweb before product UI design, critique, or changes.
- Use SwiftUI and public APIs. Discover interfaces and addresses dynamically. Keep privileged operations narrowly typed and isolated from the UI.
- Distinguish live observations, user confirmations, unknown states, test doubles, and unimplemented features.
- Stop analysis independently of Internet Sharing. Remove only app-owned processes and network changes.
- Do not commit traffic captures, credentials, CA private keys, signing materials, personal data, or runtime databases.
- Run relevant build/tests and review the diff before pushing. Report tests that were not run and hardware or signing prerequisites honestly.

- Maintain README.md in English and README.ja.md in Japanese together whenever features, status, setup, build steps, limitations, or verification evidence change. Add reciprocal language links and keep factual status consistent. This is an explicit user requirement.
