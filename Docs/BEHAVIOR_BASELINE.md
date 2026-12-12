# Device behavior learning and anomaly candidates

Status: initial HTTP flow comparison is implemented for G20. Learning takes the configured window (30 minutes by default) ending at the latest supplied device flow. Evaluation uses only flows later than the recorded training end. Older profiles use creation time as a conservative cutoff. A frequency increase candidate needs a sufficient baseline, at least five later flows covering at least five minutes, and a rate greater than three times the baseline. The MCP baseline tool filters the stored traffic by device and training cutoff before taking the latest 500 matching flows. A truncated result is marked and skips frequency inference. The app also learns and evaluates from the selected device’s saved flows independently of the traffic view filters. Learning marks a profile insufficient if its learning window contains more than 500 flows. Stored comparisons read flow identifiers, times, destination and protocol details, and payload lengths without opening bodies. Length-based detection does not authenticate body contents. Capture coverage, device identity, and field validation remain open. Japanese translation: BEHAVIOR_BASELINE.ja.md.

## Purpose

Learn an authorized device's observed normal traffic, then explain departures from that baseline. This supports black-box IoT investigation, evidence-led development/security review, and portable testing using a MacBook and an iPhone. It does not establish that unusual behavior is malicious.

NIST IR 8349 describes capturing and characterizing IoT network behavior across use cases and conditions. This supports recording operating conditions rather than treating an arbitrary observation duration as complete coverage. [NIST publication](https://www.nist.gov/publications/methodology-characterizing-network-behavior-internet-things-devices), [NIST overview](https://csrc.nist.gov/News/2025/iot-device-network-behavior-nist-ir-8349).

## User flow

1. Select an authorized device and a session. Record device identity evidence and confidence; do not identify a device solely by its current IP address.
2. Start a baseline recording. Default duration: 30 minutes, configurable. Annotate conditions such as boot, idle, user action, streaming, and firmware updates when observed.
3. Display recording duration, captured traffic, gaps/drops, observed conditions, and learning sufficiency. An idle or disconnected device must not produce a confidently normal baseline.
4. Save a versioned profile. Explicit retraining keeps earlier profiles. The app can evaluate each saved row. The local MCP server uses the newest profile for the requested device unless the request supplies a matching `profile_id`. Enter monitoring mode and compare subsequent windows against the selected immutable version.
5. Show anomaly candidates with observed/baseline values, time range, feature, and packet/flow/transaction evidence IDs. Let the user mark expected changes or false positives and explicitly approve a new baseline version.

## Features and limits

| Feature | Baseline and comparison |
| --- | --- |
| Destinations | Observed IPs, domains when DNS or other evidence is available, ports, optional service categorization with provenance |
| Frequency/timing | Counts, inter-arrival summaries, bursts, periodic activity, windows relative to recorded conditions |
| Protocols | Observed transport/application protocols and first-seen changes; unknown is a valid category |
| Volume | Bytes and packet/flow counts by direction, device and time window, normalized by valid observation duration |
| Operational conditions | Separate or annotated baselines for boot/idle/actions; missing conditions remain visible |

Encrypted payloads, encrypted DNS, TLS ECH, pinning, unknown protocols, packet drops, IP churn, and address randomization limit observability. The interface must distinguish unobserved features from zero activity. DNS names must not be invented from an IP alone. The first implementation evaluates robust statistics and explicit novelty rules locally; algorithm and thresholds are selected with held-out data, not assumed accurate in advance.

## AI and resource boundaries

Compute bounded flow/window aggregates before calling an LLM. Local or cloud AI explains already-observed differences and proposes investigation steps, citing feature/evidence IDs. Cloud use requires the existing explicit permission and masking controls. A source-code comparison requires an explicitly selected repository/tool scope and code references; packet data must not automatically grant access to source repositories.

Do not silently learn monitoring anomalies into the baseline, execute generated commands, block traffic, start an active scan, or modify source code from an anomaly alone. Such actions retain their separate user approval gates. Store profile version, feature schema, algorithm version, limits, thresholds, observation coverage, user decisions, and provenance for reproducibility. Apply retention, deletion, masking/encryption and audit requirements to profiles and findings.

## Acceptance evidence

- Test new destinations, frequency changes, protocol changes, and volume shifts independently, with timestamps and evidence IDs.
- Use distinct baseline and evaluation periods. Report false positives per monitoring time, missed labeled changes, precision/recall when labels support them, and sensitivity to thresholds.
- Include benign updates, rare periodic activity, idle/disconnected devices, partial capture, drops, identity ambiguity and drift. Show insufficient-learning states.
- Verify profile persistence/version selection, explicit retraining, separation between device profiles, and refusal of unapproved cloud/tool actions.
- Measure memory/CPU and latency on M2/16GB during capture. The 30-minute recording and later monitoring must remain within storage limits and preserve GUI responsiveness.
- Run end-to-end trials with real authorized IoT devices; synthetic tests alone do not establish field detection accuracy.
