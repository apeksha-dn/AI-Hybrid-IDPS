# Limitations

This document exists because the project requirements explicitly forbid overstating what the system does. Read this before relying on AI-Hybrid-IDPS for anything beyond a lab/learning environment.

## Anomaly detection is not zero-day guarantee

> The anomaly detector can identify traffic that differs significantly from learned normal behavior and may help flag previously unseen attacks. It cannot guarantee detection of all zero-day attacks.

This exact text is surfaced in `detection/anomaly_detector.py`, the `/models` API response, and the dashboard's Models page. An attacker whose traffic statistically resembles the training set's "normal" distribution — even if the underlying intent is malicious — may not be flagged.

## Supervised detectors only know what they were trained on

The DoS/DDoS/Botnet/Brute Force/SQL Injection detectors are trained on CIC-IDS-2017, a dataset collected in 2017 in a specific lab network topology. Real-world traffic, newer attack tools, and different network environments will differ from that distribution. A model's precision/recall/F1 in `metrics.json` reflects performance on CIC-IDS-2017's held-out test split — not a guarantee of equivalent performance on your network's live traffic. Periodic retraining or fine-tuning on your own labeled traffic would be needed for production-grade accuracy.

## Signature detection is intentionally simple

`detection/signature_detector.py` implements two conservative heuristics (SYN-flood pattern, sustained high packet rate). These catch obvious, unsophisticated floods. They are not a substitute for the ML detectors and will miss anything more subtle — that's why their confidence scores are capped below what a trained model would report.

## DNS/ARP spoofing detection has known blind spots

- The DNS detector matches responses to requests by `(transaction_id, client_ip)`. It does not verify the response actually came from the DNS server the query was sent to unless `dns_detection.trusted_dns_servers` is configured in `config/config.yaml` (empty by default). A well-timed single spoofed response matching an outstanding transaction ID, from any source IP, on the first response, will not be flagged — only a *second, conflicting* response for the same transaction ID is guaranteed to trigger the CRITICAL alert.
- The ARP detector flags MAC changes and multiple-MACs-per-IP. It cannot distinguish a legitimate DHCP/NIC-replacement MAC change from a malicious one on the first occurrence — some false positives are possible on networks with frequent legitimate re-IP/re-MAC events (e.g. VPN reconnects, container churn).

## Live packet capture cannot be verified inside a sandboxed build environment

`capture/packet_capture.py` and `scripts/start_capture.py` were built with categorized, actionable error handling (missing Npcap, missing Administrator privileges, invalid interface, permission/raw-socket failures, unexpected capture failures) and verified for import correctness and error-path behavior in this sandbox - but the sandbox has no real network interfaces or raw-socket privileges, so **actual live sniffing on a real interface has not been tested end-to-end**. The `HybridDetectionEngine` pipeline it feeds into (flow tracking → feature extraction → detection → risk scoring → prevention → storage) **is** fully tested, via `/packet/detect` and `tests/`, and `scripts/start_capture.py` calls that exact same engine method - there is no separate, simplified capture-only detection path. See the Windows/Npcap Testing Checklist in TESTING.md to verify live capture on a real machine.

## Prevention blocking backend is minimal

`prevention/prevention_engine.py`'s real-blocking path only implements a single backend: `netsh advfirewall` on Windows. It does not implement rate-limiting, temporary vs. permanent blocks with actual expiry enforcement (the `block_duration_seconds` config value is currently tracked but not actively enforced by a cleanup process), or blocking backends for other platforms.

## No authentication on the API

The FastAPI backend has no built-in authentication or rate limiting. It's intended for localhost use during development/lab use. See SECURITY.md.

## Risk scoring weights are a starting point, not a validated production model

The weights and thresholds in `config/config.yaml` → `risk_engine` were chosen to produce sensible-looking behavior across a set of test scenarios (see `tests/test_risk_engine.py`), not derived from a formal cost-sensitive analysis of your specific environment's false-positive/false-negative tradeoffs. Tune them for your traffic before trusting `BLOCK` decisions unsupervised.

## Dataset scope

The CIC-IDS-2017 dataset covers DoS, DDoS, Brute Force, Web Attacks (including SQL Injection), Infiltration, Botnet, and Port Scan traffic. Other attack categories (e.g. ransomware C2 traffic, DNS tunneling exfiltration, application-layer attacks not in this dataset) have no dedicated supervised detector in this build.
