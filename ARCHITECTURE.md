# Architecture

## Data flow

```
Network Traffic
      |
Packet Capture (capture/packet_capture.py, Scapy)
      |
Packet Normalization (feature_engineering/packet_normalizer.py)
      |
Flow Tracking (feature_engineering/flow_tracker.py)
      |
Feature Extraction (feature_engineering/feature_extractor.py) --> 34-feature vector
      |
+---------------------------------------------------------+
| Hybrid Detection Engine (detection/engine.py)            |
|                                                           |
|  Signature rules  (detection/signature_detector.py)       |
|  ML detectors      (detection/ml_detector.py)             |
|    - DoS, DDoS, Botnet, Brute Force, SQL Injection         |
|  Anomaly detector  (detection/anomaly_detector.py)         |
|  ARP spoof detector (detection/arp_detector.py)            |
|  DNS spoof detector (detection/dns_detector.py)            |
+---------------------------------------------------------+
      |
Risk Scoring (detection/risk_engine.py) --> risk_score 0-100, severity, decision
      |
Prevention (prevention/prevention_engine.py) --> ALLOW / ALERT / BLOCK (dry-run by default)
      |
Event Storage (database/db.py, SQLite)
      |
FastAPI (api/main.py)
      |
React Dashboard (frontend/)
```

## Why a single canonical feature schema

`feature_engineering/feature_schema.json` is the one place the 34 feature names and their order are defined. Both the training pipeline (`training/common.py`) and live inference (`feature_engineering/feature_extractor.py`, `detection/ml_detector.py`) import this file. A model's `feature_names.json` is checked against this schema at load time — if they don't match, the model refuses to load rather than silently feeding misaligned features into `predict()`. This is what guarantees training-feature-order equals inference-feature-order, per the project's core requirement.

## Why detection doesn't depend on ML

ARP spoofing (`detection/arp_detector.py`) and DNS spoofing (`detection/dns_detector.py`) are pure rule-based state machines with no model dependency. The signature detector (`detection/signature_detector.py`) gives baseline DoS/DDoS coverage (SYN-flood and high-packet-rate heuristics) before any model is trained. This means the system is never fully blind just because `models/` is empty.

## The risk engine

`detection/risk_engine.py` combines up to four weighted components into a single 0–100 `risk_score`:

- **ML detector** (weight 0.70): the highest confidence among any supervised detector or signature rule that flagged `ATTACK`.
- **Anomaly** (weight 0.20): the Isolation Forest's anomaly score, if the model is loaded and flags the traffic.
- **ARP spoofing** (weight 0.65): scaled by alert severity (LOW=0.3, MEDIUM=0.6, HIGH=0.85, CRITICAL=1.0).
- **DNS spoofing** (weight 0.65): same severity scaling.

Weights are deliberately **not required to sum to 1.0** — each component's maximum possible contribution is `weight × 100`. This means a single very-high-confidence signal (e.g. a 97%-confidence DDoS detection, or a CRITICAL gateway-ARP-spoof alert) can reach `BLOCK` on its own, while weaker signals need corroboration from a second detector to cross that threshold. All weights and thresholds live in `config/config.yaml` under `risk_engine` — nothing is hardcoded in source.

`risk_score` maps to a severity label (`NORMAL`/`LOW`/`MEDIUM`/`HIGH`/`CRITICAL`) and a decision (`ALLOW`/`ALERT`/`BLOCK`) via independently configurable thresholds in the same section.

## Prevention safety model

See [SECURITY.md](SECURITY.md) for the full explanation of the dry-run double-gate.

## Project structure

```
AI-Hybrid-IDPS/
├── api/                  FastAPI app, Pydantic schemas
├── capture/              Scapy packet capture
├── detection/            All detectors + risk engine + orchestrator
├── feature_engineering/  Packet normalization, flow tracking, feature schema
├── prevention/           Prevention engine (dry-run safe by default)
├── database/             SQLAlchemy models + session/init helpers
├── models/               Trained model artifacts (empty until you train)
│   ├── dos/ ddos/ botnet/ bruteforce/ sqli/ anomaly/
├── training/             Dataset prep + one script per detector
├── scripts/              start_capture.py, validate_environment.py, validate_models.py
├── tests/                pytest suite
├── config/               config.yaml + settings.py loader
├── data/
│   ├── raw/              Place CIC-IDS-2017 CSVs here (not committed)
│   └── processed/        Cleaned parquet cache (generated)
├── frontend/             React + Vite dashboard
├── logs/
└── requirements.txt
```
