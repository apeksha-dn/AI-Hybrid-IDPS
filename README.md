
````markdown
# AI-Hybrid-IDPS

## AI-Based Hybrid Intrusion Detection and Prevention System

AI-Hybrid-IDPS is an AI-assisted network Intrusion Detection and Prevention System (IDPS) that combines supervised machine learning, anomaly detection, protocol-based detection, signature detection, risk assessment, prevention logic, event logging, a FastAPI backend, and a React dashboard.

The project is designed as a research and educational prototype for detecting suspicious and malicious network traffic in an authorized environment.

---

## Overview

The system combines multiple detection approaches instead of relying on a single detection mechanism.

### Detection Methods

- Supervised Machine Learning
- Unsupervised Anomaly Detection
- ARP Spoofing Detection
- DNS Spoofing Detection
- Port Scan Detection
- DoS/DDoS Signature Detection
- Traffic Context Detection

All detector results are integrated through a centralized Hybrid Detection Engine and Risk Engine.

---

## Key Features

- DoS detection
- DDoS detection
- Botnet detection
- Brute Force detection
- SQL Injection detection
- Anomaly detection
- ARP spoofing detection
- DNS spoofing detection
- Port scanning detection
- Signature-based DoS/DDoS detection
- Unified detection pipeline
- Configurable risk scoring
- ALLOW / ALERT / BLOCK decisions
- SQLite event logging
- FastAPI backend
- React dashboard
- Real-time packet capture using Scapy and Npcap
- Dry-run prevention
- Automated test suite
- CIC-IDS2017-based machine-learning models

---

# System Architecture

```text
                    Network Traffic
                           |
                           v
                   Packet Capture
                   Scapy + Npcap
                           |
                           v
                  Packet Normalization
                           |
                           v
                     Flow Tracking
                           |
                           v
                  Feature Extraction
                           |
                           v
                 Canonical 34 Features
                           |
             +-------------+-------------+
             |                           |
             v                           v
      Supervised ML              Anomaly Detection
             |                           |
             +-------------+-------------+
                           |
                           v
                 Protocol / Heuristic
                     Detection
                           |
          +----------------+----------------+
          |                |                |
          v                v                v
      ARP Spoofing     DNS Spoofing    Port Scanning
          |                |                |
          +----------------+----------------+
                           |
                           v
                  Signature Detection
                           |
                           v
                Hybrid Detection Engine
                           |
                           v
                     Risk Engine
                           |
                           v
                  Risk + Severity
                           |
                           v
                    Decision Engine
                           |
              +------------+------------+
              |            |            |
              v            v            v
            ALLOW        ALERT        BLOCK
                                      |
                                      v
                              Prevention Engine
                                      |
                                      v
                                 SQLite Logs
                                      |
                                      v
                                FastAPI API
                                      |
                                      v
                              React Dashboard
````

---

# Machine Learning Models

The project contains six trained ML/anomaly models:

| Model         | Purpose                                                        |
| ------------- | -------------------------------------------------------------- |
| DoS           | Detect Denial-of-Service traffic                               |
| DDoS          | Detect Distributed Denial-of-Service traffic                   |
| Botnet        | Detect botnet-related traffic represented in the training data |
| Brute Force   | Detect brute-force traffic represented in the training data    |
| SQL Injection | Detect SQL injection traffic represented in the training data  |
| Anomaly       | Identify traffic that differs from learned normal behavior     |

Models are stored under:

```text
models/
├── anomaly/
├── botnet/
├── bruteforce/
├── ddos/
├── dos/
└── sqli/
```

Each model directory contains:

```text
feature_names.json
metrics.json
model.joblib
preprocessing.joblib
```

---

# Detection Components

## DoS

Supervised ML model for detecting Denial-of-Service traffic patterns represented in the training dataset.

## DDoS

Supervised ML model for detecting Distributed Denial-of-Service traffic patterns represented in the training dataset.

## Botnet

Supervised ML model for detecting botnet traffic patterns represented in the training dataset.

## Brute Force

Supervised ML model for detecting brute-force traffic patterns represented in the training dataset.

## SQL Injection

Supervised ML model for detecting SQL injection traffic patterns represented in the training dataset.

The SQL Injection class has relatively few positive examples in the available dataset, so its evaluation metrics should be interpreted cautiously.

## Anomaly Detection

The anomaly detector uses Isolation Forest.

It attempts to identify traffic that differs significantly from learned normal behavior.

It can potentially help identify previously unseen or unusual traffic patterns.

However:

> The anomaly detector cannot guarantee detection of all zero-day attacks.

---

# Protocol and Heuristic Detection

## ARP Spoofing

The ARP detector monitors ARP observations and identifies suspicious changes in IP-to-MAC mappings.

## DNS Spoofing

The DNS detector tracks DNS requests and responses and identifies suspicious response behavior.

## Port Scanning

The port scan detector monitors connection behavior within a sliding time window.

It identifies sources contacting many distinct destination IP/port combinations within a short period.

Port scanning is implemented as a heuristic detector and is independent of the six supervised ML models.

## Signature Detection

Signature-based detection identifies selected DoS/DDoS traffic patterns using packet and flow characteristics.

---

# Unified Detection Engine

The central integration component is:

```text
detection/engine.py
```

It implements the `HybridDetectionEngine`.

The engine integrates:

* Flow tracking
* Feature extraction
* ML detection
* Anomaly detection
* ARP spoofing detection
* DNS spoofing detection
* Port scan detection
* Signature detection
* Traffic context detection
* Risk assessment
* Prevention
* Database logging

---

# Risk Engine

The Risk Engine combines detector outputs into a single security decision.

Current detector weights:

```text
ML detector       0.70
Anomaly           0.20
ARP spoofing      0.65
DNS spoofing      0.65
Port scan         0.70
```

Severity thresholds:

```text
NORMAL       0 - <20
LOW          20 - <40
MEDIUM       40 - <60
HIGH         60 - <85
CRITICAL     85 - 100
```

Decision policy:

| Severity | Decision    | Action      |
| -------- | ----------- | ----------- |
| NORMAL   | ALLOW       | ALLOW       |
| LOW      | ALLOW       | ALLOW_LOG   |
| MEDIUM   | ALERT       | ALERT       |
| HIGH     | BLOCK       | BLOCK       |
| CRITICAL | BLOCK_ALERT | BLOCK_ALERT |

Configuration is stored in:

```text
config/config.yaml
```

---

# Prevention

The Prevention Engine is implemented in:

```text
prevention/prevention_engine.py
```

The default configuration is:

```yaml
mode: dry_run
dry_run: true
```

Therefore, real firewall blocking is disabled by default.

A BLOCK decision in dry-run mode produces a message similar to:

```text
(dry-run) would block source_ip=192.168.1.30 for 300s
```

The prevention engine also handles duplicate blocking of an already blocked IP.

Real Windows Firewall blocking is available behind an explicit safety configuration and should only be enabled in a controlled and authorized environment.

---

# Dataset

The machine-learning models are trained using the:

## CIC-IDS2017 Dataset

Canadian Institute for Cybersecurity Intrusion Detection System Dataset 2017.

The dataset contains benign traffic and multiple attack categories.

The project uses CIC-IDS2017 machine-learning CSV files for model training and evaluation.

Relevant traffic categories include:

* DoS
* DDoS
* Botnet
* Brute Force
* Web Attack / SQL Injection
* Port Scan
* BENIGN

Raw datasets are intentionally not committed to Git.

Place downloaded CSV files under:

```text
data/raw/
```

---

# Feature Engineering

The system uses a canonical 34-feature schema stored in:

```text
feature_engineering/feature_schema.json
```

The feature order must remain consistent between training and live inference.

The canonical features are:

```text
destination_port
flow_duration
total_fwd_packets
total_backward_packets
total_length_fwd_packets
total_length_bwd_packets
fwd_packet_length_max
fwd_packet_length_min
fwd_packet_length_mean
fwd_packet_length_std
bwd_packet_length_max
bwd_packet_length_min
bwd_packet_length_mean
bwd_packet_length_std
flow_bytes_per_s
flow_packets_per_s
flow_iat_mean
flow_iat_std
flow_iat_max
flow_iat_min
fwd_iat_mean
fwd_iat_std
bwd_iat_mean
bwd_iat_std
fwd_psh_flags
bwd_psh_flags
fin_flag_count
syn_flag_count
rst_flag_count
psh_flag_count
ack_flag_count
urg_flag_count
down_up_ratio
average_packet_size
```

---

# Backend

The backend uses FastAPI.

Backend files:

```text
api/
├── main.py
├── schemas.py
└── __init__.py
```

Start the backend:

```powershell
python -m uvicorn api.main:app --reload
```

Default address:

```text
http://127.0.0.1:8000
```

---

# API Endpoints

## System

```text
GET /health
GET /models
GET /status
GET /config
```

## Detection

```text
POST /detect
POST /packet/detect
```

## Events

```text
GET /events
GET /events/{event_id}
```

## Statistics

```text
GET /statistics
```

## Spoofing

```text
GET /spoofing/status
```

## API Documentation

Swagger:

```text
http://127.0.0.1:8000/docs
```

ReDoc:

```text
http://127.0.0.1:8000/redoc
```

OpenAPI:

```text
http://127.0.0.1:8000/openapi.json
```

---

# Frontend

The dashboard is built using:

* React
* JavaScript / JSX
* Vite
* React Router
* Recharts
* Lucide React

The frontend is located in:

```text
frontend/
```

Install dependencies:

```powershell
cd frontend
npm install
```

Start the frontend:

```powershell
npm run dev
```

Build the frontend:

```powershell
npm run build
```

The dashboard provides functionality for:

* System overview
* Event monitoring
* Live monitoring
* Attack analysis
* Model status
* Statistics
* Settings

---

# Project Structure

```text
AI-Hybrid-IDPS/
│
├── api/
│   ├── main.py
│   ├── schemas.py
│   └── __init__.py
│
├── capture/
│   ├── packet_capture.py
│   └── __init__.py
│
├── config/
│   ├── config.yaml
│   ├── settings.py
│   └── __init__.py
│
├── data/
│   ├── raw/
│   └── processed/
│
├── database/
│   ├── db.py
│   ├── models.py
│   ├── idps.db
│   └── __init__.py
│
├── detection/
│   ├── anomaly_detector.py
│   ├── arp_detector.py
│   ├── dns_detector.py
│   ├── engine.py
│   ├── ml_detector.py
│   ├── port_scan_detector.py
│   ├── risk_engine.py
│   ├── signature_detector.py
│   ├── traffic_context.py
│   └── __init__.py
│
├── feature_engineering/
│   ├── feature_extractor.py
│   ├── feature_schema.json
│   ├── flow_tracker.py
│   ├── packet_normalizer.py
│   └── __init__.py
│
├── frontend/
│   ├── public/
│   ├── src/
│   ├── index.html
│   ├── package.json
│   ├── package-lock.json
│   └── vite.config.js
│
├── logs/
│
├── models/
│   ├── anomaly/
│   ├── botnet/
│   ├── bruteforce/
│   ├── ddos/
│   ├── dos/
│   └── sqli/
│
├── prevention/
│   ├── prevention_engine.py
│   └── __init__.py
│
├── scripts/
│   ├── start_capture.py
│   ├── validate_environment.py
│   └── validate_models.py
│
├── tests/
│
├── training/
│   ├── common.py
│   ├── evaluate_models.py
│   ├── prepare_dataset.py
│   ├── train_anomaly.py
│   ├── train_botnet.py
│   ├── train_bruteforce.py
│   ├── train_common_runner.py
│   ├── train_ddos.py
│   ├── train_dos.py
│   ├── train_sqli.py
│   └── __init__.py
│
├── API.md
├── ARCHITECTURE.md
├── INSTALLATION.md
├── LIMITATIONS.md
├── README.md
├── SECURITY.md
├── TESTING.md
├── TRAINING.md
└── requirements.txt
```

---

# Requirements

The project was developed and tested with:

* Windows 10/11
* Python 3.12.3
* Node.js and npm
* Npcap
* Wireshark
* Git
* Visual Studio Code

Important Python dependencies:

```text
fastapi==0.115.0
uvicorn[standard]==0.30.6
pydantic==2.9.2
PyYAML==6.0.2

pandas==2.2.3
pyarrow==17.0.0
numpy==1.26.4
scikit-learn==1.5.2
joblib==1.4.2
scipy==1.13.1

scapy==2.6.0
SQLAlchemy==2.0.35
pytest==8.3.3
httpx==0.27.2
```

Install them using:

```powershell
pip install -r requirements.txt
```

---

# Installation

## Create virtual environment

```powershell
python -m venv .venv
```

Activate:

```powershell
.\.venv\Scripts\Activate.ps1
```

Verify:

```powershell
python --version
```

Install dependencies:

```powershell
pip install -r requirements.txt
```

Install Npcap separately for Windows packet capture.

Install frontend dependencies:

```powershell
cd frontend
npm install
cd ..
```

---

# Running the Project

## Start Backend

```powershell
python -m uvicorn api.main:app --reload
```

## Start Frontend

In another terminal:

```powershell
cd frontend
npm run dev
```

## Access API

```text
http://127.0.0.1:8000/docs
```

## Access Dashboard

Vite normally provides:

```text
http://localhost:5173
```

---

# Live Packet Capture

List available network interfaces:

```powershell
python scripts\start_capture.py --list-interfaces
```

Start capture using the desired interface:

```powershell
python scripts\start_capture.py --interface "Wi-Fi"
```

The capture system uses:

```text
Scapy
+
Npcap
+
Packet Normalization
+
Flow Tracking
+
Feature Extraction
+
Hybrid Detection Engine
```

Stop live capture using:

```text
Ctrl+C
```

Prevention remains in dry-run mode by default.

---

# Testing

Run the complete test suite:

```powershell
pytest -q
```

The current automated test suite covers:

* Model loading
* ML detectors
* Anomaly detection
* Feature engineering
* Feature validation
* Schema validation
* Normal traffic
* ARP spoofing
* DNS spoofing
* Port scanning
* DoS/DDoS signatures
* Risk engine
* Prevention engine
* Database event storage
* API health/status
* Invalid requests
* Multi-detector integration

The latest verified test run completed with:

```text
76 passed
```

---

# Model Validation

Validate the trained models:

```powershell
python scripts\validate_models.py
```

Expected model status:

```text
dos         -> loaded
ddos        -> loaded
botnet      -> loaded
bruteforce  -> loaded
sqli        -> loaded
anomaly     -> loaded
```

Expected overall status:

```text
6/6 ML models loaded
```

---

# Security and Safety

This system must only be used in networks and environments where the operator has authorization.

The default prevention configuration is:

```text
dry_run = true
```

This prevents the system from automatically modifying Windows Firewall rules during normal development and testing.

Real firewall blocking should only be enabled after controlled testing and with appropriate authorization.

---

# Limitations

## Dataset Limitations

CIC-IDS2017 is a benchmark dataset and does not represent every modern network environment.

Models trained on the dataset may not generalize perfectly to:

* enterprise networks
* home networks
* cloud environments
* encrypted traffic
* modern applications
* previously unseen attack variants

## Machine Learning Limitations

Benchmark accuracy does not guarantee real-world accuracy.

Models can produce:

* False positives
* False negatives
* Cross-category detections
* Incorrect classifications

## SQL Injection Model

The available SQL Injection class contains relatively few positive examples.

Therefore, its evaluation results should be interpreted cautiously.

## Anomaly Detection

Anomaly detection identifies traffic that differs from learned normal behavior.

Unusual legitimate traffic can also be classified as anomalous.

The anomaly detector cannot guarantee detection of all zero-day attacks.

## Port Scan Detection

The port scan detector uses behavioral thresholds and a sliding observation window.

Slow or distributed scans may not trigger the configured threshold.

## Prevention

Real firewall blocking is not enabled by default.

The current default mode is dry-run.

---

# Explainability

The system currently provides detector-level explanations through:

* Detector name
* Confidence
* Risk score
* Severity
* Decision
* Detection reason
* Contributing detectors

Example:

```text
Detector: DNS_SPOOFING
Confidence: 100%
Risk: 70
Severity: HIGH
Decision: BLOCK
```

Feature-level SHAP explanations are not currently implemented.

SHAP-based explainability is considered a future enhancement.

---

# Current Detection Coverage

| Capability                   | Status                                         |
| ---------------------------- | ---------------------------------------------- |
| DoS ML Detection             | Implemented                                    |
| DDoS ML Detection            | Implemented                                    |
| Botnet ML Detection          | Implemented                                    |
| Brute Force ML Detection     | Implemented                                    |
| SQL Injection ML Detection   | Implemented                                    |
| Anomaly Detection            | Implemented                                    |
| ARP Spoofing                 | Implemented                                    |
| DNS Spoofing                 | Implemented                                    |
| DoS/DDoS Signature Detection | Implemented                                    |
| Port Scanning                | Implemented                                    |
| Unified Detection Pipeline   | Implemented                                    |
| Risk Engine                  | Implemented                                    |
| Event Logging                | Implemented                                    |
| FastAPI Backend              | Implemented                                    |
| React Dashboard              | Implemented                                    |
| Dry-run Prevention           | Implemented                                    |
| Real Firewall Blocking       | Available behind explicit safety configuration |

---

# Future Work

Possible future improvements include:

* SHAP-based feature-level explanations
* Improved model calibration
* Additional attack datasets
* Additional attack classes
* Better false-positive reduction
* Improved encrypted-traffic analysis
* Advanced flow correlation
* Model drift monitoring
* Automated model retraining
* Authentication and role-based API access
* Production-grade firewall integration

---

# Conclusion

AI-Hybrid-IDPS demonstrates a modular hybrid approach to network intrusion detection and prevention.

The system combines:

```text
Packet Capture
      |
      v
Feature Extraction
      |
      v
Multiple Detection Mechanisms
      |
      v
Hybrid Risk Engine
      |
      v
Security Decision
      |
      v
Prevention
      |
      v
Database
      |
      v
FastAPI
      |
      v
React Dashboard
```

The project demonstrates how machine learning, anomaly detection, protocol analysis, signature detection, risk assessment, event logging, and prevention logic can be integrated into a single IDPS architecture.

It is intended as a research and educational prototype and should not be considered a production-grade security appliance.

---

# Author

**Apeksha D N**

Computer Science and Engineering

**AI-Hybrid-IDPS**

```
```
