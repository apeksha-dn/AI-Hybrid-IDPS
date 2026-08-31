

````markdown
# AI-Hybrid-IDPS

## AI-Based Hybrid Intrusion Detection and Prevention System

AI-Hybrid-IDPS is an intelligent network security system that combines **machine learning-based intrusion detection**, **rule/heuristic-based security monitoring**, **real-time packet capture**, **risk assessment**, **explainable AI**, and **automated prevention capabilities** into a unified Intrusion Detection and Prevention System (IDPS).

The system monitors live network traffic, extracts network-flow features, analyzes traffic using multiple trained machine learning models, detects protocol-specific attacks, generates security alerts, calculates risk levels, and can apply prevention actions.

---

## Features

### Machine Learning-Based Detection

The system currently integrates six ML-based detection models:

- DoS Detection
- DDoS Detection
- Botnet Detection
- Brute Force Detection
- SQL Injection Detection
- Anomaly Detection

Each detector operates using a common feature-mapping and detection pipeline.

### Protocol and Heuristic Detection

In addition to ML models, the system uses specialized detection logic for:

- ARP Spoofing / ARP Cache Poisoning
- DNS Spoofing
- Suspicious DNS responses
- HTTP/SQL syntax corroboration
- TCP connection and flow behavior

This hybrid approach allows the system to detect threats that may not be captured effectively by a single machine learning classifier.

---

## System Architecture

```text
                    Network Traffic
                           |
                           v
                  +------------------+
                  | Packet Capture   |
                  |     Scapy        |
                  +------------------+
                           |
                           v
                  +------------------+
                  | Feature          |
                  | Extraction       |
                  +------------------+
                           |
                           v
              +---------------------------+
              | Unified Feature Mapper    |
              +---------------------------+
                           |
             +-------------+-------------+
             |                           |
             v                           v
     +---------------+           +----------------+
     | ML Detection  |           | Heuristic /    |
     | Models        |           | Protocol Rules |
     +---------------+           +----------------+
             |                           |
             +-------------+-------------+
                           |
                           v
                 +--------------------+
                 | Hybrid Detection    |
                 | Engine              |
                 +--------------------+
                           |
                           v
                 +--------------------+
                 | Risk Assessment     |
                 | & Decision Engine   |
                 +--------------------+
                           |
             +-------------+-------------+
             |                           |
             v                           v
          ALLOW                       ALERT/BLOCK
             |                           |
             |                    +-------------+
             |                    | Prevention  |
             |                    +-------------+
             |                           |
             +-------------+-------------+
                           |
                           v
                  +------------------+
                  | Logging / DB     |
                  +------------------+
                           |
                           v
                  +------------------+
                  | FastAPI Backend  |
                  +------------------+
                           |
                           v
                  +------------------+
                  | Dashboard        |
                  +------------------+
````

---

## Detection Models

| Detector      | Detection Type                |
| ------------- | ----------------------------- |
| DoS           | Machine Learning              |
| DDoS          | Machine Learning              |
| Botnet        | Machine Learning              |
| Brute Force   | Machine Learning              |
| SQL Injection | Machine Learning              |
| Anomaly       | Machine Learning              |
| ARP Spoofing  | Heuristic / Protocol Analysis |
| DNS Spoofing  | Heuristic / Protocol Analysis |

---

## Hybrid Detection Approach

Traditional IDS implementations may rely entirely on signatures/rules or a single machine learning model.

This project follows a **hybrid approach**.

### ML Detection

Machine learning models analyze extracted network traffic features and identify patterns associated with known attack classes.

### Heuristic Detection

Protocol-specific monitoring is used for attacks where packet relationships and protocol behavior are important.

For example:

```text
ARP:

IP address
    |
    +---- MAC A
    |
    +---- MAC B
           |
           v
    Possible ARP Spoofing
```

DNS monitoring can also identify suspicious responses that do not correspond to expected DNS requests.

### Combined Decision

The Hybrid Detection Engine combines the available detection evidence and generates a final security decision.

```text
ML Evidence
     +
Heuristic Evidence
     +
Protocol Evidence
     |
     v
Risk Assessment
     |
     v
Final Decision
```

---

# Real-Time Packet Capture

The system supports live network traffic capture using **Scapy** and **Npcap** on Windows.

First, list available network interfaces:

```powershell
python scripts\start_capture.py --list-interfaces
```

Example:

```text
Found 52 interface(s):

VirtualBox Host-Only Ethernet Adapter
Intel(R) Wi-Fi 6 AX201 160MHz
Bluetooth Device (Personal Area Network)
...
```

To capture traffic from the Wi-Fi adapter:

```powershell
python scripts\start_capture.py --interface "Wi-Fi"
```

The system then starts live packet processing.

Example:

```text
Starting AI-Hybrid-IDPS live capture...

Loaded detector 'dos'
Loaded detector 'ddos'
Loaded detector 'botnet'
Loaded detector 'bruteforce'
Loaded detector 'sqli'
Loaded anomaly detector

HybridDetectionEngine initialized

Detection engine ready. 6/6 ML models loaded.

Interface: Wi-Fi
Starting live capture.
```

Press:

```text
Ctrl + C
```

to stop the capture.

---

# Example Detection

The system can generate alerts such as:

```text
[ALERT] MEDIUM
proto=DNS
risk=55.25

DNS spoofing alert (HIGH):
DNS response received with no matching outstanding request
```

ARP monitoring can generate alerts such as:

```text
[ALERT] MEDIUM
proto=ARP

ARP spoofing alert (HIGH):
MAC address for an IP address changed unexpectedly
```

The system maintains observations of IP/MAC relationships to identify potential ARP cache poisoning behavior.

---

# Prevention

The project includes a prevention/decision layer.

Currently, the default configuration uses:

```text
Prevention mode: dry_run
dry_run=True
```

In dry-run mode:

```text
BLOCK decision
      |
      v
Logged
      |
      X
No firewall rule created
```

This is intentionally safer for development and testing.

The system therefore allows detection and decision logic to be tested before enabling real blocking.

> **Important:** Real blocking should only be enabled in a controlled and authorized environment.

---

# Explainable AI

The system supports explainability for machine-learning-based detections.

SHAP-based explanations can be used to understand which features contributed to a model's prediction.

Conceptually:

```text
Network Flow
     |
     v
ML Model
     |
     v
Attack Prediction
     |
     v
SHAP Explanation
     |
     +---- Feature A
     +---- Feature B
     +---- Feature C
     |
     v
Security Alert
```

This improves the interpretability of the detection system and can help explain why traffic was classified as suspicious or malicious.

---

# Backend

The project includes a **FastAPI backend** for exposing IDPS functionality through APIs.

Typical API endpoints include:

```text
/health
/models
/detect
```

FastAPI also provides interactive API documentation.

After starting the backend, the Swagger interface can normally be accessed through:

```text
/docs
```

The OpenAPI specification is available through:

```text
/openapi.json
```

---

# Project Structure

```text
AI-Hybrid-IDPS/
│
├── api/
│   ├── main.py
│   ├── routes.py
│   └── schemas.py
│
├── capture/
│   ├── packet_capture.py
│   └── ...
│
├── config/
│   └── config.yaml
│
├── data/
│   ├── raw/
│   ├── processed/
│   └── ...
│
├── database/
│   └── ...
│
├── detection/
│   ├── ...
│   └── ...
│
├── feature_engineering/
│   ├── ...
│   └── ...
│
├── idps/
│   ├── ml_detector.py
│   ├── anomaly_detector.py
│   ├── engine.py
│   ├── capture.py
│   └── ...
│
├── logs/
│   └── ...
│
├── models/
│   ├── dos/
│   ├── ddos/
│   ├── botnet/
│   ├── bruteforce/
│   ├── sqli/
│   └── anomaly/
│
├── scripts/
│   ├── start_capture.py
│   └── ...
│
├── frontend/
│   └── ...
│
├── requirements.txt
├── config.yaml
└── README.md
```

> The exact files may vary depending on the current development version.

---

# Technologies Used

## Programming Language

* Python

## Machine Learning

* Scikit-learn
* Joblib
* NumPy
* Pandas

## Network Security

* Scapy
* Npcap
* Wireshark
* Network packet/flow analysis

## Backend

* FastAPI
* Uvicorn

## Frontend

* React
* TypeScript

## Database

* SQLite

## Explainable AI

* SHAP

## Development Tools

* Visual Studio Code
* Git
* PowerShell

---

# Installation

## 1. Clone the Repository

```powershell
git clone <repository-url>
cd AI-Hybrid-IDPS
```

---

## 2. Create Virtual Environment

```powershell
python -m venv .venv
```

Activate it on Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

If PowerShell blocks script execution:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
```

Then:

```powershell
.\.venv\Scripts\Activate.ps1
```

---

## 3. Install Dependencies

```powershell
pip install -r requirements.txt
```

---

# Windows Requirements

For live packet capture on Windows, the system requires:

* Windows 10/11
* Python 3.x
* Npcap
* Scapy

Npcap must be installed correctly for packet capture to work.

Verify the network interfaces:

```powershell
python scripts\start_capture.py --list-interfaces
```

---

# Running the System

## Start Live Capture

```powershell
python scripts\start_capture.py --interface "Wi-Fi"
```

Replace `Wi-Fi` with the appropriate interface on your machine.

---

# Model Validation

The project contains model artifacts for the integrated ML detectors.

The expected detectors include:

```text
dos
ddos
botnet
bruteforce
sqli
anomaly
```

A successful initialization should report:

```text
Detection engine ready. 6/6 ML models loaded.
```

---

# Model Pipeline

The machine learning pipeline follows the general workflow:

```text
Dataset
   |
   v
Data Cleaning
   |
   v
Feature Preparation
   |
   v
Feature Encoding
   |
   v
Train/Test Split
   |
   v
Model Training
   |
   v
Model Evaluation
   |
   v
Model Serialization
   |
   v
Live Detection
```

Models and preprocessing artifacts are stored under the `models/` directory.

---

# Security Decisions

The system uses a decision process based on detection evidence and risk assessment.

A simplified representation is:

```text
             Network Packet
                    |
                    v
              Feature Extraction
                    |
                    v
          +---------+---------+
          |                   |
          v                   v
      ML Models          Heuristics
          |                   |
          +---------+---------+
                    |
                    v
             Detection Engine
                    |
                    v
              Risk Assessment
                    |
          +---------+---------+
          |                   |
          v                   v
        ALLOW            ALERT / BLOCK
```

---

# Logging

Security events are logged for analysis and auditing.

Logs may contain information such as:

* Timestamp
* Source IP
* Destination IP
* Protocol
* Detection type
* Risk score
* Security decision
* Detection reason
* Explainability information
* Prevention status

Example:

```text
Timestamp
Source
Destination
Protocol
Risk
Decision
Reason
Prevention
```

---

# Dashboard

The frontend dashboard is intended to provide a centralized view of:

* Network traffic
* Security alerts
* Attack detections
* Risk levels
* Detection statistics
* Model status
* Prevention events
* Historical logs

The dashboard communicates with the FastAPI backend.

```text
Live Network
     |
     v
IDPS Engine
     |
     v
FastAPI
     |
     v
React Dashboard
```

---

# Testing

The system should be tested in an authorized lab environment.

Recommended testing setup:

```text
Host Machine
     |
     +---- AI-Hybrid-IDPS
     |
     +---- Virtual Machine / Test Network
```

Testing should be performed only against systems and networks for which you have permission.

---

# Current Detection Coverage

| Security Threat            | Status                   |
| -------------------------- | ------------------------ |
| DoS                        | Implemented              |
| DDoS                       | Implemented              |
| Botnet                     | Implemented              |
| Brute Force                | Implemented              |
| SQL Injection              | Implemented              |
| Anomaly Detection          | Implemented              |
| ARP Spoofing               | Implemented              |
| DNS Spoofing               | Implemented              |
| Port Scanning              | Planned / In Development |
| Unified Detection Pipeline | In Development           |
| Real Firewall Blocking     | Controlled / Dry-Run     |

---

# Zero-Day / Unknown Attack Detection

A major research direction of the project is improving detection of previously unseen or unknown attacks.

The anomaly detection component is intended to identify traffic that significantly differs from learned normal behavior.

```text
Known Attack
     |
     v
Supervised ML Detector
     |
     v
Attack Classification
```

For potentially unknown behavior:

```text
Unknown Traffic
      |
      v
Anomaly Detection
      |
      v
Deviation from Normal Behavior
      |
      v
Suspicious Activity
      |
      v
Alert / Investigation
```

This does **not** guarantee detection of every zero-day attack. Unknown attacks can be difficult to detect, and anomaly detection may generate false positives.

---

# Advantages

The proposed system combines several security techniques instead of depending on a single detection method.

### 1. Multiple ML Models

Different models are used for different attack categories.

### 2. Hybrid Detection

Machine learning is combined with protocol-specific heuristics.

### 3. Real-Time Monitoring

The system can process live network traffic.

### 4. Explainability

SHAP-based explanations can provide insight into ML predictions.

### 5. Risk-Based Decisions

Detections can be converted into security decisions using risk assessment.

### 6. Prevention Layer

The architecture supports prevention actions while allowing safe dry-run testing.

### 7. Extensible Architecture

Additional detectors can be integrated into the unified detection engine.

---

# Limitations

This system is a research and development project and should not be considered a replacement for enterprise-grade security infrastructure.

Important limitations include:

* ML performance depends on the quality and representativeness of training data.
* Detection models may produce false positives and false negatives.
* Anomaly detection cannot guarantee detection of all zero-day attacks.
* Real-world encrypted traffic can limit payload-based detection.
* Live packet capture behavior depends on the network interface and operating system.
* ARP/DNS heuristic detection may require environment-specific tuning.
* Real prevention actions require careful testing before deployment.
* Model performance on a benchmark dataset does not necessarily represent performance on real-world traffic.

---

# Future Work

Planned improvements include:

* Port scanning detection
* Unified detection and prevention pipeline
* Improved real-time dashboard
* More robust traffic/flow feature extraction
* Improved anomaly detection
* Unknown attack detection research
* Adaptive thresholds
* Improved false-positive reduction
* Additional ML algorithms
* Ensemble-based detection
* More comprehensive SHAP explanations
* Real-time database updates
* Production-grade firewall integration
* Large-scale network testing
* Comprehensive performance evaluation

---

# Research Objective

The primary objective of this project is to develop a **hybrid AI-based network intrusion detection and prevention system** capable of combining machine learning models with protocol-aware security mechanisms for real-time network monitoring.

The project investigates whether combining:

```text
Machine Learning
        +
Anomaly Detection
        +
Protocol Heuristics
        +
Risk Assessment
        +
Explainable AI
        +
Prevention
```

can provide a more flexible intrusion detection architecture than relying on a single detection technique.

---

# Disclaimer

This project is intended for:

* Academic research
* Cybersecurity education
* Authorized security testing
* Controlled laboratory environments

Do not use the system to monitor, attack, or interfere with networks without proper authorization.

---

# Author

**Apeksha D N**

AI-Hybrid-IDPS
AI-Based Network Intrusion Detection and Prevention System

---

