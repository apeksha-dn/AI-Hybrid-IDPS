# AI-Hybrid-IDPS

An AI-based Hybrid Intrusion Detection and Prevention System combining signature rules, supervised machine learning, unsupervised anomaly detection, ARP spoofing detection, and DNS spoofing detection behind a single risk-scoring and decision engine.

See [ARCHITECTURE.md](ARCHITECTURE.md) for how the pieces fit together, [LIMITATIONS.md](LIMITATIONS.md) for what this system does and does not guarantee, and [SECURITY.md](SECURITY.md) before running prevention in anything other than dry-run mode.

## What's included

| Component | Status |
|---|---|
| Signature-based DoS/DDoS detection | ✅ Working, no training required |
| ARP spoofing detection | ✅ Working, no training required |
| DNS spoofing detection | ✅ Working, no training required |
| Risk scoring & decision engine | ✅ Working |
| Prevention layer (dry-run by default) | ✅ Working |
| SQLite event storage | ✅ Working |
| FastAPI backend + Swagger docs | ✅ Working |
| React dashboard | ✅ Working |
| Supervised ML detectors (DoS/DDoS/Botnet/Brute Force/SQLi) | ⏳ Requires training on real CIC-IDS-2017 data — see [TRAINING.md](TRAINING.md) |
| Unsupervised anomaly detector | ⏳ Requires training on real CIC-IDS-2017 data |
| Live packet capture | ✅ Code complete — run on the Windows machine with Npcap; the detection engine it drives is the same one tested via `/packet/detect` |

The system is fully functional right now for signature-based DoS/DDoS, ARP spoofing, and DNS spoofing detection. The ML-based detectors report `loaded: false` honestly until you train them on the real CIC-IDS-2017 dataset — this project does not ship fake or placeholder models.

## Quick start (Windows PowerShell)

```powershell
# 1. Set up the Python environment
cd D:\AI-Hybrid-IDPS
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt

# 2. Validate your environment
python scripts\validate_environment.py

# 3. Initialize the database
python -c "from database.db import init_db; init_db()"

# 4. Start the backend
python -m uvicorn api.main:app --reload
```

Swagger UI: **http://127.0.0.1:8000/docs**

```powershell
# 5. In a second terminal, start the dashboard
cd D:\AI-Hybrid-IDPS\frontend
npm install
npm run dev
```

Dashboard: **http://localhost:5173**

## Training the ML models

The supervised detectors and anomaly detector need the real [CIC-IDS-2017 dataset](https://cicresearch.ca/CICDataset/CIC-IDS-2017/). Full instructions, including exact commands and dataset placement, are in [TRAINING.md](TRAINING.md):

```powershell
python training\prepare_dataset.py
python training\train_dos.py
python training\train_ddos.py
python training\train_botnet.py
python training\train_bruteforce.py
python training\train_sqli.py
python training\train_anomaly.py
python training\evaluate_models.py
python scripts\validate_models.py
```

## Live packet capture

```powershell
python scripts\start_capture.py --list-interfaces
python scripts\start_capture.py --interface "Ethernet"
```

Requires [Npcap](https://npcap.com/) and Administrator privileges. See [INSTALLATION.md](INSTALLATION.md).

## Running tests

```powershell
python -m pytest tests\ -v
```

See [TESTING.md](TESTING.md) for what's covered and what's skipped until models are trained.

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md) — system design and data flow
- [INSTALLATION.md](INSTALLATION.md) — full setup, including Npcap
- [TRAINING.md](TRAINING.md) — dataset placement and training pipeline
- [API.md](API.md) — endpoint reference
- [TESTING.md](TESTING.md) — test suite coverage
- [SECURITY.md](SECURITY.md) — prevention safety model
- [LIMITATIONS.md](LIMITATIONS.md) — what this system does not do
