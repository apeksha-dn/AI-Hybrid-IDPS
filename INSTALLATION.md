# Installation

## Prerequisites

- **Windows 10/11** (packet capture requires Npcap; the rest of the system is cross-platform)
- **Python 3.10+**
- **Node.js 18+** (for the dashboard)
- **Npcap** (only required for live packet capture) — download from [npcap.com](https://npcap.com/) and install with "Support raw 802.11 traffic" unchecked and "WinPcap API-compatible mode" checked.

## Backend setup

```powershell
cd D:\AI-Hybrid-IDPS
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

Verify everything installed correctly:

```powershell
python scripts\validate_environment.py
```

This checks Python version, every required package (FastAPI, Scapy, pandas, numpy, scikit-learn, joblib, PyYAML, SQLAlchemy), that `config/config.yaml` loads, that the SQLite database initializes, that the feature schema loads, and lists detected network interfaces.

If a package fails to import, re-run `pip install -r requirements.txt` inside the activated virtual environment. If no network interfaces are detected, install Npcap (see above) — packet capture won't work without it, but everything else (API, dashboard, `/detect`, `/packet/detect` with manually supplied packet data) works fine regardless.

## Initialize the database

```powershell
python -c "from database.db import init_db; init_db()"
```

This creates `database/idps.db` (SQLite) with the `events`, `spoofing_alerts`, and `model_registry` tables.

## Start the backend

```powershell
python -m uvicorn api.main:app --reload
```

- API: http://127.0.0.1:8000
- Swagger UI: http://127.0.0.1:8000/docs
- ReDoc: http://127.0.0.1:8000/redoc

## Dashboard setup

```powershell
cd D:\AI-Hybrid-IDPS\frontend
npm install
npm run dev
```

Dashboard: http://localhost:5173

The dashboard polls the backend at `http://127.0.0.1:8000` (configured in `frontend/src/api.js`). If you change the backend's host or port, update `BASE_URL` there.

## Running live packet capture

Live capture requires Administrator privileges (raw sockets) and Npcap.

```powershell
# List available interfaces
python scripts\start_capture.py --list-interfaces

# Start capturing on a specific interface
python scripts\start_capture.py --interface "Ethernet"
```

Run PowerShell as Administrator for this step. Press `Ctrl+C` to stop; the capture shuts down gracefully.

## Training the ML models

See [TRAINING.md](TRAINING.md) — requires downloading the CIC-IDS-2017 dataset separately (not included in this project).

## Troubleshooting

| Symptom | Fix |
|---|---|
| `ModuleNotFoundError` on startup | Activate the venv: `.venv\Scripts\activate`, then `pip install -r requirements.txt` |
| `scripts\validate_environment.py` reports 0 interfaces | Install Npcap; this only blocks live capture, not the API or dashboard |
| Dashboard shows no data | Confirm the backend is running on port 8000 and CORS origin `http://localhost:5173` is in `config/config.yaml` under `api.cors_origins` (it is, by default) |
| `/models` shows `loaded: false` for everything | Expected until you run the training pipeline — see TRAINING.md |
| Packet capture requires admin/root | Run PowerShell "as Administrator" before starting `scripts\start_capture.py` |
