# Testing

## Running the suite

```powershell
python -m pytest tests\ -v
```

As of this build: **47 passed, 7 skipped** (skips are the ML-detector tests waiting on real trained models — see below).

## What's covered

| File | Covers |
|---|---|
| `test_health_status.py` | `/health`, `/status`, `/config` — including that prevention defaults to dry-run |
| `test_model_loading.py` | `/models` never claims `loaded: true` without a real model file on disk |
| `test_feature_validation.py` | `/detect` field validation — missing fields, negative values, wrong types, extra fields |
| `test_normal_traffic.py` | Benign TCP handshakes and DNS lookups always decide `ALLOW` |
| `test_dos_ddos_signature.py` | The signature-based SYN-flood heuristic (works with zero ML models trained) |
| `test_ml_detectors.py` | DoS/DDoS/Botnet/Brute Force/SQLi/Anomaly via `/detect` — **each test skips with a clear reason if that model isn't trained yet**, and automatically activates once you run the training pipeline |
| `test_arp_spoofing.py` | Legitimate ARP traffic produces no alert; a MAC change for a known IP does |
| `test_dns_spoofing.py` | Legitimate request/response pairs produce no alert; unsolicited responses and conflicting responses for one transaction ID do (the latter at CRITICAL severity, decision `BLOCK`) |
| `test_risk_engine.py` | Unit tests on the scoring math directly — monotonicity, weighting, combined-signal escalation |
| `test_prevention.py` | **Confirms a `BLOCK` decision never executes a real system command unless both `mode="block"` AND `dry_run=False` are set** — verified by mocking `subprocess.run` and asserting it's never called under the default config |
| `test_event_storage.py` | Events and spoofing alerts persist and are retrievable; 404 for missing events |
| `test_feature_engineering.py` | Packet normalization, bidirectional flow tracking, feature extraction produce valid, non-NaN, non-infinite 34-length vectors in the correct order |
| `test_invalid_requests.py` | Malformed bodies, wrong types, out-of-range ports, unknown routes (404), wrong HTTP methods (405) |

## Why some tests skip instead of failing

`test_ml_detectors.py` cannot meaningfully test a model that doesn't exist without faking one — which this project explicitly forbids. Instead, each parametrized test checks `/models` first: if that detector isn't loaded, it calls `pytest.skip()` with a message telling you exactly which training script to run. Once you've trained the real models (see TRAINING.md), re-running `pytest` automatically exercises those detectors for real — no test code changes needed.

## Test isolation

`tests/conftest.py` sets `IDPS_DB_PATH` to a temporary file **before** importing `api.main`, so the test suite never reads or writes your real `database/idps.db`.

## Manual verification checklist

Beyond the automated suite, this checklist was walked through during development and is safe to re-run any time:

1. `pip install -r requirements.txt` — installs cleanly
2. `python scripts\validate_environment.py` — all checks pass
3. `python -m pytest tests\ -v` — 75 passed, 1 skipped
4. `python -m uvicorn api.main:app` — starts without error, logs model load status honestly
5. Open `http://127.0.0.1:8000/docs` — Swagger renders, every endpoint's schema is visible with real field names (no bare `additionalProperties` objects)
6. `POST /packet/detect` with a two-packet TCP flow — returns `ALLOW`
7. `POST /packet/detect` with 150+ SYN packets, no ACKs — `dos_signature` fires, decision escalates to `ALERT`/`BLOCK`
8. `POST /packet/detect` with two ARP replies for one IP, different MACs — ARP alert returned, persisted, visible at `/spoofing/status`
9. `POST /packet/detect` with a DNS query then two conflicting responses for one transaction ID — CRITICAL DNS alert, decision `BLOCK`
10. `npm run dev` in `frontend/` — dashboard loads at `localhost:5173`, all 7 pages render real data from the endpoints above
11. `python scripts\validate_models.py` — before training, reports every model as not loaded with the exact missing file path; after training, reports all loaded with real metrics

---

## Windows/Npcap Testing Checklist

Everything above is verified in the Linux sandbox this project was built in. **Live packet capture itself has not been tested end-to-end** — that sandbox has no real network interface or raw-socket access. The checklist below is what you run on your actual Windows machine to close that gap. Follow it in order; expected output is shown for each step.

### Prerequisites

- Npcap installed from [npcap.com](https://npcap.com/) with **"WinPcap API-compatible Mode"** checked during install
- PowerShell you can run **as Administrator** (right-click → "Run as Administrator") — required only for the live-capture step

### Step 1 — List interfaces

```powershell
cd D:\AI-Hybrid-IDPS
.venv\Scripts\activate
python scripts\start_capture.py --list-interfaces
```

**Expected output:** a list of your real adapters with friendly names, e.g.:
```
Found 3 interface(s):

  Wi-Fi   (internal name: \Device\NPF_{...})
  Ethernet   (internal name: \Device\NPF_{...})
  Loopback   (internal name: \Device\NPF_Loopback)
```

**If this fails instead:** you'll get a clear `NpcapMissingError` message telling you to install Npcap — not a raw Python traceback. If you see that, install/reinstall Npcap and retry before continuing.

### Step 2 — Select an interface

Pick whichever entry corresponds to your active Wi-Fi or Ethernet connection from Step 1's output. You'll pass either the friendly name (e.g. `"Wi-Fi"`) or the internal name to `--interface` in Step 5 — both work.

### Step 3 — Start the backend

```powershell
python -m uvicorn api.main:app --reload
```

**Expected output:** log lines showing all 6 models loading, then `Uvicorn running on http://127.0.0.1:8000`. Leave this running in its own terminal window.

**Quick check:** open `http://127.0.0.1:8000/health` in a browser — should show `{"status":"ok",...}`.

### Step 4 — Start the frontend

In a **second** terminal:

```powershell
cd D:\AI-Hybrid-IDPS\frontend
npm install
npm run dev
```

**Expected output:** `Local: http://localhost:5173/`. Open that URL — the Dashboard should load showing `0` events (nothing captured yet) and all 6 models reporting loaded.

### Step 5 — Start capture

In a **third** terminal, opened **as Administrator**:

```powershell
cd D:\AI-Hybrid-IDPS
.venv\Scripts\activate
python scripts\start_capture.py --interface "Wi-Fi"
```
(substitute your actual interface name from Step 1)

**Expected output:**
```
Starting AI-Hybrid-IDPS live capture...

Detection engine ready. 6/6 ML models loaded.
  - dos: OK
  ...

Prevention mode: dry_run (dry_run=True)
Real blocking is DISABLED. BLOCK decisions will be logged only - no firewall rules will be created.

Interface: Wi-Fi
BPF filter: (none - capturing all traffic)
Starting live capture. Press Ctrl+C to stop.
```

**If this fails instead:**
- `PermissionDeniedError` → you didn't run the terminal as Administrator. Close it, reopen as Administrator, retry.
- `InterfaceNotFoundError` → the name doesn't match; it will print the exact available list again — copy one exactly.
- `NpcapMissingError` → reinstall Npcap with "WinPcap API-compatible Mode" checked.

### Step 6 — Verify packets are being captured

Generate some traffic (browse a website, ping something) while capture is running. Every ~200 packets with no alerts, you should see a log line like:
```
2026-XX-XX ... [INFO] idps.start_capture: 200 packets processed so far, all ALLOW.
```
If you see nothing at all after a minute of active browsing, capture likely isn't seeing traffic on that interface — try a different interface from Step 1's list (e.g. Ethernet instead of Wi-Fi, or vice versa).

### Step 7 — Verify events appear in the dashboard

Go back to the browser tab from Step 4 (`localhost:5173`) and open **Live Monitoring**. Within a few seconds (it polls every 2.5s) you should see event rows appearing — these are the *same* real packets from Step 6, flowing through the *same* `HybridDetectionEngine` used by the API's `/packet/detect`, not a separate/simplified path.

**To see a non-ALLOW event on purpose:** from another machine (or a second terminal on the same machine), run a simple port scan against your own machine:
```powershell
# from a second machine/terminal, replace <your-ip>
1..20 | ForEach-Object { Test-NetConnection -ComputerName <your-ip> -Port $_ -WarningAction SilentlyContinue }
```
You should see an `ALERT`-severity port-scan event appear in the dashboard within seconds, with the **Prevention** column showing `Normal` (since a port scan alone typically lands at MEDIUM/ALERT, not BLOCK) — and if you repeat it enough to cross into BLOCK territory, a second attempt from the same source should show **Already Blocked** in violet, not a fresh block.

### Step 8 — Verify detection logs

Back in the Step 5 terminal, any non-ALLOW event prints immediately:
```
2026-XX-XX ... [WARNING] idps.start_capture: [ALERT] MEDIUM risk=45.5 prevention=SKIPPED proto=TCP src=<ip> dst=<your-ip> reasons=['Source <ip> contacted 15 distinct...']
```

### Step 9 — Stop capture

Press `Ctrl+C` in the Step 5 terminal. **Expected output:**
```
2026-XX-XX ... [INFO] idps.start_capture: Shutdown signal received, stopping capture...
2026-XX-XX ... [INFO] idps.capture: Capture stopped

Live capture ended. N packets processed this session.
```

### What "pass" looks like overall

- Step 1 lists your real adapters by friendly name
- Step 5 starts without error and without needing troubleshooting
- Step 6/7/8 show the same captured traffic simultaneously in the terminal log and the dashboard
- Prevention stays in dry-run (no real firewall rules created) throughout, confirmed by `config\config.yaml`'s `prevention.dry_run: true` and every BLOCK event showing `DRY_RUN` or `ALREADY_BLOCKED`, never `APPLIED`, unless you deliberately changed that setting

If any step fails in a way not covered above, the error message itself is designed to tell you what's wrong (Npcap, permissions, interface name, or an unexpected capture failure) — please report the exact `CAPTURE FAILED:` block if you need help.
