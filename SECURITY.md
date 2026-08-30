# Security

## Prevention is dry-run by default, and double-gated

`prevention/prevention_engine.py` will only ever execute a real firewall command if **both** of the following are true in `config/config.yaml`:

```yaml
prevention:
  mode: "block"      # not "dry_run" or "alert_only"
  dry_run: false      # explicitly disabled
```

Both `mode` and `dry_run` default to the safe values (`"dry_run"` and `true`). Changing only one of them is not enough — this is intentional. `tests/test_prevention.py` verifies this directly: even with `mode` forced to `"block"`, leaving `dry_run: true` means `subprocess.run` is never called, and the API reports `prevention_status: "DRY_RUN"`.

If you do enable real blocking, `_execute_block()` in `prevention/prevention_engine.py` uses `netsh advfirewall firewall add rule` on Windows — review that command and the `block_backend` config before relying on it in production, and understand that it requires the process to be running with sufficient privileges to modify Windows Firewall rules.

## Every prevention action is logged

Every call to `PreventionEngine.apply()` returns a `prevention_status` (`DRY_RUN` / `ALERT_ONLY` / `APPLIED` / `SKIPPED` / `FAILED`) that is stored with the event in the database, and logged via the standard `logging` module. There's no code path where a block decision is made and not recorded.

## No fabricated detection results

- A supervised or anomaly model only reports `loaded: true` in `/models` if its `model.joblib`, `feature_names.json` load successfully **and** its feature list matches the canonical schema exactly (`detection/ml_detector.py`, `detection/anomaly_detector.py`).
- If a detector isn't loaded, it is skipped entirely by `DetectorRegistry.predict_all()` — it never returns a fabricated prediction.
- ARP and DNS spoofing detection are independent of any ML model and always run.

## Running the API and dashboard

- The FastAPI backend binds to `127.0.0.1` by default (`config/config.yaml` → `api.host`) — not exposed to the network unless you explicitly change this.
- CORS is restricted to `http://localhost:5173` / `http://127.0.0.1:5173` (the dashboard's dev server origin) by default.
- There is currently no authentication layer on the API. If you expose this beyond localhost, put it behind a reverse proxy with authentication — this is out of scope for the current build.

## Packet capture privileges

Live packet capture (`scripts/start_capture.py`) requires Administrator privileges on Windows to open a network interface in promiscuous mode via Npcap. Only run it with elevated privileges when you intend to capture live traffic; the rest of the system (API, dashboard, manual `/detect` and `/packet/detect` calls) does not need elevated privileges.

## Handling the CIC-IDS-2017 dataset

The dataset itself is not included in this project and should not be committed to source control (`data/raw/` is meant to hold your local copy only). It contains synthetically-generated but realistic-looking IP addresses and traffic patterns from a controlled lab environment — no real production data.

## Reporting issues

This is a defensive security tool. If you find a way the risk engine, prevention gate, or model-loading honesty checks can be bypassed, treat that as a bug in the detection logic and fix it the same way any other bug in this codebase would be fixed — via `tests/`, not via disabling the check.
