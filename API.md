# API Reference

Base URL: `http://127.0.0.1:8000`
Interactive docs: `http://127.0.0.1:8000/docs` (Swagger) or `/redoc`

## System

### `GET /health`
Liveness check.
```json
{"status": "ok", "app_name": "AI-Hybrid-IDPS", "version": "1.0.0", "uptime_seconds": 42.1}
```

### `GET /models`
Reports every detector's actual load status. **Never reports `loaded: true` unless the model genuinely loaded** — if a model file is missing or the feature schema doesn't match, `loaded: false` and `load_error` explains why.
```json
{
  "models": {
    "dos": {"loaded": true, "feature_count": 34, "model_version": "1.0.0", "load_error": null, "metrics": {...}},
    "anomaly": {"loaded": false, "feature_count": 0, "load_error": "Model file not found: ...", "limitation": "The anomaly detector can identify traffic that differs significantly from learned normal behavior..."}
  }
}
```

### `GET /status`
System-level status: active flow count, prevention mode, model load counts.

### `GET /config`
Read-only view of the active risk engine weights/thresholds, prevention mode, and spoofing detection config.

## Detection

### `POST /detect`
Test the ML/anomaly engine with a manually supplied, fully-typed feature vector (all 34 canonical features, individually validated — not a free-form dict). Runs supervised detectors + anomaly detector + risk engine. Does not run ARP/DNS spoofing checks (those need packet-level data — use `/packet/detect`).

Request body: all 34 fields from `feature_engineering/feature_schema.json`, e.g. `destination_port`, `flow_duration`, `total_fwd_packets`, ... `average_packet_size`. See Swagger for the full schema with types and constraints (all non-negative).

Response:
```json
{
  "event_id": 17,
  "ml_results": [{"detector": "dos", "prediction": "ATTACK", "confidence": 0.93, "model_version": "1.0.0"}],
  "anomaly_result": {"detector": "anomaly", "is_anomaly": true, "anomaly_score": 0.71, "limitation": "..."},
  "risk_score": 68.3,
  "severity": "MEDIUM",
  "decision": "BLOCK",
  "reasons": ["DOS detector flagged ATTACK with 93.0% confidence"],
  "prevention_status": "DRY_RUN"
}
```

### `POST /packet/detect`
Full pipeline: normalize packet → update flow tracker → extract features once the flow has ≥2 packets → run signature rules + ML detectors + anomaly detector → run ARP spoof detector → run DNS spoof detector → risk score → decision → prevention → store event → return everything.

Request body: normalized packet fields — `protocol` (`TCP`/`UDP`/`ICMP`/`ARP`/`DNS`/`OTHER`), plus whichever of `src_ip`/`dst_ip`/`src_port`/`dst_port`/TCP flags/ARP fields/DNS fields are relevant to that protocol. See Swagger for the full schema.

Response includes everything `/detect` returns, plus `protocol`, `arp_alerts`, `dns_alerts`.

## Events

### `GET /events?limit=50&offset=0&severity=HIGH&decision=BLOCK`
List stored events, newest first. `severity` and `decision` filters are optional.

### `GET /events/{event_id}`
Fetch a single event. Returns `404` if it doesn't exist.

## Statistics

### `GET /statistics`
```json
{
  "total_events": 320, "normal_traffic": 280, "attacks_detected": 40, "blocked_events": 12,
  "by_severity": {"NORMAL": 280, "MEDIUM": 30, "HIGH": 10},
  "by_decision": {"ALLOW": 280, "ALERT": 28, "BLOCK": 12},
  "by_detector": {"none": 280, "dos_signature": 15, "arp_spoofing": 3, "dns_spoofing": 1, "dos": 21},
  "arp_alerts_count": 3, "dns_alerts_count": 1
}
```
`by_detector` reflects whichever detector(s) actually contributed to that event's risk score — `"none"` means no detector flagged anything (normal traffic).

## Spoofing

### `GET /spoofing/status?limit=20`
Whether ARP/DNS detection are enabled, plus the most recent alerts of each type.

## Errors

All endpoints return standard HTTP status codes: `422` for validation errors (with field-level detail from Pydantic), `404` for missing resources, `503` if the detection engine hasn't finished initializing yet, `405` for wrong HTTP methods.
