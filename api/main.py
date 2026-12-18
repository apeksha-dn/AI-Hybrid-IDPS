"""
AI-Hybrid-IDPS FastAPI backend.

Run with:  python -m uvicorn api.main:app --reload
Docs at:   http://127.0.0.1:8000/docs
"""
from __future__ import annotations

import json
import logging
import time
from collections import Counter
from pathlib import Path
from typing import List, Optional

from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware

from config.settings import get_config
from database.db import init_db, get_session
from database.models import Event, SpoofingAlert
from detection.engine import HybridDetectionEngine
from api.schemas import (
    HealthResponse, ModelsStatusResponse, ModelStatus,
    DetectFeaturesRequest, PacketDetectRequest,
    DetectionResponse, PacketDetectionResponse,
    EventOut, StatisticsResponse, SpoofingStatusResponse,
    SystemStatusResponse, ConfigResponse,
)

logger = logging.getLogger("idps.api")
logging.basicConfig(level=logging.INFO)

_START_TIME = time.time()
_config = get_config()

engine: Optional[HybridDetectionEngine] = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    global engine
    init_db()
    engine = HybridDetectionEngine(_config)
    logger.info("AI-Hybrid-IDPS API startup complete")
    yield


app = FastAPI(
    title=_config["api"]["title"],
    docs_url=_config["api"]["docs_url"],
    redoc_url=_config["api"]["redoc_url"],
    description=(
        "AI-Hybrid Intrusion Detection & Prevention System — combines signature "
        "rules, supervised ML, unsupervised anomaly detection, ARP spoofing "
        "detection, and DNS spoofing detection behind a single hybrid risk engine."
    ),
    version=_config["app"]["version"],
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_config["api"]["cors_origins"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# -----------------------------------------------------------------------
# Health / status
# -----------------------------------------------------------------------
@app.get("/health", response_model=HealthResponse, tags=["System"])
def health():
    return HealthResponse(
        status="ok",
        app_name=_config["app"]["name"],
        version=_config["app"]["version"],
        uptime_seconds=round(time.time() - _START_TIME, 2),
    )


@app.get("/models", response_model=ModelsStatusResponse, tags=["System"])
def models_status():
    if engine is None:
        raise HTTPException(status_code=503, detail="Engine not initialized")
    raw = engine.models_status()
    return ModelsStatusResponse(models={k: ModelStatus(**v) for k, v in raw.items()})


@app.get("/status", response_model=SystemStatusResponse, tags=["System"])
def system_status():
    if engine is None:
        raise HTTPException(status_code=503, detail="Engine not initialized")
    models = engine.models_status()
    loaded = sum(1 for m in models.values() if m["loaded"])
    return SystemStatusResponse(
        app_name=_config["app"]["name"],
        version=_config["app"]["version"],
        environment=_config["app"]["environment"],
        active_flows=engine.flow_tracker.active_flow_count(),
        prevention=engine.prevention_engine.status(),
        models_loaded=loaded,
        models_total=len(models),
    )


@app.get("/config", response_model=ConfigResponse, tags=["System"])
def get_config_endpoint():
    return ConfigResponse(
        risk_engine=_config["risk_engine"],
        prevention=_config["prevention"],
        arp_detection=_config["arp_detection"],
        dns_detection=_config["dns_detection"],
        api={"host": _config["api"]["host"], "port": _config["api"]["port"]},
    )


# -----------------------------------------------------------------------
# Detection
# -----------------------------------------------------------------------
@app.post("/detect", response_model=DetectionResponse, tags=["Detection"])
def detect(request: DetectFeaturesRequest):
    if engine is None:
        raise HTTPException(status_code=503, detail="Engine not initialized")
    features = request.to_ordered_dict()
    result = engine.detect_from_features(features)
    return DetectionResponse(**result)


@app.post("/packet/detect", response_model=PacketDetectionResponse, tags=["Detection"])
def packet_detect(request: PacketDetectRequest):
    if engine is None:
        raise HTTPException(status_code=503, detail="Engine not initialized")
    packet_dict = request.model_dump()
    result = engine.detect_from_packet(packet_dict)
    return PacketDetectionResponse(**result)


# -----------------------------------------------------------------------
# Events
# -----------------------------------------------------------------------
@app.get("/events", response_model=List[EventOut], tags=["Events"])
def list_events(
    limit: int = Query(50, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    severity: Optional[str] = None,
    decision: Optional[str] = None,
):
    with get_session() as session:
        q = session.query(Event)
        if severity:
            q = q.filter(Event.severity == severity.upper())
        if decision:
            q = q.filter(Event.decision == decision.upper())
        rows = q.order_by(Event.timestamp.desc()).offset(offset).limit(limit).all()
        return [_event_to_out(r) for r in rows]


@app.get("/events/{event_id}", response_model=EventOut, tags=["Events"])
def get_event(event_id: int):
    with get_session() as session:
        row = session.query(Event).filter(Event.event_id == event_id).first()
        if row is None:
            raise HTTPException(status_code=404, detail=f"Event {event_id} not found")
        return _event_to_out(row)


def _event_to_out(row: Event) -> EventOut:
    return EventOut(
        event_id=row.event_id,
        timestamp=row.timestamp,
        source_ip=row.source_ip,
        destination_ip=row.destination_ip,
        source_port=row.source_port,
        destination_port=row.destination_port,
        protocol=row.protocol,
        detector=row.detector,
        prediction=row.prediction,
        confidence=row.confidence,
        risk_score=row.risk_score,
        severity=row.severity,
        reasons=json.loads(row.reasons) if row.reasons else [],
        decision=row.decision,
        prevention_status=row.prevention_status,
        model_version=row.model_version,
    )


# -----------------------------------------------------------------------
# Statistics
# -----------------------------------------------------------------------
@app.get("/statistics", response_model=StatisticsResponse, tags=["Statistics"])
def statistics():
    with get_session() as session:
        events = session.query(Event).all()
        # Compute everything we need while the session is still open, since
        # SQLAlchemy expires ORM instances after commit and they can't be
        # refreshed once the session (and its `with` block) has closed.
        total = len(events)
        normal = sum(1 for e in events if e.prediction == "BENIGN")
        attacks = sum(1 for e in events if e.prediction == "ATTACK")
        blocked = sum(1 for e in events if e.decision == "BLOCK")
        by_severity = dict(Counter(e.severity for e in events))
        by_decision = dict(Counter(e.decision for e in events))
        by_detector = dict(Counter(e.detector for e in events))
        arp_count = session.query(SpoofingAlert).filter(SpoofingAlert.attack_type == "ARP_SPOOFING").count()
        dns_count = session.query(SpoofingAlert).filter(SpoofingAlert.attack_type == "DNS_SPOOFING").count()

    return StatisticsResponse(
        total_events=total,
        normal_traffic=normal,
        attacks_detected=attacks,
        blocked_events=blocked,
        by_severity=by_severity,
        by_decision=by_decision,
        by_detector=by_detector,
        arp_alerts_count=arp_count,
        dns_alerts_count=dns_count,
    )


# -----------------------------------------------------------------------
# Spoofing status
# -----------------------------------------------------------------------
@app.get("/spoofing/status", response_model=SpoofingStatusResponse, tags=["Spoofing"])
def spoofing_status(limit: int = Query(20, ge=1, le=200)):
    def row_to_dict(r: SpoofingAlert) -> dict:
        return {
            "alert_id": r.alert_id,
            "timestamp": r.timestamp.isoformat(),
            "source_ip": r.source_ip,
            "affected_ip": r.affected_ip,
            "observed_mac": r.observed_mac,
            "previous_mac": r.previous_mac,
            "dns_query": r.dns_query,
            "dns_expected": r.dns_expected,
            "dns_observed": r.dns_observed,
            "severity": r.severity,
        }

    with get_session() as session:
        arp_rows = (
            session.query(SpoofingAlert)
            .filter(SpoofingAlert.attack_type == "ARP_SPOOFING")
            .order_by(SpoofingAlert.timestamp.desc()).limit(limit).all()
        )
        dns_rows = (
            session.query(SpoofingAlert)
            .filter(SpoofingAlert.attack_type == "DNS_SPOOFING")
            .order_by(SpoofingAlert.timestamp.desc()).limit(limit).all()
        )
        # Serialize while the session is still open (see note in statistics()).
        arp_out = [row_to_dict(r) for r in arp_rows]
        dns_out = [row_to_dict(r) for r in dns_rows]

    return SpoofingStatusResponse(
        arp_detection_enabled=_config["arp_detection"]["enabled"],
        dns_detection_enabled=_config["dns_detection"]["enabled"],
        recent_arp_alerts=arp_out,
        recent_dns_alerts=dns_out,
    )
