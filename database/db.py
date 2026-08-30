"""Database engine, session factory, and init/migration helpers."""
from __future__ import annotations

import json
import datetime as dt
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, Optional

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, Session

from config.settings import get_config
from database.models import Base, Event, SpoofingAlert, ModelRegistry

_engine = None
_SessionLocal = None


def init_db():
    """Create the SQLite file and all tables if they don't exist yet."""
    global _engine, _SessionLocal
    config = get_config()
    db_path = Path(config["database"]["path"])
    db_path.parent.mkdir(parents=True, exist_ok=True)

    _engine = create_engine(
        f"sqlite:///{db_path}",
        echo=config["database"].get("echo", False),
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(_engine)
    _SessionLocal = sessionmaker(bind=_engine, autoflush=False, autocommit=False)
    return _engine


def get_engine():
    if _engine is None:
        init_db()
    return _engine


@contextmanager
def get_session() -> Iterator[Session]:
    if _SessionLocal is None:
        init_db()
    session = _SessionLocal()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def save_event(
    *,
    source_ip: Optional[str],
    destination_ip: Optional[str],
    source_port: Optional[int],
    destination_port: Optional[int],
    protocol: Optional[str],
    detector: str,
    prediction: str,
    confidence: float,
    risk_score: float,
    severity: str,
    reasons: list[str],
    decision: str,
    prevention_status: str,
    model_version: Optional[str] = None,
    raw_features: Optional[dict] = None,
) -> int:
    with get_session() as session:
        event = Event(
            timestamp=dt.datetime.now(dt.UTC),
            source_ip=source_ip,
            destination_ip=destination_ip,
            source_port=source_port,
            destination_port=destination_port,
            protocol=protocol,
            detector=detector,
            prediction=prediction,
            confidence=confidence,
            risk_score=risk_score,
            severity=severity,
            reasons=json.dumps(reasons),
            decision=decision,
            prevention_status=prevention_status,
            model_version=model_version,
            raw_features=json.dumps(raw_features) if raw_features else None,
        )
        session.add(event)
        session.flush()
        return event.event_id


def save_spoofing_alert(
    *,
    attack_type: str,
    source_ip: Optional[str] = None,
    source_mac: Optional[str] = None,
    affected_ip: Optional[str] = None,
    observed_mac: Optional[str] = None,
    previous_mac: Optional[str] = None,
    dns_query: Optional[str] = None,
    dns_expected: Optional[str] = None,
    dns_observed: Optional[str] = None,
    severity: str = "MEDIUM",
    reason: str = "",
) -> int:
    with get_session() as session:
        alert = SpoofingAlert(
            timestamp=dt.datetime.now(dt.UTC),
            attack_type=attack_type,
            source_ip=source_ip,
            source_mac=source_mac,
            affected_ip=affected_ip,
            observed_mac=observed_mac,
            previous_mac=previous_mac,
            dns_query=dns_query,
            dns_expected=dns_expected,
            dns_observed=dns_observed,
            severity=severity,
            reason=reason,
        )
        session.add(alert)
        session.flush()
        return alert.alert_id


if __name__ == "__main__":
    engine = init_db()
    print(f"Database initialized at: {engine.url}")
