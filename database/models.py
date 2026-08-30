"""SQLAlchemy ORM models for the IDPS event store."""
from __future__ import annotations

import datetime as dt

from sqlalchemy import (
    Column, Integer, String, Float, DateTime, Text, Boolean
)
from sqlalchemy.orm import declarative_base

Base = declarative_base()


class Event(Base):
    __tablename__ = "events"

    event_id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime, default=dt.datetime.utcnow, index=True)

    source_ip = Column(String(64), index=True)
    destination_ip = Column(String(64), index=True)
    source_port = Column(Integer, nullable=True)
    destination_port = Column(Integer, nullable=True)
    protocol = Column(String(16), nullable=True)

    detector = Column(String(64), index=True)          # e.g. "dos", "ddos", "anomaly", "arp", "dns"
    prediction = Column(String(64))                     # e.g. "ATTACK", "BENIGN"
    confidence = Column(Float, default=0.0)

    risk_score = Column(Float, default=0.0, index=True)
    severity = Column(String(16), index=True)            # NORMAL/LOW/MEDIUM/HIGH/CRITICAL
    reasons = Column(Text)                                # JSON-encoded list of strings
    decision = Column(String(16), index=True)             # ALLOW/ALERT/BLOCK
    prevention_status = Column(String(32))                # DRY_RUN/APPLIED/SKIPPED/DISABLED

    model_version = Column(String(32), nullable=True)

    raw_features = Column(Text, nullable=True)            # JSON-encoded feature vector used


class SpoofingAlert(Base):
    __tablename__ = "spoofing_alerts"

    alert_id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime, default=dt.datetime.utcnow, index=True)

    attack_type = Column(String(32), index=True)          # ARP_SPOOFING / DNS_SPOOFING
    source_ip = Column(String(64), nullable=True)
    source_mac = Column(String(32), nullable=True)
    affected_ip = Column(String(64), nullable=True)
    observed_mac = Column(String(32), nullable=True)
    previous_mac = Column(String(32), nullable=True)

    dns_query = Column(String(255), nullable=True)
    dns_expected = Column(Text, nullable=True)
    dns_observed = Column(Text, nullable=True)

    severity = Column(String(16), index=True)
    reason = Column(Text)


class ModelRegistry(Base):
    """Records which model version was loaded at a given time, for auditability."""
    __tablename__ = "model_registry"

    id = Column(Integer, primary_key=True, autoincrement=True)
    detector_name = Column(String(64), index=True)
    version = Column(String(32))
    loaded_at = Column(DateTime, default=dt.datetime.utcnow)
    feature_count = Column(Integer)
    metrics_json = Column(Text, nullable=True)
    loaded_successfully = Column(Boolean, default=False)
