"""Pydantic models for API request/response validation. No bare additionalProperties dicts."""
from __future__ import annotations

from datetime import datetime
from typing import Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

from feature_engineering.feature_extractor import get_feature_order


class HealthResponse(BaseModel):
    status: str
    app_name: str
    version: str
    uptime_seconds: float


class ModelStatus(BaseModel):
    model_config = ConfigDict(protected_namespaces=())
    loaded: bool
    feature_count: int
    model_version: Optional[str] = None
    load_error: Optional[str] = None
    metrics: Optional[Dict] = None
    limitation: Optional[str] = None


class ModelsStatusResponse(BaseModel):
    models: Dict[str, ModelStatus]


class DetectFeaturesRequest(BaseModel):
    """Manual feature-vector testing for /detect. Every canonical feature is an
    explicit, typed, documented field - not a free-form dict - so Swagger shows
    exactly what's required."""
    destination_port: int = Field(..., ge=0, le=65535)
    flow_duration: float = Field(..., ge=0)
    total_fwd_packets: float = Field(..., ge=0)
    total_backward_packets: float = Field(..., ge=0)
    total_length_fwd_packets: float = Field(..., ge=0)
    total_length_bwd_packets: float = Field(..., ge=0)
    fwd_packet_length_max: float = Field(..., ge=0)
    fwd_packet_length_min: float = Field(..., ge=0)
    fwd_packet_length_mean: float = Field(..., ge=0)
    fwd_packet_length_std: float = Field(..., ge=0)
    bwd_packet_length_max: float = Field(..., ge=0)
    bwd_packet_length_min: float = Field(..., ge=0)
    bwd_packet_length_mean: float = Field(..., ge=0)
    bwd_packet_length_std: float = Field(..., ge=0)
    flow_bytes_per_s: float = Field(..., ge=0)
    flow_packets_per_s: float = Field(..., ge=0)
    flow_iat_mean: float = Field(..., ge=0)
    flow_iat_std: float = Field(..., ge=0)
    flow_iat_max: float = Field(..., ge=0)
    flow_iat_min: float = Field(..., ge=0)
    fwd_iat_mean: float = Field(..., ge=0)
    fwd_iat_std: float = Field(..., ge=0)
    bwd_iat_mean: float = Field(..., ge=0)
    bwd_iat_std: float = Field(..., ge=0)
    fwd_psh_flags: float = Field(..., ge=0)
    bwd_psh_flags: float = Field(..., ge=0)
    fin_flag_count: float = Field(..., ge=0)
    syn_flag_count: float = Field(..., ge=0)
    rst_flag_count: float = Field(..., ge=0)
    psh_flag_count: float = Field(..., ge=0)
    ack_flag_count: float = Field(..., ge=0)
    urg_flag_count: float = Field(..., ge=0)
    down_up_ratio: float = Field(..., ge=0)
    average_packet_size: float = Field(..., ge=0)

    def to_ordered_dict(self) -> Dict[str, float]:
        d = self.model_dump()
        order = get_feature_order()
        return {k: d[k] for k in order}


class PacketDetectRequest(BaseModel):
    """Normalized packet info for /packet/detect. Mirrors NormalizedPacket."""
    timestamp: Optional[float] = None
    protocol: str = Field(..., description="TCP, UDP, ICMP, ARP, or DNS")
    length: int = Field(0, ge=0)

    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_port: Optional[int] = Field(None, ge=0, le=65535)
    dst_port: Optional[int] = Field(None, ge=0, le=65535)
    ip_version: Optional[int] = Field(None, description="4 or 6, if known; inferred from src_ip if omitted")
    src_mac: Optional[str] = None
    dst_mac: Optional[str] = None

    flag_fin: bool = False
    flag_syn: bool = False
    flag_rst: bool = False
    flag_psh: bool = False
    flag_ack: bool = False
    flag_urg: bool = False

    arp_op: Optional[int] = None
    arp_sender_ip: Optional[str] = None
    arp_sender_mac: Optional[str] = None
    arp_target_ip: Optional[str] = None
    arp_target_mac: Optional[str] = None

    dns_is_response: Optional[bool] = None
    dns_transaction_id: Optional[int] = None
    dns_query_name: Optional[str] = None
    dns_query_type: Optional[str] = None
    dns_answers: List[str] = Field(default_factory=list)
    dns_server_ip: Optional[str] = None

    @field_validator("protocol")
    @classmethod
    def validate_protocol(cls, v: str) -> str:
        allowed = {"TCP", "UDP", "ICMP", "ARP", "DNS", "OTHER"}
        vu = v.upper()
        if vu not in allowed:
            raise ValueError(f"protocol must be one of {allowed}")
        return vu


class DetectionResponse(BaseModel):
    event_id: int
    ml_results: List[Dict]
    anomaly_result: Optional[Dict] = None
    risk_score: float
    severity: str
    decision: str
    action: str
    reasons: List[str]
    prevention_status: str


class PacketDetectionResponse(DetectionResponse):
    protocol: str
    arp_alerts: List[Dict] = Field(default_factory=list)
    dns_alerts: List[Dict] = Field(default_factory=list)
    port_scan_alerts: List[Dict] = Field(default_factory=list)


class EventOut(BaseModel):
    model_config = ConfigDict(protected_namespaces=(), from_attributes=True)
    event_id: int
    timestamp: datetime
    source_ip: Optional[str]
    destination_ip: Optional[str]
    source_port: Optional[int]
    destination_port: Optional[int]
    protocol: Optional[str]
    detector: str
    prediction: str
    confidence: float
    risk_score: float
    severity: str
    reasons: List[str]
    decision: str
    prevention_status: str
    model_version: Optional[str]


class StatisticsResponse(BaseModel):
    total_events: int
    normal_traffic: int
    attacks_detected: int
    blocked_events: int
    by_severity: Dict[str, int]
    by_decision: Dict[str, int]
    by_detector: Dict[str, int]
    arp_alerts_count: int
    dns_alerts_count: int


class SpoofingStatusResponse(BaseModel):
    arp_detection_enabled: bool
    dns_detection_enabled: bool
    recent_arp_alerts: List[Dict]
    recent_dns_alerts: List[Dict]


class SystemStatusResponse(BaseModel):
    app_name: str
    version: str
    environment: str
    active_flows: int
    prevention: Dict
    models_loaded: int
    models_total: int


class ConfigResponse(BaseModel):
    risk_engine: Dict
    prevention: Dict
    arp_detection: Dict
    dns_detection: Dict
    api: Dict
