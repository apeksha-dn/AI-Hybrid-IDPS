"""
Converts a FlowStats object into the exact ordered feature vector defined in
feature_schema.json. This is the ONLY place live inference features are computed,
and training/prepare_dataset.py produces columns with these exact names, so the
two pipelines stay in sync by construction.
"""
from __future__ import annotations

import json
import statistics as stats
from pathlib import Path
from typing import Dict, List

from feature_engineering.flow_tracker import FlowStats

_SCHEMA_PATH = Path(__file__).resolve().parent / "feature_schema.json"
_schema_cache = None


def load_schema() -> dict:
    global _schema_cache
    if _schema_cache is None:
        with open(_SCHEMA_PATH, "r", encoding="utf-8") as f:
            _schema_cache = json.load(f)
    return _schema_cache


def get_feature_order() -> List[str]:
    return load_schema()["features"]


def _safe_mean(values: List[float]) -> float:
    return float(stats.fmean(values)) if values else 0.0


def _safe_std(values: List[float]) -> float:
    return float(stats.pstdev(values)) if len(values) > 1 else 0.0


def _safe_max(values: List[float]) -> float:
    return float(max(values)) if values else 0.0


def _safe_min(values: List[float]) -> float:
    return float(min(values)) if values else 0.0


def _iat(timestamps: List[float]) -> List[float]:
    """Inter-arrival times between consecutive sorted timestamps."""
    if len(timestamps) < 2:
        return []
    ts = sorted(timestamps)
    return [ts[i] - ts[i - 1] for i in range(1, len(ts))]


def extract_features(flow: FlowStats) -> Dict[str, float]:
    """
    Produce a dict keyed by the canonical feature names in feature_schema.json,
    computed from the flow's accumulated packet statistics.
    """
    duration = max(flow.last_seen - flow.start_time, 1e-6)

    fwd_lengths = flow.fwd_lengths
    bwd_lengths = flow.bwd_lengths
    all_lengths = fwd_lengths + bwd_lengths

    flow_iat = _iat(flow.all_timestamps)
    fwd_iat = _iat(flow.fwd_timestamps)
    bwd_iat = _iat(flow.bwd_timestamps)

    total_fwd_packets = len(fwd_lengths)
    total_bwd_packets = len(bwd_lengths)
    total_bytes = sum(all_lengths)

    down_up_ratio = (total_bwd_packets / total_fwd_packets) if total_fwd_packets > 0 else 0.0

    features = {
        "destination_port": float(flow.responder_port or 0),
        "flow_duration": float(duration),
        "total_fwd_packets": float(total_fwd_packets),
        "total_backward_packets": float(total_bwd_packets),
        "total_length_fwd_packets": float(sum(fwd_lengths)),
        "total_length_bwd_packets": float(sum(bwd_lengths)),
        "fwd_packet_length_max": _safe_max(fwd_lengths),
        "fwd_packet_length_min": _safe_min(fwd_lengths),
        "fwd_packet_length_mean": _safe_mean(fwd_lengths),
        "fwd_packet_length_std": _safe_std(fwd_lengths),
        "bwd_packet_length_max": _safe_max(bwd_lengths),
        "bwd_packet_length_min": _safe_min(bwd_lengths),
        "bwd_packet_length_mean": _safe_mean(bwd_lengths),
        "bwd_packet_length_std": _safe_std(bwd_lengths),
        "flow_bytes_per_s": float(total_bytes / duration),
        "flow_packets_per_s": float(flow.total_packets / duration),
        "flow_iat_mean": _safe_mean(flow_iat),
        "flow_iat_std": _safe_std(flow_iat),
        "flow_iat_max": _safe_max(flow_iat),
        "flow_iat_min": _safe_min(flow_iat),
        "fwd_iat_mean": _safe_mean(fwd_iat),
        "fwd_iat_std": _safe_std(fwd_iat),
        "bwd_iat_mean": _safe_mean(bwd_iat),
        "bwd_iat_std": _safe_std(bwd_iat),
        "fwd_psh_flags": float(flow.fwd_psh_count),
        "bwd_psh_flags": float(flow.bwd_psh_count),
        "fin_flag_count": float(flow.fin_count),
        "syn_flag_count": float(flow.syn_count),
        "rst_flag_count": float(flow.rst_count),
        "psh_flag_count": float(flow.psh_count),
        "ack_flag_count": float(flow.ack_count),
        "urg_flag_count": float(flow.urg_count),
        "down_up_ratio": float(down_up_ratio),
        "average_packet_size": _safe_mean(all_lengths),
    }
    return features


def to_ordered_vector(features: Dict[str, float]) -> List[float]:
    """Convert a feature dict into the exact ordered list expected by the models."""
    order = get_feature_order()
    missing = [f for f in order if f not in features]
    if missing:
        raise ValueError(f"Missing required features: {missing}")
    return [float(features[name]) for name in order]
