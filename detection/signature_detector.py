"""
Lightweight signature/heuristic detection layer that runs independently of the
ML models. This gives the system baseline coverage even before any model is
trained/loaded, and catches obvious patterns ML might miss on tiny flows.

These are intentionally simple, explainable rules - NOT a replacement for the
ML detectors, but a first line of defense per the hybrid architecture.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional

from feature_engineering.flow_tracker import FlowStats


@dataclass
class SignatureAlert:
    detector: str
    prediction: str = "ATTACK"
    confidence: float = 0.6
    reason: str = ""


class SignatureDetector:
    """Simple thresholds documented in config.yaml could be added later; for now
    these are conservative, well-known heuristics with confidence capped below
    what a trained model would report, so ML results take priority when present."""

    def __init__(self, syn_flood_threshold: int = 100,
                 port_scan_unique_ports_threshold: int = 20):
        self.syn_flood_threshold = syn_flood_threshold
        self.port_scan_threshold = port_scan_unique_ports_threshold

    def evaluate(self, flow: FlowStats) -> List[SignatureAlert]:
        alerts: List[SignatureAlert] = []

        # SYN flood heuristic: many SYNs, almost no completed handshakes (ACK-only replies)
        if flow.syn_count >= self.syn_flood_threshold and flow.fin_count == 0:
            ratio = flow.ack_count / max(flow.syn_count, 1)
            if ratio < 0.1:
                alerts.append(SignatureAlert(
                    detector="dos_signature",
                    confidence=0.65,
                    reason=(
                        f"High SYN count ({flow.syn_count}) with very few completed "
                        f"handshakes (ACK ratio {ratio:.2f}) — SYN flood pattern"
                    ),
                ))

        # Extremely high packet rate in a very short flow — brute force / flood indicator
        duration = max(flow.last_seen - flow.start_time, 1e-6)
        pps = flow.total_packets / duration
        if pps > 500 and flow.total_packets > 200:
            alerts.append(SignatureAlert(
                detector="ddos_signature",
                confidence=0.6,
                reason=f"Abnormally high packet rate ({pps:.0f} pkt/s) sustained over {flow.total_packets} packets",
            ))

        return alerts
