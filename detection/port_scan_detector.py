"""
Port scan detection.

A port scan isn't a property of a single flow - it's a property of ONE source
touching MANY distinct destination ports (optionally across multiple
destination IPs) in a short time window. This needs its own tracking state
separate from FlowTracker, which is keyed per 5-tuple.

Heuristic: if a single source IP contacts more than `port_threshold` distinct
(dst_ip, dst_port) pairs within `window_seconds`, flag it as a port scan.
Old entries are pruned on every call so memory doesn't grow unbounded.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple


@dataclass
class PortScanAlert:
    detector: str = "port_scan"
    prediction: str = "ATTACK"
    confidence: float = 0.6
    reason: str = ""
    source_ip: Optional[str] = None


@dataclass
class _ScanWindow:
    targets: Set[Tuple[str, int]] = field(default_factory=set)
    timestamps: Dict[Tuple[str, int], float] = field(default_factory=dict)
    last_alert_at: Optional[float] = None


class PortScanDetector:
    def __init__(self, port_threshold: int = 15, window_seconds: float = 10.0,
                 realert_cooldown_seconds: float = 30.0):
        self.port_threshold = port_threshold
        self.window_seconds = window_seconds
        self.realert_cooldown_seconds = realert_cooldown_seconds
        self._by_source: Dict[str, _ScanWindow] = {}

    def observe(self, src_ip: Optional[str], dst_ip: Optional[str],
                dst_port: Optional[int], timestamp: Optional[float] = None) -> List[PortScanAlert]:
        if not src_ip or not dst_ip or dst_port is None:
            return []

        now = timestamp if timestamp is not None else time.time()
        window = self._by_source.setdefault(src_ip, _ScanWindow())

        target = (dst_ip, dst_port)
        window.targets.add(target)
        window.timestamps[target] = now

        # Prune targets outside the sliding window
        stale = [t for t, ts in window.timestamps.items() if now - ts > self.window_seconds]
        for t in stale:
            window.targets.discard(t)
            del window.timestamps[t]

        distinct_count = len(window.targets)
        if distinct_count < self.port_threshold:
            return []

        # Avoid re-alerting on every single subsequent packet once the
        # threshold is already crossed - re-alert only after a cooldown.
        if window.last_alert_at is not None and (now - window.last_alert_at) < self.realert_cooldown_seconds:
            return []

        window.last_alert_at = now
        distinct_ports = sorted({p for _, p in window.targets})
        return [PortScanAlert(
            source_ip=src_ip,
            confidence=min(0.9, 0.5 + 0.01 * distinct_count),
            reason=(
                f"Source {src_ip} contacted {distinct_count} distinct (destination IP, port) "
                f"pairs within {self.window_seconds:.0f}s (ports include {distinct_ports[:10]}"
                f"{'...' if len(distinct_ports) > 10 else ''}) - port scan pattern"
            ),
        )]

    def reset(self):
        self._by_source.clear()
