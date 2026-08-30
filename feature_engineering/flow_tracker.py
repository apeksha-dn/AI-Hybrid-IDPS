"""
Tracks network flows identified by (src_ip, dst_ip, src_port, dst_port, protocol),
normalized so that both directions of a conversation map to the same flow.

Maintains the raw statistics needed to compute the CIC-IDS-2017-style feature
schema in feature_extractor.py: packet counts, byte counts, inter-arrival
times, packet-length distributions, and TCP flag counts, split by forward
(originator -> responder) and backward (responder -> originator) direction.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from feature_engineering.packet_normalizer import NormalizedPacket


def canonical_flow_id(np: NormalizedPacket) -> Tuple:
    """
    Produce a direction-independent flow ID. The "forward" direction is defined
    as whichever (ip, port) pair is lexicographically smaller — this is only used
    to group packets into the same flow object; actual fwd/bwd stats are computed
    relative to whichever endpoint sent the FIRST packet of the flow (see FlowTracker).
    """
    a = (np.src_ip, np.src_port)
    b = (np.dst_ip, np.dst_port)
    if a <= b:
        return (np.src_ip, np.dst_ip, np.src_port, np.dst_port, np.protocol)
    else:
        return (np.dst_ip, np.src_ip, np.dst_port, np.src_port, np.protocol)


@dataclass
class FlowStats:
    flow_id: Tuple
    protocol: str
    originator_ip: str
    originator_port: Optional[int]
    responder_ip: str
    responder_port: Optional[int]

    start_time: float
    last_seen: float

    fwd_lengths: List[float] = field(default_factory=list)
    bwd_lengths: List[float] = field(default_factory=list)
    fwd_timestamps: List[float] = field(default_factory=list)
    bwd_timestamps: List[float] = field(default_factory=list)
    all_timestamps: List[float] = field(default_factory=list)

    fin_count: int = 0
    syn_count: int = 0
    rst_count: int = 0
    psh_count: int = 0
    ack_count: int = 0
    urg_count: int = 0
    fwd_psh_count: int = 0
    bwd_psh_count: int = 0

    total_packets: int = 0

    def is_expired(self, now: float, idle_timeout: float, hard_timeout: float) -> bool:
        return (now - self.last_seen > idle_timeout) or (now - self.start_time > hard_timeout)


class FlowTracker:
    def __init__(self, idle_timeout: float = 120.0, hard_timeout: float = 300.0):
        self.idle_timeout = idle_timeout
        self.hard_timeout = hard_timeout
        self.flows: Dict[Tuple, FlowStats] = {}

    def update(self, np: NormalizedPacket) -> FlowStats:
        """Feed a normalized packet into the tracker; returns the updated FlowStats."""
        if np.src_ip is None or np.dst_ip is None:
            # Non-IP packets (e.g. raw ARP) aren't tracked as flows.
            raise ValueError("Cannot track a flow for a packet with no IP addresses")

        fid = canonical_flow_id(np)
        flow = self.flows.get(fid)

        if flow is None:
            flow = FlowStats(
                flow_id=fid,
                protocol=np.protocol,
                originator_ip=np.src_ip,
                originator_port=np.src_port,
                responder_ip=np.dst_ip,
                responder_port=np.dst_port,
                start_time=np.timestamp,
                last_seen=np.timestamp,
            )
            self.flows[fid] = flow

        is_forward = (np.src_ip == flow.originator_ip and np.src_port == flow.originator_port)

        flow.total_packets += 1
        flow.last_seen = np.timestamp
        flow.all_timestamps.append(np.timestamp)

        if is_forward:
            flow.fwd_lengths.append(float(np.length))
            flow.fwd_timestamps.append(np.timestamp)
            if np.flag_psh:
                flow.fwd_psh_count += 1
        else:
            flow.bwd_lengths.append(float(np.length))
            flow.bwd_timestamps.append(np.timestamp)
            if np.flag_psh:
                flow.bwd_psh_count += 1

        flow.fin_count += int(np.flag_fin)
        flow.syn_count += int(np.flag_syn)
        flow.rst_count += int(np.flag_rst)
        flow.psh_count += int(np.flag_psh)
        flow.ack_count += int(np.flag_ack)
        flow.urg_count += int(np.flag_urg)

        return flow

    def get_flow(self, np: NormalizedPacket) -> Optional[FlowStats]:
        try:
            fid = canonical_flow_id(np)
        except Exception:
            return None
        return self.flows.get(fid)

    def sweep_expired(self) -> List[FlowStats]:
        """Remove and return flows that have timed out. Call periodically."""
        now = time.time()
        expired = []
        for fid in list(self.flows.keys()):
            flow = self.flows[fid]
            if flow.is_expired(now, self.idle_timeout, self.hard_timeout):
                expired.append(flow)
                del self.flows[fid]
        return expired

    def active_flow_count(self) -> int:
        return len(self.flows)
