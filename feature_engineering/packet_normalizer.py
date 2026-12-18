"""
Converts raw Scapy packets (or already-normalized dicts, e.g. from the API)
into a single consistent packet representation used throughout the system.

This isolates the rest of the codebase from Scapy's object model so that
detection/flow-tracking code can be unit-tested without needing packet capture.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class NormalizedPacket:
    timestamp: float
    protocol: str                    # TCP / UDP / ICMP / ARP / DNS / OTHER
    length: int

    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    ip_version: Optional[int] = None   # 4 or 6, when known - IPv4 and IPv6 are both
                                        # normalized to the same shape; this field is
                                        # for diagnostics only, not used in flow keys

    src_mac: Optional[str] = None
    dst_mac: Optional[str] = None

    # TCP flags
    flag_fin: bool = False
    flag_syn: bool = False
    flag_rst: bool = False
    flag_psh: bool = False
    flag_ack: bool = False
    flag_urg: bool = False

    # ARP-specific
    arp_op: Optional[int] = None          # 1 = request, 2 = reply
    arp_sender_ip: Optional[str] = None
    arp_sender_mac: Optional[str] = None
    arp_target_ip: Optional[str] = None
    arp_target_mac: Optional[str] = None

    # DNS-specific
    dns_is_response: Optional[bool] = None
    dns_transaction_id: Optional[int] = None
    dns_query_name: Optional[str] = None
    dns_query_type: Optional[str] = None
    dns_answers: list = field(default_factory=list)   # list of resolved IP/CNAME strings
    dns_server_ip: Optional[str] = None

    extra: dict = field(default_factory=dict)

    def flow_key(self) -> tuple:
        """5-tuple used to identify a flow; normalized so A->B and B->A map consistently
        is handled by the FlowTracker, not here."""
        return (self.src_ip, self.dst_ip, self.src_port, self.dst_port, self.protocol)


TCP_FLAG_BITS = {
    "F": "flag_fin",
    "S": "flag_syn",
    "R": "flag_rst",
    "P": "flag_psh",
    "A": "flag_ack",
    "U": "flag_urg",
}


def normalize_scapy_packet(pkt) -> Optional[NormalizedPacket]:
    """Normalize a live Scapy packet. Returns None for packet types we don't handle."""
    from scapy.layers.l2 import Ether, ARP
    from scapy.layers.inet import IP, TCP, UDP, ICMP
    from scapy.layers.inet6 import IPv6, ICMPv6EchoRequest, ICMPv6EchoReply
    from scapy.layers.dns import DNS

    ts = float(getattr(pkt, "time", time.time()))
    length = len(pkt)

    src_mac = pkt[Ether].src if pkt.haslayer(Ether) else None
    dst_mac = pkt[Ether].dst if pkt.haslayer(Ether) else None

    if pkt.haslayer(ARP):
        arp = pkt[ARP]
        return NormalizedPacket(
            timestamp=ts, protocol="ARP", length=length,
            src_mac=src_mac, dst_mac=dst_mac,
            arp_op=int(arp.op),
            arp_sender_ip=arp.psrc, arp_sender_mac=arp.hwsrc,
            arp_target_ip=arp.pdst, arp_target_mac=arp.hwdst,
        )

    # IPv4 and IPv6 share the same downstream handling (TCP/UDP/ICMP live
    # inside either). We normalize both to the same NormalizedPacket shape -
    # src_ip/dst_ip hold whichever address family was actually used, as
    # strings. Flow tracking and feature extraction key on these strings
    # generically and don't care which IP version produced them; the only
    # place the distinction matters is logged via `ip_version` for
    # diagnostics/debugging.
    ip_layer = None
    ip_version = None
    if pkt.haslayer(IP):
        ip_layer = pkt[IP]
        ip_version = 4
    elif pkt.haslayer(IPv6):
        ip_layer = pkt[IPv6]
        ip_version = 6

    if ip_layer is not None:
        np = NormalizedPacket(
            timestamp=ts, protocol="OTHER", length=length,
            src_ip=ip_layer.src, dst_ip=ip_layer.dst,
            src_mac=src_mac, dst_mac=dst_mac,
            ip_version=ip_version,
        )

        if pkt.haslayer(TCP):
            tcp = pkt[TCP]
            np.protocol = "TCP"
            np.src_port = int(tcp.sport)
            np.dst_port = int(tcp.dport)
            flags = str(tcp.flags)
            for bit, attr in TCP_FLAG_BITS.items():
                setattr(np, attr, bit in flags)

            if pkt.haslayer(DNS):
                _attach_dns(np, pkt[DNS], ip_layer)

        elif pkt.haslayer(UDP):
            udp = pkt[UDP]
            np.protocol = "UDP"
            np.src_port = int(udp.sport)
            np.dst_port = int(udp.dport)

            if pkt.haslayer(DNS):
                _attach_dns(np, pkt[DNS], ip_layer)

        elif pkt.haslayer(ICMP) or pkt.haslayer(ICMPv6EchoRequest) or pkt.haslayer(ICMPv6EchoReply):
            np.protocol = "ICMP"

        return np

    return None



def _attach_dns(np: NormalizedPacket, dns, ip_layer):
    np.protocol = "DNS"
    np.dns_transaction_id = int(dns.id)
    np.dns_is_response = bool(dns.qr == 1)
    np.dns_server_ip = ip_layer.src if np.dns_is_response else ip_layer.dst

    # Extract DNS question records
    questions = dns.qd
    if questions is not None:
        if not isinstance(questions, list):
            questions = [questions]

        if questions:
            question = questions[0]
            try:
                qname = question.qname
                if isinstance(qname, bytes):
                    qname = qname.decode(errors="ignore")

                np.dns_query_name = str(qname).rstrip(".")
                np.dns_query_type = str(question.qtype)
            except (AttributeError, TypeError, ValueError):
                pass

    # Extract DNS answer records
    if np.dns_is_response:
        answers = dns.an
        if answers is not None:
            if not isinstance(answers, list):
                answers = [answers]

            for answer in answers:
                try:
                    rdata = answer.rdata

                    if isinstance(rdata, bytes):
                        rdata = rdata.decode(errors="ignore")

                    np.dns_answers.append(str(rdata))
                except (AttributeError, TypeError, ValueError):
                    continue



def normalize_dict_packet(data: dict) -> NormalizedPacket:
    """Normalize a packet already provided as a dict (e.g. via the /packet/detect API)."""
    return NormalizedPacket(
        timestamp=data.get("timestamp") or time.time(),
        protocol=str(data.get("protocol", "OTHER")).upper(),
        length=int(data.get("length", 0)),
        src_ip=data.get("src_ip"),
        dst_ip=data.get("dst_ip"),
        src_port=data.get("src_port"),
        dst_port=data.get("dst_port"),
        ip_version=data.get("ip_version") or (6 if data.get("src_ip") and ":" in str(data.get("src_ip")) else 4 if data.get("src_ip") else None),
        src_mac=data.get("src_mac"),
        dst_mac=data.get("dst_mac"),
        flag_fin=bool(data.get("flag_fin", False)),
        flag_syn=bool(data.get("flag_syn", False)),
        flag_rst=bool(data.get("flag_rst", False)),
        flag_psh=bool(data.get("flag_psh", False)),
        flag_ack=bool(data.get("flag_ack", False)),
        flag_urg=bool(data.get("flag_urg", False)),
        arp_op=data.get("arp_op"),
        arp_sender_ip=data.get("arp_sender_ip"),
        arp_sender_mac=data.get("arp_sender_mac"),
        arp_target_ip=data.get("arp_target_ip"),
        arp_target_mac=data.get("arp_target_mac"),
        dns_is_response=data.get("dns_is_response"),
        dns_transaction_id=data.get("dns_transaction_id"),
        dns_query_name=data.get("dns_query_name"),
        dns_query_type=data.get("dns_query_type"),
        dns_answers=data.get("dns_answers", []) or [],
        dns_server_ip=data.get("dns_server_ip"),
        extra=data.get("extra", {}) or {},
    )
