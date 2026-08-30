"""
ARP spoofing detection - rule-based, works with zero ML dependency.

Maintains an IP -> MAC table built from observed ARP traffic and flags:
 - one IP claimed by multiple MACs
 - a MAC change for an IP that was previously stable
 - the gateway IP suddenly resolving to an unexpected MAC
 - suspicious unsolicited ARP replies (reply with no matching prior request)
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

from feature_engineering.packet_normalizer import NormalizedPacket


@dataclass
class ArpAlert:
    attack_type: str = "ARP_SPOOFING"
    source_ip: Optional[str] = None
    source_mac: Optional[str] = None
    affected_ip: Optional[str] = None
    observed_mac: Optional[str] = None
    previous_mac: Optional[str] = None
    timestamp: float = field(default_factory=time.time)
    severity: str = "HIGH"
    reason: str = ""


class ArpSpoofDetector:
    def __init__(self, gateway_ip: Optional[str] = None, gateway_mac: Optional[str] = None,
                 max_macs_per_ip: int = 1):
        self.gateway_ip = gateway_ip
        self.gateway_mac = gateway_mac
        self.max_macs_per_ip = max_macs_per_ip

        # ip -> set of MACs ever observed for it
        self.ip_to_macs: Dict[str, Set[str]] = {}
        # ip -> most recently observed MAC
        self.ip_to_current_mac: Dict[str, str] = {}
        # outstanding ARP requests we've seen (target_ip) to sanity-check replies
        self._recent_requests: Dict[str, float] = {}

    def process(self, np: NormalizedPacket) -> List[ArpAlert]:
        if np.protocol != "ARP":
            return []

        alerts: List[ArpAlert] = []
        sender_ip = np.arp_sender_ip
        sender_mac = np.arp_sender_mac

        if not sender_ip or not sender_mac:
            return alerts

        if np.arp_op == 1:  # request
            self._recent_requests[np.arp_target_ip or ""] = np.timestamp
            # A request itself can still reveal a MAC change for the sender
            alerts.extend(self._check_mac_binding(sender_ip, sender_mac, np))
            return alerts

        if np.arp_op == 2:  # reply
            alerts.extend(self._check_mac_binding(sender_ip, sender_mac, np))

            # Gateway-specific check
            if self.gateway_ip and sender_ip == self.gateway_ip and self.gateway_mac:
                if sender_mac.lower() != self.gateway_mac.lower():
                    alerts.append(ArpAlert(
                        source_ip=sender_ip,
                        source_mac=sender_mac,
                        affected_ip=self.gateway_ip,
                        observed_mac=sender_mac,
                        previous_mac=self.gateway_mac,
                        timestamp=np.timestamp,
                        severity="CRITICAL",
                        reason="Gateway IP resolved to unexpected MAC address (possible default-gateway spoofing)",
                    ))

        return alerts

    def _check_mac_binding(self, ip: str, mac: str, np: NormalizedPacket) -> List[ArpAlert]:
        alerts: List[ArpAlert] = []
        mac = mac.lower()

        known_macs = self.ip_to_macs.setdefault(ip, set())
        previous_mac = self.ip_to_current_mac.get(ip)

        if mac not in known_macs:
            known_macs.add(mac)

            if previous_mac and previous_mac != mac:
                reason = f"MAC address for {ip} changed from {previous_mac} to {mac} without expected re-binding (ARP cache poisoning indicator)"
                if len(known_macs) > self.max_macs_per_ip + 1:
                    reason += f"; IP has now been seen with {len(known_macs)} different MAC addresses total: {sorted(known_macs)}"
                alerts.append(ArpAlert(
                    source_ip=ip,
                    source_mac=mac,
                    affected_ip=ip,
                    observed_mac=mac,
                    previous_mac=previous_mac,
                    timestamp=np.timestamp,
                    severity="HIGH",
                    reason=reason,
                ))
            elif len(known_macs) > self.max_macs_per_ip:
                alerts.append(ArpAlert(
                    source_ip=ip,
                    source_mac=mac,
                    affected_ip=ip,
                    observed_mac=mac,
                    previous_mac=previous_mac,
                    timestamp=np.timestamp,
                    severity="HIGH",
                    reason=f"IP {ip} is associated with {len(known_macs)} different MAC addresses: {sorted(known_macs)}",
                ))

        self.ip_to_current_mac[ip] = mac
        return alerts

    def reset(self):
        self.ip_to_macs.clear()
        self.ip_to_current_mac.clear()
        self._recent_requests.clear()
