"""
Traffic context classification for the hybrid IDPS.

This layer identifies known protocol/context patterns that can explain
otherwise suspicious detector results.

Important:
- It does NOT overwrite ML predictions.
- It provides context to the risk/decision layer.
- Rules are intentionally narrow to avoid hiding genuine attacks.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from feature_engineering.packet_normalizer import NormalizedPacket


@dataclass
class TrafficContext:
    context: str
    legitimate: bool
    confidence: float
    reason: str


class TrafficContextDetector:
    """
    Identifies protocol-specific traffic contexts.

    Currently supported:
    - DHCP client broadcast traffic
    - DHCP server broadcast traffic

    More protocol contexts can be added later.
    """

    def detect(self, packet: NormalizedPacket) -> Optional[TrafficContext]:
        dhcp_context = self._detect_dhcp(packet)

        if dhcp_context is not None:
            return dhcp_context

        return None

    def _detect_dhcp(
        self,
        packet: NormalizedPacket,
    ) -> Optional[TrafficContext]:
        """
        Detect narrow DHCP broadcast patterns.

        Client -> broadcast:
            0.0.0.0:68 -> 255.255.255.255:67

        Server -> broadcast:
            <server_ip>:67 -> 255.255.255.255:68

        We intentionally do not classify arbitrary UDP broadcast
        traffic as DHCP.
        """

        if packet.protocol != "UDP":
            return None

        # ---------------------------------------------------------
        # DHCP CLIENT BROADCAST
        # ---------------------------------------------------------
        if (
            packet.src_port == 68
            and packet.dst_port == 67
            and packet.src_ip == "0.0.0.0"
            and packet.dst_ip == "255.255.255.255"
        ):
            return TrafficContext(
                context="DHCP_CLIENT_BROADCAST",
                legitimate=True,
                confidence=1.0,
                reason=(
                    "Traffic matches the narrow DHCP client broadcast pattern "
                    "0.0.0.0:68 -> 255.255.255.255:67."
                ),
            )

        # ---------------------------------------------------------
        # DHCP SERVER BROADCAST
        # ---------------------------------------------------------
        if (
            packet.src_port == 67
            and packet.dst_port == 68
            and packet.dst_ip == "255.255.255.255"
        ):
            return TrafficContext(
                context="DHCP_SERVER_BROADCAST",
                legitimate=True,
                confidence=1.0,
                reason=(
                    "Traffic matches the narrow DHCP server broadcast pattern "
                    f"{packet.src_ip}:67 -> 255.255.255.255:68."
                ),
            )

        return None