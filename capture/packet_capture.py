"""
Live packet capture using Scapy.

NOTE ON PLATFORM: this module requires Npcap on Windows (see INSTALLATION.md
and the Windows/Npcap testing checklist there) and requires Administrator
privileges to open a network interface in promiscuous mode. It cannot be
exercised inside this project's build/test sandbox (no real NICs, no
raw-socket privileges there) - it has been verified here for import
correctness, interface-listing behavior, and error-handling paths only. The
actual act of sniffing live traffic on a real interface has NOT been tested
and must be verified on a real Windows machine with Npcap installed.
"""
from __future__ import annotations

import logging
import platform
from dataclasses import dataclass
from typing import Callable, List, Optional

from feature_engineering.packet_normalizer import normalize_scapy_packet, NormalizedPacket

logger = logging.getLogger("idps.capture")


class CaptureError(Exception):
    """Base class for all capture-related errors with a user-friendly message."""


class NpcapMissingError(CaptureError):
    pass


class PermissionDeniedError(CaptureError):
    pass


class InterfaceNotFoundError(CaptureError):
    pass


class CaptureStartError(CaptureError):
    pass


@dataclass
class InterfaceInfo:
    name: str            # the exact string to pass to --interface / PacketCapture(interface=...)
    description: str     # human-friendly label, e.g. "Wi-Fi" or "Ethernet" on Windows
    is_up: Optional[bool] = None


def list_interfaces() -> List[str]:
    """Return available network interface NAMES only (backward-compatible,
    simple form). Prefer list_interfaces_detailed() for a friendlier Windows
    experience (Wi-Fi/Ethernet labels instead of raw device paths)."""
    return [i.name for i in list_interfaces_detailed()]


def list_interfaces_detailed() -> List[InterfaceInfo]:
    """
    Return interfaces with both the exact name Scapy needs AND a
    human-friendly description. On Windows, raw Scapy interface names are
    often opaque device paths (\\Device\\NPF_{GUID}) - Npcap/Scapy also
    exposes a friendly `name` (e.g. "Wi-Fi", "Ethernet") via
    scapy.arch.windows.get_windows_if_list(), which we prefer when available.

    On Linux/macOS, scapy.arch.get_if_list() names (eth0, wlan0, en0, ...)
    are already reasonably friendly, so name == description there.

    Raises NpcapMissingError if interface enumeration itself fails in a way
    that indicates Npcap/WinPcap is not installed (Windows) or the packet
    capture backend is otherwise unavailable.
    """
    system = platform.system()

    if system == "Windows":
        try:
            from scapy.arch.windows import get_windows_if_list
            raw = get_windows_if_list()
            if not raw:
                raise NpcapMissingError(
                    "No network interfaces were found by Scapy on Windows. This "
                    "usually means Npcap is not installed, or was installed "
                    "without 'WinPcap API-compatible mode'. Install Npcap from "
                    "https://npcap.com/ (check 'WinPcap API-compatible Mode' "
                    "during install), then try again."
                )
            interfaces = []
            for entry in raw:
                # get_windows_if_list() entries are dicts with keys like
                # 'name' (friendly, e.g. "Wi-Fi"), 'description', 'guid'.
                friendly = entry.get("name") or entry.get("description") or "unknown"
                scapy_name = entry.get("name") or friendly
                interfaces.append(InterfaceInfo(
                    name=scapy_name,
                    description=entry.get("description", friendly),
                ))
            return interfaces
        except ImportError as e:
            raise NpcapMissingError(
                "Could not import Scapy's Windows interface module. This "
                "usually means Npcap is not installed. Install it from "
                "https://npcap.com/ (check 'WinPcap API-compatible Mode' "
                "during install), then try again. "
                f"Underlying error: {e}"
            )
        except NpcapMissingError:
            raise
        except Exception as e:
            raise NpcapMissingError(
                "Failed to enumerate network interfaces on Windows. This "
                "usually means Npcap is not installed or not working "
                "correctly. Install/reinstall Npcap from https://npcap.com/ "
                f"and try again. Underlying error: {e}"
            )
    else:
        try:
            from scapy.arch import get_if_list
            names = get_if_list()
            return [InterfaceInfo(name=n, description=n) for n in names]
        except Exception as e:
            raise CaptureError(
                f"Failed to enumerate network interfaces: {e}. On Linux this "
                f"usually means libpcap is not installed (try: sudo apt install "
                f"libpcap-dev) or you don't have permission to list interfaces."
            )


def resolve_interface(requested: Optional[str]) -> Optional[str]:
    """
    Validate a requested interface name/description against what's actually
    available, and return the exact string Scapy should use. Raises
    InterfaceNotFoundError with a helpful message (including the real
    available list) if the requested interface doesn't match anything.
    Returns None unchanged if requested is None (Scapy will pick a default).
    """
    if not requested:
        return None

    available = list_interfaces_detailed()
    for info in available:
        if requested == info.name or requested.lower() == info.description.lower():
            return info.name

    # Fuzzy fallback: allow partial/case-insensitive match on description
    # (e.g. "wifi" matching "Wi-Fi") since Windows interface names have
    # inconsistent punctuation/casing across driver versions.
    normalized_requested = requested.lower().replace("-", "").replace(" ", "")
    for info in available:
        normalized_desc = info.description.lower().replace("-", "").replace(" ", "")
        if normalized_requested in normalized_desc or normalized_desc in normalized_requested:
            return info.name

    available_list = "\n".join(f"  - {i.name!r} ({i.description})" for i in available) or "  (none found)"
    raise InterfaceNotFoundError(
        f"Interface {requested!r} was not found. Available interfaces:\n{available_list}\n"
        f"Run 'python scripts\\start_capture.py --list-interfaces' to see this list again, "
        f"and pass the exact name or description shown."
    )


class PacketCapture:
    def __init__(self, interface: Optional[str] = None, bpf_filter: str = "",
                 promiscuous: bool = True):
        self.interface = interface
        self.bpf_filter = bpf_filter
        self.promiscuous = promiscuous
        self._stop_requested = False

    def request_stop(self):
        self._stop_requested = True

    def start(self, on_packet: Callable[[NormalizedPacket], None]):
        """
        Blocking call: sniffs packets and invokes on_packet(normalized_packet)
        for every packet Scapy can normalize (TCP/UDP/ICMP/ARP/DNS over IP,
        plus raw ARP). Call request_stop() from another thread to end capture
        gracefully (checked between packets via the stop_filter callback).

        Raises one of the CaptureError subclasses with a clear, actionable
        message on failure, instead of letting a raw Scapy/OS exception
        propagate - so scripts/start_capture.py can present a friendly error.
        """
        try:
            from scapy.all import sniff
        except Exception as e:
            msg = str(e).lower()
            if "inet_pton" in msg or "route6" in msg:
                raise CaptureStartError(
                    "Scapy failed to initialize its IPv6 routing table while "
                    "loading (this is an environment/network-configuration "
                    "issue, not related to your capture interface choice). "
                    "This can happen on hosts with unusual or incomplete IPv6 "
                    "configuration. Try disabling IPv6 on the network adapter "
                    "temporarily, or check for a corrupted IPv6 route entry. "
                    f"Underlying error: {e}"
                )
            if "npcap" in msg or "wpcap" in msg or "pcap.dll" in msg or "no libpcap" in msg:
                raise NpcapMissingError(
                    "Scapy could not find a working packet-capture backend "
                    "(Npcap on Windows / libpcap on Linux/macOS) while loading. "
                    "Install Npcap from https://npcap.com/ and try again. "
                    f"Underlying error: {e}"
                )
            raise CaptureStartError(
                f"Scapy failed to load its sniffing module: {e}. "
                f"See TESTING.md's Windows/Npcap troubleshooting section."
            )

        logger.info(
            f"Starting capture on interface={self.interface or '(default)'} "
            f"filter='{self.bpf_filter or '(none)'}' promiscuous={self.promiscuous}"
        )

        def _handle(pkt):
            try:
                normalized = normalize_scapy_packet(pkt)
                if normalized is not None:
                    on_packet(normalized)
            except Exception as e:
                logger.error(f"Error normalizing/handling packet: {e}")

        def _stop_filter(pkt):
            return self._stop_requested

        try:
            sniff(
                iface=self.interface,
                filter=self.bpf_filter or None,
                prn=_handle,
                stop_filter=_stop_filter,
                store=False,
                promisc=self.promiscuous,
            )
        except PermissionError as e:
            raise PermissionDeniedError(
                "Permission denied when opening the network interface for capture. "
                "On Windows, this means you must run PowerShell/cmd 'as Administrator'. "
                "On Linux/macOS, run with sudo or grant CAP_NET_RAW. "
                f"Underlying error: {e}"
            )
        except OSError as e:
            msg = str(e).lower()
            if "permission" in msg or "access is denied" in msg or "operation not permitted" in msg:
                raise PermissionDeniedError(
                    "Permission denied when opening the network interface for capture. "
                    "On Windows, this means you must run PowerShell/cmd 'as Administrator'. "
                    "On Linux/macOS, run with sudo or grant CAP_NET_RAW. "
                    f"Underlying error: {e}"
                )
            if "no such device" in msg or "does not exist" in msg or "not found" in msg:
                raise InterfaceNotFoundError(
                    f"The network interface {self.interface!r} could not be opened "
                    f"(it may not exist, or may have been disconnected). Run "
                    f"'python scripts\\start_capture.py --list-interfaces' to see "
                    f"currently available interfaces. Underlying error: {e}"
                )
            raise CaptureStartError(
                f"Failed to start packet capture on interface {self.interface!r}: {e}. "
                f"If this mentions 'pcap' or a missing DLL, Npcap is likely not "
                f"installed correctly - see https://npcap.com/ and INSTALLATION.md."
            )
        except Exception as e:
            msg = str(e).lower()
            if "npcap" in msg or "wpcap" in msg or "pcap.dll" in msg or "no libpcap" in msg:
                raise NpcapMissingError(
                    "Scapy could not find a working packet-capture backend "
                    "(Npcap on Windows / libpcap on Linux/macOS). Install "
                    f"Npcap from https://npcap.com/ and try again. Underlying error: {e}"
                )
            raise CaptureStartError(
                f"Packet capture failed unexpectedly: {e}. See TESTING.md / "
                f"INSTALLATION.md's Windows/Npcap troubleshooting section."
            )

        logger.info("Capture stopped")
