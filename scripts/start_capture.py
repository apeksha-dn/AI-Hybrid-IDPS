r"""
Live detection entrypoint: capture -> normalize -> flow-track -> detect -> log -> store.

Run on Windows (requires Npcap and Administrator privileges):
    python scripts\start_capture.py --list-interfaces
    python scripts\start_capture.py --interface "Wi-Fi"
    python scripts\start_capture.py --interface "Ethernet"

IMPORTANT: this script feeds captured packets into the EXACT SAME
HybridDetectionEngine used by the FastAPI /packet/detect endpoint - there is
no separate, simplified capture-only detection path. Every packet goes
through: normalize -> flow tracking -> feature extraction -> ML detectors ->
anomaly detector -> ARP/DNS spoof detectors -> port scan detector -> risk
engine -> decision/action policy -> prevention -> event storage, identically
to how a packet submitted via the API would be handled. Events created here
are stored in the same SQLite database the API/dashboard read from, so they
appear in the dashboard automatically via its normal polling.

This module's actual live-sniffing behavior CANNOT be exercised inside the
sandboxed environment this project was built in (no real NIC / raw-socket
access there). Only import correctness, interface-listing, and error-handling
paths have been verified there. Live capture on a real interface has NOT been
tested end-to-end and must be verified on a real Windows machine with Npcap -
see the Windows/Npcap Testing Checklist in TESTING.md.
"""
from __future__ import annotations

import argparse
import logging
import signal
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from config.settings import get_config
from database.db import init_db
from detection.engine import HybridDetectionEngine
from capture.packet_capture import (
    PacketCapture, list_interfaces_detailed, resolve_interface,
    CaptureError, NpcapMissingError, PermissionDeniedError,
    InterfaceNotFoundError, CaptureStartError,
)
from feature_engineering.packet_normalizer import NormalizedPacket

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("idps.start_capture")


def build_packet_dict(np: NormalizedPacket) -> dict:
    """Convert a NormalizedPacket back into the dict shape detect_from_packet expects."""
    return {
        "timestamp": np.timestamp, "protocol": np.protocol, "length": np.length,
        "src_ip": np.src_ip, "dst_ip": np.dst_ip, "src_port": np.src_port, "dst_port": np.dst_port,
        "src_mac": np.src_mac, "dst_mac": np.dst_mac,
        "flag_fin": np.flag_fin, "flag_syn": np.flag_syn, "flag_rst": np.flag_rst,
        "flag_psh": np.flag_psh, "flag_ack": np.flag_ack, "flag_urg": np.flag_urg,
        "arp_op": np.arp_op, "arp_sender_ip": np.arp_sender_ip, "arp_sender_mac": np.arp_sender_mac,
        "arp_target_ip": np.arp_target_ip, "arp_target_mac": np.arp_target_mac,
        "dns_is_response": np.dns_is_response, "dns_transaction_id": np.dns_transaction_id,
        "dns_query_name": np.dns_query_name, "dns_query_type": np.dns_query_type,
        "dns_answers": np.dns_answers, "dns_server_ip": np.dns_server_ip,
    }


def print_friendly_error(err: CaptureError):
    """Print a clearly-labeled, actionable error box instead of a raw traceback."""
    kind = type(err).__name__
    print("\n" + "=" * 70)
    print(f"CAPTURE FAILED: {kind}")
    print("=" * 70)
    print(str(err))
    print("=" * 70 + "\n")


def main():
    parser = argparse.ArgumentParser(description="AI-Hybrid-IDPS live capture")
    parser.add_argument("--interface", type=str, default=None,
                         help="Network interface name or description (e.g. 'Wi-Fi', 'Ethernet'). "
                              "Run --list-interfaces to see exact available options.")
    parser.add_argument("--filter", type=str, default="", help="BPF filter, e.g. 'ip or arp'")
    parser.add_argument("--list-interfaces", action="store_true", help="List interfaces and exit")
    args = parser.parse_args()

    if args.list_interfaces:
        try:
            interfaces = list_interfaces_detailed()
            if not interfaces:
                print("No network interfaces were found.")
                return
            print(f"Found {len(interfaces)} interface(s):\n")
            for i in interfaces:
                if i.name == i.description:
                    print(f"  {i.name}")
                else:
                    print(f"  {i.description}   (internal name: {i.name})")
            print("\nUse either the friendly name or internal name with --interface.")
        except CaptureError as e:
            print_friendly_error(e)
            sys.exit(1)
        return

    # --- Startup checks: fail clearly and early, before opening any socket ---
    print("Starting AI-Hybrid-IDPS live capture...")

    try:
        config = get_config()
    except Exception as e:
        print(f"\nERROR: could not load configuration (config/config.yaml): {e}")
        print("Make sure you're running this from the project root, or that "
              "config/config.yaml exists and is valid YAML.")
        sys.exit(1)

    try:
        init_db()
    except Exception as e:
        print(f"\nERROR: could not initialize the database: {e}")
        print("Check that the 'database/' directory is writable and not locked "
              "by another process.")
        sys.exit(1)

    try:
        engine = HybridDetectionEngine(config)
    except Exception as e:
        print(f"\nERROR: could not initialize the detection engine: {e}")
        print("This is unexpected - the engine is designed to start even with "
              "zero trained models loaded. Please check the traceback above.")
        raise

    models_status = engine.models_status()
    loaded_count = sum(1 for m in models_status.values() if m.get("loaded"))
    print(f"\nDetection engine ready. {loaded_count}/{len(models_status)} ML models loaded.")
    for name, status in models_status.items():
        marker = "OK" if status.get("loaded") else "not trained"
        print(f"  - {name}: {marker}")
    if loaded_count == 0:
        print("\nNOTE: no ML models are trained yet. Signature-based DoS/DDoS "
              "detection, ARP spoofing, DNS spoofing, and port scan detection "
              "are still fully active and do not require trained models.")

    # --- Resolve and validate the requested interface before opening anything ---
    try:
        resolved_interface = resolve_interface(args.interface)
    except InterfaceNotFoundError as e:
        print_friendly_error(e)
        sys.exit(1)
    except CaptureError as e:
        print_friendly_error(e)
        sys.exit(1)

    bpf_filter = args.filter or config["capture"].get("bpf_filter", "")
    prevention_mode = config["prevention"].get("mode", "dry_run")
    dry_run = config["prevention"].get("dry_run", True)
    print(f"\nPrevention mode: {prevention_mode} (dry_run={dry_run})")
    if dry_run:
        print("Real blocking is DISABLED. BLOCK decisions will be logged only - "
              "no firewall rules will be created.")
    else:
        print("*** WARNING: real blocking is ENABLED. BLOCK decisions may create "
              "actual Windows Firewall rules. ***")

    capture = PacketCapture(
        interface=resolved_interface, bpf_filter=bpf_filter,
        promiscuous=config["capture"].get("promiscuous", True),
    )

    def handle_shutdown(signum, frame):
        logger.info("Shutdown signal received, stopping capture...")
        capture.request_stop()

    signal.signal(signal.SIGINT, handle_shutdown)
    signal.signal(signal.SIGTERM, handle_shutdown)

    packet_count = 0

    def on_packet(np: NormalizedPacket):
        nonlocal packet_count
        packet_count += 1
        packet_dict = build_packet_dict(np)
        try:
            # This calls the SAME HybridDetectionEngine.detect_from_packet()
            # used by POST /packet/detect - no separate/simplified path.
            result = engine.detect_from_packet(packet_dict)
            if result["decision"] != "ALLOW":
                logger.warning(
                    f"[{result['decision']}] {result['severity']} risk={result['risk_score']} "
                    f"prevention={result['prevention_status']} "
                    f"proto={result['protocol']} src={np.src_ip} dst={np.dst_ip} "
                    f"reasons={result['reasons']}"
                )
            elif packet_count % 200 == 0:
                logger.info(f"{packet_count} packets processed so far, all ALLOW.")
        except Exception as e:
            logger.error(f"Detection pipeline error on a captured packet: {e}")

    print(f"\nInterface: {resolved_interface or '(Scapy default)'}")
    print(f"BPF filter: {bpf_filter or '(none - capturing all traffic)'}")
    print("Starting live capture. Press Ctrl+C to stop.\n")

    try:
        capture.start(on_packet)
    except NpcapMissingError as e:
        print_friendly_error(e)
        sys.exit(1)
    except PermissionDeniedError as e:
        print_friendly_error(e)
        print("Tip: right-click PowerShell/Command Prompt and choose "
              "'Run as Administrator', then run this command again.")
        sys.exit(1)
    except InterfaceNotFoundError as e:
        print_friendly_error(e)
        sys.exit(1)
    except CaptureStartError as e:
        print_friendly_error(e)
        sys.exit(1)
    except CaptureError as e:
        print_friendly_error(e)
        sys.exit(1)

    print(f"\nLive capture ended. {packet_count} packets processed this session.")


if __name__ == "__main__":
    main()
