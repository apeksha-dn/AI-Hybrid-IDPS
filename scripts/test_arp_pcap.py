import sys
from pathlib import Path
from types import SimpleNamespace
from collections import Counter

# -------------------------------------------------------------------
# Add project root to Python import path
# -------------------------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

# -------------------------------------------------------------------
# Imports
# -------------------------------------------------------------------

from scapy.all import PcapReader, ARP

from detection.arp_detector import ArpSpoofDetector
from database.db import save_spoofing_alert


# -------------------------------------------------------------------
# PCAP location
# -------------------------------------------------------------------

PCAP_PATH = (
    PROJECT_ROOT
    / "data"
    / "raw"
    / "arp"
    / "2 - Spoofed ARP against PC.pcapng"
)


# -------------------------------------------------------------------
# Main test
# -------------------------------------------------------------------

def main():

    # Create your EXISTING ARP detector.
    # We are not modifying arp_detector.py.
    detector = ArpSpoofDetector()

    total_packets = 0
    arp_packets = 0
    total_alerts = 0

    severity_counts = Counter()
    affected_ips = Counter()

    print()
    print("=" * 80)
    print("REAL ARP-SPOOFING PCAP TEST")
    print("=" * 80)

    print()
    print("Project root:")
    print(f"  {PROJECT_ROOT}")

    print()
    print("PCAP:")
    print(f"  {PCAP_PATH}")

    # ----------------------------------------------------------------
    # Check that PCAP exists
    # ----------------------------------------------------------------

    if not PCAP_PATH.exists():

        print()
        print("ERROR: PCAP file was not found.")
        print(f"Expected path: {PCAP_PATH}")
        return

    print()
    print(f"PCAP size: {PCAP_PATH.stat().st_size:,} bytes")

    print()
    print("-" * 80)
    print("Reading packets...")
    print("-" * 80)

    # ----------------------------------------------------------------
    # Read the real PCAP
    # ----------------------------------------------------------------

    with PcapReader(str(PCAP_PATH)) as reader:

        for packet in reader:

            total_packets += 1

            # Only ARP packets are relevant to ArpSpoofDetector.
            if not packet.haslayer(ARP):
                continue

            arp_packets += 1

            arp = packet[ARP]

            # --------------------------------------------------------
            # Build the fields expected by your existing detector.
            #
            # These values come directly from the real PCAP.
            # We are NOT generating fake ARP traffic.
            # --------------------------------------------------------

            normalized = SimpleNamespace(
                protocol="ARP",
                arp_sender_ip=arp.psrc,
                arp_sender_mac=arp.hwsrc,
                arp_op=int(arp.op),
                arp_target_ip=arp.pdst,
                timestamp=float(packet.time),
            )

            # --------------------------------------------------------
            # Run YOUR existing ARP detector
            # --------------------------------------------------------

            alerts = detector.process(normalized)

            # --------------------------------------------------------
            # Process detector alerts
            # --------------------------------------------------------

            for alert in alerts:

                total_alerts += 1

                severity_counts[alert.severity] += 1

                if alert.affected_ip:
                    affected_ips[alert.affected_ip] += 1

                # ----------------------------------------------------
                # Save the REAL detector alert to SQLite.
                #
                # All values come from the real PCAP through the
                # existing ArpSpoofDetector.
                # ----------------------------------------------------

                alert_id = save_spoofing_alert(
                    attack_type=alert.attack_type,
                    source_ip=alert.source_ip,
                    source_mac=alert.source_mac,
                    affected_ip=alert.affected_ip,
                    observed_mac=alert.observed_mac,
                    previous_mac=alert.previous_mac,
                    severity=alert.severity,
                    reason=alert.reason,
                )

                # ----------------------------------------------------
                # Display alert
                # ----------------------------------------------------

                print()
                print("[ARP SPOOF ALERT]")
                print("-" * 80)

                print(f"Database ID:   {alert_id}")
                print(f"Severity:      {alert.severity}")
                print(f"Source IP:     {alert.source_ip}")
                print(f"Source MAC:    {alert.source_mac}")
                print(f"Affected IP:   {alert.affected_ip}")
                print(f"Observed MAC:  {alert.observed_mac}")
                print(f"Previous MAC:  {alert.previous_mac}")
                print(f"Timestamp:     {alert.timestamp}")
                print(f"Reason:        {alert.reason}")

                print()
                print("Database:      SAVED")

    # ----------------------------------------------------------------
    # Final results
    # ----------------------------------------------------------------

    print()
    print("=" * 80)
    print("ARP PCAP DETECTOR RESULTS")
    print("=" * 80)

    print(f"Total packets processed: {total_packets}")
    print(f"ARP packets processed:   {arp_packets}")
    print(f"ARP alerts generated:    {total_alerts}")

    # ----------------------------------------------------------------
    # Severity summary
    # ----------------------------------------------------------------

    print()
    print("Alerts by severity:")
    print("-" * 80)

    if severity_counts:

        for severity, count in sorted(severity_counts.items()):
            print(f"  {severity}: {count}")

    else:

        print("  None")

    # ----------------------------------------------------------------
    # Affected IP summary
    # ----------------------------------------------------------------

    print()
    print("Affected IP addresses:")
    print("-" * 80)

    if affected_ips:

        for ip, count in sorted(affected_ips.items()):
            print(f"  {ip}: {count} alert(s)")

    else:

        print("  None")

    # ----------------------------------------------------------------
    # Final PASS / FAIL
    # ----------------------------------------------------------------

    print()
    print("=" * 80)

    if total_alerts > 0:

        print("RESULT: PASS")
        print()
        print(
            "The existing ArpSpoofDetector detected suspicious ARP "
            "activity in the real ARP-spoofing PCAP."
        )
        print()
        print(
            "The detected alert was also persisted to the SQLite "
            "SpoofingAlert table."
        )
        print()
        print(
            "The alert can now be retrieved through:"
        )
        print(
            "GET /spoofing/status"
        )

    else:

        print("RESULT: FAIL")
        print()
        print(
            "No ARP spoofing alert was generated from the PCAP."
        )

    print("=" * 80)


# -------------------------------------------------------------------
# Entry point
# -------------------------------------------------------------------

if __name__ == "__main__":
    main()