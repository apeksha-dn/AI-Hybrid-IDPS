from pathlib import Path
from collections import defaultdict
from scapy.all import PcapReader, ARP


PCAP_PATH = Path(
    r"D:\AI-Hybrid-IDPS\data\raw\arp\2 - Spoofed ARP against PC.pcapng"
)


def main():
    total_packets = 0
    arp_packets = 0

    ip_to_macs = defaultdict(set)
    arp_operations = defaultdict(int)

    print(f"Reading: {PCAP_PATH}")
    print("-" * 70)

    with PcapReader(str(PCAP_PATH)) as reader:
        for packet in reader:
            total_packets += 1

            if not packet.haslayer(ARP):
                continue

            arp_packets += 1

            arp = packet[ARP]

            ip_to_macs[arp.psrc].add(arp.hwsrc)
            arp_operations[arp.op] += 1

    print(f"Total packets: {total_packets}")
    print(f"ARP packets:   {arp_packets}")
    print()

    print("ARP operations:")
    for op, count in sorted(arp_operations.items()):
        operation_name = {
            1: "who-has (request)",
            2: "is-at (reply)",
            3: "RARP request",
            4: "RARP reply",
        }.get(op, f"unknown ({op})")

        print(f"  {operation_name}: {count}")

    print()
    print("IP -> MAC mappings observed:")
    print("-" * 70)

    for ip, macs in sorted(ip_to_macs.items()):
        print(f"{ip:<20} -> {', '.join(sorted(macs))}")

    print()
    print("Potential multiple-MAC mappings:")
    print("-" * 70)

    suspicious = False

    for ip, macs in sorted(ip_to_macs.items()):
        if len(macs) > 1:
            suspicious = True
            print(f"{ip:<20} -> {', '.join(sorted(macs))}")

    if not suspicious:
        print("None found.")


if __name__ == "__main__":
    main()