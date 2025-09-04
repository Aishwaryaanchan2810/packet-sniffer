#!/usr/bin/env python3
"""
sniffer.py
A small Windows-friendly packet sniffer using Scapy.
"""

from datetime import datetime
import argparse
from scapy.all import sniff, wrpcap, get_if_list, IP, TCP, UDP, Raw, conf

def list_ifaces():
    print("Available interfaces:")
    for i in get_if_list():
        print("  ", i)

def packet_summary(pkt):
    t = datetime.fromtimestamp(getattr(pkt, "time", datetime.now().timestamp())).isoformat()
    if IP in pkt:
        s = pkt[IP].src
        d = pkt[IP].dst
        line = f"{t} {s} -> {d}"
        if TCP in pkt:
            flags = pkt.sprintf("%TCP.flags%")
            line += f"  TCP {pkt[TCP].sport}->{pkt[TCP].dport} flags={flags}"
        elif UDP in pkt:
            line += f"  UDP {pkt[UDP].sport}->{pkt[UDP].dport}"
            if pkt[UDP].sport == 53 or pkt[UDP].dport == 53:
                line += " (DNS?)"
        if Raw in pkt:
            try:
                sample = bytes(pkt[Raw])[:64].decode(errors="ignore").replace("\n", " ")
                if sample:
                    line += " | " + sample
            except Exception:
                pass
        return line
    return f"{t} Non-IP: {pkt.summary()}"

def main():
    ap = argparse.ArgumentParser(description="Scapy packet sniffer (Windows-friendly)")
    ap.add_argument("--list-ifaces", action="store_true", help="List interfaces and exit")
    ap.add_argument("--iface", help="Interface name (e.g. 'Wi-Fi')")
    ap.add_argument("--bpf", help="BPF filter, e.g. \"tcp port 80 or udp port 53\"")
    ap.add_argument("--count", type=int, default=0, help="Number of packets (0=∞)")
    ap.add_argument("--pcap", help="Save captured packets to file")
    args = ap.parse_args()

    if args.list_ifaces:
        list_ifaces()
        return

    conf.use_pcap = True
    captured = []

    def cb(pkt):
        summary = packet_summary(pkt)
        print(summary)
        captured.append(pkt)
        with open("packet_log.txt", "a", encoding="utf-8") as f:
            f.write(summary + "\n")

    sniff_kwargs = dict(prn=cb, store=False)
    if args.iface: sniff_kwargs["iface"] = args.iface
    if args.bpf: sniff_kwargs["filter"] = args.bpf
    if args.count: sniff_kwargs["count"] = args.count

    print("🔎 Capturing packets... (Ctrl+C to stop)")
    sniff(**sniff_kwargs)

    if args.pcap and captured:
        wrpcap(args.pcap, captured)
        print(f"✅ Saved {len(captured)} packets to {args.pcap}")

if __name__ == "__main__":
    main()
