"""
Project 27: Advance Packet Sniffer and Protocol Analyzer
Author: Alpa Meherkar
Description: Network traffic capture and protocol analysis tool built with
             Scapy that dissects packet layers, flags notable protocol/port
             activity, and summarizes traffic counts and top talkers.
"""

from collections import Counter
from datetime import datetime

from scapy.all import ARP, DNS, DNSQR, ICMP, IP, IPv6, Raw, TCP, UDP, sniff

class PacketAnalyzer:
    def __init__(self, iface=None, bpf_filter=None, count=20, timeout=None):
        self.iface = iface or None
        self.bpf_filter = bpf_filter or None
        self.count = count
        self.timeout = timeout
        self.protocol_counts = Counter()
        self.src_ip_counts = Counter()
        self.total_packets = 0

    @staticmethod
    def _tcp_flags_str(tcp_layer):
        flag_map = [
            ("F", "FIN"),
            ("S", "SYN"),
            ("R", "RST"),
            ("P", "PSH"),
            ("A", "ACK"),
            ("U", "URG"),
        ]
        active = [label for char, label in flag_map if char in str(tcp_layer.flags)]
        return "|".join(active) if active else str(tcp_layer.flags)

    @staticmethod
    def _extract_http_hint(payload_bytes):
        try:
            text = payload_bytes.decode("utf-8", errors="ignore")
        except Exception:
            return None

        first_line = text.splitlines()[0] if text.splitlines() else ""
        http_methods = ("GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "HTTP/")
        if first_line.startswith(http_methods):
            host = None
            for line in text.splitlines()[1:]:
                if line.lower().startswith("host:"):
                    host = line.split(":", 1)[1].strip()
                    break
            return f"HTTP {first_line[:60]}" + (f" [Host: {host}]" if host else "")
        return None

    def _analyze_pocket(self, pkt):
        self.total_packets += 1
        timestamp = datetime.now().strftime("%H:%M:%S.%f")[:-3]

        src_ip = None
        dst_ip = None
        proto_label = "OTHER"
        details = ""

        if pkt.haslayer(IP):
            src_ip = pkt[IP].src
            dst_ip = pkt[IP].dst
        elif pkt.haslayer(IPv6):
            src_ip = pkt[IPv6].src
            dst_ip = pkt[IPv6].dst
        elif pkt.haslayer(ARP):
            src_ip = pkt[ARP].psrc
            dst_ip = pkt[ARP].pdst
            proto_label = "ARP"
            op = "is-at" if pkt[ARP].op == 2 else "who-has"
            details = f"{op} {dst_ip} ({pkt[ARP].hwsrc})"

        if src_ip:
            self.src_ip_counts[src_ip] += 1

        if pkt.haslayer(TCP):
            tcp = pkt[TCP]
            proto_label = "TCP"
            flags = self._tcp_flags_str(tcp)
            details = f"{tcp.sport} -> {tcp.dport} [{flags}]"

            if pkt.haslayer(Raw):
                http_hint = self._extract_http_hint(bytes(pkt[Raw].load))
                if http_hint:
                    proto_label = "HTTP"
                    details += f" | {http_hint}"

        elif pkt.haslayer(UDP):
            udp = pkt[UDP]
            proto_label = "UDP"
            details = f"{udp.sport} -> {udp.dport}"

            if pkt.haslayer(DNS) and pkt[DNS].qr == 0 and pkt.haslayer(DNSQR):
                qname = pkt[DNSQR].qname.decode("utf-8", errors="ignore").rstrip(".")
                proto_label = "DNS"
                details += f" | Query: {qname}"

        elif pkt.haslayer(ICMP):
            proto_label = "ICMP"
            details = f"type={pkt[ICMP].type} code={pkt[ICMP].code}"

        self.protocol_counts[proto_label] += 1

        endpoint_info = (
            f"{src_ip} -> {dst_ip}"
            if src_ip and dst_ip
            else pkt.summary()[:60]
        )
        print(f"[{timestamp}] [{proto_label:<4}] {endpoint_info} | {details}")

    def start(self):
        print("\n[*] Starting Packet Sniffer & Protocol Analyzer...")
        if self.iface:
            print(f"    Interface : {self.iface}")
        if self.bpf_filter:
            print(f"    BPF Filter: {self.bpf_filter}")
        print(f"   Count Limit: {self.count if self.count > 0 else 'Unlimited'}")
        print("   Press Ctrl+C to stop early.\n")

        try:
            sniff(
                iface=self.iface,
                filter=self.bpf_filter,
                prn=self._analyze_pocket,
                store=False,
                count=self.count if self.count > 0 else 0,
                timeout=self.timeout, 
            )
        except PermissionError:
            print("[x] Permission denied: Run terminal/IDE as Administrator (or with root privileges) and ensure Npcap is installed.")
            return
        except Exception as e:
            print(f"[x] Sniffing error: {e}")
            return

        self._print_summary()

    def _print_summary(self):
        print("\n" + "=" * 52)
        print("CAPTURE SUMMARY")
        print("=" * 52)
        print(f"Total Packets Captured: {self.total_packets}")

        print("\nBy Protocol:")
        if self.protocol_counts:
            for proto, cnt in self.protocol_counts.most_common():
                print(f"  {proto:<8}: {cnt}")
        else:
            print("  None")

        print("\nTop Source IPs:")
        if self.src_ip_counts:
            for ip, cnt in self.src_ip_counts.most_common():
                print(f"  {ip:<18}: {cnt} pkt(s)")
        else:
            print("  None")
        print("=" * 52)


if __name__ == "__main__":
    iface_in = input("Network interface (leave blank for default): ").strip()
    filter_in = input("BPF filter (optional, e.g., tcp or udp port 53): ").strip()
    count_in = input("Packet count to capture (default 20, 0 for continuous): ").strip()

    try:
        pkt_count = int(count_in) if count_in else 20
    except ValueError:
        pkt_count = 20

    analyzer = PacketAnalyzer(
        iface=iface_in or None,
        bpf_filter=filter_in or None,
        count=pkt_count,
    )
    analyzer.start()