"""
Project 17: Dynamic ARP Spoof Detector & Network MitM Defense Tool
Author: Alpa Meherkar
Description: Listens to local ARP traffic, builds a baseline IP-to-MAC map,
             and detects potential ARP spoofing / Man-in-the-Middle attacks.
""" 

import sys
import time
from scapy.all import sniff, ARP

# dictionary storing trusted IP-to-MAC mappings
trusted_arp_table = {}

def get_mac(ip_address):
    """
    Optional helper if wanting to actively query an IP.
    Note: Sniffer will dynamically learn.
    """
    pass

def process_arp_packet(packet):
    """
    Callback function executed for every captured ARP packet.
    """
    # notice the ARP replies (op == 2)
    # attacker broadcast replies to poison ARP caches
    if packet.haslayer(ARP) and packet[ARP].op == 2:
        real_ip = packet[ARP].psrc
        real_mac = packet[ARP].hwsrc

        # checking if IP already available in the table
        if real_ip in trusted_arp_table:
            # checking if MAC address changed (checking for spoofing)
            if trusted_arp_table[real_ip] != real_mac:
                print("\n" + "!" * 60)
                print(f"[!] ALERT: ARP SPOOFING / MITM ATTACK DETECTED!")
                print(f"[!] Target IP: {real_ip}")
                print(f"[!] Original Trusted MAC: {trusted_arp_table[real_ip]}")
                print(f"[!] New Suspicious MAC:   {real_mac}")
                print("!" * 60 + "\n")
            else:
                print(f"[*] Verified ARP Packet: {real_ip} -> {real_mac}")
        else:
            # learning new IP-MAC pair
            trusted_arp_table[real_ip] = real_mac
            print(f"[+] Baseline Learned: {real_ip} maps to {real_mac}")

def main():
    print("[-] Starting Dynamic ARP Spoof Detector...")
    print("[-] Listening for ARP traffic on local network (Press Ctrl+C to stop)")

    try:
        # sniff network packet filtering specifically for ARP protocol
        # store = 0 prevents memory bloat during long running captures
        sniff(filter="arp", store=False, prn=process_arp_packet)
    except KeyboardInterrupt:
        print("\n[+] Stopping ARP Detector. Stay secure!")
        sys.exit(0)

if __name__ == "__main__":
    main()