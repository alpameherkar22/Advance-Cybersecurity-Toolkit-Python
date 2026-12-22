"""
Project 21: Mutli-Threaded DNS Subdomain Enumerator
Author: Alpa Meherkar
Description: Brute-forces potential subdomains concurrently using socket resolution.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
import socket

def check_subdomain(domain: str, subdomain: str) -> dict:
    """
    Attempts to resolve a full subdomain (e.g., admin.example.com) to an IP address.
    """
    full_host = f"{subdomain.strip()}.{domain}"
    result = {"host": full_host, "ip": None, "status": "not_found"}

    try:
        # resolving hostname to IPv4 address
        ip_addr = socket.gethostbyname(full_host)
        result["ip"] = ip_addr
        result["status"] = "found"
    except socket.gaierror:
        # hostname does not resolve
        pass
    except Exception:
        pass

    return result

def main():
    parser = argparse.ArgumentParser(description="Mutli-Threaded DNS Subdomain Enumerator")
    parser.add_argument("domain", help="Target root domain (e.g., example.com)")
    parser.add_argument("-w", "--wordlist", required=True, help="Path to the subdomain wordlist file")
    parser.add_argument("-t", "--threads", type=int, default=50, help="Number of concurrent threads (default: 50)")

    args = parser.parse_args()

    # loading wordlist
    try:
        with open(args.wordlist, "r", encoding="utf-8") as f:
            subdomains = [line.strip() for line in f if line.strip() and not line.startswith("#")]
    except FileNotFoundError:
        print(f"[!] Error: Wordlist file '{args.wordlist}' not found.")
        return

    print("\n" + "=" * 60)
    print(f"[*] Starting Subdomain Enumeration for Target: {args.domain}")
    print(f"[*] Loaded {len(subdomains)} subdomains from: {args.wordlist}")
    print(f"[*] Time Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 60 + "\n")

    discovered = []
    start_time = datetime.now()

    # using ThreadPoolExecutor for high-speed concurrent DNS lookups
    with ThreadPoolExecutor(max_workers=args.threads) as executor:
        futures = {executor.submit(check_subdomain, args.domain, sub): sub for sub in subdomains}

        for future in as_completed(futures):
            res = future.result()
            if res["status"] == "found":
                discovered.append(res)
                print(f"[+] Found: {res['host']} ---> {res['ip']}", flush=True)

    duration = datetime.now() - start_time
    print("\n" + "=" * 60)
    print(f"[*] Enumeration Completed in {duration.total_seconds():2f} seconds.")
    print(f"[*] Total Discovered Subdomains: {len(discovered)}")
    print("=" * 60)

if __name__ == "__main__":
    main()