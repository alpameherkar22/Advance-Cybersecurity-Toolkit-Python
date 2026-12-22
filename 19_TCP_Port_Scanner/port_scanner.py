"""
Project 19: Multi-Threaded TCP Port Scanner & Service Fingerprinter
Author: Alpa Meherkar
Description: Scans target TCP ports concurrently using socket connections and grabs banner.
"""

import argparse
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

def grab_banner(s: socket.socket, port: int) -> str:
    """
    Attempts to recieve a welcome banner from an open service.
    """
    try:
        # setting a short timeout for waiting data
        s.settimeout(2.0)

        # sending a basic request (helps trigger a response banner for HTTP)
        if port in [80, 8080, 443]:
            s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")

        banner = s.recv(1024).decode("utf-8", errors="ignore").strip()
        return banner if banner else "No banner recieved"
    except Exception:
        return "Banner grab failed / silent service"

def scan_port(target_ip: str, port: int) -> dict:
    """
    Attempts to establish TCP connection to a specific port.
    """ 
    result = {"port": port, "status": "closed", "banner": "" }

    try:
        # creating a standard IPv4 TCP socket
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(1.0) # 1-second timeout for fast scanning

            # attempting connection
            conn_result = s.connect_ex((target_ip, port))

            if conn_result == 0:
                result["status"] = "open"
                # grabbing service banner if the port is open
                result["banner"] = grab_banner(s, port)

    except Exception as e:
        result["status"] = f"error: {e}"

    return result

def main():
    parser = argparse.ArgumentParser(description="Multi-Threaded TCP Port Scanner & Service Fingerprinter")
    parser.add_argument("target", help="Target IP address or domain to scan")
    parser.add_argument("-p", "--ports", default="1-1024", help="Port range to scan (e.g., 1-1024 or 80, 443, 22)")
    parser.add_argument("-t", "--threads", type=int, default=100, help="Number of concurrent threads (default: 100)")

    args = parser.parse_args()

    # resolving target hostname to IP
    try:
        target_ip = socket.gethostbyname(args.target)
    except socket.gaierror:
        print(f"[!] Error: Unable to resolve hostname '{args.target}")
        return

    # parsing port range
    ports = []
    if '-' in args.ports:
        start, end = map(int, args.ports.split("-"))
        ports = range(start, end + 1)
    else:
        ports = [int(p.strip()) for p in args.ports.split(",")]

    print("\n" + "=" * 60)
    print(f"[*] Starting TCP Scan on Target: {target_ip}")
    print(f"[*] Time Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 60 + "\n")

    open_ports = []
    start_time = datetime.now()

    # using ThreadPoolExecutor for highspeed multi-Threaded scanning
    with ThreadPoolExecutor(max_workers=args.threads) as executor:
        futures = {executor.submit(scan_port, target_ip, port): port for port in ports}

        for future in as_completed(futures):
            res = future.result()
            if res["status"] == "open":
                open_ports.append(res)
                print(f"[+] Port {res['port']} OPEN | Banner: {res['banner']}", flush=True)

    duration = datetime.now() - start_time
    print("\n" + "=" * 60)
    print(f"[*] Scan completed in {duration.total_seconds():.2f} seconds.")
    print(f"[*] Total Open Ports Found: {len(open_ports)}")
    print("=" * 60)

if __name__ == "__main__":
    main()