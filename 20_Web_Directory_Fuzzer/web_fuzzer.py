"""
Project 20: Multi-Threaded Web Directory & File Fuzzer
Author: Alpa Meherkar
Description: Brute-forces hidden web paths and files using concurrent threads and custom wordlists.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
import requests
import urllib3 # supresses insecure request warnings if testing against self-signed local certs

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

def fuzz_path(base_url: str, path: str, timeout: float) -> dict:
    """
    Sends an HTTP GET request to check if a directory or file exists. 
    """
    url = f"{base_url.rstrip('/')}/{path.lstrip('/')}"
    result = {"url": url, "status_code": None, "error": None}

    try:
        # sending requests without following redirects automatically to capture 301/302 codes
        response = requests.get(url, timeout=timeout, allow_redirects=False, verify=False)
        result["status_code"] = response.status_code
    except requests.exceptions.RequestException:
        pass

    return result

def main():
    parser = argparse.ArgumentParser(description="Multi-Threaded Web Directory & File Fuzzer")
    parser.add_argument("target", help="Target base URL (e.g., http://127.0.0.1:5000)")
    parser.add_argument("-w", "--wordlist", required=True, help="Path to wordlist file containing directories/files")
    parser.add_argument("-t", "--threads", type=int, default=50, help="Number of concurrent threads (default: 50)")
    parser.add_argument("--timeout", type=float, default=2.0, help="Request timeout in seconds (default: 2.0)")

    args = parser.parse_args()

    # loading wordlist
    try:
        with open(args.wordlist, "r", encoding="utf-8") as f:
            paths = [line.strip() for line in f if line.strip() and not line.startswith("#")]
    except FileNotFoundError:
        print(f"[!] Error: Wordlist file '{args.wordlist}' not found.")
        return

    print("\n" + "=" * 60)
    print(f"[*] Starting Web Fuzzing on target: {args.target}")
    print(f"[*] Loading {len(paths)} paths from wordlist: {args.wordlist}")
    print(f"[*] Time Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 60 + "\n")

    found_paths = []
    start_time = datetime.now()

    # executing concurrent requests using ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=args.threads) as executor:
        futures = {executor.submit(fuzz_path, args.target, path, args.timeout): path for path in paths}

        for future in as_completed(futures):
            res = future.result()
            status = res["status_code"]

            # filtering for meaningful status codes (200 OK, 301/302 Redirects, 403 Forbidden)
            if status in [200, 301, 302, 403]:
                found_paths.append(res)
                print(f"[+] Status: {status} | URL: {res['url']}", flush=True)

    duration = datetime.now() - start_time
    print("\n" + "=" * 60)
    print(f"[*] Fuzzing Completed in {duration.total_seconds():.2f} seconds.")
    print(f"[*] Total Discovered Endpoints: {len(found_paths)}")
    print("=" * 60)

if __name__ == "__main__":
    main()