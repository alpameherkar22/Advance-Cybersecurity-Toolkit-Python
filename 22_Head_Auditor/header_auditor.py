"""
Project 22: Automated Web Security Header & Misconfiguration Auditor 
Author: Alpa Meherkar
Description: Audits HTTP response headers for missing security controls and information disclosure.
"""

import argparse
from datetime import datetime
import requests
import urllib3
import json

# supressing insecure request warnings for self-signed certificates
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# essential security headers to check 
SECURITY_HEADERS = {
    "Strict-Transport-Security": "Enforces secure (HTTPS) connections to prevent downgrade attacks.",
    "Content-Security-Policy": "Mitigates Cross-Site Scripting (XSS) and data injection attacks.",
    "X-Frame-Options": "Protect against clickjacking by controlling framing permissions.",
    "X-Content-Type-Options": "Prevent browsers from MIME-sniffing away from the declared content type.",
    "Referrer-Policy": "Controls how referrer information is included with requests.",
    "Permission Policy": "Restricts browser features and APIs (e.g., camera, geolocation)."
}

# leaky headers that reveals server technology
LEAKY_HEADERS = ["Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version"]

def audit_headers(target_url: str, timeout: float) -> dict:
    """
    Sends HTTP GET request and evaluates response headers
    """
    results = {
        "url": target_url,
        "status_code": None,
        "present_headers": {},
        "missing_headers": [],
        "leaky_headers": {},
        "cookies_secure": True,
        "error": None
    }

    try:
        response = requests.get(target_url, timeout=timeout, verify=False, allow_redirects=True)
        results["status_code"] = response.status_code
        headers = response.headers

        # checking security headers
        for header, description in SECURITY_HEADERS.items():
            # case insentitive header check
            found = False
            for h_key in headers:
                if h_key.lower() == header.lower():
                    results["present_headers"][header] = headers[h_key]
                    found = True
                    break
            if not found:
                results["missing_headers"].append(header)

        # checking for leaky headers (information disclosure)
        for leaky in LEAKY_HEADERS:
            for h_key in headers:
                if h_key.lower() == leaky.lower():
                    results["leaky_headers"][h_key] = headers[h_key]

        # checking cookie security flags
        for cookie in response.cookies:
            # checking HttpOnly safety across Python/Requests cookie implementations
            has_http_only = False
            if hasattr(cookie, "has_nonstandard_attr"):
                has_http_only = cookie.has_nonstandard_attr('HttpOnly') or cookie.has_nonstandard_attr('httponly')
            elif hasattr(cookie, "_rest") and cookie._rest:
                has_http_only = any(k.lower() == 'httponly' for k in cookie._rest.keys())

            if not cookie.secure or not has_http_only:
                results["cookies_secure"] = False

    except requests.exceptions.RequestException as e:
        results["error"] = str(e)

    return results

def main():
    parser = argparse.ArgumentParser(description="Automated Web Security Header & Misconfiguration Auditor")
    parser.add_argument("target", help="Target URL to audit (e.g., https://example.com)")
    parser.add_argument("--timeout", type=float, default=5.0, help="Request timeout in seconds (default: 5.0)")
    parser.add_argument("-o", "--output", help="Save audit results to JSON file (e.g., report.json)")

    args = parser.parse_args()

    print("\n" + "=" * 60)
    print(f"[*] Starting Header Audit on Target: {args.target}")
    print(f"[*] Time Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 60 + "\n")

    result = audit_headers(args.target, args.timeout)

    if result["error"]:
        print(f"[!] Error connecting to target: {result['error']}")
        return

    print(f"[+] HTTP Status Code: {result['status_code']}\n")

    print("--- [ PRESENT SECURITY HEADERS ] ---")
    if result["present_headers"]:
        for h, val in result["present_headers"].items():
            print(f"  [✔] {h}: {val}")
    else:
        print("  [-] None found.")

    print("\n--- [ MISSING SECURITY HEADERS ] ---")
    if result["missing_headers"]:
        for h in result["missing_headers"]:
            print(f"  [✘] Missing: {h} -> {SECURITY_HEADERS[h]}")
    else:
        print("  [✔] Excellent! No crucial security headers are missing.")

    print("\n--- [INFORMATION DISCLOSURE (LEAKY HEADERS)] ---")
    if result["leaky_headers"]:
        for h, val in result["leaky_headers"].items():
            print(f"  [!] Exposed: {h}: {val}")
    else:
        print("  [✔] Clean! No obvious server version disclosure headers found.")

    print("\n--- [ COOKIE SECURITY AUDIT ] ---")
    if result["cookies_secure"]:
        print("  [✔] All evaluated cookies have Secure and HttpOnly flags property set.")
    else:
        print("  [!] Warning: One or more cookies are missing Secure or HttpOnly flags!")

    # calculating basic security grade based on missing headers out of total
    total_checked = len(SECURITY_HEADERS)
    missing_count = len(result["missing_headers"])
    score = max(0, int(((total_checked - missing_count) / total_checked) * 100))

    if score >= 80:
        grade = "A (Strong)"
    elif score >= 60:
        grade = "B (Moderate)"
    elif score >= 40:
        grade = "C (Needs Improvement)"
    else:
        grade = "F (Weak / Misconfigured)"

    print("\n" + "=" * 60)
    print(f"[*] Security Header Compliance Score: {score}% | Grade: {grade}")
    print("=" * 60)

    # optional JSON export
    if args.output:
        output_data = {
            "target": args.target,
            "timestamp": datetime.now().isoformat(),
            "status_code": result["status_code"],
            "score": score,
            "grade": grade,
            "present_headers": result["present_headers"],
            "missing_headers": result["missing_headers"],
            "leaky_headers": result["leaky_headers"],
            "cookies_secure": result["cookies_secure"]
        }
        try:
            with open(args.output, "w", encoding="utf-8") as f:
                json.dump(output_data, f, indent=4)
            print(f"\n[+] Audit report successfully exported to: {args.output}")
        except Exception as e:
            print(f"\n[!] Failed to save export file: {e}")

if __name__ == "__main__":
    main()