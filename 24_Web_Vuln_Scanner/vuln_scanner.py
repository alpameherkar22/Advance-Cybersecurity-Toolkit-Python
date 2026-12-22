"""
Project 24: Automated Vulnerability & Misconfiguration Scanner
Author: Alpa Meherkar
Description: Active Web application security auditor that parses HTML forms for missing
             anti-CSRF tokens, probes for exposed configuration files, and tests URL
             parameters for unescaped reflected input vectors.
"""

import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse, parse_qs

class WebVulnScanner:
    def __init__(self, target_url):
        self.target_url = target_url
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) SecurityAuditor/1.0"
        })

    def audit_sensitive_files(self):
        """
        Probes for common sensitive files and configuration leaks.
        """
        print(f"[*] Starting Sensitive File & Config Scan on: {self.target_url}")

        sensitive_paths = [
            ".env",
            ".git/config",
            "config.json",
            "backup.zip",
            "robots.txt",
            "composer.json"
        ]

        for path in sensitive_paths:
            full_url = urljoin(self.target_url, path)
            try:
                response = self.session.get(full_url, timeout=5, allow_redirects=False)
                if response.status_code == 200:
                    # filtering out soft 404s where a custom 200 error page is returned
                    if len(response.text) > 0 and "text/html" not in response.headers.get("Content-Type", ""):
                        print(f"    [!] EXPOSED: {full_url} (Status: 200 OK)")
                    else:
                        print(f"    [-] Potentially soft 404: {full_url}")
                elif response.status_code == 403:
                    print(f"    [+] Protected/Forbidden: {full_url} (Status: 403)")
            except requests.RequestException as e:
                print(f"    [x] Error connecting to {full_url}: {e}")

    def audit_forms(self, page_url):
        """
        Parses HTML forms to check for missing anti-CSRF tokens and insecure methods.
        """
        print(f"\n[*] Scanning forms on: {page_url}")
        try:
            res = self.session.get(page_url, timeout=5)
            soup = BeautifulSoup(res.text, 'html.parser')
            forms = soup.find_all('form')

            print(f"    [+] Found {len(forms)} form(s) on target page.")

            for idx, form in enumerate(forms, start=1):
                action = form.get('action', '')
                method = form.get('method', 'get').lower()
                form_url = urljoin(page_url, action)

                print(f"    --- Form #{idx} ---")
                print(f"        Action: {form_url or 'Self'}")
                print(f"        Method: {method.upper()}")

                if method == 'get':
                    print("        [!] Warning: Form uses GET method. Sensitive data may be exposed in URL history.")

                # checking for anti-CSRF token fields
                inputs = form.findall('input')
                has_csrf = False
                for inp in inputs:
                    name = inp.get('name', '').lower()
                    if any(token_keyword in name for token_keyword in ['csrf', 'token', 'authenticity', 'nonce']):
                        has_csrf = True
                        break
                if has_csrf:
                    print("        [OK] Anti-CSRF token-like field detected.")
                else:
                    print("        [!] Vulnerability Note: No obvious anti-CSRF token detected in form inputs.")
            
        except requests.RequestException as e:
            print(f"    [x] Failed to fetch page for form analysis: {e}")

    def audit_reflected_params(self):
        """
        Tests URL parameters for potential reflection points.
        """
        print(f"\n[*] Auditing URL parameters for reflection...")
        parsed_url = urlparse(self.target_url)
        params = parse_qs(parsed_url.query)

        if not params:
            print("    [-] No query parameters found in base URL to test reflection.")
            return

        test_payload ="<script>alert(1)</script>"
        for param in params:
            print(f"    [+] Testing parameter: '{param}'")
            # constructing test URL with payload
            test_query = parsed_url._replace(query=f"{param}={test_payload}")
            test_url = test_query.geturl()

            try: 
                res = self.session.get(test_url, timeout=5)
                if test_payload in res.text:
                    print(f"        [!] REFLECTED: Payload reflected unescaped in response for parameter '{param}'!")
                else:
                    print(f"        [OK] Parameter appears properly handled or sanitized.")
            except requests.RequestException as e:
                print(f"        [x] Request failed: {e}")

    def run_scanner(self):
        self.audit_sensitive_files()
        self.audit_forms(self.target_url)
        self.audit_reflected_params()

if __name__ == "__main__":
    target = input("Enter target URL (e.g., http://example.com):").strip()
    scanner = WebVulnScanner(target)
    scanner.run_scanner()