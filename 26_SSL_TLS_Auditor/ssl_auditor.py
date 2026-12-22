"""
Project 26: SSL/TLS Certificate & Cipher Suite Inspector
Author: Alpa Meherkar
Description: Network and web transport security auditor that inspects TLS
             handshakes, X.509 certificate validity and expiration dates,
             Subject Alternative Names (SANs), and negotiate protocol/cipher
             strength for target hosts.
"""

from datetime import datetime, timezone
import socket
import ssl

class SSLTLSAuditor:
    WEAK_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}
    WEAK_CIPHER_KEYWORDS = {"RC4", "3DES", "DES", "MD5", "NULL", "EXPORT", "ANON"}

    def __init__(self, host, port=443, timeout=5.0, expiry_warn_days=30):
        self.host = self._normalize_host(host)
        self.port = port
        self.timeoout = timeout
        self.expiry_warn_days = expiry_warn_days

    @staticmethod
    def _normalize_host(raw_host):
        cleaned = raw_host.strip()
        for prefix in ("https://", "http://"):
            if cleaned.lower().startswith(prefix):
                cleaned = cleaned[len(prefix):]
        cleaned = cleaned.split("/")[0]
        if ":" in cleaned:
            cleaned = cleaned.split(":")[0]
        return cleaned

    @staticmethod
    def _parse_cert_time(date_str):
        return datetime.strptime(date_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)

    @staticmethod
    def _extract_common_name(name_tuple):
        for rdn in name_tuple or ():
            for attr_type, attr_value in rdn:
                if attr_type == "commonname":
                    return attr_value
        return "N/A"

    @staticmethod
    def _extract_sans(cert):
        sans = []
        for entry_type, value in cert.get("subjectAltName", []):
            if entry_type == "DNS":
                sans.append(value)
        return sans

    def audit(self):
        if not self.host:
            print("[x] Target host cannot be empty.")
            return

        print(f"\n[*] Starting SSL/TLS Audit on {self.host}:{self.port}...")
        findings = []

        context = ssl.create_default_context()
        cert = None
        protocol_version = None
        cipher_info = None

        try:
            with socket.create_connection((self.host, self.port), timeout=self.timeoout) as sock:
                with context.wrap_socket(sock, server_hostname=self.host) as ssock:
                    cert = ssock.getpeercert()
                    protocol_version = ssock.version()
                    cipher_info = ssock.cipher()

        except ssl.SSLCertVerificationError as e:
            findings.append(("CRITICAL", f"Certificate Verification failed: {e}"))
            # fallback unverified handshake to still inspect offered cert details if needed
            unverified_ctx = ssl.create_default_context()
            unverified_ctx.check_hostname = False
            unverified_ctx.verify_mode = ssl.CERT_NONE
            try:
                with socket.create_connection((self.host, self.port), timeout=self.timeoout) as sock:
                    with unverified_ctx.wrap_socket(sock, server_hostname=self.host) as ssock:
                        cert = ssock.getpeercert()
                        protocol_version = ssock.version()
                        cipher_info = ssock.cipher()

            except OSError as inne_err:
                print(f"[x] Connection failed during fallback inspection: {inne_err}")
                return
            
        except (socket.timeout, socket.gaierror, OSError) as e:
            print(f"[x] Connection error: {e}")
            return

        print(f"    Protocol Version: {protocol_version or 'Unknown'}")
        if cipher_info:
            cipher_name, chipher_proto, cipher_bits = cipher_info
            print(f"    Cipher Suite      : {cipher_name} {cipher_bits}-bit")
        else:
            cipher_name, cipher_bits = "Unknown", 0

        if protocol_version in self.WEAK_PROTOCOLS:
            findings.append(("HIGH", f"Weak or deprecated TLS protocol negotiated: {protocol_version}"))
        elif protocol_version in ("TLSv1.2", "TLSv1.3"):
            findings.append(("INFO", f"Modern TLS protocol in use: {protocol_version}"))

        if any(k in cipher_name.upper() for k in self.WEAK_CIPHER_KEYWORDS):
            findings.append(("HIGH", f"Weak cipher keyword detected in suite: {cipher_name}"))
        if isinstance(cipher_bits, int) and cipher_bits < 128:
            findings.append(("HIGH", f"Low cipher key strength ({cipher_bits} bits)"))

        if cert:
            subject_cn = self._extract_common_name(cert.get("subject"))
            issuer_cn = self._extract_common_name(cert.get("issuer"))
            sans = self._extract_sans(cert)
            not_after_raw = cert.get("notAfter")

            print(f"    Subject CN       : {subject_cn}")
            print(f"    Issuer CN        : {issuer_cn}")
            print(f"    SANs             : {', '.join(sans) if sans else 'None'}")
            print(f"    Valid Until      : {not_after_raw or 'Unknown'}")

            if not_after_raw:
                expires_at = self._parse_cert_time(not_after_raw)
                now_utc = datetime.now(timezone.utc)
                days_left = (expires_at - now_utc).days

                if days_left < 0:
                    findings.append(("CRITICAL", f"Certificate expired {abs(days_left)} day(s) ago"))
                elif days_left <= self.expiry_warn_days:
                    findings.append(("MEDIUM", f"Certificate expires soon ({days_left} day(s) remaining)"))
                else:
                    findings.append(("INFO", f"Certificate valid ({days_left} day(s) remaining)"))

        else:
            findings.append(("MEDIUM", "No parsed peer certificate dictionary returned"))

        print("\n[*] Audit Findings:")
        for severity, message in findings:
            print(f"    [{severity}] {message}")


if __name__ == "__main__":
    target = input("Enter target host or URL (e.g., example.com): ").strip()
    port_input = input("Enter port (default 443): ").strip()
    port = int(port_input) if port_input else 443

    auditor = SSLTLSAuditor(target, port=port)
    auditor.audit()