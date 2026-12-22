"""
Project 28: JWT Token Inspector and Auditor
Author: Alpa Meherkar
Description: Application and API authetication security tool that decodes
             JSON Web Tokens (JWTs), inspects headers and payload claims,
             evaluates time-based validity (exp, nbf, iat), and flags
             insecure token configurations and common JWT vulnerabilities.
"""

import base64
from datetime import datetime, timezone
import hashlib
import hmac
import json
import time

class JWTAuditor:
    SENSITIVE_CLAIM_KEYWORDS = (
        "password",
        "passwd",
        "secret",
        "private_key",
        "api_key",
        "apikey",
        "ssn",
        "credit_card",
        "card_number",
        "cvv",
    )

    WEAK_SECRETS = (
        "secret",
        "123456",
        "password",
        "admin",
        "changeme",
        "jwt_secret",
        "supersecret",
    )

    def __init__(self, token, candidate_secret=None):
        self.token = token.strip()
        self.candidate_secret = candidate_secret
        self.header = None
        self.payload = None
        self.signature_b64 = None
        self.raw_parts = []
        self.findings = []

    @staticmethod
    def _b64url_decode_bytes(segment):
        rem = len(segment) % 4
        if rem == 1:
            raise ValueError("Invalid Base64URL segment length.")
        padded = segment + ("=" * ((4 - rem) % 4))
        return base64.urlsafe_b64decode(padded.encode("ascii"))

    def _b64url_decode_json(self, segment, label):
        raw = self._b64url_decode_bytes(segment)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"Malformed JSON in JWt {label}: {exc}") from exc

        if not isinstance(data, dict):
            raise ValueError(f"JWT {label} must decode to a JSON obejct.")
        return data

    @staticmethod
    def _format_epoch(ts):
        if not isinstance(ts, (int, float)):
            return f"{ts} (non-numeric)"
        dt = datetime.fromtimestamp(ts, tz=timezone.utc)
        return dt.strftime("%Y-%m-%d %H:%M:%S UTC")

    def parse(self):
        parts = self.token.split(".")
        self.raw_parts = parts

        if len(parts) not in (2, 3) or not parts[0] or not parts[1]:
            raise ValueError("Token does not look like a valid JWT structure (header.payload[.signature]).")

        self.header = self._b64url_decode_json(parts[0], "header")
        self.payload = self._b64url_decode_json(parts[1], "payload")
        self.signature_b64 = parts[2] if len(parts) == 3 else ""
        
    def _verify_hmac_secret(self, alg, secret):
        if len(self.raw_parts) < 3 or not self.signature_b64:
            return False

        hash_map = {
            "HS256" : hashlib.sha256,
            "HS384" : hashlib.sha384,
            "HS512" : hashlib.sha512,
        }
        digest_mod = hash_map.get(alg.upper())
        if not digest_mod:
            return False 

        signing_input = f"{self.raw_parts[0]}.{self.raw_parts[1]}".encode("ascii")
        expected_mac = hmac.new(secret.encode("utf-8"), signing_input, digest_mod).digest()
        expected_b64 = base64.urlsafe_b64encode(expected_mac).decode("ascii").rstrip("=")
        provided_b64 = self.signature_b64.rstrip("+")
        return hmac.compare_digest(expected_b64, provided_b64)

    def _audit_header_and_sig(self):
        alg = str(self.header.get("alg", "")).strip()
        typ = str(self.header.get("type", "")).strip()

        if not alg:
            self.findings.append(("HIGH", "Missing 'alg' field in JWT header."))
        elif alg.lower() == "none":
            self.findings.append(("CRITICAL", "Algorithm is set to 'none' (unsecured/unsigned token risk)."))
        elif alg.upper() not in ("HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "EdDSA"):
            self.findings.append(("MEDIUM", f"Uncommon or non-standard JWT algorithm: '{alg}'"))

        if typ and typ.upper() != "JWT":
            self.findings.append(("INFO", f"Header 'typ' is {typ} rather then 'JWT'."))
        
        if len(self.raw_parts) == 2 or not self.signature_b64:
            self.findings.append(("HIGH", "JWT has an empty or missing signature segment."))

        if alg.upper().startswith("HS"):
            if self.candidate_secret:
                if self._verify_hmac_secret(alg, self.candidate_secret):
                    self.findings.append(("HIGH", "HMAC signature verified with provided candidate secret."))
                else:
                    self.findings.append(("INFO", "Provided candidate secret did not match HMAC signature."))

                for weak in self.WEAK_SECRETS:
                    if self._verify_hmac_secret(alg, weak):
                        self.findings.append(("CRITICAL", f"Token signed with common weak secret: '{weak}'"))
                        break

    def _audit_claims(self):
        now = time.time()

        if "exp" not in self.payload:
            self.findings.append(("MEDIUM", "Missing 'exp' claim (token never expires automatically).")) 
        else:
            exp = self.payload["exp"]
            if not isinstance(exp, (int, float)):
                self.findings.append(("MEDIUM", "Claim 'exp' is not a valid numeric timestamp."))
            elif exp < now:
                elapsed = int(now - exp)
                self.findings.append(("HIGH", f"Token is EXPIRED ({elapsed}s ago)."))
            else:
                remaining = int(exp - now)
                self.findings.append(("INFO", f"Token is valid, expires in {remaining}s."))

        if "nbf" in self.payload:
            nbf = self.payload["nbf"]
            if isinstance(nbf, (int, float)) and nbf > now:
                wait_sec = int(nbf - now)
                self.findings.append(("MEDIUM", f"Token is not yet valid ('nbf' is {wait_sec}s in the future.)"))

        if "iat" in self.payload and exp in self.payload:
            iat, exp = self.payload["iat"], self.payload["exp"]
            if isinstance(iat, (int, float)) and isinstance(exp, (int,float)) and exp > iat:
                lifetime_days = (exp - iat) /86400
                if lifetime_days > 30:
                    self.findings.append(("LOW", f"Long token lifetime detected ({lifetime_days:.1f} days)."))

        for key in self.payload.keys():
            lower_key = str(key).lower()
            if any(k in lower_key for k in self.SENSITIVE_CLAIM_KEYWORDS):
                self.findings.append(("MEDIUM", f"Potentially sensitive claim key in unencrypted payload: '{key}'"))

    def inspect_and_audit(self):
        self.findings = []
        try: 
            self.parse()
        except ValueError as exc:
            print(f"\n[x] Parse Error: {exc}")
            return

        self._audit_header_and_sig()
        self._audit_claims()

        print("\n" + "=" * 56)
        print("JWT HEADER")
        print("=" * 56)
        print(json.dumps(self.header, indent=2))

        print("\n" + "=" * 56)
        print("JWT PAYLOAD")
        print("=" * 56)
        print(json.dumps(self.payload, indent=2))

        print("\n" + "=" * 56)
        print("STANDARD & TIME-BASED CLAIMS")
        print("=" * 56)
        for claim in ("iss", "sub", "aud", "jti", "iat", "nbf", "exp"):
            if claim in self.payload:
                val = self.payload[claim]
                if claim in ("iat", "nbf", "exp"):
                    print(f"  {claim:<5}: {val}  -->  {self._format_epoch(val)}")
                else:
                    print(f"  {claim:<5}: {val}")

        print(f"  sig  : {self.signature_b64 if self.signature_b64 else '<none'}")

        print("\n" + "=" * 56)
        print("SECURITY AUDIT FINDINGS")
        print("=" * 56)
        if not self.findings:
            print("  [INFO] No obvious issues detected.")
        else:
            for severity, message in self.findings:
                print(f"  [{severity:<8}] {message}")
        print("=" * 56)

        
if __name__ == "__main__":
    raw_token = input("Paste JWT token: ").strip()
    secret_test = input("Optional HMAC secret to test (leave blank to skip): ").strip() or None

    auditor = JWTAuditor(raw_token, candidate_secret=secret_test)
    auditor.inspect_and_audit()