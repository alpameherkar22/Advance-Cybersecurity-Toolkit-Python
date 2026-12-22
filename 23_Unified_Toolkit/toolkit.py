"""
Project 23: Unified Cybersecurity Toolkit Dashboard (Orchestrator)
Author: Alpa Meherkar
Description: Scalable, modular command center and CLI router for managing and
             executing standalone security modules with process isolation and audit logging
"""

import argparse
from datetime import datetime
import logging
import os
from pathlib import Path
import shlex
import subprocess
import sys

# =========================================================================================
# MODULAR TOOL REGISTERY
# Can add new projects here without touching core logic
# =========================================================================================
TOOL_REGISTRY = {
    "1":{
        "id": "portscan",
        "name": "Multi-Threaded TCP Port Scanner",
        "project": "Project 19",
        "script": "19_TCP_Port_Scanner/port_scanner.py",
        "category": "Network Recon",
        "usage_hint": "<target_ip> --ports 1-1024"
    },
    "2":{
        "id": "arpwatch",
        "name": "Dynamic ARP Spoof Detector",
        "project": "Project 17",
        "script": "17_Dynamic_ARP_Spoof_Detector/arp_detector.py",
        "category": "Network Defense",
        "usage_hint": "--interface eth0"
    },
    "3":{
        "id": "vault",
        "name": "Custom File Encryptor & Storage Vault",
        "project": "Project 18",
        "script": "18_Custom_File_Encryptor/file_vault.py",
        "category": "Cryptography",
        "usage_hint": "--encrypt secret.txt"
    },
    "4":{
        "id": "auditor",
        "name": "Web Security Header & Cookie Auditor",
        "project": "Project 22",
        "script": "22_Head_Auditor/header_auditor.py",
        "category": "Web Security",
        "usage_hint": "https://example.com -o report.json"
    },
    "5":{
        "id": "vulnscan",
        "name": "Automated Vulnerability & Misconfiguration Scanner",
        "project": "Project 24",
        "script": "24_Web_Vuln_Scanner/vuln_scanner.py",
        "category": "Web Security",
        "usage_hint": "https://example.com"
    },
    "6":{
        "id": "intechecker",
        "name": "File Integrity Monitor (FIM)",
        "project": "Project 25",
        "script": "25_File_Integrity_Monitor/fim.py",
        "category": "System Security",
        "usage_hint": "..\25_File_Integrity_Monitor\test_watch -> b / c"
    },
    "7":{
        "id": "netaudit",
        "name": "SSL/TLS Certificate & Cipher Suite Inspector",
        "project": "Project 26",
        "script": "26_SSL_TLS_Auditor/ssl_auditor.py",
        "category": "Network Security",
        "usage_hint": "https://example.com"
    },
    "8":{
        "id": "sniffer",
        "name": "Advanced Packet Sniffer & Protocol Analyzer",
        "project": "Project 27",
        "script": "27_Packet_Sniffer/packet_sniffer.py",
        "category": "Network Security",
        "usage_hint": "[iface] | <bpf_filter> | <count> (e.g., udp port 53, 10)"
    },
    "9":{
        "id": "jwt_auditor",
        "name": "JWT Token Inspector & Auditor",
        "project": "Project 28",
        "script": "28_JWT_Auditor/jwt_auditor.py",
        "category": "Application Security",
        "usage_hint": "[paste JWT token] + (optional)[HMAC secret] to inspect claims & audit flaws"
    },
    "10":{
        "id": "ir_triage",
        "name": "Incident Response Triage & System Artifact Collector",
        "project": "Project 29",
        "script": "29_IR_Triage/ir_triage.py",
        "category": "Incident Response",
        "usage_hint": "Comma-separated file paths to SHA-256 hash (or blank for host/net/proc snapshot)"
    },
    "11":{
        "id": "race_condition_tester",
        "name": "HTTP Race Condition & Concurrency Tester",
        "project": "Project 30",
        "script": "30_Race_Condition_Tester/race_tester.py",
        "category": "Web Security",
        "usage_hint": "Target URL, HTTP method, concurrency count, and optional request body"
    }
}

# resolving base directory dynamically so toolkit works from any working path
ROOT_DIR = Path(__file__).resolve().parent.parent
LOG_DIR = ROOT_DIR/"logs"
LOG_DIR.mkdir(exist_ok=True)

# configuring centralized audit logging
logging.basicConfig(
    filename=LOG_DIR / "toolkit_audit.log",
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)

class ToolkitOrchestrator:
    """ 
    Manages module discovery, health checks, process execution, and CLI routing.
    """
    def __init__(self, registry: dict):
        self.registry = registry

    def check_module_health(self, script_name: str) -> tuple[bool, Path]:
        """
        Verifies whether the target module exists in the toolkit directory
        """
        script_path = ROOT_DIR / script_name
        return script_path.is_file(), script_path

    def display_banner(self):
        """
        Renders command center headers.
        """
        os.system("cls" if os.name == "nt" else "clear")
        print("=" * 72)
        print("   ADVANCED CYBERSECURITY TOOLKIT // UNIFIED COMMAND CENTER (v1.0)")
        print(f"   Operator: Alpa Meherkar | Python {sys.version.split()[0]} | OS: {os.name.upper()}")
        print("=" * 72)

    def display_menu(self):
        """
        Displays registered tools along with real-time availability status.
        """
        print("\n [ REGISTERED SECURITY MODULES ]\n")
        print(f"{'KEY':<5} {'ALIAS':<10} {'PROJECT':<12} {'STATUS':<10} {'MODULE NAME'}")
        print("-" * 72)

        for key, tool in self.registry.items():
            exists, _ = self.check_module_health(tool["script"])
            status = "[READY]" if exists else "[MISSING]"
            print(f" [{key}] {tool['id']:<10} {tool['project']:<10} {status:<10} {tool['name']}")

        print("-" * 72)
        print(" [H] Inspect Module Help (--help)")
        print(" [L] View Recent Audit Logs")
        print(" [Q] Exit Toolkit\n")

    def execute_module(self, tool: dict, raw_args: list[str]):
        """
        Execute a module in an isolated subprocess with live stdout/stderr streaming.
        """
        exists, script_path = self.check_module_health(tool["script"])

        if not exists:
            print(f"\n[!] Error: Module file '{tool['script']}' not found at {script_path}")
            logging.error(f"Missing module execution attempted: {tool['script']}")
            return

        cmd = [sys.executable, str(script_path)] + raw_args
        print("\n" + "=" * 72)
        print(f"[*] Launching {tool['project']}: {tool['name']}")
        print(f"[*] Command : {' '.join(shlex.quote(c) for c in cmd)}")
        print("=" * 72 + "\n")

        logging.info(f"STARTED | Module={tool['id']} ({tool['script']}) | Args={raw_args}")
        start_time = datetime.now()

        try:
            # running isolated process while streaming output directly to terminal
            result = subprocess.run(cmd, check=False)
            duration = (datetime.now() - start_time).total_seconds()

            print("\n" + "-" * 72)
            print(f"[*] Module exited with code {result.returncode} in {duration:.2f}s")
            print('-' * 72)
            logging.info(f"FINISHED | Module={tool['id']} | ExitCode={result.returncode} | Duration:{duration:.2f}s")

        except KeyboardInterrupt:
            print("\n\n[!] Execution interrupted by operator (SIGINT). Returning to dashboard...")
            logging.warning(f"INTERRUPTED | Module={tool['id']} aborted by user.")
        except Exception as e:
            print(f"\n[!] Critical execution failure: {e}")
            logging.error(f"FAILED | Module={tool['id']} | Error: {e}")

    def view_recent_logs(self, lines: int = 10):
        """
        Displays the last N lines from centralized audit log.
        """
        log_file = LOG_DIR / "toolkit_audit.log"
        print("\n--- [ RECENT AUDIT LOGS ] ---")
        if not log_file.exists():
            print("No audit logs recorded yet.")
            return

        with open(log_file, "r", encoding="utf-8") as f:
            entries = f.readlines()[-lines:]
            for line in entries:
                print(" ", line.strip())

    def interactive_loop(self):
        """
        Main interactive event loop.
        """
        while True:
            self.display_banner()
            self.display_menu()
            choice = input("toolkit> Select option: ").strip()

            if choice.upper() == "Q":
                print("\n[*] Shutting down Unified Toolkit Dashboard. Stay secured!")
                break

            elif choice.upper() == "L":
                self.view_recent_logs()
                input("\nPress Enter to return to dashboard...")

            elif choice.upper() == "H":
                mod_key = input("Enter module key [1-4] to inspect flags: ").strip()
                if mod_key in self.registry:
                    self.execute_module(self.registry[mod_key], ["--help"])
                else:
                    print("[!] Invalid module key.")
                input("\nPress Enter to return to dashboard...")

            elif choice in self.registry:
                tool = self.registry[choice]
                print(f"\nSelected: {tool['name']} ({tool['script']})")
                print(f"Example args: {tool['usage_hint']}")
                user_args = input("Enter arguments (or leave blank for default/help):").strip()

                # parsing shellstyle arguments safely (handles quoted paths/URLs)
                parsed_args = shlex.split(user_args) if user_args else []
                self.execute_module(tool, parsed_args)
                input("\nPress Enter to return to dashboard...")

            else:
                print("\n[!] Invalid selection.")
                input("Press Enter to continue...")

    def run_cli_passthrough(self, alias: str, passthrough_args: list[str]):
        """
        Routes directs CLI flags straight to the matching module alias.
        """
        for tool in self.registry.values():
            if tool['id'].lower() == alias.lower():
                self.execute_module(tool, passthrough_args)
                return
        print(f"[!] Unknown module alias '{alias}'. Available aliases: {[t['id'] for t in self.registry.values()]}")

def main():
    orchestrator = ToolkitOrchestrator(TOOL_REGISTRY)

    # checking if operator invoked direct CLI mode: python toolkit.py --run <alias> [module_args...]
    if len(sys.argv) > 1 and sys.argv[1] in ("--run", "-r"):
        if len(sys.argv) < 3:
            print("Usage: python toolkit.py --run <module_alias> [module_args...]")
            sys.exit(1)
        alias = sys.argv[2]
        module_args = sys.argv[3:]
        orchestrator.run_cli_passthrough(alias, module_args)
    else:
        # default to interactive command center
        orchestrator.interactive_loop()

if __name__ == "__main__":
    main()