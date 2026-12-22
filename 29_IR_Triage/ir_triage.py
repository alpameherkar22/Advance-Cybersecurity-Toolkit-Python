"""
Project 29: Incident Response Triage & System Artifact Collector
Author: Alpa Meherkar
Description: Defensive incident response utility that collects baseline hosts
             metadata, active network connection snapshots, running process
             lists, and SHA-256 hashes of specified artifact files into a 
             structured triage report.
"""

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import socket
import subprocess
import time


class IRTriageCollector:
    def __init__(self, artifact_paths=None, output_dir="triage_output"):
        self.artifact_paths = artifact_paths or []
        self.output_dir = Path(output_dir)
        self.report = {
            "collected_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "host_info": {},
            "network": {},
            "processes": {},
            "file_hashes": []
        }

    def _run_cmd(self, cmd, timeout=8):
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                errors="replace",
            )
            return {
                "command": " ".join(cmd),
                "returncode": proc.returncode,
                "stdout": proc.stdout.strip(),
                "stderr": proc.stderr.strip(),
            }
        except FileNotFoundError:
            return {"command": " ".join(cmd), "error": "Command not found on system."}
        except subprocess.TimeoutExpired:
            return {"command": " ".join(cmd), "error": f"Timed out after {timeout}s."}
        except Exception as exc:
            return {"command": " ".join(cmd), "error": str(exc)}

    def collect_host_info(self):
        hostname = socket.gethostname()
        try:
            local_ip = socket.gethostbyname(hostname)
        except socket.gaierror:
            local_ip = "unavailable"

        self.report["host_info"] = {
            "hostname": hostname,
            "local_ip": local_ip,
            "os": platform.system(),
            "os_release": platform.release(),
            "os_version": platform.version(),
            "architecture": platform.machine(),
            "python_version": platform.python_version(),
            "user": os.environ.get("USERNAME") or os.environ.get("USER") or "unknown",
            "cwd": os.getcwd(),
            "epoch_time": int(time.time()),
        }

    def collect_network_state(self):
        os_name = platform.system().lower()
        if "windows" in os_name:
            conn_cmd = ["netstat", "-ano"]
            iface_cmd = ["ipconfig", "/all"]
        else:
            conn_cmd = ["netstat", "-tulnp"]
            iface_cmd = ["ip", "addr"]

        self.report["network"] = {
            "connections": self._run_cmd(conn_cmd),
            "interfaces": self._run_cmd(iface_cmd),
        }

    def collect_processes(self):
        os_name = platform.system().lower()
        cmd = ["tasklist", "/FO", "CSV"] if "windows" in os_name else ["ps", "-ef"]
        self.report["processes"] = self._run_cmd(cmd)

    @staticmethod
    def _sha256_file(path_obj):
        digest = hashlib.sha256()
        with path_obj.open("rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                digest.update(chunk)
        return digest.hexdigest()

    def collect_file_hashes(self):
        results = []
        for raw_path in self.artifact_paths:
            cleaned = raw_path.strip().strip('"').strip("'")
            if not cleaned:
                continue
            p = Path(cleaned)
            entry = {"path": str(p), "exists": p.exists()}
            if p.exists() and p.is_file():
                try:
                    stat = p.stat()
                    entry["size_bytes"] = stat.st_size
                    entry["modified_utc"] = datetime.fromtimestamp(
                        stat.st_mtime, tz=timezone.utc 
                    ).strftime("%Y-%m-%d %H:%M:%S UTC")
                    entry["sha256"] = self._sha256_file(p)
                except OSError as exc:
                    entry["error"] = str(exc)
            elif p.exists() and p.is_dir():
                entry["error"] = "Path is a directory; expected a file."
            else:
                entry["error"] = "File not found."
            results.append(entry)

        self.report["file_hashes"] = results

    def save_report(self):
        self.output_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        out_file = self.output_dir / f"triage_report_{stamp}.json"
        with out_file.open("w", encoding="utf-8") as f:
            json.dump(self.report, f, indent=2)
        return out_file

    def run_triage(self):
        print("[*] Collecting host metadata...")
        self.collect_host_info()

        print("[*] Collecting network state...")
        self.collect_network_state()

        print("[*] Collecting process snapshot...")
        self.collect_processes()

        if self.artifact_paths:
            print("[*] Hashing target artifacts...")
            self.collect_file_hashes()

        saved_path = self.save_report()

        info = self.report["host_info"]
        conn_out = self.report["network"]["connections"].get("stdout", "")
        conn_lines = len(conn_out.splitlines()) if conn_out else 0
        proc_out = self.report["processes"].get("stdout", "")
        proc_lines = max(len(proc_out.splitlines()) - 1, 0) if proc_out else 0

        print("\n" + "=" * 58)
        print("INCIDENT RESPONSE TRIAGE SUMMARY")
        print("=" * 58)
        print(f"  Timestamp     : {self.report['collected_at_utc']}")
        print(f"  Host / User   : {info.get('hostname')} ({info.get('local_ip')}) | {info.get('user')}")
        print(f"  OS / Arch     : {info.get('os')} {info.get('os_release')} ({info.get('architecture')})")
        print(f"  Netstat Lines : {conn_lines}")
        print(f"  Process Rows  : {proc_lines}")
        print(f"  Files Hashed  : {len(self.report['file_hashes'])}")
        print(f"  Report Saved  : {saved_path}")
        print("=" * 58)


if __name__ == "__main__":
    raw_files = input(
        "Enter artifact files to hash (comma-seperated, or leave blank): "
    ).strip()
    targets = [item for item in raw_files.split(",") if item.strip()] if raw_files else []

    collector = IRTriageCollector(artifact_paths=targets)
    collector.run_triage()