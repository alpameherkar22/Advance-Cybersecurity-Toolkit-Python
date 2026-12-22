"""
Project 25: File Integrity Monitor (FIM)
Author: Alpa Meherkar
Description: Host security monitor that computes SHA-256 baselines for target files
             and directories, persists state to JSON, and detects additions,
             modifications, and deletations across subsequent integrity checks.
"""

from datetime import datetime, timezone
import hashlib
import json
import os

class FileIntegrityMonitor:
    def __init__(self, target_dir, baseline_file="baseline.json"):
        self.target_dir = os.path.abspath(target_dir)
        self.baseline_file = os.path.abspath(baseline_file)

    def _compute_sha256(self, file_path, chunk_size=65536):
        """Computes the SHA-256 hex digest of the file in chunks."""
        hasher = hashlib.sha256()
        with open(file_path, "rb") as f:
            while True:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                hasher.update(chunk)
        return hasher.hexdigest()

    def _collect_snapshot(self):
        """Collects file hashes and metadata across target directory."""
        snapshot = {}
        baseline_abs = self.baseline_file

        for root, dirs, files in os.walk(self.target_dir):
            # skip hidden directories like .git if needed
            dirs[:] = [d for d in dirs if not d.startswith(".")]

            for filename in files:
                full_path = os.path.join(root, filename)
                if os.path.abspath(full_path) == baseline_abs:
                    continue

                rel_path = os.path.relpath(full_path, self.target_dir)
                try:
                    stat_info = os.stat(full_path)
                    snapshot[rel_path] = {
                        "sha256": self._compute_sha256(full_path),
                        "size": stat_info.st_size,
                        "mtime": stat_info.st_mtime,
                    }
                except OSError as e:
                    print(f"[x] Could not read '{rel_path}': {e}")

        return snapshot

    def create_baseline(self):
        """Generates and saves a new baseline JSON file."""
        if not os.path.isdir(self.target_dir):
            print(f"[x] Target directory does not exist: {self.target_dir}")
            return False

        files_data = self._collect_snapshot()
        payload = {
            "created_at": datetime.now(timezone.utc).isoformat(),
            "target_dir": self.target_dir,
            "files": files_data,
        }

        with open(self.baseline_file, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=4)

        print(f"[+] Baseline created with {len(files_data)} file(s) at: {self.baseline_file}")
        return True

    def check_integrity(self):
        """Compares current directory state against the saved baseline."""
        if not os.path.exists(self.baseline_file):
            print(f"[x] Baseline file not found: {self.baseline_file}")
            print("    Run baseline creation first.")
            return

        with open(self.baseline_file, "r", encoding="utf-8") as f:
            baseline_payload = json.load(f)

        expected_files = baseline_payload.get("files", {})
        current_files = self._collect_snapshot()

        added = sorted(set(current_files.keys()) - set(expected_files.keys()))
        deleted = sorted(set(expected_files.keys()) - set(current_files.keys()))
        common = sorted(set(expected_files.keys()) & set(current_files.keys()))

        modified = []
        unchanged = []

        for rel_path in common:
            old_hash = expected_files[rel_path].get("sha256")
            new_hash = current_files[rel_path].get("sha256")
            if old_hash != new_hash:
                modified.append(rel_path)
            else:
                unchanged.append(rel_path)

        print(f"\n[*] Intergrity Check Report for: {self.target_dir}")
        print(f"    Unchanged : {len(unchanged)}")
        print(f"    Modified  : {len(modified)}")
        print(f"    Added     : {len(added)}")
        print(f"    Deleted   : {len(deleted)}")

        for path in modified:
            print(f"    [!] MODIFIED : {path}")
        for path in added:
            print(f"    [+] ADDED    : {path}")
        for path in deleted:
            print(f"    [-] DELETED  : {path}")


if __name__ == "__main__":
    folder = input("Enter directory path to monitor: ").strip()
    mode = input("Choose mode - (b)aseline or (c)heck: ").strip().lower()

    fim = FileIntegrityMonitor(folder)
    if mode in ("b", "baseline"):
        fim.create_baseline()
    elif mode in ("c", "check"):
        fim.check_integrity()
    else:
        print("[!] Invalid mode. Use 'b' to create a baseline or 'c' to check integrity.")