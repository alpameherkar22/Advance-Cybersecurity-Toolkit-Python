"""
Project 30: HTTP Race Condition & Concurrency Tester
Author: Alpa Meherkar
Description: Web application security testing utility that dispatches
             concurrent HTTP requests to evaluate endpoint behavior under
             parallel load, detected response anomalies or race indcators,
             and summarizes status codes and latency metrics.
"""

from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
import statistics
import time
import urllib.error
import urllib.request


class RaceConditionTester:
    def __init__(self, url, method="GET", concurrency=10, timeout=8, data=None, headers=None):
        self.url = url.strip()
        self.method = method.upper().strip() or "GET"
        self.concurrency = max(1, int(concurrency))
        self.timeout = float(timeout)
        self.data = data.encode("utf-8") if isinstance(data, str) and data else None
        self.headers = dict(headers) if headers else {}

    def _send_single_request(self, req_id):
        req = urllib.request.Request(
            self.url,
            data=self.data if self.method in ("POST", "PUT", "PATCH", "DELETE") else None,
            headers=self.headers,
            method=self.method,
        )
        start = time.perf_counter()
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                body = resp.read()
                elapsed_ms = (time.perf_counter() - start) * 1000
                return {
                    "id": req_id,
                    "status": resp.status,
                    "elapsed_ms": elapsed_ms,
                    "length": len(body),
                    "error": None,
                }
        except urllib.error.HTTPError as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000
            body = exc.read() if exc.fp else b""
            return {
                "id": req_id,
                "status": exc.code,
                "elapsed_ms": elapsed_ms,
                "length": len(body),
                "error": f"HTTP {exc.code}",
            }
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000
            return {
                "id": req_id,
                "status": None,
                "elapsed_ms": elapsed_ms,
                "length": 0,
                "error": str(exc),
            }

    def run_burst(self):
        results = []
        burst_start = time.perf_counter()

        with ThreadPoolExecutor(max_workers=self.concurrency) as pool:
            furures = [pool.submit(self._send_single_request, i + 1) for i in range(self.concurrency)]
            for fut in as_completed(furures):
                results.append(fut.result())

        total_ms = (time.perf_counter() - burst_start) * 1000
        results.sort(key=lambda item: item["id"])
        return results, total_ms
    def analyze_and_report(self):
        results, total_ms = self.run_burst()
        status_counts = Counter(r["status"] if r["status"] is not None else "ERROR" for r in results)
        lengths = [r["length"] for r in results if r["error"] is None]
        latencies = [r["elapsed_ms"] for r in results]
        errors = [r["error"] for r in results if r["error"] is not None]

        print("\n" + "=" * 60)
        print("HTTP CONCURRENCY & RACE CONDITION REPORT")
        print("=" * 60)
        print(f"  Target URL      : {self.url}")
        print(f"  Method / Burst  : {self.method} | {self.concurrency} concurrent requests")
        print(f"  Total Wall Time : {total_ms:.2f} ms")
        print(f"  Status Breakdown: {dict(status_counts)}")

        if latencies:
            print(
                f"  Latency (ms)  : min={min(latencies):.2f} | "
                f"avg={statistics.mean(latencies):.2f} | max={max(latencies):.2f}"
            )

        if len(set(lengths)) > 1:
            print(f"  [!] Varied response body sizes detected: {sorted(set(lengths))} bytes")
        elif lengths:
            print(f"  [i] Consistent response body size: {lengths[0]} bytes")

        if errors:
            error_counts = Counter(errors)
            print(f"  [!] Request errors/non-200s: {dict(error_counts)}")

        print("=" * 60)
        for r in results:
            status_label = str(r["status"]) if r["status"] is not None else "ERR"
            extra = f" | {r['error']}" if r["error"] else ""
            print(
                f"  Req #{r['id']:02d} -> Status: {status_label:<4} | "
                f"Time: {r['elapsed_ms']:7.2f} ms | Size: {r['length']} B{extra}"
            )
        print("=" * 60)


if __name__ == "__main__":
    target_url = input("Enter target URL (e.g., https://httpbin.org/get): ").strip()
    http_method = input("HTTP method (GET/POST, default GET): ").strip() or "GET"
    workers_raw = input("Concurrent requests (default 10): ").strip()
    workers = int(workers_raw) if workers_raw.isdigit() else 10
    payload = input("Optional request body (leave blank if none): ").strip() or None

    tester = RaceConditionTester(
        url=target_url,
        method=http_method,
        concurrency=workers,
        data=payload,
    )
    tester.analyze_and_report()