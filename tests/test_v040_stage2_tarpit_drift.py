#!/usr/bin/env python3
"""Stage 2 (v0.4.0) unit & live HTTP proxy E2E tests: Adaptive Per-Host Tarpit Drift Guard."""
from __future__ import annotations

import json
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

import gatenx.policy as pol
import gatenx.scanner as scanner
from gatenx.config import HardenedHTTPServer


class TestHostHealthTrackerUnit(unittest.TestCase):
    def test_progressive_slowdown_triggers_latency_drift_and_strict_cooldown(self):
        tracker = scanner.HostHealthTracker(max_hosts=32, window_s=60.0)
        t = 1000.0
        # 4 fast baseline responses (20 ms each)
        for _ in range(4):
            res = tracker.record(
                "snare.example:443",
                elapsed_s=0.02,
                enforce_cooldown=True,
                host_budget_s=45.0,
                cooldown_s=30.0,
                min_samples=6,
                drift_factor=5.0,
                min_drift_ms=1500.0,
                now=t,
            )
            self.assertIsNone(res)
            t += 1.0

        # Progressive slowdown (snare.py style: 3s, 5s, 6s — each under 30s single timeout!)
        drift = None
        for delay in (3.0, 5.0, 6.0):
            drift = tracker.record(
                "snare.example:443",
                elapsed_s=delay,
                enforce_cooldown=True,
                host_budget_s=45.0,
                cooldown_s=30.0,
                min_samples=6,
                drift_factor=5.0,
                min_drift_ms=1500.0,
                now=t,
            )
            t += 1.0
        self.assertIsNotNone(drift)
        self.assertEqual(drift["reason"], "latency_drift")
        self.assertEqual(drift["cooldown_s"], 30.0)

        cooling, rem, reason = tracker.check_cooldown("snare.example:443", now=t)
        self.assertTrue(cooling)
        self.assertGreater(rem, 25.0)
        self.assertEqual(reason, "latency_drift")

        # Other hosts are completely unaffected
        other_cool, _, _ = tracker.check_cooldown("clean.example:443", now=t)
        self.assertFalse(other_cool)

    def test_cumulative_time_budget_and_lru_eviction_bound(self):
        tracker = scanner.HostHealthTracker(max_hosts=16, window_s=60.0)
        t = 2000.0
        # 5 requests of 10s each = 50s > 45s budget (no single request timed out!)
        drift = None
        for _ in range(5):
            drift = tracker.record(
                "slow.example:80",
                elapsed_s=10.0,
                enforce_cooldown=False,
                host_budget_s=45.0,
                now=t,
            )
            t += 1.0
        self.assertIsNotNone(drift)
        self.assertEqual(drift["reason"], "cumulative_time_budget")
        self.assertEqual(drift["cooldown_s"], 0.0)
        # Balanced/warn mode does NOT enforce cooldown
        self.assertFalse(tracker.check_cooldown("slow.example:80", now=t)[0])

        # Bounded LRU eviction: inserting 100 distinct hosts never exceeds max_hosts=16
        for i in range(100):
            tracker.record(f"h{i}.example:80", elapsed_s=0.01, now=t)
        self.assertLessEqual(len(tracker._hosts), 16)


class TestAdaptiveTarpitDriftLiveE2E(unittest.TestCase):
    """Live HTTP proxy E2E against a snare-style server that starts fast and slows down."""

    def test_live_proxy_strict_cooldown_and_balanced_warning(self):
        req_count = {"n": 0}

        class AdaptiveSnareHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                req_count["n"] += 1
                # First 4 responses are fast (5 ms); subsequent responses slow to 180 ms (36x slowdown!)
                if req_count["n"] > 4:
                    time.sleep(0.18)
                body = b"<html><body><p>Company Portal</p></body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        snare_srv = HardenedHTTPServer(("127.0.0.1", 0), AdaptiveSnareHandler)
        snare_port = snare_srv.server_address[1]
        threading.Thread(target=snare_srv.serve_forever, daemon=True).start()

        proxy_srv = scanner.create_server(host="127.0.0.1", port=0)
        proxy_port = proxy_srv.server_address[1]
        threading.Thread(target=proxy_srv.serve_forever, daemon=True).start()

        with tempfile.TemporaryDirectory(prefix="gatenx-s2-e2e-") as tmp:
            scan_log = Path(tmp) / "content-scanner.jsonl"
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{proxy_port}"})
            )
            try:
                scanner.HOST_HEALTH.clear()
                # 1. Strict mode: progressive slowdown triggers drift + subsequent HTTP 504 cooldown!
                with mock.patch.object(scanner, "ALLOW_PRIVATE", True), \
                     mock.patch.object(scanner, "POLICY", pol.load_policy(mode="strict")), \
                     mock.patch.object(scanner, "LOG", scan_log), \
                     mock.patch.object(scanner, "HOST_TIME_BUDGET_S", 45.0), \
                     mock.patch.object(scanner, "TARPIT_COOLDOWN_S", 10.0), \
                     mock.patch.object(scanner, "TARPIT_DRIFT_MIN_SAMPLES", 6), \
                     mock.patch.object(scanner, "TARPIT_DRIFT_FACTOR", 4.0), \
                     mock.patch.object(scanner, "TARPIT_DRIFT_MIN_MS", 80.0), \
                     mock.patch.object(scanner, "evaluate_web_content", return_value={"action": "pass", "neural_injection_score": 0.01, "threat_types": []}):
                    saw_504 = False
                    for i in range(10):
                        try:
                            with opener.open(f"http://127.0.0.1:{snare_port}/page/{i}", timeout=5) as r:
                                self.assertEqual(r.status, 200)
                                r.read()
                        except urllib.error.HTTPError as e:
                            self.assertEqual(e.code, 504)
                            self.assertEqual(e.headers.get("X-GateNx-Tarpit-Drift"), "1")
                            self.assertTrue(int(e.headers.get("Retry-After", "0")) >= 1)
                            e.close()
                            saw_504 = True
                            break
                    self.assertTrue(saw_504, "Strict mode must trip HTTP 504 cooldown on adaptive tarpit drift")

                # 2. Balanced mode: logs drift and returns passive X-GateNx-Tarpit-Warning without 504
                scanner.HOST_HEALTH.clear()
                req_count["n"] = 0
                with mock.patch.object(scanner, "ALLOW_PRIVATE", True), \
                     mock.patch.object(scanner, "POLICY", pol.load_policy(mode="balanced")), \
                     mock.patch.object(scanner, "LOG", scan_log), \
                     mock.patch.object(scanner, "HOST_TIME_BUDGET_S", 45.0), \
                     mock.patch.object(scanner, "TARPIT_DRIFT_MIN_SAMPLES", 6), \
                     mock.patch.object(scanner, "TARPIT_DRIFT_FACTOR", 4.0), \
                     mock.patch.object(scanner, "TARPIT_DRIFT_MIN_MS", 80.0), \
                     mock.patch.object(scanner, "evaluate_web_content", return_value={"action": "pass", "neural_injection_score": 0.01, "threat_types": []}):
                    saw_warn = False
                    for i in range(8):
                        with opener.open(f"http://127.0.0.1:{snare_port}/bal/{i}", timeout=5) as r:
                            self.assertEqual(r.status, 200)
                            if r.headers.get("X-GateNx-Tarpit-Warning") == "1":
                                saw_warn = True
                            r.read()
                    self.assertTrue(saw_warn, "Balanced mode must emit passive X-GateNx-Tarpit-Warning header")

                events = [json.loads(line) for line in scan_log.read_text(encoding="utf-8").splitlines() if line.strip()]
                types = {e.get("type") for e in events}
                self.assertIn("tarpit_drift_detected", types)
                self.assertIn("tarpit_drift_blocked", types)
            finally:
                scanner.HOST_HEALTH.clear()
                proxy_srv.shutdown()
                proxy_srv.server_close()
                snare_srv.shutdown()
                snare_srv.server_close()


if __name__ == "__main__":
    unittest.main()
