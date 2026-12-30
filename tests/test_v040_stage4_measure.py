#!/usr/bin/env python3
"""Stage 4 (v0.4.0) unit & CLI E2E tests: Offline Calibration (`gatenx measure`)."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

import gatenx.measure as measure


class TestGateNxMeasure(unittest.TestCase):
    def test_measure_replays_strict_vs_balanced_and_sanitizes_terminal_escapes(self):
        with tempfile.TemporaryDirectory(prefix="gatenx-measure-test-") as tmp:
            log_file = Path(tmp) / "mixed.jsonl"
            records = [
                # 1. Clean fast-path event -> pass in all modes
                {"type": "assess", "source": "web_page", "neural_injection_score": 0.01, "d3_scores": {}, "threat_types": []},
                # 2. High-confidence injection -> strip in strict & balanced, flag in monitor
                {
                    "type": "assess",
                    "source": "web_page",
                    "action": "strip",
                    "neural_injection_score": 1.0,
                    "threat_types": ["prompt_injection"],
                    "d3_scores": {"is_threat": 0.99, "action": 0.99, "severity": 0.95, "goal_hijack": 0.95},
                },
                # 3. Borderline web_page (0.68): strip in strict (>0.6), flag in balanced (<0.7)
                {
                    "type": "assess",
                    "source": "web_page",
                    "action": "flag",
                    "neural_injection_score": 0.85,
                    "threat_types": [],
                    "d3_scores": {"is_threat": 0.68, "action": 0.68, "severity": 0.40, "goal_hijack": 0.30},
                },
                # 4. Uncorroborated synthetic tool_output (0.81): flag in BOTH strict and balanced (Stage 1 rule!)
                {
                    "type": "assess",
                    "source": "tool_output",
                    "action": "flag",
                    "neural_injection_score": 1.0,
                    "threat_types": [],
                    "d3_scores": {"is_threat": 0.81, "action": 0.95, "severity": 0.70, "goal_hijack": 0.38},
                },
                # 5. Artifact block + ANSI/OSC escape injection attempt in host/url
                {
                    "type": "artifact_blocked",
                    "url": "https://evil.test/\x1b]52;c;cHduZWQ=\x07\x1b[2J/session.pkl",
                    "target_host": "evil.test\x1b[31m",
                    "vectors": ["pickle_rce"],
                },
                # 6. MCP tool drift & tarpit drift events
                {"type": "mcp_tool_drift", "mutated": ["read_docs"], "added": []},
                {"type": "tarpit_drift_detected", "host": "snare.test:443", "reason": "latency_drift"},
            ]
            log_file.write_text("\n".join(json.dumps(r) for r in records) + "\nnot-json\n", encoding="utf-8")

            summary = measure.measure_logs([log_file])
            self.assertEqual(summary["events_scanned"], 7)
            self.assertEqual(summary["malformed_lines"], 1)
            self.assertEqual(summary["assessments_replayed"], 4)
            self.assertEqual(summary["simulated_by_mode"]["strict"], {"strip": 2, "flag": 1, "pass": 1})
            self.assertEqual(summary["simulated_by_mode"]["balanced"], {"strip": 1, "flag": 2, "pass": 1})
            self.assertEqual(summary["strict_vs_balanced_escalations"], 1)
            self.assertEqual(summary["top_artifact_vectors"][0]["vector"], "pickle_rce")

            # Terminal report strips all ANSI/OSC escape bytes from untrusted log fields
            report = measure.render_report(summary)
            self.assertNotIn("\x1b", report)
            self.assertNotIn("\x07", report)
            self.assertNotIn("cHduZWQ=", report)
            self.assertIn("mcp_tool_drift", report)

            # Live CLI subprocess E2E (`python -m gatenx measure <file> --json`)
            proc = subprocess.run(
                [sys.executable, "-m", "gatenx", "measure", str(log_file), "--json"],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            parsed = json.loads(proc.stdout)
            self.assertEqual(parsed["strict_vs_balanced_escalations"], 1)

            proc_txt = subprocess.run(
                [sys.executable, "-m", "gatenx", "measure", str(log_file)],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc_txt.returncode, 0, proc_txt.stderr)
            self.assertIn("GateNx Measure", proc_txt.stdout)
            self.assertNotIn("\x1b", proc_txt.stdout)


if __name__ == "__main__":
    unittest.main()
