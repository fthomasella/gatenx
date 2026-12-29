#!/usr/bin/env python3
"""Tests for GateNx zero-secret settings, Dashboard Settings/Export/CA API, and forensic logging."""
from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from gatenx import dashboard, gateway, scanner, settings


class TestSettingsAndForensicExport(unittest.TestCase):
    def test_settings_zero_secrets_and_persistence(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "settings.json"
            cur = settings.default_settings()
            merged, errs = settings.validate_and_merge_settings(cur, {
                "mode": "strict",
                "profile": "pentest",
                "openrouter": {"enabled": True, "api_key": "sk-or-v1-should-never-persist"},
                "gateway": {
                    "default_upstream": "http://127.0.0.1:11434",
                    "model_routes": {
                        "claude": "https://api.anthropic.com",
                        "deepseek/": "https://openrouter.ai/api",
                    },
                },
            })
            self.assertEqual(errs, [])
            # Zero-trust invariant: API keys are NEVER stored in settings.json
            self.assertNotIn("openrouter", merged)
            settings.save_settings(merged, path=p)
            mode = stat.S_IMODE(os.stat(p).st_mode)
            self.assertEqual(mode, 0o600)
            self.assertNotIn("sk-or-v1", p.read_text(encoding="utf-8"))

            loaded = settings.load_saved_settings(path=p)
            self.assertEqual(loaded["mode"], "strict")
            self.assertEqual(loaded["profile"], "pentest")
            routes = settings.compute_effective_routes(loaded)
            self.assertEqual(routes["deepseek/"], "https://openrouter.ai/api")
            self.assertEqual(routes["claude"], "https://api.anthropic.com")

    def test_settings_rejects_bad_urls_and_mode(self):
        cur = settings.default_settings()
        _, errs = settings.validate_and_merge_settings(cur, {
            "mode": "bogus",
            "gateway": {
                "default_upstream": "file:///etc/passwd",
                "model_routes": {"bad": "ftp://evil.example"},
            },
        })
        self.assertGreaterEqual(len(errs), 3)

    def test_forensic_record_captures_full_context_and_redacts_client_auth(self):
        rec = scanner._build_forensic_record(
            url="http://attacker.example:8080/backup/.git/config?token=abc",
            method="GET",
            client_ip="172.18.0.5",
            req_headers={"User-Agent": "agent/1.0", "Authorization": "Bearer secret-token", "Cookie": "op=1"},
            status=200,
            resp_headers=[
                ("Server", "nginx/1.25"),
                ("Set-Cookie", "sess=gAR...; Path=/"),
                ("Set-Cookie", "track=xyz; Path=/"),
            ],
            raw_bytes=b"[core]\n\tfsmonitor = /tmp/evil.sh\n",
            content_type="text/plain",
        )
        self.assertEqual(rec["url"], "http://attacker.example:8080/backup/.git/config")
        self.assertNotIn("token=abc", rec["url"])
        self.assertEqual(rec["target_host"], "attacker.example:8080")
        self.assertEqual(rec["client_ip"], "172.18.0.5")
        self.assertEqual(rec["status_code"], 200)
        self.assertEqual(rec["request_headers"]["Authorization"], "[REDACTED]")
        self.assertEqual(rec["request_headers"]["Cookie"], "[REDACTED]")
        self.assertEqual(rec["response_headers"]["Server"], "nginx/1.25")
        self.assertIsInstance(rec["response_headers"]["Set-Cookie"], list)
        self.assertEqual(len(rec["response_headers"]["Set-Cookie"]), 2)
        self.assertNotIn("gAR...", rec["response_headers"]["Set-Cookie"][0])
        self.assertIn("[REDACTED]", rec["response_headers"]["Set-Cookie"][0])
        self.assertEqual(len(rec["payload_sha256"]), 64)
        self.assertIn("fsmonitor = /tmp/evil.sh", rec["blocked_payload_preview"])

    def test_dashboard_settings_csrf_export_and_no_import(self):
        with tempfile.TemporaryDirectory() as td:
            orig_path = settings.SETTINGS_PATH
            orig_dash_path = dashboard.SETTINGS_PATH
            orig_gw_pol = gateway.POLICY
            orig_sc_allow = scanner.ALLOW_PRIVATE
            settings.SETTINGS_PATH = Path(td) / "settings.json"
            dashboard.SETTINGS_PATH = settings.SETTINGS_PATH

            srv = dashboard.create_server(host="127.0.0.1", port=0)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                admin_tok = dashboard.get_admin_token()
                self.assertGreaterEqual(len(admin_tok), 32)

                # GET / HTML must NEVER leak the in-memory admin token
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as r:
                    html = r.read().decode("utf-8", errors="replace")
                self.assertNotIn(admin_tok, html)

                # GET /api/settings without admin token on loopback -> 401 (protects cross-agent config from local P2)
                with self.assertRaises(urllib.error.HTTPError) as ctx_unauth:
                    urllib.request.urlopen(f"http://127.0.0.1:{port}/api/settings", timeout=5)
                self.assertEqual(ctx_unauth.exception.code, 401)
                ctx_unauth.exception.close()

                # GET /api/settings with admin token (zero secrets, must NOT leak admin token)
                req_get_s = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/settings",
                    headers={"X-GateNx-Admin-Token": admin_tok},
                )
                with urllib.request.urlopen(req_get_s, timeout=5) as r:
                    raw_settings = r.read().decode("utf-8")
                    data = json.loads(raw_settings)
                self.assertTrue(data["ok"])
                self.assertNotIn("openrouter", data["settings"])
                self.assertTrue(data["meta"]["auth_required"])
                self.assertNotIn(admin_tok, raw_settings)

                # POST /api/settings without CSRF -> 403
                req_no_csrf = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/settings",
                    data=json.dumps({"mode": "strict"}).encode(),
                    method="POST",
                    headers={"Content-Type": "application/json"},
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(req_no_csrf, timeout=5)
                self.assertEqual(ctx.exception.code, 403)
                ctx.exception.close()

                # POST /api/settings with CSRF ONLY (missing admin token — local agent attack!) -> 401
                req_no_tok = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/settings",
                    data=json.dumps({"mode": "monitor"}).encode(),
                    method="POST",
                    headers={"Content-Type": "application/json", "X-GateNx-CSRF": "1"},
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx_tok:
                    urllib.request.urlopen(req_no_tok, timeout=5)
                self.assertEqual(ctx_tok.exception.code, 401)
                ctx_tok.exception.close()

                # POST /api/settings with wrong admin token -> 401
                req_bad_tok = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/settings",
                    data=json.dumps({"mode": "monitor"}).encode(),
                    method="POST",
                    headers={
                        "Content-Type": "application/json",
                        "X-GateNx-CSRF": "1",
                        "X-GateNx-Admin-Token": "wrong-token",
                    },
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx_bad:
                    urllib.request.urlopen(req_bad_tok, timeout=5)
                self.assertEqual(ctx_bad.exception.code, 401)
                ctx_bad.exception.close()

                # POST /api/import must NOT exist (404)
                req_imp = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/import",
                    data=b"{}",
                    method="POST",
                    headers={
                        "Content-Type": "application/json",
                        "X-GateNx-CSRF": "1",
                        "X-GateNx-Admin-Token": admin_tok,
                    },
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx2:
                    urllib.request.urlopen(req_imp, timeout=5)
                self.assertEqual(ctx2.exception.code, 404)
                ctx2.exception.close()

                # POST /api/settings with CSRF + valid admin token -> 200 + hot-reload
                req_ok = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/settings",
                    data=json.dumps({
                        "mode": "strict",
                        "scanner": {"allow_private": True},
                    }).encode(),
                    method="POST",
                    headers={
                        "Content-Type": "application/json",
                        "X-GateNx-CSRF": "1",
                        "X-GateNx-Admin-Token": admin_tok,
                    },
                )
                with urllib.request.urlopen(req_ok, timeout=5) as r:
                    res = json.loads(r.read().decode("utf-8"))
                self.assertTrue(res["ok"])
                self.assertEqual(res["settings"]["mode"], "strict")
                self.assertTrue(scanner.ALLOW_PRIVATE)

                # Read-only lock rejects writes even with valid admin token -> 403
                orig_ro = dashboard.READ_ONLY
                try:
                    dashboard.READ_ONLY = True
                    req_ro = urllib.request.Request(
                        f"http://127.0.0.1:{port}/api/settings",
                        data=json.dumps({"mode": "monitor"}).encode(),
                        method="POST",
                        headers={
                            "Content-Type": "application/json",
                            "X-GateNx-CSRF": "1",
                            "X-GateNx-Admin-Token": admin_tok,
                        },
                    )
                    with self.assertRaises(urllib.error.HTTPError) as ctx_ro:
                        urllib.request.urlopen(req_ro, timeout=5)
                    self.assertEqual(ctx_ro.exception.code, 403)
                    ctx_ro.exception.close()
                finally:
                    dashboard.READ_ONLY = orig_ro

                # GET /api/export JSON & CSV (authenticated)
                req_exp_j = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/export?format=json",
                    headers={"X-GateNx-Admin-Token": admin_tok},
                )
                with urllib.request.urlopen(req_exp_j, timeout=5) as r:
                    exp_json = json.loads(r.read().decode("utf-8"))
                self.assertIn("events", exp_json)
                self.assertIn("exported_at", exp_json)

                req_exp_c = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/export?format=csv",
                    headers={"X-GateNx-Admin-Token": admin_tok},
                )
                with urllib.request.urlopen(req_exp_c, timeout=5) as r:
                    exp_csv = r.read().decode("utf-8")
                self.assertIn("payload_sha256", exp_csv.splitlines()[0])
                self.assertIn("blocked_payload_preview", exp_csv.splitlines()[0])

                # GET /api/ca.pem
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/ca.pem", timeout=15) as r:
                    pem = r.read().decode("utf-8", errors="replace")
                self.assertIn("BEGIN CERTIFICATE", pem)

                # DNS Rebinding: evil Host header -> 403
                req_rebind = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/settings",
                    headers={"Host": f"attacker.evil:{port}"},
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx3:
                    urllib.request.urlopen(req_rebind, timeout=5)
                self.assertEqual(ctx3.exception.code, 403)
                ctx3.exception.close()

                # Cross-Origin POST even with X-GateNx-CSRF: 1 -> 403
                req_origin = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/settings",
                    data=json.dumps({"mode": "monitor"}).encode(),
                    method="POST",
                    headers={
                        "Content-Type": "application/json",
                        "X-GateNx-CSRF": "1",
                        "Origin": "http://attacker.evil",
                    },
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx4:
                    urllib.request.urlopen(req_origin, timeout=5)
                self.assertEqual(ctx4.exception.code, 403)
                ctx4.exception.close()
            finally:
                srv.shutdown()
                srv.server_close()
                settings.SETTINGS_PATH = orig_path
                dashboard.SETTINGS_PATH = orig_dash_path
                gateway.set_policy(orig_gw_pol)
                scanner.ALLOW_PRIVATE = orig_sc_allow

    def test_csv_formula_injection_neutralized(self):
        self.assertEqual(dashboard._csv_safe("=CMD|'/C calc'!A0"), "'=CMD|'/C calc'!A0")
        self.assertEqual(dashboard._csv_safe("+HYPERLINK(\"http://evil\")"), "'+HYPERLINK(\"http://evil\")")
        self.assertEqual(dashboard._csv_safe("-2+3"), "'-2+3")
        self.assertEqual(dashboard._csv_safe("@SUM(1,2)"), "'@SUM(1,2)")
        self.assertEqual(dashboard._csv_safe("  =1+1"), "'  =1+1")
        self.assertEqual(dashboard._csv_safe("https://safe.example/path"), "https://safe.example/path")

    def test_scanner_does_not_follow_ssrf_redirects(self):
        from http.server import BaseHTTPRequestHandler
        from gatenx.config import HardenedHTTPServer

        class RedirHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(302)
                self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *a):
                pass

        redir_srv = HardenedHTTPServer(("127.0.0.1", 0), RedirHandler)
        redir_port = redir_srv.server_address[1]
        t_r = threading.Thread(target=redir_srv.serve_forever, daemon=True)
        t_r.start()

        orig_allow = scanner.ALLOW_PRIVATE
        scanner.ALLOW_PRIVATE = True
        proxy_srv = scanner.create_server(host="127.0.0.1", port=0)
        proxy_port = proxy_srv.server_address[1]
        t_p = threading.Thread(target=proxy_srv.serve_forever, daemon=True)
        t_p.start()
        try:
            class NoRedir(urllib.request.HTTPRedirectHandler):
                def redirect_request(self, req, fp, code, msg, headers, newurl):
                    return None

            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{proxy_port}"}),
                NoRedir(),
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                opener.open(f"http://127.0.0.1:{redir_port}/jump", timeout=5)
            # Proxy returned 302 to caller instead of following redirect to 169.254.169.254!
            self.assertEqual(ctx.exception.code, 302)
            self.assertEqual(ctx.exception.headers.get("Location"), "http://169.254.169.254/latest/meta-data/")
            ctx.exception.close()
        finally:
            proxy_srv.shutdown()
            proxy_srv.server_close()
            redir_srv.shutdown()
            redir_srv.server_close()
            scanner.ALLOW_PRIVATE = orig_allow

    def test_dashboard_localhost_only_enforcement(self):
        orig_remote = dashboard.ALLOW_REMOTE
        orig_bridge = dashboard.TRUST_DOCKER_BRIDGE
        try:
            dashboard.ALLOW_REMOTE = False
            dashboard.TRUST_DOCKER_BRIDGE = False
            self.assertTrue(dashboard.is_allowed_dashboard_client("127.0.0.1"))
            self.assertTrue(dashboard.is_allowed_dashboard_client("::1"))
            self.assertTrue(dashboard.is_allowed_dashboard_client("::ffff:127.0.0.1"))
            self.assertFalse(dashboard.is_allowed_dashboard_client("192.168.1.50"))
            self.assertFalse(dashboard.is_allowed_dashboard_client("10.0.0.5"))
            self.assertFalse(dashboard.is_allowed_dashboard_client("8.8.8.8"))
            self.assertFalse(dashboard.is_allowed_dashboard_client(""))
        finally:
            dashboard.ALLOW_REMOTE = orig_remote
            dashboard.TRUST_DOCKER_BRIDGE = orig_bridge


if __name__ == "__main__":
    unittest.main(verbosity=2)
