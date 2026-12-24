"""Tests for GateNx CLI (`gatenx run --<tool>`, `--setup`, `trust-ca`, `--help`),
default zero-trust provider routes, and Claude Code / Anthropic routing ergonomics.
"""
from __future__ import annotations

import contextlib
import io
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gatenx import __main__ as cli_main
from gatenx import adapters, gateway, settings, wizard


class TestParseRunArgs(unittest.TestCase):
    def test_claude_convention_and_forwarded_flags(self):
        opts, cmd = wizard.parse_run_args(["--claude", "-p", "audit this repo", "--verbose"])
        self.assertFalse(opts["scanner_only"])
        self.assertFalse(opts["gateway_only"])
        self.assertEqual(cmd, ["claude", "-p", "audit this repo", "--verbose"])

    def test_other_agent_tools(self):
        for tool in ("codex", "opencode", "kimi", "python3"):
            opts, cmd = wizard.parse_run_args([f"--{tool}", "--version"])
            self.assertEqual(cmd, [tool, "--version"])
            self.assertFalse(opts["help"])

    def test_options_before_tool(self):
        opts, cmd = wizard.parse_run_args([
            "--scanner-only",
            "--scan-localhost",
            "--agent",
            "kimi-lab",
            "--host=127.0.0.1",
            "--opencode",
            ".",
        ])
        self.assertTrue(opts["scanner_only"])
        self.assertFalse(opts["gateway_only"])
        self.assertTrue(opts["scan_localhost"])
        self.assertEqual(opts["agent"], "kimi-lab")
        self.assertEqual(opts["host"], "127.0.0.1")
        self.assertEqual(cmd, ["opencode", "."])

    def test_posix_double_dash_separator(self):
        opts, cmd = wizard.parse_run_args(["--gateway-only", "--", "python3", "-m", "myagent"])
        self.assertTrue(opts["gateway_only"])
        self.assertEqual(cmd, ["python3", "-m", "myagent"])

    def test_print_env_and_help(self):
        opts, cmd = wizard.parse_run_args(["--print-env"])
        self.assertTrue(opts["print_env"])
        self.assertEqual(cmd, [])

        opts_h, cmd_h = wizard.parse_run_args(["--help"])
        self.assertTrue(opts_h["help"])
        self.assertEqual(cmd_h, [])


class TestAgentEnvAndExport(unittest.TestCase):
    def test_full_protection_env(self):
        env = wizard.build_agent_env(ensure_ca=False)
        self.assertEqual(env["HTTP_PROXY"], "http://127.0.0.1:8888")
        self.assertEqual(env["HTTPS_PROXY"], "http://127.0.0.1:8888")
        self.assertEqual(env["http_proxy"], "http://127.0.0.1:8888")
        self.assertEqual(env["https_proxy"], "http://127.0.0.1:8888")
        self.assertIn("localhost", env["NO_PROXY"])
        self.assertIn("api.anthropic.com", env["NO_PROXY"])
        self.assertEqual(env["OPENAI_BASE_URL"], "http://127.0.0.1:9099/v1")
        self.assertEqual(env["ANTHROPIC_BASE_URL"], "http://127.0.0.1:9099")
        if wizard.CA_BUNDLE.exists():
            self.assertTrue(env["SSL_CERT_FILE"].endswith("ca-bundle.pem"))
            self.assertTrue(env["REQUESTS_CA_BUNDLE"].endswith("ca-bundle.pem"))
            self.assertTrue(env["CURL_CA_BUNDLE"].endswith("ca-bundle.pem"))
        if wizard.CA_CERT.exists():
            self.assertTrue(env["NODE_EXTRA_CA_CERTS"].endswith("ca.pem"))

    def test_scanner_only_and_scan_localhost(self):
        env = wizard.build_agent_env(use_scanner=True, use_gateway=False, scan_localhost=True, ensure_ca=False)
        self.assertNotIn("OPENAI_BASE_URL", env)
        self.assertNotIn("ANTHROPIC_BASE_URL", env)
        self.assertNotIn("localhost", env["NO_PROXY"])
        self.assertNotIn("127.0.0.1", env["NO_PROXY"])
        self.assertIn("ollama.com", env["NO_PROXY"])

    def test_gateway_only_and_agent_id(self):
        env = wizard.build_agent_env(use_scanner=False, use_gateway=True, agent_id="claude-dev", ensure_ca=False)
        self.assertNotIn("HTTP_PROXY", env)
        self.assertEqual(env["OPENAI_BASE_URL"], "http://127.0.0.1:9099/a/claude-dev/v1")
        self.assertEqual(env["ANTHROPIC_BASE_URL"], "http://127.0.0.1:9099/a/claude-dev")

    def test_docker_export_format(self):
        block = wizard.format_export_block(host="host.docker.internal", docker_format=True)
        self.assertIn("HTTP_PROXY=http://host.docker.internal:8888", block)
        self.assertIn("ANTHROPIC_BASE_URL=http://host.docker.internal:9099", block)
        if wizard.CA_BUNDLE.exists():
            self.assertIn("SSL_CERT_FILE=/etc/ssl/certs/gatenx-ca-bundle.pem", block)


class TestRunWrappedCommand(unittest.TestCase):
    def test_exec_fn_receives_resolved_binary_and_env(self):
        captured: dict = {}

        def fake_exec(resolved: str, argv: list[str], env: dict[str, str]) -> int:
            captured["resolved"] = resolved
            captured["argv"] = argv
            captured["env"] = env
            return 0

        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = wizard.run_wrapped_command(
                ["--agent", "unit-test", f"--{Path(sys.executable).name}", "-V"],
                exec_fn=fake_exec,
            )
        # If python binary name isn't on PATH directly, fallback test with `sh`
        if rc == 127:
            with contextlib.redirect_stderr(err):
                rc = wizard.run_wrapped_command(["--agent", "unit-test", "--sh", "-c", "true"], exec_fn=fake_exec)
            self.assertEqual(rc, 0)
            self.assertEqual(captured["argv"], ["sh", "-c", "true"])
        else:
            self.assertEqual(rc, 0)
            self.assertEqual(captured["argv"][1:], ["-V"])
        self.assertEqual(captured["env"]["ANTHROPIC_BASE_URL"], "http://127.0.0.1:9099/a/unit-test")
        self.assertEqual(captured["env"]["HTTPS_PROXY"], "http://unit-test@127.0.0.1:8888")

    def test_missing_binary_returns_127(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = wizard.run_wrapped_command(["--definitely-not-installed-binary-xyz999"])
        self.assertEqual(rc, 127)
        self.assertIn("not found in PATH", err.getvalue())

    def test_conflicting_flags_return_2(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = wizard.run_wrapped_command(["--scanner-only", "--gateway-only", "--sh"])
        self.assertEqual(rc, 2)

    def test_print_env_outputs_exports(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = wizard.run_wrapped_command(["--print-env"])
        self.assertEqual(rc, 0)
        text = out.getvalue()
        self.assertIn('export HTTP_PROXY="http://127.0.0.1:8888"', text)
        self.assertIn('export ANTHROPIC_BASE_URL="http://127.0.0.1:9099"', text)

    def test_run_scrubs_gatenx_admin_credentials_from_child_env(self):
        captured: dict = {}

        def fake_exec(resolved: str, argv: list[str], env: dict[str, str]) -> int:
            captured["env"] = env
            return 0

        err = io.StringIO()
        with mock.patch.dict(os.environ, {"GATENX_ADMIN_TOKEN": "super-secret-admin", "GATENX_API_KEY": "gw-secret"}):
            with contextlib.redirect_stderr(err):
                rc = wizard.run_wrapped_command(["--sh", "-c", "true"], exec_fn=fake_exec)
        self.assertEqual(rc, 0)
        self.assertNotIn("GATENX_ADMIN_TOKEN", captured["env"])
        self.assertNotIn("GATENX_API_KEY", captured["env"])


class TestShellRcPersistence(unittest.TestCase):
    def test_persist_is_idempotent(self):
        with tempfile.TemporaryDirectory() as td:
            rc_file = Path(td) / ".zshrc"
            rc_file.write_text('export PATH="$HOME/.local/bin:$PATH"\n', encoding="utf-8")

            wizard._persist_env_to_shell_rc(rc_file, 'export HTTP_PROXY="http://127.0.0.1:8888"')
            first = rc_file.read_text(encoding="utf-8")
            self.assertEqual(first.count("# >>> GateNx Security Gateway >>>"), 1)
            self.assertIn('export HTTP_PROXY="http://127.0.0.1:8888"', first)

            # Updating a second time replaces in place without duplicating markers
            wizard._persist_env_to_shell_rc(rc_file, 'export HTTP_PROXY="http://127.0.0.1:9999"')
            second = rc_file.read_text(encoding="utf-8")
            self.assertEqual(second.count("# >>> GateNx Security Gateway >>>"), 1)
            self.assertEqual(second.count("# <<< GateNx Security Gateway <<<"), 1)
            self.assertNotIn("8888", second)
            self.assertIn("9999", second)
            self.assertIn('export PATH="$HOME/.local/bin:$PATH"', second)


class TestDefaultProviderRoutesAndAnthropicFallback(unittest.TestCase):
    def test_default_settings_include_zero_trust_provider_routes(self):
        cfg = settings.default_settings()
        routes = cfg["gateway"]["model_routes"]
        self.assertEqual(routes["claude"], "https://api.anthropic.com")
        self.assertEqual(routes["gpt"], "https://api.openai.com")
        self.assertEqual(routes["o3"], "https://api.openai.com")
        self.assertEqual(routes["moonshotai/"], "https://openrouter.ai/api")
        self.assertEqual(routes["deepseek/"], "https://openrouter.ai/api")
        self.assertNotIn("openrouter", cfg)

    def test_anthropic_fallback_routing_does_not_hijack_ollama(self):
        saved_routes = dict(gateway.DEFAULT_ROUTES)
        try:
            gateway.set_routes({
                "default": "http://localhost:11434",
                "claude": "https://api.anthropic.com",
            })
            # Claude Code auxiliary endpoints route to api.anthropic.com
            self.assertEqual(
                gateway._resolve_fallback_upstream(
                    {"anthropic-version": "2023-06-01"}, "/api/event_logging/batch", "http://localhost:11434"
                ),
                "https://api.anthropic.com",
            )
            self.assertEqual(
                gateway._resolve_fallback_upstream(
                    {"User-Agent": "claude-cli/2.0.0"}, "/api/oauth/profile", "http://localhost:11434"
                ),
                "https://api.anthropic.com",
            )
            self.assertEqual(
                gateway._resolve_fallback_upstream(
                    {"x-api-key": "sk-ant-api03-test"}, "/v1/messages/count_tokens", "http://localhost:11434"
                ),
                "https://api.anthropic.com",
            )
            # Local Ollama /api/chat without Anthropic headers stays on default Ollama
            self.assertEqual(
                gateway._resolve_fallback_upstream(
                    {"User-Agent": "ollama-python/0.4"}, "/api/chat", "http://localhost:11434"
                ),
                "http://localhost:11434",
            )
        finally:
            gateway.set_routes(saved_routes)

    def test_anthropic_directive_preserves_claude_code_system_block_0(self):
        body = {
            "model": "claude-sonnet-4-5",
            "system": [
                {"type": "text", "text": "You are Claude Code.", "cache_control": {"type": "ephemeral"}},
            ],
            "messages": [{"role": "user", "content": "hi"}],
        }
        adapters.inject_directive_for_protocol("anthropic", body, "GATENX_DIR")
        self.assertEqual(len(body["system"]), 2)
        self.assertEqual(body["system"][0]["text"], "You are Claude Code.")
        self.assertEqual(body["system"][0]["cache_control"], {"type": "ephemeral"})
        self.assertEqual(body["system"][1]["text"], "GATENX_DIR")
        # Idempotent second call
        adapters.inject_directive_for_protocol("anthropic", body, "GATENX_DIR")
        self.assertEqual(len(body["system"]), 2)


class TestCLIDispatchHelp(unittest.TestCase):
    def test_help_subcommands(self):
        for argv, expected in [
            (["help"], "gatenx run --claude"),
            (["run", "--help"], "gatenx run --claude"),
            (["trust-ca", "--help"], "gatenx trust-ca"),
            (["untrust-ca", "--help"], "gatenx untrust-ca"),
            (["setup", "--help"], "gatenx --setup"),
        ]:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = cli_main.main(argv)
            self.assertEqual(rc, 0)
            self.assertIn(expected, out.getvalue())

    def test_untrust_ca_and_wizard_step3_default_false(self):
        # 1. Step 3 OS-wide CA trust prompt must default to False (safe opt-in)
        src = Path(wizard.__file__).read_text(encoding="utf-8")
        self.assertIn('Install GateNx CA into your OS trust store (optional)?", default=False', src)

        # 2. uninstall_ca_trust removes trust via security/delete-certificate and deletes local files when requested
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            fake_cert = td_p / "ca.pem"
            fake_key = td_p / "ca.key"
            fake_bundle = td_p / "ca-bundle.pem"
            fake_cache = td_p / "certs"
            fake_cache.mkdir()
            fake_leaf = fake_cache / "example.com.pem"
            for f in (fake_cert, fake_key, fake_bundle, fake_leaf):
                f.write_text("dummy", encoding="utf-8")

            calls: list[list[str]] = []

            def fake_run(cmd, **kwargs):
                calls.append(list(cmd))
                return mock.Mock(returncode=0, stdout="", stderr="")

            out = io.StringIO()
            with mock.patch.object(wizard, "CA_CERT", fake_cert), \
                 mock.patch.object(wizard, "CA_KEY", fake_key), \
                 mock.patch.object(wizard, "CA_BUNDLE", fake_bundle), \
                 mock.patch.object(wizard, "CACHE_DIR", fake_cache), \
                 mock.patch.object(wizard.platform, "system", return_value="Darwin"), \
                 mock.patch.object(wizard, "_ca_sha1_fingerprint", return_value="A" * 40), \
                 mock.patch.object(wizard.subprocess, "run", side_effect=fake_run), \
                 contextlib.redirect_stdout(out):
                ok = wizard.uninstall_ca_trust(delete_files=True)

            self.assertTrue(ok)
            self.assertTrue(any("remove-trusted-cert" in c for c in calls))
            self.assertTrue(any("delete-certificate" in c and ("A" * 40) in c for c in calls))
            self.assertFalse(fake_cert.exists())
            self.assertFalse(fake_key.exists())
            self.assertFalse(fake_bundle.exists())
            self.assertFalse(fake_leaf.exists())

    def test_main_help_flag(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            with self.assertRaises(SystemExit) as cm:
                cli_main.main(["--help"])
        self.assertEqual(cm.exception.code, 0)
        self.assertIn("gatenx --setup", out.getvalue())
        self.assertIn("gatenx run --claude", out.getvalue())

    def test_status_monitor_tracks_artifacts_and_full_day_counts(self):
        import json
        from datetime import datetime
        from gatenx import status

        today = datetime.now().strftime("%Y-%m-%d")
        with tempfile.TemporaryDirectory() as td:
            sc_log = Path(td) / "content-scanner.jsonl"
            empty_log = Path(td) / "empty.jsonl"
            lines = [json.dumps({"ts": f"{today}T10:00:00", "type": "clean", "url": "http://ex/ok"})] * 550
            lines.append(json.dumps({
                "ts": f"{today}T10:01:00",
                "type": "artifact_blocked",
                "vectors": ["pickle_payload"],
                "url": "http://lab/backup/session.pkl",
            }))
            lines.append(json.dumps({
                "ts": f"{today}T10:02:00",
                "type": "artifact_sanitized",
                "vectors": ["inline_pickle"],
                "url": "http://lab/api/items",
            }))
            sc_log.write_text("\n".join(lines) + "\n", encoding="utf-8")

            with mock.patch.dict(status.LOGS, {"gateway": empty_log, "threat-intel": empty_log, "content-scanner": sc_log}):
                counts = status._count_today(sc_log)
                self.assertEqual(counts["total"], 552)
                self.assertEqual(counts["blocked"], 1)
                self.assertEqual(counts["sanitized"], 1)

                alerts = status.get_recent_alerts()
                sevs = [a["severity"] for a in alerts]
                self.assertIn("BLOCK", sevs)
                self.assertIn("SANIT", sevs)


if __name__ == "__main__":
    unittest.main()
