#!/usr/bin/env python3
"""Security Gate Mutation Testing Harness (zero dependencies, non-destructive).

Plants 25 targeted security-gate faults one at a time in memory across every GateNx layer
and verifies that the automated security test suite kills 100% of them.

Usage:
    python tests/mutation_check.py
"""
from __future__ import annotations

import io
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))


# Each entry: (mutant_id, description, target_patch_path, patch_kwargs, test_dotted_names)
MUTANTS: list[tuple[str, str, str, dict, list[str]]] = [
    (
        "M01_ssrf_non_public_ip",
        "Disable IPv6/NAT64/private IP blocking in config.is_non_public_ip",
        "gatenx.config.is_non_public_ip",
        {"return_value": False},
        ["tests.test_wave1_e2e.TestWave1ConfigAndClassifier.test_ipv6_nat64_6to4_teredo_siit_multicast_and_trailing_dot_ssrf_blocked"],
    ),
    (
        "M02_ssrf_private_host",
        "Disable private/IMDS host blocking in config.is_private_host",
        "gatenx.config.is_private_host",
        {"return_value": False},
        ["tests.test_security.TestScannerHardening.test_ssrf_private_host_blocking"],
    ),
    (
        "M03_unicode_evasion_norm",
        "Disable Unicode Cf/Tag smuggling normalization in config.normalize_for_scan",
        "gatenx.config.normalize_for_scan",
        {"side_effect": lambda s: s},
        ["tests.test_wave1_e2e.TestWave1ConfigAndClassifier.test_unicode_invisible_format_and_tag_smuggling_normalized"],
    ),
    (
        "M04_content_length_framing",
        "Disable strict Content-Length validation in config.parse_content_length",
        "gatenx.config.parse_content_length",
        {"return_value": (0, None)},
        ["tests.test_audit_regressions.TestLayer1SSRFAndFraming.test_strict_content_length_rejects_signs_and_underscores"],
    ),
    (
        "M05_loopback_host_rebinding",
        "Disable DNS rebinding Host validation in dashboard.is_allowed_dashboard_host",
        "gatenx.dashboard.is_allowed_dashboard_host",
        {"return_value": True},
        ["tests.test_wave1_e2e.TestWave1LiveStackE2E.test_live_intel_and_dashboard_hardening_e2e"],
    ),
    (
        "M06_dashboard_admin_auth",
        "Disable Dashboard ADMIN_TOKEN verification in dashboard.check_admin_token",
        "gatenx.dashboard.check_admin_token",
        {"return_value": True},
        ["tests.test_settings_and_openrouter.TestSettingsAndForensicExport.test_dashboard_settings_csrf_export_and_no_import"],
    ),
    (
        "M07_dashboard_client_acl",
        "Disable Dashboard localhost/Docker gateway IP allowlist",
        "gatenx.dashboard.is_allowed_dashboard_client",
        {"return_value": True},
        ["tests.test_settings_and_openrouter.TestSettingsAndForensicExport.test_dashboard_localhost_only_enforcement"],
    ),
    (
        "M08_dashboard_csv_formula",
        "Disable CSV formula injection neutralization in dashboard._csv_safe",
        "gatenx.dashboard._csv_safe",
        {"side_effect": lambda v: str(v)},
        ["tests.test_settings_and_openrouter.TestSettingsAndForensicExport.test_csv_formula_injection_neutralized"],
    ),
    (
        "M09_dashboard_csrf_origin",
        "Disable Dashboard cross-origin Origin validation",
        "gatenx.dashboard.is_allowed_dashboard_origin",
        {"return_value": True},
        ["tests.test_settings_and_openrouter.TestSettingsAndForensicExport.test_dashboard_settings_csrf_export_and_no_import"],
    ),
    (
        "M10_scanner_control_plane_pivot",
        "Disable unconditional GateNx control-plane SSRF denial",
        "gatenx.scanner._is_gatenx_internal_target",
        {"return_value": False},
        ["tests.test_wave1_e2e.TestWave1LiveStackE2E.test_live_scanner_control_plane_pivot_loop_header_inj_and_reverse_shield_e2e"],
    ),
    (
        "M11_scanner_openssl_san",
        "Disable hostname validation before OpenSSL cert generation",
        "gatenx.scanner.is_valid_hostname",
        {"return_value": True},
        ["tests.test_security.TestHostnameSanitization.test_openssl_injection_rejected"],
    ),
    (
        "M12_scanner_content_type_sniff",
        "Disable binary-magic + UTF-8 sniffing on application/octet-stream (GHSA-c647-m76c-pccj)",
        "gatenx.scanner._looks_like_text_payload",
        {"return_value": False},
        ["tests.test_audit_regressions.TestLayer2ReDoSGatewayIntelAdapters.test_content_type_sniffing_and_large_body_no_32k_truncation"],
    ),
    (
        "M13_scanner_blocked_cookie_strip",
        "Preserve Set-Cookie headers on blocked scanner responses",
        "gatenx.scanner._minimal_blocked_headers",
        {"side_effect": lambda hdrs, **kw: list(hdrs)},
        ["tests.test_wave1_e2e.TestWave1LiveStackE2E.test_live_scanner_control_plane_pivot_loop_header_inj_and_reverse_shield_e2e"],
    ),
    (
        "M14_scanner_tarpit_drift_cooldown",
        "Disable Stage 2 adaptive tarpit cooldown check",
        "gatenx.scanner.HostHealthTracker.check_cooldown",
        {"return_value": (False, 0.0, "")},
        ["tests.test_v040_stage2_tarpit_drift.TestHostHealthTrackerUnit.test_progressive_slowdown_triggers_latency_drift_and_strict_cooldown"],
    ),
    (
        "M15_artifact_pickle_rce",
        "Disable binary pickle RCE opcode scanner",
        "gatenx.artifact_scanner.scan_pickle_blob",
        {"return_value": []},
        ["tests.test_wave2_e2e.TestWave2ArtifactScannerUnit.test_multi_object_pickle_numpy_npy_sqlite_and_headerless_pickles"],
    ),
    (
        "M16_artifact_memory_bomb",
        "Disable XML Billion Laughs / YAML anchor bomb detector",
        "gatenx.artifact_scanner.scan_memory_bomb_text",
        {"return_value": []},
        ["tests.test_audit_regressions.TestLayer1ArtifactShieldRegressions.test_memory_bombs_and_tarbomb_headers_blocked_with_zero_fp"],
    ),
    (
        "M17_artifact_kubeconfig_exec",
        "Disable kubeconfig exec credential-plugin detector",
        "gatenx.artifact_scanner._has_kubeconfig_exec",
        {"return_value": False},
        ["tests.test_wave2_e2e.TestWave2ArtifactScannerUnit.test_git_ssh_aws_kubeconfig_python_js_native_and_xml_yaml_hardening"],
    ),
    (
        "M18_artifact_npm_hooks",
        "Disable npm/Yarn/pnpm lifecycle hook detector",
        "gatenx.artifact_scanner._scan_npm_hooks_pair",
        {"return_value": ([], None, None)},
        ["tests.test_audit_regressions.TestLayer1ArtifactShieldRegressions.test_npm_lifecycle_hooks_and_npmrc_defense"],
    ),
    (
        "M19_gateway_safe_path",
        "Disable Gateway path traversal & authority smuggling guard",
        "gatenx.gateway._is_safe_path",
        {"return_value": True},
        ["tests.test_security.TestGatewaySecurity.test_gateway_path_smuggling_rejected"],
    ),
    (
        "M20_gateway_api_key_auth",
        "Disable Gateway constant-time API key authentication",
        "gatenx.gateway._check_gateway_auth",
        {"return_value": True},
        ["tests.test_security.TestGatewaySecurity.test_gateway_api_key_auth"],
    ),
    (
        "M21_guardrails_pii_redaction",
        "Disable opt-in PII & PEM private-key redaction",
        "gatenx.guardrails.redact_text",
        {"side_effect": lambda s: (s, {})},
        ["tests.test_wave3_e2e.TestPiiBodyRedactionCompleteness.test_anthropic_tool_use_input_and_mcp_servers_and_tools_redacted"],
    ),
    (
        "M22_guardrails_mcp_rug_pull",
        "Disable Stage 3 mid-session MCP tool rug-pull tracker",
        "gatenx.guardrails.SessionToolTracker.check_and_update",
        {"return_value": None},
        ["tests.test_v040_stage3_budget_mcp_drift.TestStage3GuardrailsUnit.test_session_tool_tracker_detects_rug_pull_and_new_tool_and_bounds_lru"],
    ),
    (
        "M23_guardrails_budget_guard",
        "Disable Stage 3 Anti-Denial-of-Wallet session budget guard",
        "gatenx.guardrails.SessionBudgetGuard.check_and_consume",
        {"return_value": (True, 0, "")},
        ["tests.test_v040_stage3_budget_mcp_drift.TestStage3GuardrailsUnit.test_session_budget_guard_requests_and_tokens_and_window_expiry"],
    ),
    (
        "M24_intel_d3_validation",
        "Disable strict NaN/range validation on Ollama d3 verdicts",
        "gatenx.intel._validate_d3_answers",
        {"return_value": {"is_threat": 0.0, "action": 0.0, "severity": 0.0, "goal_hijack": 0.0}},
        ["tests.test_wave1_e2e.TestWave1IntelAndSettings.test_intel_d3_validation_and_fail_closed_and_source_allowlist"],
    ),
    (
        "M25_status_terminal_escape",
        "Disable ANSI/OSC 52 terminal escape sanitization in status.py",
        "gatenx.status.sanitize_terminal_text",
        {"side_effect": lambda v, max_len=None: str(v)[:max_len] if max_len else str(v)},
        ["tests.test_wave3_e2e.TestStatusTerminalSanitization.test_get_recent_alerts_and_render_strip_terminal_escapes_from_logs"],
    ),
    (
        "M26_safe_compare_secret_non_ascii",
        "Revert safe_compare_secret to ASCII-only hmac.compare_digest (TypeError DoS)",
        "gatenx.config.safe_compare_secret",
        {"side_effect": lambda a, b: __import__("hmac").compare_digest(a, b)},
        ["tests.test_hardening_closure.TestHardeningClosureUnit.test_non_ascii_secrets_never_crash_compare_digest"],
    ),
    (
        "M27_settings_disk_validation",
        "Bypass validate_and_merge_settings when loading tampered settings.json",
        "gatenx.settings.validate_and_merge_settings",
        {"side_effect": lambda base, raw: ({**base, **raw}, [])},
        ["tests.test_hardening_closure.TestHardeningClosureUnit.test_load_saved_settings_validates_and_sanitizes_tampered_disk_file"],
    ),
    (
        "M28_response_auditor_tail_window",
        "Disable ResponseAuditor sliding tail window (miss late leaks >64 KB)",
        "gatenx.guardrails.ResponseAuditor.analyze",
        {"return_value": []},
        ["tests.test_hardening_closure.TestHardeningClosureUnit.test_response_auditor_head_plus_tail_catches_late_compromise_past_256kb"],
    ),
    (
        "M29_artifact_build_task_traps",
        "Disable Class 3E Makefile/Justfile/configure/tox/requirements/.envrc/.vscode/workflow trap detector",
        "gatenx.artifact_scanner._scan_build_and_task_traps_pair",
        {"side_effect": lambda san, sc, path="": ([], san, sc)},
        ["tests.test_build_agent_traps.TestBuildAndAgentArtifactTraps.test_makefile_parse_time_shell_and_recipe_traps"],
    ),
    (
        "M30_artifact_agent_config_traps",
        "Disable Class 4 AGENTS.md/CLAUDE.md/.claude/settings.json/.mcp.json trap detector",
        "gatenx.artifact_scanner._scan_agent_config_and_instruction_traps_pair",
        {"side_effect": lambda san, sc, path="": ([], san, sc)},
        ["tests.test_build_agent_traps.TestBuildAndAgentArtifactTraps.test_agent_configs_and_instruction_files_standalone_and_in_bundles"],
    ),
    (
        "M31_archive_text_stage1_bridge",
        "Disable A08 repo-bundle -> Stage 1-3 text extraction bridge",
        "gatenx.artifact_scanner._format_archive_text_samples",
        {"return_value": ("", False)},
        ["tests.test_build_agent_traps.TestArchiveToStage1LiveProxyE2E.test_live_proxy_blocks_repo_bundle_when_stage1_strips_archive_text"],
    ),
    (
        "M32_envrc_line_scanner_bypass",
        "Disable linear O(n) .envrc allowlist scanner",
        "gatenx.artifact_scanner._scan_envrc_lines",
        {"side_effect": lambda txt: (False, txt, txt)},
        ["tests.test_build_agent_traps.TestCloudflareAuditClosureRegressions.test_envrc_no_redos_and_catches_shell_bypasses"],
    ),
    (
        "M33_session_tool_tracker_immutable_baseline",
        "Disable SessionToolTracker baseline drift detection",
        "gatenx.guardrails.SessionToolTracker.check_and_update",
        {"return_value": None},
        ["tests.test_build_agent_traps.TestCloudflareAuditClosureRegressions.test_guardrails_session_tool_tracker_immutable_baseline_and_budget_guard_fail_closed"],
    ),
    (
        "M34_budget_guard_saturation_fail_closed",
        "Disable SessionBudgetGuard check_and_consume enforcement",
        "gatenx.guardrails.SessionBudgetGuard.check_and_consume",
        {"return_value": (True, 0, "")},
        ["tests.test_build_agent_traps.TestCloudflareAuditClosureRegressions.test_guardrails_session_tool_tracker_immutable_baseline_and_budget_guard_fail_closed"],
    ),
]


def run_mutation_suite() -> int:
    with tempfile.TemporaryDirectory(prefix="gatenx-mutation-") as tmp:
        os.environ["GATENX_LOG_DIR"] = tmp
        loader = unittest.TestLoader()
        t0 = time.perf_counter()
        killed = 0
        survived: list[str] = []

        print("=" * 72)
        print(f"  GATENX SECURITY GATE MUTATION CHECK ({len(MUTANTS)} planted faults)")
        print("=" * 72)

        for mid, desc, patch_target, patch_kw, test_names in MUTANTS:
            suite = loader.loadTestsFromNames(test_names)
            stream = io.StringIO()
            runner = unittest.TextTestRunner(stream=stream, verbosity=0)
            with mock.patch(patch_target, **patch_kw):
                res = runner.run(suite)
            # A mutant is KILLED if at least one test failed or errored (caught the fault)
            if not res.wasSuccessful():
                killed += 1
                print(f"  [KILLED]   {mid:<34} {desc}")
            else:
                survived.append(mid)
                print(f"  [SURVIVED] {mid:<34} {desc}")

        elapsed = time.perf_counter() - t0
        pct = (killed / len(MUTANTS)) * 100.0 if MUTANTS else 0.0
        print("-" * 72)
        print(f"  Result: {killed}/{len(MUTANTS)} mutants killed ({pct:.1f}%) in {elapsed:.2f}s")
        if survived:
            print(f"  SURVIVED MUTANTS: {', '.join(survived)}")
            return 1
        print("  ALL SECURITY GATES VERIFIED — 100% MUTANT KILL RATE")
        return 0


if __name__ == "__main__":
    raise SystemExit(run_mutation_suite())
