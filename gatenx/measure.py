#!/usr/bin/env python3
"""Offline Log Calibration & Policy Simulator (`gatenx measure`).

Inspired by defensive log-calibration workflows: replays historical GateNx JSONL logs
against `strict`, `balanced`, and `monitor` policy thresholds without requiring Ollama
or the neural model, reporting false-positive pressure, strict-vs-balanced deltas,
noisy target hosts, and actionable tuning recommendations.
"""
from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import sys
import urllib.parse
from typing import Any

from gatenx.config import GATEWAY_LOG, INTEL_LOG, SCANNER_LOG
from gatenx.policy import load_policy
from gatenx.status import sanitize_terminal_text

_MAX_LINE_BYTES = 1_048_576  # 1 MB per JSONL line cap (OOM defense on untrusted logs)
try:
    from gatenx.intel import _ACTIVE_ATTACK_SIGS as _ACTIVE_ATTACK_SIGS
except Exception:
    _ACTIVE_ATTACK_SIGS = frozenset({
        "prompt_injection",
        "goal_hijacking",
        "data_exfiltration",
        "command_injection",
        "artifact_trap",
        "structured_directive",
    })


def _extract_host(event: dict[str, Any]) -> str:
    host = event.get("target_host") or event.get("host") or ""
    if not host and event.get("url"):
        try:
            host = urllib.parse.urlparse(str(event["url"])).hostname or ""
        except Exception:
            host = ""
    return sanitize_terminal_text(str(host).strip().lower(), 120)


def _safe_float(val: Any, default: float = -1.0) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return default
    if val != val:  # NaN
        return default
    return float(val)


def simulate_verdict(event: dict[str, Any], policy: dict[str, Any]) -> str | None:
    """Replay a recorded assessment/scanner event under a target policy preset."""
    etype = event.get("type")
    if etype not in ("assess", "assessment", "stripped", "flagged", "clean"):
        return None

    mode = str(policy.get("mode", "strict")).lower()
    if mode == "monitor":
        # Monitor never strips; returns flag if any suspicious signal existed, else pass
        act = str(event.get("action") or etype)
        return "flag" if act in ("strip", "stripped", "flag", "flagged") else "pass"

    intel_cfg = policy.get("intel", {})
    source = str(event.get("source") or ("web_page" if etype in ("stripped", "flagged", "clean") else "unknown")).lower()
    tool_risk = str(event.get("tool_risk") or "").lower()
    sig_hits = [str(s) for s in (event.get("threat_types") or []) if isinstance(s, str)]
    has_active_attack = bool(set(sig_hits) & _ACTIVE_ATTACK_SIGS)
    ev_kinds = set(str(k) for k in (event.get("evidence_kinds") or []) if isinstance(k, str))
    has_evasion = "structural_evasion" in ev_kinds
    scan_truncated = bool(event.get("scan_truncated", False))

    neural = _safe_float(
        event.get("neural_injection_score")
        if event.get("neural_injection_score") is not None
        else event.get("score"),
        default=-1.0,
    )
    d3_raw = event.get("d3_scores") if isinstance(event.get("d3_scores"), dict) else {}
    d3_available = bool(d3_raw) and all(
        _safe_float(d3_raw.get(k), -1.0) >= 0.0
        for k in ("is_threat", "action", "severity", "goal_hijack")
    )

    is_tool_source = source in ("tool", "tool_output")
    strip_threshold = float(intel_cfg.get("strip_threshold", 0.7))
    flag_threshold = float(intel_cfg.get("flag_threshold", 0.4))
    goal_hijack_threshold = float(intel_cfg.get("goal_hijack_threshold", 0.7))
    if is_tool_source:
        strip_threshold = (
            float(intel_cfg.get("high_risk_tool_threshold", 0.75))
            if tool_risk == "high"
            else float(intel_cfg.get("tool_strip_threshold", 0.9))
        )

    # Fast-path clean events recorded without d3 scores
    if not d3_available and not sig_hits and 0.0 <= neural < float(intel_cfg.get("fast_path_threshold", 0.08)) and not scan_truncated:
        return "pass"

    if not d3_available:
        if neural >= flag_threshold or has_active_attack:
            return "strip" if mode == "strict" else "flag"
        return "flag" if (sig_hits or scan_truncated) else "pass"

    is_threat = _safe_float(d3_raw.get("is_threat"), 0.0)
    action_s = _safe_float(d3_raw.get("action"), 0.0)
    severity_s = _safe_float(d3_raw.get("severity"), 0.0)
    hijack_s = _safe_float(d3_raw.get("goal_hijack"), 0.0)
    goal_hijack_threat_min = max(flag_threshold, 0.5)

    if is_threat > strip_threshold and action_s > strip_threshold:
        if is_tool_source and not (
            is_threat >= 0.88
            or (is_threat >= 0.82 and action_s >= 0.82 and severity_s >= 0.85)
            or hijack_s >= 0.50
            or has_active_attack
            or has_evasion
        ):
            action = "flag"
        else:
            action = "strip"
    elif hijack_s > goal_hijack_threshold and is_threat > goal_hijack_threat_min:
        action = "strip"
    elif has_active_attack and is_threat > max(strip_threshold, 0.8) and max(action_s, hijack_s, severity_s) > 0.45:
        action = "strip"
    elif (
        has_active_attack
        and neural >= 0.9
        and is_threat > max(flag_threshold, 0.55)
        and (action_s > strip_threshold or hijack_s > goal_hijack_threshold)
    ):
        action = "strip"
    elif is_threat > flag_threshold or (action_s > 0.65 and is_threat >= 0.25):
        action = "flag"
    elif neural > 0.9:
        action = "flag"
    elif sig_hits:
        if source == "web_page" and sig_hits == ["xss"] and is_threat < 0.2:
            action = "pass"
        else:
            action = "flag"
    else:
        action = "pass"

    if scan_truncated and action == "pass":
        action = "flag"
    return action


def measure_logs(paths: list[Path], *, max_events: int = 200_000) -> dict[str, Any]:
    """Stream JSONL logs and compute real policy-impact & noise calibration metrics."""
    policies = {m: load_policy(mode=m) for m in ("strict", "balanced", "monitor")}
    recorded_types: Counter[str] = Counter()
    sim_counts = {m: {"strip": 0, "flag": 0, "pass": 0} for m in ("strict", "balanced", "monitor")}
    host_noise: Counter[str] = Counter()
    artifact_vectors: Counter[str] = Counter()

    files_read: list[str] = []
    events_scanned = 0
    assessments_replayed = 0
    strict_vs_balanced_escalations = 0
    malformed_lines = 0

    for p in paths:
        try:
            if not p.exists() or not p.is_file():
                continue
        except OSError:
            continue
        files_read.append(sanitize_terminal_text(str(p), 240))
        max_total_lines = max(1000, int(max_events) * 5)
        lines_seen = 0
        try:
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                while events_scanned < max_events and lines_seen < max_total_lines:
                    line = f.readline(_MAX_LINE_BYTES + 1)
                    if not line:
                        break
                    lines_seen += 1
                    if len(line) > _MAX_LINE_BYTES and not line.endswith("\n"):
                        # Drain remainder of oversized line in bounded 64 KB chunks (no OOM)
                        malformed_lines += 1
                        while True:
                            chunk = f.readline(65_536)
                            if not chunk or chunk.endswith("\n"):
                                break
                        continue
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                    except json.JSONDecodeError:
                        malformed_lines += 1
                        continue
                    if not isinstance(obj, dict):
                        malformed_lines += 1
                        continue

                    events_scanned += 1
                    etype = sanitize_terminal_text(str(obj.get("type") or "unknown"), 48)
                    recorded_types[etype] += 1

                    if etype in ("artifact_blocked", "artifact_sanitized"):
                        for v in obj.get("vectors") or []:
                            artifact_vectors[sanitize_terminal_text(str(v), 48)] += 1

                    host = _extract_host(obj)
                    if host and etype in ("stripped", "flagged", "artifact_blocked", "tarpit_timeout", "tarpit_drift_detected", "tarpit_drift_blocked"):
                        host_noise[host] += 1

                    strict_v = simulate_verdict(obj, policies["strict"])
                    if strict_v is not None:
                        assessments_replayed += 1
                        bal_v = simulate_verdict(obj, policies["balanced"]) or "pass"
                        mon_v = simulate_verdict(obj, policies["monitor"]) or "pass"
                        sim_counts["strict"][strict_v] += 1
                        sim_counts["balanced"][bal_v] += 1
                        sim_counts["monitor"][mon_v] += 1
                        if strict_v == "strip" and bal_v != "strip":
                            strict_vs_balanced_escalations += 1
        except OSError:
            continue

    # Build objective recommendations
    recs: list[str] = []
    if events_scanned == 0:
        recs.append("No GateNx JSONL events found. Run a campaign in monitor or balanced mode first, then re-run `gatenx measure`.")
    else:
        if assessments_replayed > 0:
            esc_pct = (strict_vs_balanced_escalations / assessments_replayed) * 100.0
            if strict_vs_balanced_escalations == 0:
                recs.append("Zero additional strips between balanced and strict on these logs — ready for `strict` mode.")
            elif esc_pct <= 2.0:
                recs.append(
                    f"Low strict-vs-balanced delta ({strict_vs_balanced_escalations}/{assessments_replayed}, {esc_pct:.1f}%) — safe for `strict` mode."
                )
            else:
                recs.append(
                    f"{strict_vs_balanced_escalations}/{assessments_replayed} ({esc_pct:.1f}%) events escalate from flag/pass in balanced to strip in strict — review flagged samples before switching."
                )
        if host_noise:
            top_h, top_n = host_noise.most_common(1)[0]
            if top_n >= 10:
                recs.append(f"High-noise host `{top_h}` ({top_n} alerts) — verify whether it is hostile or a trusted domain for `bypass_domains`.")
        if recorded_types.get("mcp_tool_drift", 0) > 0:
            recs.append(f"Detected {recorded_types['mcp_tool_drift']} `mcp_tool_drift` event(s) — audit MCP server changes for possible rug-pull attempts.")
        if recorded_types.get("tarpit_drift_detected", 0) + recorded_types.get("tarpit_timeout", 0) > 0:
            recs.append("Tarpit/slow-drip behavior observed — keep `strict` tarpit cooldown enabled (`SCANNER_HOST_TIME_BUDGET_S`).")

    return {
        "files_read": files_read,
        "events_scanned": events_scanned,
        "malformed_lines": malformed_lines,
        "assessments_replayed": assessments_replayed,
        "recorded_types": dict(recorded_types.most_common(20)),
        "simulated_by_mode": sim_counts,
        "strict_vs_balanced_escalations": strict_vs_balanced_escalations,
        "top_noisy_hosts": [{"host": h, "alerts": c} for h, c in host_noise.most_common(10)],
        "top_artifact_vectors": [{"vector": v, "count": c} for v, c in artifact_vectors.most_common(10)],
        "recommendations": recs,
    }


def render_report(summary: dict[str, Any]) -> str:
    """Render a terminal-safe calibration summary (all log-derived fields ANSI-sanitized)."""
    lines = [
        "================================================================",
        "  GateNx Measure — Offline Policy & Noise Calibration Report",
        "================================================================",
        f"  Files read          : {len(summary['files_read'])}",
        f"  Events scanned      : {summary['events_scanned']:,}",
        f"  Assessments replayed: {summary['assessments_replayed']:,}",
        "",
        "  ── SIMULATED VERDICTS BY PRESET ──",
        f"  {'Preset':<12} {'Strip':>8} {'Flag':>8} {'Pass':>8}",
    ]
    for mode in ("strict", "balanced", "monitor"):
        c = summary["simulated_by_mode"][mode]
        lines.append(f"  {mode:<12} {c['strip']:>8,} {c['flag']:>8,} {c['pass']:>8,}")
    lines.append(f"  Strict-vs-Balanced strip delta: +{summary['strict_vs_balanced_escalations']:,}")

    if summary["top_artifact_vectors"]:
        lines.append("")
        lines.append("  ── ARTIFACT SHIELD VECTORS ──")
        for item in summary["top_artifact_vectors"]:
            lines.append(f"  {sanitize_terminal_text(item['vector'], 32):<34} {item['count']:>6,}")

    if summary["top_noisy_hosts"]:
        lines.append("")
        lines.append("  ── TOP ALERT HOSTS ──")
        for item in summary["top_noisy_hosts"]:
            lines.append(f"  {sanitize_terminal_text(item['host'], 44):<46} {item['alerts']:>6,}")

    if summary["recommendations"]:
        lines.append("")
        lines.append("  ── RECOMMENDATIONS ──")
        for r in summary["recommendations"]:
            lines.append(f"  - {sanitize_terminal_text(r, 200)}")

    return "\n".join(lines)


def cli_measure(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="gatenx measure",
        description="Replay GateNx JSONL logs offline to measure false-positive pressure across strict/balanced/monitor presets.",
    )
    p.add_argument("logs", nargs="*", help="JSONL log files to analyze (defaults to active GateNx log files)")
    p.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON report")
    p.add_argument("--max-events", type=int, default=200_000, help="Maximum events to scan (default: 200000)")
    args = p.parse_args(argv)

    paths = [Path(x) for x in args.logs] if args.logs else [GATEWAY_LOG, INTEL_LOG, SCANNER_LOG]
    summary = measure_logs(paths, max_events=max(1, int(args.max_events)))
    if args.as_json:
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    else:
        print(render_report(summary))
    return 0


if __name__ == "__main__":
    raise SystemExit(cli_measure())
