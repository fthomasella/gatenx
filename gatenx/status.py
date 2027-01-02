#!/usr/bin/env python3
"""Operator Status Monitor — real-time security status monitor for the operator.

Shows all layers' health + alerts when any content tries to manipulate an agent.

Usage:
    python3 -m gatenx.status              # watch mode (refreshes every 2s)
    python3 -m gatenx.status --once       # one-shot status report
"""
import json
import os
import re
import socket
import sys
import time
import urllib.parse
from datetime import datetime
from pathlib import Path
from typing import Any

from gatenx.config import (
    DASHBOARD_PORT,
    GATEWAY_LOG,
    GATEWAY_PORT,
    INTEL_LOG,
    INTEL_PORT,
    OLLAMA_URL,
    ROOT_DIR,
    SCANNER_LOG,
    SCANNER_PORT,
    tail_jsonl,
)

HOME = ROOT_DIR
LOGS = {
    "gateway": GATEWAY_LOG,
    "threat-intel": INTEL_LOG,
    "content-scanner": SCANNER_LOG,
}
REFRESH_SECS = float(os.environ.get("REFRESH", "2"))

_parsed_ollama = urllib.parse.urlparse(OLLAMA_URL)
OLLAMA_HOST = _parsed_ollama.hostname or "127.0.0.1"
OLLAMA_PORT = _parsed_ollama.port or (443 if _parsed_ollama.scheme == "https" else 11434)

RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
BOLD = "\033[1m"
RESET = "\033[0m"

CLEAR = "\033[2J\033[H"

# Strip 7-bit & 8-bit ANSI CSI, OSC (including OSC 52 clipboard / OSC 8 hyperlinks),
# DCS/APC/PM/SOS string sequences, and all C0/C1 control characters before terminal rendering.
_TERM_ESCAPE_RE = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?"
    r"|\x9d[^\x07\x9c]*(?:\x07|\x9c)?"
    r"|\x1b[PX^_][^\x1b]*(?:\x1b\\)?"
    r"|\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x9b[0-?]*[ -/]*[@-~]"
    r"|\x1b[@-Z\\-_]"
)
_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]+")


def sanitize_terminal_text(value: Any, max_len: int | None = None) -> str:
    """Remove ANSI/OSC terminal escape sequences and C0/C1 control chars from untrusted text."""
    text = "" if value is None else str(value)
    text = _TERM_ESCAPE_RE.sub("", text)
    text = _CTRL_CHARS_RE.sub(" ", text).strip()
    if max_len is not None:
        return text[:max_len]
    return text


def port_open(port: int, host: str = "127.0.0.1", timeout: float = 2.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False


def _iter_today_events(path: Path):
    """Stream today's JSONL entries from `path` without loading the entire file into RAM."""
    if not path.exists():
        return
    today = datetime.now().strftime("%Y-%m-%d")
    _max_line_bytes = 256 * 1024
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            while True:
                line = f.readline(_max_line_bytes + 1)
                if not line:
                    break
                if len(line) > _max_line_bytes and not line.endswith("\n"):
                    while True:
                        chunk = f.readline(65_536)
                        if not chunk or chunk.endswith("\n"):
                            break
                    continue
                if today not in line:
                    continue
                try:
                    obj = json.loads(line)
                    if isinstance(obj, dict) and str(obj.get("ts", "")).startswith(today):
                        yield obj
                except json.JSONDecodeError:
                    continue
    except OSError:
        return


def get_recent_alerts() -> list[dict]:
    """Collect alerts from all logs: injections, strips, flags, and blocked/sanitized artifacts."""
    alerts = []

    # Gateway: injection hits, inline assessments & passive response compromise alerts
    for e in tail_jsonl(LOGS["gateway"], 500):
        etype = e.get("type")
        ts = sanitize_terminal_text(e.get("ts", "?"), 32)
        if etype == "injection_hit":
            for h in e.get("hits", []):
                if not isinstance(h, dict):
                    continue
                sev = "HIGH" if h.get("source") == "assistant_echo" else "FLAG"
                snippet = sanitize_terminal_text(h.get("snippet", ""), 70)
                alerts.append({
                    "time": ts,
                    "source": "Gateway",
                    "severity": sev,
                    "detail": sanitize_terminal_text(f"prompt injection: {snippet}", 96),
                })
        elif etype == "assessment" and e.get("action") in ("strip", "flag"):
            action = sanitize_terminal_text(e["action"], 16)
            types = [sanitize_terminal_text(t, 32) for t in (e.get("threat_types") or [])]
            alerts.append({
                "time": ts,
                "source": "Gateway",
                "severity": action.upper(),
                "detail": sanitize_terminal_text(
                    f"{', '.join(t for t in types if t) or 'neural'} -> {action} (neural={e.get('neural_score')})",
                    96,
                ),
            })
        elif etype == "response_alert":
            for ra in e.get("alerts", []):
                if not isinstance(ra, dict):
                    continue
                sev = sanitize_terminal_text(ra.get("severity", "HIGH"), 10).upper() or "HIGH"
                aname = sanitize_terminal_text(ra.get("alert", "response_alert"), 48)
                snip = sanitize_terminal_text(ra.get("snippet", ""), 48)
                alerts.append({
                    "time": ts,
                    "source": "Gateway",
                    "severity": sev,
                    "detail": sanitize_terminal_text(f"{aname}: {snip}", 96),
                })
        elif etype == "mcp_tool_drift":
            mutated = [sanitize_terminal_text(t, 24) for t in (e.get("mutated") or [])]
            added = [sanitize_terminal_text(t, 24) for t in (e.get("added") or [])]
            sev = "HIGH" if mutated else "FLAG"
            parts = []
            if mutated:
                parts.append(f"mutated={','.join(mutated[:4])}")
            if added:
                parts.append(f"added={','.join(added[:4])}")
            alerts.append({
                "time": ts,
                "source": "Gateway",
                "severity": sev,
                "detail": sanitize_terminal_text(f"mcp_tool_drift: {' '.join(parts)}", 96),
            })
        elif etype == "budget_guard_triggered":
            reason = sanitize_terminal_text(e.get("reason", "budget"), 32)
            alerts.append({
                "time": ts,
                "source": "Gateway",
                "severity": "BLOCK",
                "detail": sanitize_terminal_text(f"budget_guard ({reason})", 96),
            })

    # Threat Intel: standalone assessments with strip/flag
    for e in tail_jsonl(LOGS["threat-intel"], 500):
        if e.get("type") == "assess":
            action = sanitize_terminal_text(e.get("action", "pass"), 16)
            if action in ("strip", "flag"):
                types = [sanitize_terminal_text(t, 32) for t in (e.get("threat_types") or [])]
                d3_scores = e.get("d3_scores") if isinstance(e.get("d3_scores"), dict) else {}
                alerts.append({
                    "time": sanitize_terminal_text(e.get("ts", "?"), 32),
                    "source": "Threat Intel",
                    "severity": action.upper(),
                    "detail": sanitize_terminal_text(
                        f"{', '.join(t for t in types if t) or 'unknown'} -> {action} (neural={e.get('neural_injection_score')}, d3={d3_scores.get('is_threat')})",
                        96,
                    ),
                })

    # Content Scanner: stripped, flagged, and Artifact Shield (blocked/sanitized)
    for e in tail_jsonl(LOGS["content-scanner"], 500):
        etype = e.get("type")
        ts = sanitize_terminal_text(e.get("ts", "?"), 32)
        if etype in ("stripped", "flagged"):
            alerts.append({
                "time": ts,
                "source": "Scanner",
                "severity": "STRIP" if etype == "stripped" else "FLAG",
                "detail": sanitize_terminal_text(e.get("url", "?"), 70),
            })
        elif etype in ("artifact_blocked", "artifact_sanitized"):
            vecs = ", ".join(
                sanitize_terminal_text(v, 32) for v in (e.get("vectors") or []) if v
            ) or "artifact"
            url = sanitize_terminal_text(e.get("url", "?"), 70)
            alerts.append({
                "time": ts,
                "source": "Artifact",
                "severity": "BLOCK" if etype == "artifact_blocked" else "SANIT",
                "detail": sanitize_terminal_text(f"{vecs}: {url}", 78),
            })
        elif etype == "tarpit_timeout":
            url = sanitize_terminal_text(e.get("url", "?"), 60)
            elapsed = sanitize_terminal_text(e.get("elapsed_s", "?"), 12)
            alerts.append({
                "time": ts,
                "source": "Scanner",
                "severity": "BLOCK",
                "detail": sanitize_terminal_text(f"tarpit_timeout ({elapsed}s): {url}", 78),
            })
        elif etype in ("tarpit_drift_detected", "tarpit_drift_blocked"):
            host = sanitize_terminal_text(e.get("host", "?"), 40)
            reason = sanitize_terminal_text(e.get("reason", "drift"), 28)
            alerts.append({
                "time": ts,
                "source": "Scanner",
                "severity": "BLOCK" if etype == "tarpit_drift_blocked" else "FLAG",
                "detail": sanitize_terminal_text(f"{etype} ({reason}): {host}", 78),
            })

    alerts.sort(key=lambda a: a.get("time", ""), reverse=True)
    return alerts[:15]


def get_layers() -> list[tuple[str, bool, str]]:
    """Check all layer health."""
    return [
        ("LLM Gateway", port_open(GATEWAY_PORT), f":{GATEWAY_PORT}"),
        ("Content Scanner", port_open(SCANNER_PORT), f":{SCANNER_PORT}"),
        ("Threat Intel API", port_open(INTEL_PORT), f":{INTEL_PORT}"),
        ("Dashboard", port_open(DASHBOARD_PORT), f":{DASHBOARD_PORT}"),
        ("Ollama (d3 backend)", port_open(OLLAMA_PORT, host=OLLAMA_HOST), f":{OLLAMA_PORT}"),
    ]


def _count_today(path: Path) -> dict[str, int]:
    counts = {"total": 0, "stripped": 0, "flagged": 0, "blocked": 0, "sanitized": 0}
    for e in _iter_today_events(path):
        counts["total"] += 1
        et = e.get("type")
        act = e.get("action")
        if et in ("stripped", "strip") or act == "strip":
            counts["stripped"] += 1
        elif et in ("flagged", "flag", "injection_hit") or act == "flag":
            counts["flagged"] += 1
        elif et == "artifact_blocked":
            counts["blocked"] += 1
        elif et == "artifact_sanitized":
            counts["sanitized"] += 1
    return counts


def render() -> str:
    """Render the full status screen."""
    out = [CLEAR]

    out.append(f"{BOLD}{CYAN}╔════════════════════════════════════════════════════════════════════╗{RESET}")
    out.append(f"{BOLD}{CYAN}║       GATENX — OPERATOR STATUS MONITOR                             ║{RESET}")
    out.append(f"{BOLD}{CYAN}╚════════════════════════════════════════════════════════════════════╝{RESET}")
    out.append(f"  {time.strftime('%Y-%m-%d %H:%M:%S')}")
    out.append("")

    out.append(f"  {BOLD}── LAYERS ──{RESET}")
    for name, ok, addr in get_layers():
        status = f"{GREEN}● ACTIVE{RESET}" if ok else f"{RED}● DOWN  {RESET}"
        out.append(f"  {status}  {name:<25} {addr}")
    out.append("")

    out.append(f"  {BOLD}── THREAT & ARTIFACT ALERTS (most recent) ──{RESET}")
    alerts = get_recent_alerts()
    if not alerts:
        out.append(f"  {GREEN}No threats detected. All clear.{RESET}")
    else:
        for a in alerts:
            sev = sanitize_terminal_text(a.get("severity", ""), 10)
            ts = sanitize_terminal_text(a.get("time", ""), 19)
            src = sanitize_terminal_text(a.get("source", ""), 20)
            detail = sanitize_terminal_text(a.get("detail", ""), 120)
            if sev in ("STRIP", "HIGH", "BLOCK", "CRITICAL"):
                sev_color = RED
            elif sev == "SANIT":
                sev_color = CYAN
            else:
                sev_color = YELLOW
            out.append(f"  {sev_color}{sev:<7}{RESET} {ts:<19}  [{src}] {detail}")

    out.append("")
    out.append(f"  {BOLD}── COUNTERS (today) ──{RESET}")
    for log_name, path in LOGS.items():
        c = _count_today(path)
        extra = ""
        if log_name == "content-scanner":
            extra = f"  {RED}{c['blocked']:>4} blocked{RESET}  {CYAN}{c['sanitized']:>4} sanitized{RESET}"
        out.append(
            f"  {log_name:<18} {c['total']:>7} events  "
            f"{RED}{c['stripped']:>4} stripped{RESET}  {YELLOW}{c['flagged']:>4} flagged{RESET}{extra}"
        )

    out.append("")
    out.append(f"  Press Ctrl+C to exit. Refreshes every {REFRESH_SECS:g}s.")
    return "\n".join(out)


def main():
    watch = "--once" not in sys.argv
    try:
        while True:
            print(render())
            if not watch:
                break
            time.sleep(REFRESH_SECS)
    except KeyboardInterrupt:
        print("\nBye.")


if __name__ == "__main__":
    main()
