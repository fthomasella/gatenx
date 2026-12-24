#!/usr/bin/env python3
"""Operator Status Monitor — real-time security status monitor for the operator.

Shows all layers' health + alerts when any content tries to manipulate an agent.

Usage:
    python3 -m gatenx.status              # watch mode (refreshes every 2s)
    python3 -m gatenx.status --once       # one-shot status report
"""
import json
import os
import socket
import sys
import time
import urllib.parse
from datetime import datetime
from pathlib import Path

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
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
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

    # Gateway: injection hits & inline assessments
    for e in tail_jsonl(LOGS["gateway"], 500):
        etype = e.get("type")
        if etype == "injection_hit":
            for h in e.get("hits", []):
                sev = "HIGH" if h.get("source") == "assistant_echo" else "FLAG"
                alerts.append({
                    "time": e.get("ts", "?"),
                    "source": "Gateway",
                    "severity": sev,
                    "detail": f"prompt injection: {str(h.get('snippet', ''))[:70]}",
                })
        elif etype == "assessment" and e.get("action") in ("strip", "flag"):
            action = e["action"]
            types = e.get("threat_types", [])
            alerts.append({
                "time": e.get("ts", "?"),
                "source": "Gateway",
                "severity": action.upper(),
                "detail": f"{', '.join(types) or 'neural'} -> {action} (neural={e.get('neural_score')})",
            })

    # Threat Intel: standalone assessments with strip/flag
    for e in tail_jsonl(LOGS["threat-intel"], 500):
        if e.get("type") == "assess":
            action = e.get("action", "pass")
            if action in ("strip", "flag"):
                types = e.get("threat_types", [])
                alerts.append({
                    "time": e.get("ts", "?"),
                    "source": "Threat Intel",
                    "severity": action.upper(),
                    "detail": f"{', '.join(types) or 'unknown'} -> {action} (neural={e.get('neural_injection_score')}, d3={e.get('d3_scores', {}).get('is_threat')})",
                })

    # Content Scanner: stripped, flagged, and Artifact Shield (blocked/sanitized)
    for e in tail_jsonl(LOGS["content-scanner"], 500):
        etype = e.get("type")
        if etype in ("stripped", "flagged"):
            alerts.append({
                "time": e.get("ts", "?"),
                "source": "Scanner",
                "severity": "STRIP" if etype == "stripped" else "FLAG",
                "detail": str(e.get("url", "?"))[:70],
            })
        elif etype in ("artifact_blocked", "artifact_sanitized"):
            vecs = ", ".join(e.get("vectors") or []) or "artifact"
            url = str(e.get("url", "?"))
            alerts.append({
                "time": e.get("ts", "?"),
                "source": "Artifact",
                "severity": "BLOCK" if etype == "artifact_blocked" else "SANIT",
                "detail": f"{vecs}: {url}"[:78],
            })
        elif etype == "tarpit_timeout":
            url = str(e.get("url", "?"))
            alerts.append({
                "time": e.get("ts", "?"),
                "source": "Scanner",
                "severity": "BLOCK",
                "detail": f"tarpit_timeout ({e.get('elapsed_s', '?')}s): {url}"[:78],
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
            if a["severity"] in ("STRIP", "HIGH", "BLOCK"):
                sev_color = RED
            elif a["severity"] == "SANIT":
                sev_color = CYAN
            else:
                sev_color = YELLOW
            out.append(f"  {sev_color}{a['severity']:<7}{RESET} {a['time'][:19]}  [{a['source']}] {a['detail']}")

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
