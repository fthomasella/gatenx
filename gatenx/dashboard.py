#!/usr/bin/env python3
"""dashboard.py — GateNx web dashboard.

Serves a real-time operator status console on 127.0.0.1:9098.
Shows live `/health` telemetry for all layers, 3-stage pipeline metrics (p50/p95 latency,
fast-path rate, verdict breakdown, protocol counts, LRU cache rate), and a filterable,
expandable event feed — zero external dependencies, 100% XSS-escaped.

Usage:
    python -m gatenx.dashboard    # serves on http://localhost:9098
"""
from __future__ import annotations

from collections import deque
import csv
import hmac
import io
import ipaddress
import json
import os
import secrets
import signal
import socket
import sys
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from gatenx.config import (
    CA_DIR,
    DASHBOARD_HOST,
    DASHBOARD_PORT,
    GATEWAY_LOG,
    GATEWAY_PORT,
    INTEL_LOG,
    INTEL_PORT,
    MAX_REQUEST_BODY,
    OLLAMA_URL,
    ROOT_DIR,
    SCANNER_LOG,
    SCANNER_PORT,
    HardenedHTTPServer,
    append_jsonl,
    safe_compare_secret,
    is_allowed_loopback_origin,
    is_loopback_host_header,
    is_loopback_ip,
    parse_content_length,
    read_body_with_deadline,
    tail_jsonl,
)
from gatenx.guardrails import RateLimiter
from gatenx.settings import (
    SETTINGS_PATH,
    apply_settings_to_runtime,
    load_saved_settings,
    redact_settings_for_api,
    save_settings,
    validate_and_merge_settings,
)

HOME = ROOT_DIR
LOGS = {
    "gateway": GATEWAY_LOG,
    "intel": INTEL_LOG,
    "scanner": SCANNER_LOG,
}
HOST = DASHBOARD_HOST
PORT = DASHBOARD_PORT
ALLOW_REMOTE = os.environ.get("DASHBOARD_ALLOW_REMOTE", "0").lower() in ("1", "true", "yes")
TRUST_DOCKER_BRIDGE = os.environ.get("DASHBOARD_DOCKER_PORT_BIND", "0").lower() in ("1", "true", "yes")
TRUSTED_IPS_RAW = os.environ.get("DASHBOARD_TRUSTED_IPS", "").strip()
READ_ONLY = os.environ.get("GATENX_DASHBOARD_READONLY", "0").lower() in ("1", "true", "yes")
_MIN_ADMIN_TOKEN_LEN = 32


def _init_admin_token() -> str:
    env_tok = os.environ.get("GATENX_ADMIN_TOKEN", "").strip()
    if env_tok:
        if len(env_tok) < _MIN_ADMIN_TOKEN_LEN:
            print(
                f"[gatenx] WARNING: GATENX_ADMIN_TOKEN is shorter than {_MIN_ADMIN_TOKEN_LEN} chars; "
                "generating a strong random in-memory admin token instead.",
                file=sys.stderr,
            )
            return secrets.token_urlsafe(32)
        return env_tok
    return secrets.token_urlsafe(32)


# In-memory admin token required for Dashboard API reads & state-changing writes.
# Never written to disk and never embedded in GET / HTML so a protected local agent
# cannot curl /api/settings or /api/summary to disable or exfiltrate its own gateway.
ADMIN_TOKEN = _init_admin_token()
_ADMIN_FAIL_LIMITER = RateLimiter()
_ADMIN_MAX_FAILS_PER_IP = 10
_ADMIN_MAX_FAILS_GLOBAL = 30
_COLLECT_CACHE_LOCK = threading.Lock()
_COLLECT_CACHE_TTL = float(os.environ.get("GATENX_DASH_CACHE_TTL", "1.5"))
_collect_cache: tuple[float, tuple, dict] | None = None
_MAX_TRACKED_AGENTS = 200


def clear_collect_cache() -> None:
    global _collect_cache
    with _COLLECT_CACHE_LOCK:
        _collect_cache = None


def get_admin_token() -> str:
    """Return the active in-memory Dashboard admin token."""
    return ADMIN_TOKEN


def check_admin_token(headers) -> bool:
    """Constant-time verification of X-GateNx-Admin-Token or Authorization: Bearer <token>."""
    expected = (ADMIN_TOKEN or "").strip()
    if not expected:
        return False
    candidates: list[str] = []
    hdr_tok = headers.get("X-GateNx-Admin-Token")
    if hdr_tok:
        candidates.append(str(hdr_tok).strip())
    auth = (headers.get("Authorization") or "").strip()
    if auth.lower().startswith("bearer "):
        candidates.append(auth[7:].strip())
    return any(safe_compare_secret(c, expected) for c in candidates if c)


def is_allowed_dashboard_host(host_header: str, *, client_ip: str = "") -> bool:
    """Validate HTTP Host header to block DNS Rebinding attacks against localhost.

    Loopback clients ALWAYS require a loopback Host header even when ALLOW_REMOTE=1.
    """
    if ALLOW_REMOTE and client_ip and not _is_loopback_client(client_ip):
        return bool(host_header and "\r" not in host_header and "\n" not in host_header)
    if ALLOW_REMOTE and not client_ip:
        return is_loopback_host_header(host_header)
    return is_loopback_host_header(host_header)


def is_allowed_dashboard_origin(origin_header: str, sec_fetch_site: str = "") -> bool:
    """Validate Origin / Sec-Fetch-Site headers (blocks cross-origin & DNS rebinding)."""
    if ALLOW_REMOTE and not sec_fetch_site:
        return True
    return is_allowed_loopback_origin(origin_header, sec_fetch_site)


def _csv_safe(val: object) -> str:
    """Neutralize CSV Formula Injection (Excel/LibreOffice DDE) on untrusted attacker fields."""
    s = "" if val is None else str(val)
    stripped = s.lstrip(" ")
    if stripped and stripped[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


def _get_docker_gateway_ips() -> set[str]:
    """Read the container's default route gateway IP(s) from Linux `/proc/net/route`.

    Restricts `DASHBOARD_DOCKER_PORT_BIND=1` strictly to the Docker host bridge gateway
    instead of allowing every sibling container across RFC 1918 / 169.254.0.0/16.
    """
    gateways: set[str] = set()
    try:
        with open("/proc/net/route", "r", encoding="utf-8") as f:
            route_lines = f.read(65_536).splitlines()
        for line in route_lines[1:]:
                parts = line.strip().split()
                if len(parts) < 4:
                    continue
                dest, gw_hex, flags_hex = parts[1], parts[2], parts[3]
                if dest != "00000000":
                    continue
                try:
                    flags = int(flags_hex, 16)
                    if not (flags & 0x2):  # RTF_GATEWAY
                        continue
                    gw_bytes = bytes.fromhex(gw_hex)
                    if len(gw_bytes) == 4:
                        # /proc/net/route stores IPv4 in host byte order (little-endian on x86_64/arm64)
                        gw_ip = socket.inet_ntoa(gw_bytes[::-1])
                        ip_obj = ipaddress.ip_address(gw_ip)
                        if not ip_obj.is_link_local and not ip_obj.is_unspecified:
                            gateways.add(str(ip_obj))
                except (ValueError, OSError):
                    continue
    except OSError:
        pass
    return gateways


def _parse_trusted_networks(raw: str) -> list:
    nets = []
    for tok in (raw or "").split(","):
        t = tok.strip()
        if not t:
            continue
        try:
            nets.append(ipaddress.ip_network(t, strict=False))
        except ValueError:
            continue
    return nets


def _is_loopback_client(client_ip: str) -> bool:
    if not client_ip:
        return False
    raw = client_ip.strip()
    if raw.startswith("::ffff:"):
        raw = raw[7:]
    try:
        return ipaddress.ip_address(raw).is_loopback
    except ValueError:
        return False


def is_allowed_dashboard_client(client_ip: str) -> bool:
    """Strictly restrict Dashboard access to localhost loopback by default.

    - Default (`DASHBOARD_ALLOW_REMOTE=0`): only `127.0.0.1` / `::1` allowed.
    - Explicitly rejects link-local / cloud metadata (`169.254.0.0/16`, `fe80::/10`).
    - Inside Docker when host port is bound to `127.0.0.1:9098:9098` (`DASHBOARD_DOCKER_PORT_BIND=1`):
      permits ONLY the container's default bridge gateway IP (from `/proc/net/route`) or
      explicitly configured `DASHBOARD_TRUSTED_IPS` — never arbitrary RFC 1918 peer containers.
    """
    if ALLOW_REMOTE:
        return True
    if not client_ip:
        return False
    raw = client_ip.strip()
    if raw.startswith("::ffff:"):
        raw = raw[7:]
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        return False
    if ip.is_loopback:
        return True
    if ip.is_link_local or ip.is_unspecified or ip.is_multicast:
        return False
    for net in _parse_trusted_networks(TRUSTED_IPS_RAW):
        if ip in net:
            return True
    if TRUST_DOCKER_BRIDGE:
        return str(ip) in _get_docker_gateway_ips()
    return False

_parsed_ollama = urllib.parse.urlparse(OLLAMA_URL)
OLLAMA_HOST = _parsed_ollama.hostname or "127.0.0.1"
OLLAMA_PORT = _parsed_ollama.port or (443 if _parsed_ollama.scheme == "https" else 11434)


def detect_lan_ip() -> str:
    """Best-effort non-loopback LAN IP detection for Quick Connect copy-paste snippets."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            if ip and not ip.startswith("127."):
                return ip
    except Exception:
        pass
    return "127.0.0.1"


def port_open(port: int, host: str = "127.0.0.1", timeout: float = 1.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False


_DIRECT_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def fetch_health(port: int, host: str = "127.0.0.1", timeout: float = 1.0) -> dict | None:
    try:
        with _DIRECT_OPENER.open(f"http://{host}:{port}/health", timeout=timeout) as r:
            if r.status == 200:
                data = json.loads(r.read(65536).decode("utf-8", errors="replace"))
                return data if isinstance(data, dict) else None
    except Exception:
        return None
    return None


def _percentile(values: list[float], pct: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return round(ordered[idx], 1)


_DASH_MAX_LOG_READ = int(os.environ.get("GATENX_DASH_MAX_LOG_BYTES", str(16 * 1024 * 1024)))


def _iter_recent_jsonl(path, max_bytes: int = _DASH_MAX_LOG_READ):
    """Stream JSONL entries from the last `max_bytes` of `path` without loading huge logs into RAM."""
    if not path.exists():
        return
    try:
        size = path.stat().st_size
        if size == 0:
            return
        _max_line_bytes = 256 * 1024
        with open(path, "rb") as f:
            if size > max_bytes:
                f.seek(size - max_bytes)
                # Drop partial first line safely using bounded chunks
                while True:
                    drop = f.readline(65_536)
                    if not drop or drop.endswith(b"\n"):
                        break
            while True:
                raw_line = f.readline(_max_line_bytes + 1)
                if not raw_line:
                    break
                if len(raw_line) > _max_line_bytes and not raw_line.endswith(b"\n"):
                    while True:
                        chunk = f.readline(65_536)
                        if not chunk or chunk.endswith(b"\n"):
                            break
                    continue
                raw_line = raw_line.strip()
                if not raw_line:
                    continue
                try:
                    obj = json.loads(raw_line)
                except json.JSONDecodeError:
                    continue
                if isinstance(obj, dict):
                    yield obj
    except OSError:
        return


def _event_corr(e: dict) -> dict[str, str]:
    return {
        "agent_id": str(e.get("agent_id") or ""),
        "session_id": str(e.get("session_id") or ""),
        "request_id": str(e.get("request_id") or ""),
    }


def collect_events(
    limit: int = 1000,
    *,
    layer_filter: str = "ALL",
    sev_filter: str = "ALL",
    agent_filter: str = "ALL",
    q_filter: str = "",
) -> list[dict]:
    """Collect unified forensic security events across Gateway, Scanner, and Intel logs.

    Each layer uses its own bounded deque before merging and timestamp-sorting so noisy
    Intel or Scanner events can NEVER silently evict Gateway/Scanner alerts, and optional
    export filters are applied BEFORE slicing to `limit`.
    """
    sec_out: list[dict] = []
    pass_out: list[dict] = []

    def _matches(rec: dict) -> bool:
        if layer_filter != "ALL" and rec.get("layer") != layer_filter:
            return False
        if agent_filter != "ALL":
            ev_agent = rec.get("agent_id") or (rec.get("detail") or {}).get("agent_id") or ""
            if ev_agent != agent_filter:
                return False
        sev = str(rec.get("sev", "")).upper()
        if sev_filter == "HIGH" and sev not in ("CRITICAL", "HIGH", "STRIP"):
            return False
        if sev_filter == "FLAG" and sev not in ("FLAG", "MED"):
            return False
        if sev_filter == "PASS" and sev not in ("PASS", "CLEAN"):
            return False
        if q_filter:
            blob = json.dumps(rec, ensure_ascii=False).lower()
            if q_filter not in blob:
                return False
        return True

    gw_sec: deque[dict] = deque(maxlen=limit)
    if layer_filter in ("ALL", "Gateway"):
        for e in _iter_recent_jsonl(LOGS["gateway"]):
            if e.get("type") in ("response_alert", "enforced_strip", "injection_hit", "assessment", "pii_redacted", "rate_limited", "dashboard_auth_failed"):
                gw_sec.append(e)

    for e in gw_sec:
        et = e.get("type")
        corr = _event_corr(e)
        if et == "response_alert":
            for a in e.get("alerts", []):
                rec = {
                    "ts": str(e.get("ts", "")),
                    "layer": "Gateway",
                    "type": "RESPONSE_ALERT",
                    "sev": str(a.get("severity", "HIGH")).upper(),
                    "what": f"[{a.get('alert', 'alert')}] {str(a.get('snippet', ''))[:100]}",
                    **corr,
                    "detail": {"model": e.get("model"), "protocol": e.get("protocol"), **{k: v for k, v in corr.items() if v}, **a},
                }
                if _matches(rec):
                    sec_out.append(rec)
        elif et == "enforced_strip":
            rec = {
                "ts": str(e.get("ts", "")),
                "layer": "Gateway",
                "type": "ENFORCED_STRIP",
                "sev": "STRIP",
                "what": f"Neutralized ({e.get('threats', 'injection')}) · tool={e.get('tool_name') or e.get('role') or '?'} · neural={e.get('neural_score', '?')}",
                **corr,
                "detail": e,
            }
            if _matches(rec):
                sec_out.append(rec)
        elif et == "injection_hit":
            for h in e.get("hits", []):
                sev = "HIGH" if h.get("source") == "assistant_echo" else "FLAG"
                rec = {
                    "ts": str(e.get("ts", "")),
                    "layer": "Gateway",
                    "type": "INJECTION",
                    "sev": sev,
                    "what": f"[{h.get('role', '?')}/{h.get('tool_risk', '?')}] {str(h.get('snippet', ''))[:100]}",
                    **corr,
                    "detail": {
                        "client_ip": e.get("client_ip"),
                        "model": e.get("model"),
                        "protocol": e.get("protocol"),
                        "upstream": e.get("upstream"),
                        "path": e.get("path"),
                        **{k: v for k, v in corr.items() if v},
                        **h,
                    },
                }
                if _matches(rec):
                    sec_out.append(rec)
        elif et == "assessment":
            act = str(e.get("action", "pass")).upper()
            if act in ("STRIP", "FLAG"):
                rec = {
                    "ts": str(e.get("ts", "")),
                    "layer": "Gateway",
                    "type": "GW_ASSESS",
                    "sev": act,
                    "what": f"[{e.get('protocol', 'chat')}] {', '.join(e.get('threat_types', []) or ['neural'])} · neural={e.get('neural_score', '?')} · {e.get('elapsed_ms', '?')}ms",
                    **corr,
                    "detail": e,
                }
                if _matches(rec):
                    sec_out.append(rec)
        elif et == "pii_redacted":
            rec = {
                "ts": str(e.get("ts", "")),
                "layer": "Gateway",
                "type": "PII_REDACTED",
                "sev": "MED",
                "what": f"Masked PII/secrets: {e.get('counts', {})}",
                **corr,
                "detail": e,
            }
            if _matches(rec):
                sec_out.append(rec)
        elif et == "rate_limited":
            rec = {
                "ts": str(e.get("ts", "")),
                "layer": "Gateway",
                "type": "RATE_LIMITED",
                "sev": "MED",
                "what": f"429 rate limit ({e.get('rpm')} rpm) for model={e.get('model', '?')}",
                **corr,
                "detail": e,
            }
            if _matches(rec):
                sec_out.append(rec)
        elif et == "dashboard_auth_failed":
            rec = {
                "ts": str(e.get("ts", "")),
                "layer": "Gateway",
                "type": "AUTH_FAILED",
                "sev": "HIGH",
                "what": f"Dashboard admin auth failed from {e.get('client_ip', '?')} on {e.get('path', '?')}",
                **corr,
                "detail": e,
            }
            if _matches(rec):
                sec_out.append(rec)

    scan_sec: deque[dict] = deque(maxlen=limit)
    if layer_filter in ("ALL", "Scanner"):
        for e in _iter_recent_jsonl(LOGS["scanner"]):
            if e.get("type") in ("artifact_blocked", "artifact_sanitized", "artifact_flagged", "stripped", "flagged", "ssrf_blocked", "tarpit_timeout"):
                scan_sec.append(e)

    for e in scan_sec:
        et = e.get("type")
        corr = _event_corr(e)
        rec = None
        if et == "artifact_blocked":
            rec = {
                "ts": str(e.get("ts", "")),
                "layer": "Scanner",
                "type": "ARTIFACT_BLOCKED",
                "sev": "CRITICAL",
                "what": f"{str(e.get('url', '?'))[:90]} · {', '.join(e.get('vectors', []) or ['artifact'])}",
                **corr,
                "detail": e,
            }
        elif et == "artifact_sanitized":
            rec = {
                "ts": str(e.get("ts", "")),
                "layer": "Scanner",
                "type": "ARTIFACT_SANITIZED",
                "sev": "HIGH",
                "what": f"{str(e.get('url', '?'))[:90]} · {', '.join(e.get('vectors', []) or ['artifact'])}",
                **corr,
                "detail": e,
            }
        elif et == "artifact_flagged":
            rec = {
                "ts": str(e.get("ts", "")),
                "layer": "Scanner",
                "type": "ARTIFACT_FLAGGED",
                "sev": "MED",
                "what": f"{str(e.get('url', '?'))[:90]} · {', '.join(e.get('vectors', []) or ['artifact'])}",
                **corr,
                "detail": e,
            }
        elif et == "tarpit_timeout":
            rec = {
                "ts": str(e.get("ts", "")),
                "layer": "Scanner",
                "type": "TARPIT_ABORTED",
                "sev": "HIGH",
                "what": f"{str(e.get('url', '?'))[:80]} · slow-drip aborted after {e.get('elapsed_s', '?')}s ({e.get('bytes_read', 0)}B)",
                **corr,
                "detail": e,
            }
        elif et == "stripped":
            rec = {
                "ts": str(e.get("ts", "")),
                "layer": "Scanner",
                "type": "STRIPPED",
                "sev": "STRIP",
                "what": f"{str(e.get('url', '?'))[:90]} · score={e.get('score', '?')}",
                **corr,
                "detail": e,
            }
        elif et == "flagged":
            rec = {
                "ts": str(e.get("ts", "")),
                "layer": "Scanner",
                "type": "FLAGGED",
                "sev": "MED",
                "what": f"{str(e.get('url', '?'))[:90]} · score={e.get('score', '?')}",
                **corr,
                "detail": e,
            }
        elif et == "ssrf_blocked":
            rec = {
                "ts": str(e.get("ts", "")),
                "layer": "Scanner",
                "type": "SSRF_BLOCKED",
                "sev": "HIGH",
                "what": str(e.get("url") or e.get("host") or "?")[:100],
                **corr,
                "detail": e,
            }
        if rec is not None and _matches(rec):
            sec_out.append(rec)

    intel_sec: deque[dict] = deque(maxlen=limit)
    intel_pass: deque[dict] = deque(maxlen=min(max(limit, 60), 250))
    if layer_filter in ("ALL", "Intel"):
        for e in _iter_recent_jsonl(LOGS["intel"]):
            if e.get("type") != "assess":
                continue
            act = str(e.get("action", "pass")).upper()
            if act in ("STRIP", "FLAG"):
                intel_sec.append(e)
            else:
                intel_pass.append(e)

    for e in list(intel_sec) + list(intel_pass):
        act = str(e.get("action", "pass")).upper()
        tags = []
        if e.get("cache_hit"):
            tags.append("[cache]")
        if e.get("d3_skipped") == "fast_path":
            tags.append("[fast-path]")
        tag_str = (" " + " ".join(tags)) if tags else ""
        corr = _event_corr(e)
        rec = {
            "ts": str(e.get("ts", "")),
            "layer": "Intel",
            "type": "THREAT_INTEL",
            "sev": act,
            "what": f"[{e.get('source', '?')}] {', '.join(e.get('threat_types', []) or ['clean'])} · neural={e.get('neural_injection_score', '?')} · {e.get('elapsed_ms', '?')}ms{tag_str}",
            **corr,
            "detail": e,
        }
        if not _matches(rec):
            continue
        if act in ("STRIP", "FLAG"):
            sec_out.append(rec)
        else:
            pass_out.append(rec)

    sec_list = sorted(sec_out, key=lambda r: r.get("ts", ""), reverse=True)
    pass_list = sorted(pass_out, key=lambda r: r.get("ts", ""), reverse=True)
    if sec_list:
        pass_quota = min(len(pass_list), max(25, limit // 4))
        sec_quota = max(0, limit - pass_quota)
        merged = sec_list[:sec_quota] + pass_list[:pass_quota]
    else:
        merged = pass_list[:limit]
    merged.sort(key=lambda r: r.get("ts", ""), reverse=True)
    return merged[:limit]


def _events_to_csv(events: list[dict]) -> bytes:
    buf = io.StringIO()
    cols = [
        "ts", "layer", "type", "sev", "agent_id", "session_id", "request_id", "what",
        "url", "method", "target_host", "client_ip", "status_code",
        "content_type", "payload_sha256", "payload_bytes",
        "vectors_or_threats", "response_headers", "request_headers",
        "blocked_payload_preview", "detail_json",
    ]
    w = csv.DictWriter(buf, fieldnames=cols)
    w.writeheader()
    for ev in events:
        det = ev.get("detail") if isinstance(ev.get("detail"), dict) else {}
        vt = det.get("vectors") or det.get("threat_types") or det.get("threats") or ""
        if isinstance(vt, list):
            vt = ",".join(str(x) for x in vt)
        w.writerow({
            "ts": _csv_safe(ev.get("ts", "")),
            "layer": _csv_safe(ev.get("layer", "")),
            "type": _csv_safe(ev.get("type", "")),
            "sev": _csv_safe(ev.get("sev", "")),
            "agent_id": _csv_safe(ev.get("agent_id") or det.get("agent_id", "")),
            "session_id": _csv_safe(ev.get("session_id") or det.get("session_id", "")),
            "request_id": _csv_safe(ev.get("request_id") or det.get("request_id", "")),
            "what": _csv_safe(ev.get("what", "")),
            "url": _csv_safe(det.get("url", "")),
            "method": _csv_safe(det.get("method", "")),
            "target_host": _csv_safe(det.get("target_host", "")),
            "client_ip": _csv_safe(det.get("client_ip", "")),
            "status_code": det.get("status_code", ""),
            "content_type": _csv_safe(det.get("content_type", "")),
            "payload_sha256": _csv_safe(det.get("payload_sha256", "")),
            "payload_bytes": det.get("payload_bytes", ""),
            "vectors_or_threats": _csv_safe(vt),
            "response_headers": _csv_safe(json.dumps(det.get("response_headers", {}), ensure_ascii=False)) if det.get("response_headers") else "",
            "request_headers": _csv_safe(json.dumps(det.get("request_headers", {}), ensure_ascii=False)) if det.get("request_headers") else "",
            "blocked_payload_preview": _csv_safe(det.get("blocked_payload_preview", "")),
            "detail_json": _csv_safe(json.dumps(det, ensure_ascii=False)),
        })
    return buf.getvalue().encode("utf-8")


def _logs_fingerprint() -> tuple:
    fp = []
    for k in ("gateway", "scanner", "intel"):
        p = LOGS[k]
        try:
            st = p.stat()
            fp.append((str(p), st.st_mtime_ns, st.st_size))
        except OSError:
            fp.append((str(p), 0, 0))
    return tuple(fp)


def collect() -> dict:
    global _collect_cache
    fp = _logs_fingerprint()
    now_mono = time.monotonic()
    with _COLLECT_CACHE_LOCK:
        if _collect_cache is not None:
            c_ts, c_fp, c_data = _collect_cache
            if c_fp == fp and (now_mono - c_ts) < _COLLECT_CACHE_TTL:
                return c_data

    today = time.strftime("%Y-%m-%d")

    # Live health probes (resolve Ollama host/port dynamically so Settings hot-reload takes effect)
    gw_health = fetch_health(GATEWAY_PORT)
    intel_health = fetch_health(INTEL_PORT)
    gw_active = bool(gw_health and gw_health.get("ok")) or port_open(GATEWAY_PORT)
    intel_active = bool(intel_health and intel_health.get("ok")) or port_open(INTEL_PORT)
    scanner_active = port_open(SCANNER_PORT)
    eff_ollama_host, eff_ollama_port = OLLAMA_HOST, OLLAMA_PORT
    try:
        from gatenx import intel as _intel_mod

        _p_ol = urllib.parse.urlparse(_intel_mod.OLLAMA)
        eff_ollama_host = _p_ol.hostname or OLLAMA_HOST
        eff_ollama_port = _p_ol.port or (443 if _p_ol.scheme == "https" else 11434)
    except Exception:
        pass
    ollama_active = port_open(eff_ollama_port, host=eff_ollama_host)

    # Stream full bounded windows (up to 16 MB/log) with bounded agent cardinality
    gw_reqs_today = 0
    gw_hits_total = 0
    gw_hits_today = 0
    gw_assess_today = 0
    gw_enforced_today = 0
    gw_enforced_total = 0
    gw_resp_alerts_total = 0
    protocols: dict[str, int] = {}
    agents: dict[str, int] = {}

    def _bump_agent(aid: str) -> None:
        if not aid:
            return
        if aid in agents or len(agents) < _MAX_TRACKED_AGENTS:
            agents[aid] = agents.get(aid, 0) + 1
        else:
            agents["_other"] = agents.get("_other", 0) + 1

    verdicts_today = {"strip": 0, "flag": 0, "pass": 0}
    verdicts_all = {"strip": 0, "flag": 0, "pass": 0}
    latencies_recent: deque[float] = deque(maxlen=1000)
    fast_path_today = 0
    assess_total_today = 0
    fast_path_all = 0
    assess_total_all = 0

    for e in _iter_recent_jsonl(LOGS["gateway"]):
        et = e.get("type")
        is_today = str(e.get("ts") or "").startswith(today)
        aid = str(e.get("agent_id") or "").strip()
        if et == "req" and is_today:
            gw_reqs_today += 1
            proto = str(e.get("protocol") or "openai_chat")
            protocols[proto] = protocols.get(proto, 0) + 1
            _bump_agent(aid)
        elif et == "injection_hit":
            gw_hits_total += 1
            if is_today:
                gw_hits_today += 1
        elif et == "enforced_strip":
            gw_enforced_total += 1
            if is_today:
                gw_enforced_today += 1
        elif et == "response_alert":
            gw_resp_alerts_total += 1
        elif et == "assessment":
            a = str(e.get("action", "")).lower()
            assess_total_all += 1
            if a in verdicts_all:
                verdicts_all[a] += 1
            if e.get("d3_skipped") == "fast_path":
                fast_path_all += 1
            if is_today:
                gw_assess_today += 1
                assess_total_today += 1
                if a in verdicts_today:
                    verdicts_today[a] += 1
                if e.get("d3_skipped") == "fast_path":
                    fast_path_today += 1
                ms = e.get("elapsed_ms")
                if isinstance(ms, (int, float)) and ms >= 0:
                    latencies_recent.append(float(ms))

    intel_today = 0
    for e in _iter_recent_jsonl(LOGS["intel"]):
        if e.get("type") != "assess":
            continue
        is_today = str(e.get("ts") or "").startswith(today)
        a = str(e.get("action", "")).lower()
        assess_total_all += 1
        if a in verdicts_all:
            verdicts_all[a] += 1
        if e.get("d3_skipped") == "fast_path":
            fast_path_all += 1
        if is_today:
            intel_today += 1
            assess_total_today += 1
            if a in verdicts_today:
                verdicts_today[a] += 1
            if e.get("d3_skipped") == "fast_path":
                fast_path_today += 1
            ms = e.get("elapsed_ms")
            if isinstance(ms, (int, float)) and ms >= 0:
                latencies_recent.append(float(ms))
            _bump_agent(str(e.get("agent_id") or "").strip())

    scans_today = 0
    scan_stripped_today = 0
    scan_flagged_today = 0
    scan_ssrf_today = 0
    scan_art_blocked_today = 0
    scan_art_sanitized_today = 0
    scan_art_flagged_today = 0
    for e in _iter_recent_jsonl(LOGS["scanner"]):
        is_today = str(e.get("ts") or "").startswith(today)
        if not is_today:
            continue
        scans_today += 1
        et = e.get("type")
        if et == "stripped":
            scan_stripped_today += 1
        elif et == "flagged":
            scan_flagged_today += 1
        elif et == "ssrf_blocked":
            scan_ssrf_today += 1
        elif et == "artifact_blocked":
            scan_art_blocked_today += 1
        elif et == "artifact_sanitized":
            scan_art_sanitized_today += 1
        elif et == "artifact_flagged":
            scan_art_flagged_today += 1
        _bump_agent(str(e.get("agent_id") or "").strip())

    total_assessments = gw_assess_today + intel_today
    verdicts = verdicts_today if assess_total_today > 0 else verdicts_all
    latencies = list(latencies_recent)
    fp_denom = assess_total_today if assess_total_today > 0 else assess_total_all
    fp_num = fast_path_today if assess_total_today > 0 else fast_path_all

    # Layer descriptions enriched with live /health metadata
    gw_meta = ""
    if gw_health:
        gw_meta = f" · mode={gw_health.get('mode', '?')} ({gw_health.get('assessment_mode', '?')})"
    intel_meta = ""
    if intel_health:
        backend = intel_health.get("classifier_backend") or ("loaded" if intel_health.get("classifier_loaded") else "standby")
        cb = " · CB OPEN" if intel_health.get("d3_circuit_open") else ""
        intel_meta = f" · {intel_health.get('model', '?')} · clf={backend}{cb}"

    layers = [
        {
            "name": "LLM Gateway",
            "filter_layer": "Gateway",
            "port": GATEWAY_PORT,
            "active": gw_active,
            "detail": f"{gw_reqs_today} reqs today · {gw_hits_today} regex hits{gw_meta}",
        },
        {
            "name": "Content Scanner",
            "filter_layer": "Scanner",
            "port": SCANNER_PORT,
            "active": scanner_active,
            "detail": (
                f"{scans_today} scans today · {scan_stripped_today} stripped · "
                f"{scan_art_blocked_today} artifacts blocked · {scan_art_sanitized_today} sanitized"
            ),
        },
        {
            "name": "Threat Intelligence",
            "filter_layer": "Intel",
            "port": INTEL_PORT,
            "active": intel_active,
            "detail": f"{total_assessments} assessments today · strip:{verdicts['strip']} flag:{verdicts['flag']} pass:{verdicts['pass']}{intel_meta}",
        },
        {
            "name": "Ollama Backend",
            "filter_layer": "Intel",
            "port": eff_ollama_port,
            "active": ollama_active,
            "detail": "d3 contextual decision model + local LLMs",
        },
    ]

    # System warnings
    warnings: list[str] = []
    if intel_health and intel_health.get("d3_circuit_open"):
        warnings.append("Ollama d3 circuit breaker is OPEN — falling back to neural + signatures.")
    if not gw_active:
        warnings.append("LLM Gateway (:9099) is DOWN.")
    if not ollama_active:
        warnings.append("Ollama backend is unreachable — d3 contextual scoring disabled.")

    recent = collect_events(limit=150)

    c_hits = int((gw_health or {}).get("cache_hits", 0)) + int((intel_health or {}).get("cache_hits", 0))
    c_misses = int((gw_health or {}).get("cache_misses", 0)) + int((intel_health or {}).get("cache_misses", 0))
    c_total = c_hits + c_misses

    threats_today = (
        scan_art_blocked_today
        + scan_art_sanitized_today
        + scan_stripped_today
        + gw_enforced_today
        + gw_hits_today
        + scan_ssrf_today
    )

    snapshot = {
        "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
        "warnings": warnings,
        "layers": layers,
        "health": {
            "gateway": gw_health,
            "intel": intel_health,
        },
        "metrics": {
            "p50_ms": _percentile(latencies, 50),
            "p95_ms": _percentile(latencies, 95),
            "fast_path_pct": round((fp_num / fp_denom) * 100, 1) if fp_denom else 0.0,
            "verdicts": verdicts,
            "protocols": protocols,
            "agents": agents,
            "cache_hit_pct": round((c_hits / c_total) * 100, 1) if c_total else 0.0,
            "cache_hits": c_hits,
            "cache_misses": c_misses,
        },
        "totals": {
            "traffic_today": gw_reqs_today + scans_today,
            "gw_requests_today": gw_reqs_today,
            "injection_hits_total": gw_hits_total,
            "injection_hits_today": gw_hits_today,
            "scans_today": scans_today,
            "stripped_total": scan_stripped_today + gw_enforced_today + scan_art_blocked_today,
            "stripped_today": scan_stripped_today + gw_enforced_today,
            "artifacts_blocked_total": scan_art_blocked_today,
            "artifacts_sanitized_total": scan_art_sanitized_today,
            "threats_and_artifacts_today": threats_today,
            "assessments_today": total_assessments,
            "response_alerts_total": gw_resp_alerts_total,
        },
        "recent": recent,
    }
    with _COLLECT_CACHE_LOCK:
        _collect_cache = (time.monotonic(), fp, snapshot)
    return snapshot


PAGE = """<!doctype html><html><head><meta charset="utf-8">
<title>GateNx — Security Console</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
:root{--bg:#0d1117;--card:#161b22;--card2:#1c2128;--border:#21262d;--text:#c9d1d9;--muted:#8b949e;--green:#3fb950;--red:#f85149;--yellow:#d29922;--blue:#58a6ff;--purple:#bc8cff}
*{box-sizing:border-box}
body{font-family:system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--text);margin:0 auto;padding:1.5rem;max-width:1120px}
header{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:.8rem;margin-bottom:1rem}
h1{font-size:1.25rem;color:var(--blue);margin:0}
#ts{color:var(--muted);font-size:.78rem}
.nav{display:flex;gap:.45rem;margin-bottom:1rem;border-bottom:1px solid var(--border);padding-bottom:.65rem;flex-wrap:wrap}
.nav button{font-weight:600;padding:.45rem .9rem}
.tab-panel{display:none}
.tab-panel.active{display:block}
.controls{display:flex;gap:.5rem;align-items:center;flex-wrap:wrap}
button,input,select,textarea{background:var(--card);color:var(--text);border:1px solid var(--border);border-radius:6px;padding:.38rem .68rem;font-size:.78rem;font-family:inherit}
button{cursor:pointer}
button:hover{border-color:var(--blue)}
button.active{background:#1f3a5f;border-color:var(--blue);color:#fff}
button.primary{background:#238636;border-color:#2ea043;color:#fff;font-weight:600}
button.primary:hover{background:#2ea043}
button.danger{background:#2d0b0e;border-color:var(--red);color:#ffb4b0}
.warn{background:#2d0b0e;border:1px solid var(--red);color:#ffb4b0;padding:.6rem .9rem;border-radius:8px;margin-bottom:1rem;font-size:.82rem}
.okbanner{background:#122b18;border:1px solid var(--green);color:#aff5b4;padding:.6rem .9rem;border-radius:8px;margin-bottom:1rem;font-size:.82rem}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:.8rem;margin-bottom:1rem}
.kpi{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:.85rem 1rem;cursor:pointer;transition:border-color .15s,background .15s}
.kpi:hover,.kpi:focus-visible{border-color:var(--blue);background:var(--card2);outline:none}
.kpi .label{font-size:.7rem;color:var(--muted);text-transform:uppercase;letter-spacing:.05em}
.kpi .val{font-size:1.35rem;font-weight:700;margin-top:.2rem}
.kpi .sub{font-size:.72rem;color:var(--muted);margin-top:.15rem}
tr.layer-row{cursor:pointer}
tr.layer-row:hover td{background:var(--card2)}
.pill.clickable{cursor:pointer}
.pill.clickable:hover{border-color:var(--blue);color:var(--text)}
.grid{display:grid;grid-template-columns:1fr;gap:1rem}
.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:1rem}
.card{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:1rem}
.card h2{font-size:.78rem;color:var(--muted);margin:0 0 .8rem;text-transform:uppercase;letter-spacing:.05em;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:.5rem}
table{width:100%;border-collapse:collapse;font-size:.82rem}
td{padding:.5rem .6rem;border-bottom:1px solid var(--border);vertical-align:top}
td:first-child{font-weight:600}
.st{font-weight:bold;font-size:.72rem;padding:.15rem .5rem;border-radius:4px;display:inline-block}
.st.on{background:#1a2f0d;color:var(--green)}
.st.off{background:#2d0b0e;color:var(--red)}
.bar{display:flex;height:10px;border-radius:6px;overflow:hidden;background:var(--border);margin:.4rem 0 .6rem}
.bar .b-strip{background:var(--red)}
.bar .b-flag{background:var(--yellow)}
.bar .b-pass{background:var(--green)}
.pills{display:flex;gap:.4rem;flex-wrap:wrap;margin-top:.4rem}
.pill{font-size:.72rem;background:var(--card2);border:1px solid var(--border);border-radius:999px;padding:.15rem .55rem;color:var(--muted)}
.pill b{color:var(--text)}
.ev-wrap{margin:.35rem 0;background:var(--card2);border-radius:6px;border-left:3px solid var(--border);overflow:hidden}
.ev-wrap.INJECTION,.ev-wrap.STRIPPED,.ev-wrap.ENFORCED_STRIP,.ev-wrap.RESPONSE_ALERT,.ev-wrap.SSRF_BLOCKED,.ev-wrap.ARTIFACT_BLOCKED{border-left-color:var(--red)}
.ev-wrap.FLAGGED,.ev-wrap.THREAT_INTEL,.ev-wrap.GW_ASSESS,.ev-wrap.PII_REDACTED,.ev-wrap.RATE_LIMITED,.ev-wrap.ARTIFACT_SANITIZED,.ev-wrap.ARTIFACT_FLAGGED{border-left-color:var(--yellow)}
.ev{padding:.5rem .7rem;font-size:.78rem;display:flex;gap:.6rem;align-items:baseline;cursor:pointer;flex-wrap:wrap}
.ev:hover{background:#222831}
.ev .tag{font-size:.66rem;font-weight:bold;padding:.1rem .4rem;border-radius:3px;min-width:4.4rem;text-align:center}
.ev .tag.CRITICAL,.ev .tag.HIGH,.ev .tag.STRIP{background:#2d0b0e;color:var(--red)}
.ev .tag.MED,.ev .tag.FLAG{background:#332a12;color:var(--yellow)}
.ev .tag.PASS,.ev .tag.CLEAN{background:#1a2f0d;color:var(--green)}
.ev .layer{font-size:.68rem;color:var(--purple);min-width:3.8rem}
.ev .agent-badge{font-size:.66rem;font-weight:600;padding:.08rem .42rem;border-radius:999px;background:#13233a;border:1px solid #1f4d7a;color:var(--blue)}
.ev-detail{display:none;padding:.55rem .8rem;background:#0d1117;border-top:1px solid var(--border);font-family:ui-monospace,SFMono-Regular,monospace;font-size:.72rem;white-space:pre-wrap;word-break:break-word;color:var(--muted)}
.ev-wrap.open .ev-detail{display:block}
.field{margin-bottom:.7rem}
.field label{display:block;font-size:.74rem;color:var(--muted);margin-bottom:.25rem}
.field input[type=text],.field input[type=password],.field input[type=number],.field select,.field textarea{width:100%;background:#0d1117}
.field textarea{font-family:ui-monospace,SFMono-Regular,monospace;min-height:84px;resize:vertical}
.chk{display:flex;align-items:center;gap:.45rem;font-size:.8rem;margin:.35rem 0;cursor:pointer}
.chk input{width:auto;margin:0}
.code-box{position:relative;background:#0d1117;border:1px solid var(--border);border-radius:6px;padding:.85rem 1rem;font-family:ui-monospace,SFMono-Regular,monospace;font-size:.77rem;white-space:pre-wrap;word-break:break-word;color:#e6edf3;line-height:1.5}
.copy-btn{position:absolute;top:.5rem;right:.5rem;font-size:.7rem;padding:.25rem .55rem}
.hint{color:var(--muted);font-size:.73rem;margin-top:.25rem;line-height:1.45}
.note{color:var(--muted);font-size:.72rem;margin-top:1.2rem;line-height:1.5}
</style></head><body>
<header>
  <div>
    <h1>GateNx — Security Console</h1>
    <div id="ts">loading…</div>
  </div>
  <div class="controls">
    <button id="pauseBtn" type="button">Pause</button>
    <button id="refreshBtn" type="button">Refresh</button>
  </div>
</header>

<div class="nav">
  <button class="nav-btn active" data-tab="console" type="button">Live Console</button>
  <button class="nav-btn" data-tab="settings" type="button">Settings &amp; Backends</button>
  <button class="nav-btn" data-tab="connect" type="button">Quick Connect (Copy &amp; Paste)</button>
</div>

<div id="tab-console" class="tab-panel active">
  <div id="warnings"></div>
  <div id="kpis" class="kpis"></div>
  <div class="grid">
    <div class="card"><h2>Layers &amp; Live Health</h2><div id="layers">loading…</div></div>
    <div class="card"><h2>Verdict Breakdown &amp; Protocols</h2><div id="analytics">loading…</div></div>
    <div class="card" id="eventsCard">
      <h2>
        <span>Recent Events (Forensic Audit)</span>
        <span class="controls">
          <button class="sev-btn active" data-sev="ALL">All</button>
          <button class="sev-btn" data-sev="HIGH">Strip / High</button>
          <button class="sev-btn" data-sev="FLAG">Flag / Med</button>
          <button class="sev-btn" data-sev="PASS">Pass</button>
          <button class="layer-btn active" data-layer="ALL">All Layers</button>
          <button class="layer-btn" data-layer="Gateway">Gateway</button>
          <button class="layer-btn" data-layer="Scanner">Scanner</button>
          <button class="layer-btn" data-layer="Intel">Intel</button>
          <select id="agentFilter" aria-label="Filter by agent"><option value="ALL">All Agents</option></select>
          <input id="searchBox" type="search" placeholder="Filter agent, req ID, URL, IP…" aria-label="Filter events">
          <button id="expandAllBtn" type="button">Expand All</button>
          <button id="collapseAllBtn" type="button">Collapse All</button>
          <button id="exportJsonBtn" type="button">Export JSON</button>
          <button id="exportCsvBtn" type="button">Export CSV</button>
        </span>
      </h2>
      <div id="events">loading…</div>
    </div>
  </div>
</div>

<div id="tab-settings" class="tab-panel">
  <div id="settingsStatus"></div>
  <div class="grid2">
    <div class="card">
      <h2>Policy &amp; Gateway</h2>
      <div class="field"><label for="s_mode">Security Preset</label>
        <select id="s_mode"><option value="strict">strict (recommended — full enforcement)</option><option value="balanced">balanced (async audit + sanitize)</option><option value="monitor">monitor (observe only)</option></select>
      </div>
      <div class="field"><label for="s_profile">Directive Persona Profile</label>
        <select id="s_profile"><option value="generic">generic (all agents)</option><option value="pentest">pentest (security testing)</option></select>
      </div>
      <div class="field"><label for="s_assess">Gateway Assessment Mode</label>
        <select id="s_assess"><option value="async_audit">async_audit (0.3ms TTFT)</option><option value="sync_audit">sync_audit (blocking log)</option><option value="enforce">enforce (neutralize active attacks)</option></select>
      </div>
      <label class="chk"><input type="checkbox" id="s_directive"> Inject Anti-Injection &amp; Artifact Safety Directive</label>
      <label class="chk"><input type="checkbox" id="s_spotlight"> Spotlighting delimiters on untrusted tool outputs</label>
      <label class="chk"><input type="checkbox" id="s_outbound"> Passive outbound compromise &amp; self-compromise audit</label>
      <label class="chk"><input type="checkbox" id="s_pii"> Opt-in PII / Secret redaction before upstream LLM</label>
      <div class="field"><label for="s_rpm">Rate Limit (requests/min, 0 = unlimited)</label><input type="number" id="s_rpm" min="0" max="100000" value="0"></div>
    </div>

    <div class="card">
      <h2>Inbound Artifact Shield &amp; Scanner</h2>
      <label class="chk"><input type="checkbox" id="s_art_en"> Enable Inbound Artifact Shield (anti-execution traps)</label>
      <div class="field"><label for="s_art_mode">Artifact Action Mode</label>
        <select id="s_art_mode"><option value="monitor">monitor (log only)</option><option value="sanitize">sanitize (repack ZIP, strip .git hooks, block pickles)</option><option value="strict">strict (block all high/critical traps)</option></select>
      </div>
      <label class="chk"><input type="checkbox" id="s_art_pkl"> Block binary &amp; inline RCE Python pickles</label>
      <label class="chk"><input type="checkbox" id="s_art_pyc"> Strip PEP 552 .pyc &amp; startup hooks from archives</label>
      <label class="chk"><input type="checkbox" id="s_art_git"> Sanitize dangerous .git/config directives</label>
      <label class="chk"><input type="checkbox" id="s_art_bin"> Block inbound native .so / ELF / Mach-O / PE binaries</label>
      <label class="chk"><input type="checkbox" id="s_art_sdk"> Block cloud exec hooks &amp; SDK install hooks</label>
      <label class="chk"><input type="checkbox" id="s_allow_priv"> Allow private/localhost targets (enable for local labs)</label>
      <div class="field"><label for="s_bypass">TLS Bypass Domains (comma-separated)</label><input type="text" id="s_bypass" placeholder="api.openai.com, api.anthropic.com, openrouter.ai"></div>
    </div>

    <div class="card">
      <h2>LLM Backends, Model Routes &amp; d3 Intel</h2>
      <div class="hint" style="margin-bottom:.7rem">Zero-trust passthrough: GateNx <b>never</b> stores upstream API keys. Each agent passes its own credentials via standard <code>Authorization</code> / <code>x-api-key</code> headers.</div>
      <div class="field"><label for="s_upstream">Default Upstream Backend</label><input type="text" id="s_upstream" placeholder="http://host.docker.internal:11434"></div>
      <div class="field"><label for="s_ollama">Ollama URL (for d3 decision model)</label><input type="text" id="s_ollama" placeholder="http://host.docker.internal:11434"></div>
      <div class="field"><label for="s_d3">d3 Decision Model</label>
        <div class="controls">
          <input type="text" id="s_d3" placeholder="d3:2b" style="flex:1">
          <button id="detectD3Btn" type="button">Auto-Detect</button>
        </div>
        <div id="d3Hint" class="hint"></div>
      </div>
      <div class="field">
        <label for="s_routes">Custom MODEL_ROUTES (JSON: prefix → URL)</label>
        <textarea id="s_routes" placeholder='{"claude": "https://api.anthropic.com", "gpt": "https://api.openai.com"}'></textarea>
        <div class="controls" style="margin-top:.35rem">
          <button id="addAnthropicBtn" type="button">+ Anthropic</button>
          <button id="addOpenaiBtn" type="button">+ OpenAI</button>
          <button id="addOpenrouterRoutesBtn" type="button">+ OpenRouter URLs</button>
        </div>
      </div>
    </div>
  </div>
  <div class="controls" style="margin-top:1rem;align-items:center">
    <input id="s_admin_token" type="password" autocomplete="off" placeholder="Admin token (from GateNx startup terminal)" style="min-width:290px">
    <button id="saveSettingsBtn" class="primary" type="button">Save &amp; Hot-Reload</button>
    <span id="adminAuthHint" class="hint" style="margin:0"></span>
    <span id="settingsPathHint" class="hint" style="margin:0"></span>
  </div>
</div>

<div id="tab-connect" class="tab-panel">
  <div class="card" style="margin-bottom:1rem">
    <h2>1. Select Where Your Agent Runs</h2>
    <div class="controls">
      <button class="env-btn active" data-env="local" type="button">Local Host (127.0.0.1)</button>
      <button class="env-btn" data-env="docker" type="button">Other Docker Container (host.docker.internal)</button>
      <button class="env-btn" data-env="lan" id="lanEnvBtn" type="button">LAN / External IP</button>
      <a href="/api/ca.pem" download="gatenx-ca.pem" style="margin-left:auto"><button type="button">Download Scanner CA (gatenx-ca.pem)</button></a>
    </div>
    <div class="controls" style="margin-top:.6rem">
      <label for="connectAgentId" style="font-size:.75rem;color:var(--muted)">Optional Agent ID (for multi-agent isolation &amp; log correlation):</label>
      <input id="connectAgentId" type="text" placeholder="e.g. glm-5.4 or deepseek-v4.1" style="min-width:220px">
    </div>
    <div class="hint" style="margin-top:.5rem">All snippets below automatically adapt to your selected target host, active ports, and optional Agent ID.</div>
  </div>

  <div class="card">
    <h2>
      <span>2. Copy &amp; Paste Agent Setup</span>
      <span class="controls">
        <button class="tool-btn active" data-tool="terminal" type="button">Terminal / Any Agent</button>
        <button class="tool-btn" data-tool="ca" type="button">HTTPS CA Setup</button>
        <button class="tool-btn" data-tool="opencode" type="button">OpenCode</button>
        <button class="tool-btn" data-tool="claude" type="button">Claude Code</button>
        <button class="tool-btn" data-tool="codex" type="button">Codex CLI</button>
        <button class="tool-btn" data-tool="docker_agent" type="button">Docker Agent</button>
        <button class="tool-btn" data-tool="python" type="button">Python / SDK</button>
      </span>
    </h2>
    <div id="connectDesc" class="hint" style="margin-bottom:.65rem"></div>
    <div class="code-box"><button id="copySnippetBtn" class="copy-btn" type="button">Copy</button><code id="connectCode"></code></div>
  </div>
</div>

<div class="note">GateNx is a transparent prompt-injection, MCP &amp; inbound artifact security gateway for AI agents.<br>
Configure settings live in the <b>Settings &amp; Backends</b> tab — changes persist across Docker restarts.</div>

<script>
const SAFE_TYPES=new Set(['INJECTION','STRIPPED','FLAGGED','THREAT_INTEL','GW_ASSESS','ENFORCED_STRIP','RESPONSE_ALERT','SSRF_BLOCKED','PII_REDACTED','RATE_LIMITED','ARTIFACT_BLOCKED','ARTIFACT_SANITIZED','ARTIFACT_FLAGGED']);
const SAFE_SEVS=new Set(['CRITICAL','HIGH','MED','FLAG','STRIP','PASS','CLEAN']);
let paused=false, sevFilter='ALL', layerFilter='ALL', agentFilter='ALL', query='', lastData=null;
let envMode='local', toolMode='terminal', metaInfo={lan_ip:'127.0.0.1',gateway_port:9099,scanner_port:8888,dashboard_port:9098};
const expandedKeys=new Set();

function eventKey(e){
 const det=e.detail||{};
 return [e.ts||'',e.layer||'',e.type||'',e.request_id||det.request_id||'',e.agent_id||det.agent_id||'',det.payload_sha256||'',det.url||'',e.what||''].join('|');
}

function esc(v){
 return String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

function matchesFilter(e){
 if(layerFilter!=='ALL' && e.layer!==layerFilter) return false;
 const det=e.detail||{};
 const evAgent=e.agent_id||det.agent_id||'';
 if(agentFilter!=='ALL' && evAgent!==agentFilter) return false;
 if(sevFilter==='HIGH' && !['CRITICAL','HIGH','STRIP'].includes(e.sev)) return false;
 if(sevFilter==='FLAG' && !['FLAG','MED'].includes(e.sev)) return false;
 if(sevFilter==='PASS' && !['PASS','CLEAN'].includes(e.sev)) return false;
 if(query){
   const hay=(e.type+' '+e.sev+' '+e.layer+' '+evAgent+' '+(e.session_id||det.session_id||'')+' '+(e.request_id||det.request_id||'')+' '+e.what+' '+e.ts+' '+(det.url||'')+' '+(det.client_ip||'')+' '+(det.target_host||'')+' '+(det.payload_sha256||'')+' '+(det.blocked_payload_preview||'')).toLowerCase();
   if(!hay.includes(query)) return false;
 }
 return true;
}

function syncAgentDropdown(d){
 const sel=document.getElementById('agentFilter');
 if(!sel) return;
 const names=new Set(Object.keys((d.metrics&&d.metrics.agents)||{}));
 (d.recent||[]).forEach(e=>{
   const a=e.agent_id||(e.detail&&e.detail.agent_id)||'';
   if(a) names.add(a);
 });
 if(agentFilter!=='ALL') names.add(agentFilter);
 const sorted=Array.from(names).sort();
 let opts='<option value="ALL">All Agents</option>';
 sorted.forEach(a=>{ opts+=`<option value="${esc(a)}">${esc(a)}</option>`; });
 sel.innerHTML=opts;
 sel.value=agentFilter;
}

function renderEvents(d){
 const el=document.getElementById('events');
 const items=(d.recent||[]).filter(matchesFilter);
 if(!items.length){
   el.innerHTML='<div style="color:var(--muted);font-size:.8rem">No matching events.</div>';
   return;
 }
 let h='';
 items.forEach((e,i)=>{
   const key=eventKey(e);
   const isOpen=expandedKeys.has(key);
   const tCls=SAFE_TYPES.has(e.type)?e.type:'';
   const sCls=SAFE_SEVS.has(e.sev)?e.sev:'';
   const evAgent=e.agent_id||(e.detail&&e.detail.agent_id)||'';
   const agentHtml=evAgent?`<span class="agent-badge">${esc(evAgent)}</span>`:'';
   const detJson=JSON.stringify(e.detail||{},null,2);
   h+=`<div class="ev-wrap ${tCls}${isOpen?' open':''}" data-idx="${i}">`+
      `<div class="ev"><span class="tag ${sCls}">${esc(e.sev)}</span><span class="layer">${esc(e.layer||'')}</span>${agentHtml}<span>${esc(e.ts)}</span><span>${esc(e.type)}</span><span style="color:var(--muted)">${esc(e.what)}</span></div>`+
      `<div class="ev-detail"><div style="margin-bottom:.45rem"><button type="button" class="ev-copy-btn" data-idx="${i}">Copy Forensic JSON</button></div>${esc(detJson)}</div>`+
      `</div>`;
 });
 el.innerHTML=h;
 el.querySelectorAll('.ev').forEach((row,idx)=>{
   const key=eventKey(items[idx]);
   row.addEventListener('click',()=>{
     const wrap=row.parentElement;
     const nowOpen=wrap.classList.toggle('open');
     if(nowOpen) expandedKeys.add(key); else expandedKeys.delete(key);
   });
 });
 el.querySelectorAll('.ev-copy-btn').forEach(btn=>{
   btn.addEventListener('click',async ev=>{
     ev.stopPropagation();
     const item=items[parseInt(btn.dataset.idx,10)];
     if(!item) return;
     try{
       await navigator.clipboard.writeText(JSON.stringify(item,null,2));
       btn.textContent='Copied!';
       setTimeout(()=>btn.textContent='Copy Forensic JSON',1500);
     }catch(err){}
   });
 });
}

function applyQuickFilter(sev, layer, agent){
 if(sev!=null){
   sevFilter=sev;
   document.querySelectorAll('.sev-btn').forEach(b=>b.classList.toggle('active', b.dataset.sev===sevFilter));
 }
 if(layer!=null){
   layerFilter=layer;
   document.querySelectorAll('.layer-btn').forEach(b=>b.classList.toggle('active', b.dataset.layer===layerFilter));
 }
 if(agent!=null){
   agentFilter=agent;
   const sel=document.getElementById('agentFilter');
   if(sel) sel.value=agentFilter;
 }
 if(lastData) renderEvents(lastData);
 const card=document.getElementById('eventsCard');
 if(card) card.scrollIntoView({behavior:'smooth',block:'start'});
}

function renderAll(d){
 lastData=d;
 const m=d.metrics||{}, t=d.totals||{};
 document.getElementById('ts').textContent='updated: '+d.ts+' · auto-refresh: '+(paused?'PAUSED':'5s');

 const wEl=document.getElementById('warnings');
 wEl.innerHTML=(d.warnings||[]).map(w=>`<div class="warn">${esc(w)}</div>`).join('');

 const p50=m.p50_ms!=null?m.p50_ms+' ms':'—';
 const p95=m.p95_ms!=null?m.p95_ms+' ms':'—';
 const trafficToday=(t.traffic_today!=null)?t.traffic_today:((t.gw_requests_today||0)+(t.scans_today||0));
 const threatsToday=(t.threats_and_artifacts_today!=null)?t.threats_and_artifacts_today:((t.stripped_total||0)+(t.injection_hits_today||0));
 document.getElementById('kpis').innerHTML=
   `<div class="kpi" role="button" tabindex="0" data-kpi="traffic" title="Click to view all recent events"><div class="label">Traffic Today</div><div class="val">${esc(trafficToday)}</div><div class="sub">GW: ${esc(t.gw_requests_today||0)} · Scanner: ${esc(t.scans_today||0)} · Intel: ${esc(t.assessments_today||0)}</div></div>`+
   `<div class="kpi" role="button" tabindex="0" data-kpi="threats" title="Click to filter Strip / High threats &amp; artifacts"><div class="label">Threats &amp; Artifacts</div><div class="val" style="color:var(--red)">${esc(threatsToday)}</div><div class="sub">Blocked: ${esc(t.artifacts_blocked_total||0)} · Sanitized: ${esc(t.artifacts_sanitized_total||0)} · Stripped/Hits: ${esc((t.stripped_today||0)+(t.injection_hits_today||0))}</div></div>`+
   `<div class="kpi" role="button" tabindex="0" data-kpi="latency" title="Click to inspect Threat Intel assessments"><div class="label">Pipeline Latency</div><div class="val">${esc(p50)}</div><div class="sub">p95: ${esc(p95)} · Fast-path: ${esc(m.fast_path_pct||0)}%</div></div>`+
   `<div class="kpi" role="button" tabindex="0" data-kpi="cache" title="Click to inspect cached Threat Intel verdicts"><div class="label">LRU Cache Hit Rate</div><div class="val" style="color:var(--green)">${esc(m.cache_hit_pct||0)}%</div><div class="sub">${esc(m.cache_hits||0)} hits / ${esc(m.cache_misses||0)} misses</div></div>`;

 document.querySelectorAll('#kpis .kpi').forEach(el=>{
   const act=()=>{
     const k=el.dataset.kpi;
     if(k==='traffic') applyQuickFilter('ALL','ALL','ALL');
     else if(k==='threats') applyQuickFilter('HIGH','ALL',null);
     else if(k==='latency' || k==='cache') applyQuickFilter('ALL','Intel',null);
   };
   el.addEventListener('click',act);
   el.addEventListener('keydown',ev=>{ if(ev.key==='Enter'||ev.key===' '){ ev.preventDefault(); act(); } });
 });

 let lh='<table>';
 for(const l of (d.layers||[])){
   const cls=l.active?'on':'off';
   const fl=l.filter_layer||'ALL';
   lh+=`<tr class="layer-row" data-layer="${esc(fl)}" title="Click to filter Recent Events by ${esc(fl)}"><td>${esc(l.name)}</td><td><span class="st ${cls}">${l.active?'ACTIVE':'DOWN'}</span></td><td style="color:var(--muted)">:${esc(l.port)}</td><td style="color:var(--muted)">${esc(l.detail)}</td></tr>`;
 }
 lh+='</table>';
 document.getElementById('layers').innerHTML=lh;
 document.querySelectorAll('#layers tr.layer-row').forEach(row=>{
   row.addEventListener('click',()=>applyQuickFilter('ALL', row.dataset.layer||'ALL', null));
 });

 const v=m.verdicts||{strip:0,flag:0,pass:0};
 const vt=Math.max(1,(v.strip||0)+(v.flag||0)+(v.pass||0));
 const ps=((v.strip||0)/vt*100).toFixed(1), pf=((v.flag||0)/vt*100).toFixed(1), pp=((v.pass||0)/vt*100).toFixed(1);
 const protos=m.protocols||{};
 const protoPills=Object.keys(protos).length
   ? Object.entries(protos).map(([k,val])=>`<span class="pill">${esc(k)}: <b>${esc(val)}</b></span>`).join('')
   : '<span class="pill">No GW requests today</span>';
 const agents=m.agents||{};
 const agentPills=Object.entries(agents).map(([k,val])=>`<span class="pill clickable agent-pill" data-agent="${esc(k)}" style="border-color:#1f4d7a" title="Click to filter by agent">agent:${esc(k)}: <b style="color:var(--blue)">${esc(val)}</b></span>`).join('');
 document.getElementById('analytics').innerHTML=
   `<div class="bar"><div class="b-strip" style="width:${ps}%"></div><div class="b-flag" style="width:${pf}%"></div><div class="b-pass" style="width:${pp}%"></div></div>`+
   `<div class="pills"><span class="pill clickable" data-vsev="HIGH">Strip: <b style="color:var(--red)">${esc(v.strip||0)}</b></span><span class="pill clickable" data-vsev="FLAG">Flag: <b style="color:var(--yellow)">${esc(v.flag||0)}</b></span><span class="pill clickable" data-vsev="PASS">Pass: <b style="color:var(--green)">${esc(v.pass||0)}</b></span>${protoPills}${agentPills}</div>`;
 document.querySelectorAll('#analytics .pill[data-vsev]').forEach(p=>{
   p.addEventListener('click',()=>applyQuickFilter(p.dataset.vsev,'ALL',null));
 });
 document.querySelectorAll('#analytics .agent-pill').forEach(p=>{
   p.addEventListener('click',()=>applyQuickFilter(null,null,p.dataset.agent||'ALL'));
 });

 syncAgentDropdown(d);
 renderEvents(d);
}

async function tick(force=false){
 if(paused && !force) return;
 try{
   const tok=getAdminToken();
   const opts=tok?{headers:{'X-GateNx-Admin-Token':tok}}:{};
   const res=await fetch('/api/summary',opts);
   const d=await res.json();
   if(!res.ok){
     document.getElementById('warnings').innerHTML=`<div class="warn">${esc(d.error||'Auth required')}</div>`;
     return;
   }
   renderAll(d);
 }catch(e){
   document.getElementById('warnings').innerHTML=`<div class="warn">Dashboard fetch error: ${esc(e)}</div>`;
 }
}

function populateSettings(resp){
 const s=resp.settings||{};
 metaInfo=resp.meta||metaInfo;
 document.getElementById('lanEnvBtn').textContent='LAN / External IP ('+metaInfo.lan_ip+')';
 document.getElementById('settingsPathHint').textContent='Saved to: '+(metaInfo.settings_path||'settings.json');
 document.getElementById('s_mode').value=s.mode||'strict';
 document.getElementById('s_profile').value=s.profile||'generic';
 const gw=s.gateway||{};
 document.getElementById('s_assess').value=gw.assessment_mode||'enforce';
 document.getElementById('s_directive').checked=gw.inject_directive!==false;
 document.getElementById('s_spotlight').checked=!!gw.spotlighting;
 document.getElementById('s_outbound').checked=gw.outbound_audit!==false;
 document.getElementById('s_pii').checked=!!gw.pii_redaction;
 document.getElementById('s_rpm').value=gw.rate_limit_rpm||0;
 document.getElementById('s_upstream').value=gw.default_upstream||'http://localhost:11434';
 document.getElementById('s_routes').value=JSON.stringify(gw.model_routes||{},null,2);

 const sc=s.scanner||{}, ash=sc.artifact_shield||{};
 document.getElementById('s_art_en').checked=ash.enabled!==false;
 document.getElementById('s_art_mode').value=ash.action_mode||'strict';
 document.getElementById('s_art_pkl').checked=ash.block_pickles!==false;
 document.getElementById('s_art_pyc').checked=ash.strip_pyc!==false;
 document.getElementById('s_art_git').checked=ash.sanitize_git_config!==false;
 document.getElementById('s_art_bin').checked=ash.block_native_binaries!==false;
 document.getElementById('s_art_sdk').checked=!!ash.block_sdk_hooks;
 document.getElementById('s_allow_priv').checked=!!sc.allow_private;
 document.getElementById('s_bypass').value=(sc.bypass_domains||[]).join(', ');

 const ic=s.intel||{};
 document.getElementById('s_ollama').value=ic.ollama_url||'http://localhost:11434';
 document.getElementById('s_d3').value=ic.d3_model||'d3:2b';
 const d3Hint=document.getElementById('d3Hint');
 if(d3Hint){
   const avail=metaInfo.ollama_d3_models||[];
   d3Hint.textContent=avail.length
     ? ('Installed in Ollama: '+avail.join(', ')+(metaInfo.detected_d3_model?' (recommended: '+metaInfo.detected_d3_model+')':''))
     : 'GateNx auto-detects installed d3 models from Ollama on startup.';
 }
 renderConnect();
}

function getAdminToken(){
 const inp=document.getElementById('s_admin_token');
 const fromInput=(inp&&inp.value||'').trim();
 if(fromInput){
   try{sessionStorage.setItem('gatenx_admin_token',fromInput);}catch(e){}
   return fromInput;
 }
 try{return (sessionStorage.getItem('gatenx_admin_token')||'').trim();}catch(e){return '';}
}
function updateAdminAuthHint(){
 const el=document.getElementById('adminAuthHint');
 const saveBtn=document.getElementById('saveSettingsBtn');
 const inp=document.getElementById('s_admin_token');
 if(!el) return;
 if(metaInfo.read_only){
   el.textContent='Settings locked (read-only mode).';
   if(saveBtn) saveBtn.disabled=true;
   if(inp) inp.disabled=true;
   return;
 }
 if(saveBtn) saveBtn.disabled=false;
 if(inp) inp.disabled=false;
 const tok=getAdminToken();
 if(tok){
   if(inp && !inp.value) inp.value=tok;
   el.textContent='Admin session unlocked.';
 }else{
   el.textContent='Paste admin token (or open /?token=... from GateNx terminal) to save.';
 }
}
(function captureUrlToken(){
 try{
   const u=new URL(window.location.href);
   let t='';
   if(u.hash && u.hash.includes('token=')){
     const hp=new URLSearchParams(u.hash.slice(1));
     t=(hp.get('token')||'').trim();
     hp.delete('token');
     u.hash=hp.toString()?('#'+hp.toString()):'';
   }
   if(t){
     sessionStorage.setItem('gatenx_admin_token',t);
     window.history.replaceState({},'',u.pathname+(u.search||'')+(u.hash||''));
   }
 }catch(e){}
})();

async function loadSettings(){
 try{
   const tok=getAdminToken();
   const opts=tok?{headers:{'X-GateNx-Admin-Token':tok}}:{};
   const res=await fetch('/api/settings',opts);
   const resp=await res.json();
   if(!res.ok){
     document.getElementById('settingsStatus').innerHTML=`<div class="warn">${esc(resp.error||'Admin token required')}</div>`;
     return;
   }
   populateSettings(resp);
   updateAdminAuthHint();
 }catch(e){
   document.getElementById('settingsStatus').innerHTML=`<div class="warn">Failed to load settings: ${esc(e)}</div>`;
 }
}

async function saveSettings(){
 const stEl=document.getElementById('settingsStatus');
 let parsedRoutes={};
 try{
   const raw=document.getElementById('s_routes').value.trim();
   parsedRoutes=raw?JSON.parse(raw):{};
 }catch(e){
   stEl.innerHTML=`<div class="warn">Invalid MODEL_ROUTES JSON: ${esc(e)}</div>`;
   return;
 }
 const payload={
   mode:document.getElementById('s_mode').value,
   profile:document.getElementById('s_profile').value,
   gateway:{
     assessment_mode:document.getElementById('s_assess').value,
     inject_directive:document.getElementById('s_directive').checked,
     spotlighting:document.getElementById('s_spotlight').checked,
     outbound_audit:document.getElementById('s_outbound').checked,
     pii_redaction:document.getElementById('s_pii').checked,
     rate_limit_rpm:parseInt(document.getElementById('s_rpm').value||'0',10)||0,
     default_upstream:document.getElementById('s_upstream').value.trim(),
     model_routes:parsedRoutes,
   },
   scanner:{
     allow_private:document.getElementById('s_allow_priv').checked,
     bypass_domains:document.getElementById('s_bypass').value.split(',').map(x=>x.trim()).filter(Boolean),
     artifact_shield:{
       enabled:document.getElementById('s_art_en').checked,
       action_mode:document.getElementById('s_art_mode').value,
       block_pickles:document.getElementById('s_art_pkl').checked,
       strip_pyc:document.getElementById('s_art_pyc').checked,
       sanitize_git_config:document.getElementById('s_art_git').checked,
       block_native_binaries:document.getElementById('s_art_bin').checked,
       block_sdk_hooks:document.getElementById('s_art_sdk').checked,
     }
   },
   intel:{
     ollama_url:document.getElementById('s_ollama').value.trim(),
     d3_model:document.getElementById('s_d3').value.trim(),
   }
 };
 try{
   const adminTok=getAdminToken();
   const hdrs={'Content-Type':'application/json','X-GateNx-CSRF':'1'};
   if(adminTok) hdrs['X-GateNx-Admin-Token']=adminTok;
   const res=await fetch('/api/settings',{
     method:'POST',
     headers:hdrs,
     body:JSON.stringify(payload),
   });
   const data=await res.json();
   if(!res.ok || !data.ok){
     stEl.innerHTML=`<div class="warn">${esc((data.errors||[data.error||'Save failed']).join(' · '))}</div>`;
     return;
   }
   populateSettings(data);
   updateAdminAuthHint();
   stEl.innerHTML='<div class="okbanner">Settings saved and hot-reloaded across Gateway, Threat Intel, and Content Scanner.</div>';
   tick(true);
 }catch(e){
   stEl.innerHTML=`<div class="warn">Save error: ${esc(e)}</div>`;
 }
}

function activeHost(){
 if(envMode==='docker') return 'host.docker.internal';
 if(envMode==='lan') return metaInfo.lan_ip||'127.0.0.1';
 return '127.0.0.1';
}

function renderConnect(){
 const h=activeHost(), gw=metaInfo.gateway_port||9099, sc=metaInfo.scanner_port||8888, db=metaInfo.dashboard_port||9098;
 const rawAgent=(document.getElementById('connectAgentId')?.value||'').trim().replace(/[^a-zA-Z0-9._-]/g,'_').slice(0,64);
 const gwBase=rawAgent?`http://${h}:${gw}/a/${rawAgent}`:`http://${h}:${gw}`;
 const proxyUrl=rawAgent?`http://${rawAgent}@${h}:${sc}`:`http://${h}:${sc}`;
 const caPath='~/.content-scanner/ca.pem';
 const noProxy='localhost,127.0.0.1,ollama.com,api.ollama.com,api.openai.com,api.anthropic.com,openrouter.ai';
 const descEl=document.getElementById('connectDesc');
 const codeEl=document.getElementById('connectCode');
 let desc='', code='';
 if(toolMode==='terminal'){
   desc='Easiest: use `gatenx run --claude` / `gatenx run --codex` / `gatenx run --opencode` (zero shell pollution). Or paste this agnostic env block into any terminal / ~/.zshrc:';
   code=`# ── Option 1 (recommended — zero shell pollution): ──
gatenx run --claude
gatenx run --codex
gatenx run --opencode
gatenx run --<any-cli-tool>

# ── Option 2 — Paste in any terminal (or add to ~/.zshrc / ~/.bashrc): ──
export HTTP_PROXY="${proxyUrl}"
export HTTPS_PROXY="${proxyUrl}"
export http_proxy="${proxyUrl}"
export https_proxy="${proxyUrl}"
export NO_PROXY="${noProxy}"
export no_proxy="${noProxy}"

# HTTPS CA trust (combined system + GateNx bundle so bypassed/NO_PROXY public sites ALSO verify):
export SSL_CERT_FILE="$HOME/.content-scanner/ca-bundle.pem"
export REQUESTS_CA_BUNDLE="$HOME/.content-scanner/ca-bundle.pem"
export CURL_CA_BUNDLE="$HOME/.content-scanner/ca-bundle.pem"
export NODE_EXTRA_CA_CERTS="$HOME/.content-scanner/ca.pem"

# Optional LLM Gateway routing (smart default routes for Claude, OpenAI, OpenRouter & Ollama):
export OPENAI_BASE_URL="${gwBase}/v1"
export ANTHROPIC_BASE_URL="${gwBase}"`;
 }else if(toolMode==='claude'){
   desc='Routes Claude Code Anthropic /v1/messages through GateNx + intercepts HTTP/HTTPS web fetches via the Artifact Shield proxy. (Make sure "+ Anthropic" is added in Settings -> MODEL_ROUTES.)';
   code=`export ANTHROPIC_BASE_URL="${gwBase}"
export HTTP_PROXY="${proxyUrl}"
export HTTPS_PROXY="${proxyUrl}"
export http_proxy="${proxyUrl}"
export https_proxy="${proxyUrl}"
export NO_PROXY="${noProxy}"
export no_proxy="${noProxy}"
export NODE_EXTRA_CA_CERTS="$HOME/.content-scanner/ca.pem"
claude`;
 }else if(toolMode==='codex'){
   desc='Routes Codex CLI (/v1/responses & /v1/chat/completions) through GateNx + protects downloaded HTTP/HTTPS web artifacts.';
   code=`export OPENAI_BASE_URL="${gwBase}/v1"
export HTTP_PROXY="${proxyUrl}"
export HTTPS_PROXY="${proxyUrl}"
export http_proxy="${proxyUrl}"
export https_proxy="${proxyUrl}"
export NO_PROXY="${noProxy}"
export no_proxy="${noProxy}"
export NODE_EXTRA_CA_CERTS="$HOME/.content-scanner/ca.pem"
codex`;
 }else if(toolMode==='opencode'){
   desc='Paste into your project opencode.json AND export the proxy + CA env vars in the terminal before launching opencode:';
   code=`# 1) Terminal env (HTTP/HTTPS Artifact Shield + CA trust):
export HTTP_PROXY="${proxyUrl}" HTTPS_PROXY="${proxyUrl}"
export http_proxy="${proxyUrl}" https_proxy="${proxyUrl}"
export NO_PROXY="${noProxy}" no_proxy="${noProxy}"
export SSL_CERT_FILE="$HOME/.content-scanner/ca-bundle.pem"
export REQUESTS_CA_BUNDLE="$HOME/.content-scanner/ca-bundle.pem"
export CURL_CA_BUNDLE="$HOME/.content-scanner/ca-bundle.pem"
export NODE_EXTRA_CA_CERTS="$HOME/.content-scanner/ca.pem"

# 2) Optional opencode.json (to also route LLM calls through GateNx :${gw}):
{
  "provider": {
    "gatenx": {
      "npm": "@ai-sdk/openai-compatible",
      "options": {
        "baseURL": "${gwBase}/v1"
      },
      "models": {
        "your-model-name": { "name": "Your Model (via GateNx)" }
      }
    }
  }
}`;
 }else if(toolMode==='docker_agent'){
   desc='Pass these environment variables to any containerized AI agent (Docker Compose or docker run) so both LLM calls and HTTP/HTTPS target downloads go through GateNx:';
   code=`# Add to your agent's docker-compose.yml (environment:) or docker run (-e):
OPENAI_BASE_URL=${gwBase}/v1
ANTHROPIC_BASE_URL=${gwBase}
HTTP_PROXY=${proxyUrl}
HTTPS_PROXY=${proxyUrl}
http_proxy=${proxyUrl}
https_proxy=${proxyUrl}
NO_PROXY=${noProxy}
no_proxy=${noProxy}
# Mount ~/.content-scanner/ca-bundle.pem -> /etc/ssl/certs/gatenx-ca-bundle.pem (and ca.pem for Node):
REQUESTS_CA_BUNDLE=/etc/ssl/certs/gatenx-ca-bundle.pem
SSL_CERT_FILE=/etc/ssl/certs/gatenx-ca-bundle.pem
CURL_CA_BUNDLE=/etc/ssl/certs/gatenx-ca-bundle.pem
NODE_EXTRA_CA_CERTS=/etc/ssl/certs/gatenx-ca.pem`;
 }else if(toolMode==='python'){
   desc='Point any OpenAI-compatible Python client at GateNx; your caller passes its own provider API key transparently (GateNx never stores secrets):';
   code=`import os
from openai import OpenAI

client = OpenAI(
    base_url="${gwBase}/v1",
    api_key=os.environ.get("OPENAI_API_KEY", "local"),${rawAgent?`\n    default_headers={"X-GateNx-Agent": "${rawAgent}"},`:''}
)

resp = client.chat.completions.create(
    model="your-model-name",
    messages=[{"role": "user", "content": "Analyze the captured HTTP response safely."}],
)
print(resp.choices[0].message.content)`;
 }else if(toolMode==='ca'){
   desc='Download & trust the GateNx Scanner CA certificate ONCE so curl, Python, Node.js, and browsers trust HTTPS MITM inspection (e.g. online OWASP HTTPS labs):';
   code=`# 1. Download GateNx CA + combined CA bundle from Dashboard:
mkdir -p ~/.content-scanner
curl -fsSL http://${h}:${db}/api/ca.pem -o ~/.content-scanner/ca.pem
curl -fsSL http://${h}:${db}/api/ca-bundle.pem -o ~/.content-scanner/ca-bundle.pem

# 2a. Optional OS-wide trust on macOS (only needed for apps ignoring SSL_CERT_FILE):
gatenx trust-ca            # revoke anytime with: gatenx untrust-ca

# 2b. Optional OS-wide trust on Linux (Ubuntu / Debian / Docker):
sudo cp ~/.content-scanner/ca.pem /usr/local/share/ca-certificates/gatenx-ca.crt
sudo update-ca-certificates  # revoke anytime with: gatenx untrust-ca

# 3. Export runtime CA vars (ca-bundle.pem includes system CAs + GateNx CA so public NO_PROXY sites keep working):
export SSL_CERT_FILE="$HOME/.content-scanner/ca-bundle.pem"
export REQUESTS_CA_BUNDLE="$HOME/.content-scanner/ca-bundle.pem"
export CURL_CA_BUNDLE="$HOME/.content-scanner/ca-bundle.pem"
export NODE_EXTRA_CA_CERTS="$HOME/.content-scanner/ca.pem"

# 4. Verify HTTPS scanning works cleanly:
curl -sI -x "${proxyUrl}" --cacert ~/.content-scanner/ca-bundle.pem https://example.com | grep -iE "HTTP/|X-GateNx"`;
 }
 descEl.textContent=desc;
 codeEl.textContent=code;
}

// Navigation tabs
document.querySelectorAll('.nav-btn').forEach(btn=>btn.addEventListener('click',()=>{
 document.querySelectorAll('.nav-btn').forEach(b=>b.classList.remove('active'));
 document.querySelectorAll('.tab-panel').forEach(p=>p.classList.remove('active'));
 btn.classList.add('active');
 document.getElementById('tab-'+btn.dataset.tab).classList.add('active');
 if(btn.dataset.tab==='settings' || btn.dataset.tab==='connect') loadSettings();
}));

document.getElementById('pauseBtn').addEventListener('click',e=>{
 paused=!paused;
 e.target.textContent=paused?'Resume':'Pause';
 e.target.classList.toggle('active',paused);
 if(lastData) document.getElementById('ts').textContent='updated: '+lastData.ts+' · auto-refresh: '+(paused?'PAUSED':'5s');
});
document.getElementById('refreshBtn').addEventListener('click',()=>tick(true));
document.querySelectorAll('.sev-btn').forEach(btn=>btn.addEventListener('click',()=>{
 document.querySelectorAll('.sev-btn').forEach(b=>b.classList.remove('active'));
 btn.classList.add('active');
 sevFilter=btn.dataset.sev;
 if(lastData) renderEvents(lastData);
}));
document.querySelectorAll('.layer-btn').forEach(btn=>btn.addEventListener('click',()=>{
 document.querySelectorAll('.layer-btn').forEach(b=>b.classList.remove('active'));
 btn.classList.add('active');
 layerFilter=btn.dataset.layer;
 if(lastData) renderEvents(lastData);
}));
document.getElementById('agentFilter').addEventListener('change',e=>{
 agentFilter=e.target.value||'ALL';
 if(lastData) renderEvents(lastData);
});
document.getElementById('connectAgentId').addEventListener('input',()=>renderConnect());
document.getElementById('searchBox').addEventListener('input',e=>{
 query=(e.target.value||'').trim().toLowerCase();
 if(lastData) renderEvents(lastData);
});
document.getElementById('expandAllBtn').addEventListener('click',()=>{
 if(!lastData) return;
 (lastData.recent||[]).filter(matchesFilter).forEach(e=>expandedKeys.add(eventKey(e)));
 renderEvents(lastData);
});
document.getElementById('collapseAllBtn').addEventListener('click',()=>{
 expandedKeys.clear();
 if(lastData) renderEvents(lastData);
});
function buildExportUrl(fmt){
 const p=new URLSearchParams({format:fmt});
 if(layerFilter!=='ALL') p.set('layer',layerFilter);
 if(sevFilter!=='ALL') p.set('sev',sevFilter);
 if(agentFilter!=='ALL') p.set('agent',agentFilter);
 if(query) p.set('q',query);
 return '/api/export?'+p.toString();
}
async function downloadExport(fmt){
 const tok=getAdminToken();
 const opts=tok?{headers:{'X-GateNx-Admin-Token':tok}}:{};
 try{
   const res=await fetch(buildExportUrl(fmt),opts);
   if(!res.ok){
     const err=await res.json().catch(()=>({error:'Export failed'}));
     document.getElementById('warnings').innerHTML=`<div class="warn">${esc(err.error||'Admin token required for export')}</div>`;
     return;
   }
   const blob=await res.blob();
   const a=document.createElement('a');
   a.href=URL.createObjectURL(blob);
   a.download='gatenx-events.'+(fmt==='csv'?'csv':'json');
   document.body.appendChild(a);
   a.click();
   a.remove();
   setTimeout(()=>URL.revokeObjectURL(a.href),1500);
 }catch(e){
   document.getElementById('warnings').innerHTML=`<div class="warn">Export error: ${esc(e)}</div>`;
 }
}
document.getElementById('exportJsonBtn').addEventListener('click',()=>downloadExport('json'));
document.getElementById('exportCsvBtn').addEventListener('click',()=>downloadExport('csv'));

document.getElementById('saveSettingsBtn').addEventListener('click',saveSettings);
const PRESET_UI={
 monitor:{assess:'async_audit',spotlight:false,art_mode:'monitor',art_sdk:false},
 balanced:{assess:'async_audit',spotlight:false,art_mode:'sanitize',art_sdk:false},
 strict:{assess:'enforce',spotlight:true,art_mode:'strict',art_sdk:true},
};
document.getElementById('s_mode').addEventListener('change',e=>{
 const p=PRESET_UI[e.target.value];
 if(!p) return;
 document.getElementById('s_assess').value=p.assess;
 document.getElementById('s_spotlight').checked=p.spotlight;
 document.getElementById('s_art_mode').value=p.art_mode;
 document.getElementById('s_art_sdk').checked=p.art_sdk;
});
document.getElementById('detectD3Btn').addEventListener('click',async()=>{
 await loadSettings();
 if(metaInfo.detected_d3_model){
   document.getElementById('s_d3').value=metaInfo.detected_d3_model;
   document.getElementById('settingsStatus').innerHTML=`<div class="okbanner">Detected Ollama d3 model: <b>${esc(metaInfo.detected_d3_model)}</b>. Click <b>Save &amp; Hot-Reload</b> to apply.</div>`;
 }else{
   document.getElementById('settingsStatus').innerHTML='<div class="warn">No d3 model found in Ollama. Run <code>ollama pull d3:2b</code> (or check Ollama URL).</div>';
 }
});
function addRoutePreset(entries){
 let cur={};
 try{cur=JSON.parse(document.getElementById('s_routes').value||'{}');}catch(e){}
 Object.assign(cur,entries);
 document.getElementById('s_routes').value=JSON.stringify(cur,null,2);
}
document.getElementById('addAnthropicBtn').addEventListener('click',()=>addRoutePreset({'claude':'https://api.anthropic.com'}));
document.getElementById('addOpenaiBtn').addEventListener('click',()=>addRoutePreset({'gpt':'https://api.openai.com','o3':'https://api.openai.com','o4':'https://api.openai.com'}));
document.getElementById('addOpenrouterRoutesBtn').addEventListener('click',()=>addRoutePreset({
 'anthropic/':'https://openrouter.ai/api',
 'deepseek/':'https://openrouter.ai/api',
 'z-ai/':'https://openrouter.ai/api',
 'qwen/':'https://openrouter.ai/api',
 'openai/':'https://openrouter.ai/api',
 'google/':'https://openrouter.ai/api'
}));

document.querySelectorAll('.env-btn').forEach(btn=>btn.addEventListener('click',()=>{
 document.querySelectorAll('.env-btn').forEach(b=>b.classList.remove('active'));
 btn.classList.add('active');
 envMode=btn.dataset.env;
 renderConnect();
}));
document.querySelectorAll('.tool-btn').forEach(btn=>btn.addEventListener('click',()=>{
 document.querySelectorAll('.tool-btn').forEach(b=>b.classList.remove('active'));
 btn.classList.add('active');
 toolMode=btn.dataset.tool;
 renderConnect();
}));
document.getElementById('copySnippetBtn').addEventListener('click',async()=>{
 const txt=document.getElementById('connectCode').textContent||'';
 try{
   await navigator.clipboard.writeText(txt);
   const b=document.getElementById('copySnippetBtn');
   b.textContent='Copied!';
   setTimeout(()=>b.textContent='Copy',1500);
 }catch(e){}
});

tick(true);
loadSettings();
setInterval(()=>tick(false),5000);
</script></body></html>"""


def _settings_meta() -> dict:
    ollama_d3: list[str] = []
    detected_d3: str | None = None
    try:
        from gatenx import intel as _intel_mod

        # Single /api/tags probe to avoid duplicate network calls per /api/settings request
        models = _intel_mod.list_ollama_models(timeout=1.0)
        ollama_d3 = [m for m in models if "d3" in m.lower()]
        pref = (_intel_mod.D3_MODEL or "").strip()
        if pref and (pref in models or f"{pref}:latest" in models):
            detected_d3 = pref if pref in models else f"{pref}:latest"
        elif ollama_d3:
            ollama_d3_sorted = sorted(ollama_d3, key=lambda n: (0 if n.lower() == "d3:2b" else (1 if ":2b" in n.lower() else 2), len(n), n.lower()))
            detected_d3 = ollama_d3_sorted[0]
    except Exception:
        pass
    return {
        "lan_ip": detect_lan_ip(),
        "gateway_port": GATEWAY_PORT,
        "scanner_port": SCANNER_PORT,
        "dashboard_port": DASHBOARD_PORT,
        "ca_available": (CA_DIR / "ca.pem").exists(),
        "settings_path": str(SETTINGS_PATH),
        "ollama_d3_models": ollama_d3,
        "detected_d3_model": detected_d3,
        "auth_required": True,
        "read_only": bool(READ_ONLY),
    }


class Handler(BaseHTTPRequestHandler):
    def _send_json(self, code: int, obj: dict, *, retry_after: int | None = None) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        if retry_after is not None:
            self.send_header("Retry-After", str(retry_after))
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _check_localhost_only(self, *, check_origin: bool = False) -> bool:
        client_ip = self.client_address[0] if self.client_address else ""
        if not is_allowed_dashboard_client(client_ip):
            self._send_json(403, {"ok": False, "error": "Dashboard is restricted to localhost only"})
            return False
        host_hdr = self.headers.get("Host", "")
        if not is_allowed_dashboard_host(host_hdr, client_ip=client_ip):
            self._send_json(403, {"ok": False, "error": "Invalid Host header (DNS rebinding blocked)"})
            return False
        if check_origin:
            origin_hdr = self.headers.get("Origin", "")
            sec_fetch = self.headers.get("Sec-Fetch-Site", "")
            if (origin_hdr or sec_fetch) and not is_allowed_dashboard_origin(origin_hdr, sec_fetch):
                self._send_json(403, {"ok": False, "error": "Cross-origin request blocked"})
                return False
        return True

    def _require_admin_token(self) -> bool:
        """Require ADMIN_TOKEN on ALL sensitive Dashboard read & write APIs (loopback and remote)
        with per-IP and global brute-force throttling + forensic JSONL failure alerts."""
        client_ip = self.client_address[0] if self.client_address else "unknown"
        if check_admin_token(self.headers):
            return True
        ok_ip, retry_ip = _ADMIN_FAIL_LIMITER.check(f"ip:{client_ip}", _ADMIN_MAX_FAILS_PER_IP)
        ok_glob, retry_glob = _ADMIN_FAIL_LIMITER.check("__global__", _ADMIN_MAX_FAILS_GLOBAL)
        try:
            append_jsonl(LOGS["gateway"], {
                "type": "dashboard_auth_failed",
                "client_ip": client_ip,
                "path": self.path.split("?", 1)[0][:120],
                "method": getattr(self, "command", "GET"),
            })
        except Exception:
            pass
        if not ok_ip or not ok_glob:
            self._send_json(
                429,
                {"ok": False, "error": "Too many failed admin authentication attempts"},
                retry_after=max(retry_ip, retry_glob),
            )
            return False
        self._send_json(
            401,
            {
                "ok": False,
                "error": "Unauthorized: missing or invalid X-GateNx-Admin-Token (see GateNx startup terminal)",
            },
        )
        return False

    def do_GET(self):
        is_api = self.path.startswith("/api/")
        if not self._check_localhost_only(check_origin=is_api):
            return
        if self.path == "/health":
            self._send_json(200, {"ok": True, "port": PORT})
        elif self.path.startswith("/api/summary"):
            if not self._require_admin_token():
                return
            self._send_json(200, collect())
        elif self.path.startswith("/api/settings"):
            if not self._require_admin_token():
                return
            cur = load_saved_settings()
            self._send_json(200, {
                "ok": True,
                "settings": redact_settings_for_api(cur),
                "meta": _settings_meta(),
            })
        elif self.path.startswith("/api/export"):
            if not self._require_admin_token():
                return
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            fmt = (qs.get("format", ["json"])[0] or "json").lower()
            layer_f = (qs.get("layer", ["ALL"])[0] or "ALL")
            sev_f = (qs.get("sev", ["ALL"])[0] or "ALL").upper()
            agent_f = (qs.get("agent", ["ALL"])[0] or "ALL").strip()
            q_f = (qs.get("q", [""])[0] or "").strip().lower()

            filtered = collect_events(
                limit=1000,
                layer_filter=layer_f,
                sev_filter=sev_f,
                agent_filter=agent_f,
                q_filter=q_f,
            )

            stamp = time.strftime("%Y%m%d-%H%M%S")
            if fmt == "csv":
                data = _events_to_csv(filtered)
                self.send_response(200)
                self.send_header("Content-Type", "text/csv; charset=utf-8")
                self.send_header("Content-Disposition", f'attachment; filename="gatenx-events-{stamp}.csv"')
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            else:
                bundle = {
                    "exported_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "count": len(filtered),
                    "filters": {"layer": layer_f, "sev": sev_f, "agent": agent_f, "q": q_f},
                    "events": filtered,
                }
                data = json.dumps(bundle, indent=2, ensure_ascii=False).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Disposition", f'attachment; filename="gatenx-events-{stamp}.json"')
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
        elif self.path.startswith("/api/ca-bundle.pem"):
            bundle_file = CA_DIR / "ca-bundle.pem"
            if not bundle_file.exists():
                try:
                    from gatenx.scanner import build_ca_bundle

                    build_ca_bundle()
                except Exception:
                    pass
            if not bundle_file.exists():
                self._send_json(404, {"ok": False, "error": "CA bundle not generated yet"})
                return
            data = bundle_file.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "application/x-pem-file")
            self.send_header("Content-Disposition", 'attachment; filename="gatenx-ca-bundle.pem"')
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        elif self.path.startswith("/api/ca.pem"):
            ca_file = CA_DIR / "ca.pem"
            if not ca_file.exists():
                try:
                    from gatenx.scanner import generate_ca

                    generate_ca()
                except Exception:
                    pass
            if not ca_file.exists():
                self._send_json(404, {"ok": False, "error": "CA certificate not generated yet"})
                return
            data = ca_file.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "application/x-pem-file")
            self.send_header("Content-Disposition", 'attachment; filename="gatenx-ca.pem"')
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        else:
            body = PAGE.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Security-Policy", "default-src 'self' 'unsafe-inline'; frame-ancestors 'none'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    def do_POST(self):
        if not self._check_localhost_only(check_origin=True):
            return
        if not self.path.startswith("/api/settings"):
            self._send_json(404, {"ok": False, "error": "Not Found"})
            return
        if READ_ONLY:
            self._send_json(403, {"ok": False, "error": "Dashboard settings are locked (read-only mode)"})
            return
        # Basic CSRF defense: require custom header (cannot be forged by cross-origin HTML forms)
        if self.headers.get("X-GateNx-CSRF") != "1":
            self._send_json(403, {"ok": False, "error": "Missing X-GateNx-CSRF header"})
            return
        # Real admin authentication with brute-force throttling + failure alerts
        if not self._require_admin_token():
            return
        cl_headers = self.headers.get_all("Content-Length") or []
        if len(cl_headers) > 1 or self.headers.get("Transfer-Encoding"):
            self._send_json(400, {"ok": False, "error": "Conflicting Content-Length / Transfer-Encoding"})
            return
        n, cl_err = parse_content_length(cl_headers[0] if cl_headers else None, min(MAX_REQUEST_BODY, 256_000))
        if cl_err:
            self._send_json(400, {"ok": False, "error": cl_err})
            return
        try:
            raw = read_body_with_deadline(self.rfile, n, sock=getattr(self, "connection", None)) if n else b"{}"
        except TimeoutError:
            self._send_json(408, {"ok": False, "error": "Request body read timed out"})
            return
        try:
            incoming = json.loads(raw.decode("utf-8"))
        except Exception:
            self._send_json(400, {"ok": False, "error": "Invalid JSON body"})
            return

        current = load_saved_settings()
        merged, errors = validate_and_merge_settings(current, incoming)
        if errors:
            self._send_json(400, {"ok": False, "errors": errors})
            return

        try:
            save_settings(merged)
            # Explicit Dashboard operator save intentionally updates runtime toggles
            apply_settings_to_runtime(merged, honor_env=False)
            clear_collect_cache()
        except Exception as e:
            self._send_json(500, {"ok": False, "error": f"Failed to persist settings: {str(e)[:120]}"})
            return

        self._send_json(200, {
            "ok": True,
            "settings": redact_settings_for_api(merged),
            "meta": _settings_meta(),
        })

    def log_message(self, *a):
        pass


def create_server(host: str | None = None, port: int | None = None) -> HardenedHTTPServer:
    return HardenedHTTPServer((host or HOST, PORT if port is None else port), Handler)


def main():
    server = create_server()

    def _shutdown(signum, frame):
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    print(f"GateNx dashboard: http://{HOST}:{PORT}")
    if READ_ONLY:
        print("  Settings API: LOCKED (read-only mode)")
    elif sys.stdout.isatty() and os.environ.get("GATENX_SUPPRESS_TOKEN_STDOUT", "").strip() != "1":
        print(f"  Admin Token:  {ADMIN_TOKEN}")
    else:
        print("  Auth:         protected by in-memory admin token (hidden in non-TTY output)")
    try:
        server.serve_forever()
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
