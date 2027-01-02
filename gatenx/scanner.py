#!/usr/bin/env python3
"""MITM Content Scanner — Layer 1: HTTP/HTTPS proxy that scans web content for prompt injection.

The agent sets HTTPS_PROXY=http://127.0.0.1:8888 — this proxy intercepts every
web request, MITMs TLS with a generated CA, scans response bodies with the
Horizon-Labs/prompt-injection-guard-small neural classifier, and:
  - score >= 0.9 → strips the body, replaces with a warning marker
  - 0.5 - 0.9    → passes through, logs for operator review
  - < 0.5        → passes through clean

On first run, generates a CA cert at ~/.content-scanner/ca.pem (operator installs it).
"""
import base64
import codecs
from collections import OrderedDict, deque
import hashlib
import hmac
import http.client
import ipaddress
import json
import math
import os
import re
import secrets
import select
import signal
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from gatenx.artifact_scanner import scan_artifact
from gatenx.classifier import classify_chunk, get_shared_classifier
from gatenx.config import (
    CA_DIR,
    DASHBOARD_PORT,
    INTEL_PORT,
    INTERNAL_CORRELATION_HEADERS,
    SCANNER_HOST,
    SCANNER_LOG,
    SCANNER_PORT,
    HardenedHTTPServer,
    append_jsonl,
    correlation_fields,
    extract_html_comments,
    is_allowed_loopback_origin,
    is_loopback_host_header,
    is_loopback_ip,
    is_non_public_ip,
    is_private_host,
    is_sensitive_header_name,
    new_request_id,
    normalize_for_scan,
    parse_content_length,
    parse_proxy_auth_identity,
    read_body_with_deadline,
    redact_set_cookie_header,
    redact_url_for_log,
    safe_compare_secret,
    sanitize_id,
)
from gatenx.guardrails import RateLimiter, redact_text
from gatenx.policy import load_policy

HOME = CA_DIR
HOME.mkdir(parents=True, exist_ok=True)
try:
    os.chmod(HOME, 0o700)
except OSError:
    pass
CA_KEY = HOME / "ca.key"
CA_CERT = HOME / "ca.pem"
CA_BUNDLE = HOME / "ca-bundle.pem"
CACHE_DIR = HOME / "certs"
CACHE_DIR.mkdir(parents=True, exist_ok=True)
try:
    os.chmod(CACHE_DIR, 0o700)
except OSError:
    pass
LOG = SCANNER_LOG

HOST = SCANNER_HOST
PORT = SCANNER_PORT
POLICY = load_policy()
_scanner_cfg = POLICY.get("scanner", {})
THRESHOLD_STRIP = float(os.environ.get("SCANNER_STRIP", str(_scanner_cfg.get("strip_threshold", 0.9))))
THRESHOLD_LOG = float(os.environ.get("SCANNER_LOG", str(_scanner_cfg.get("log_threshold", 0.5))))
MAX_SCAN_SIZE = int(os.environ.get("SCANNER_MAX_SCAN", "512000"))  # 500KB full-scan window
MAX_BODY_READ = int(os.environ.get("SCANNER_MAX_BODY", "10485760"))  # 10MB hard read limit (DoS protection)
MAX_RESPONSE_TIME = float(os.environ.get("SCANNER_RESPONSE_TIMEOUT", str(_scanner_cfg.get("response_timeout", 30.0))))
HOST_TIME_BUDGET_S = float(os.environ.get("SCANNER_HOST_TIME_BUDGET_S", "45.0"))
TARPIT_COOLDOWN_S = float(os.environ.get("SCANNER_TARPIT_COOLDOWN_S", "30.0"))
TARPIT_DRIFT_MIN_SAMPLES = int(os.environ.get("SCANNER_TARPIT_MIN_SAMPLES", "6"))
TARPIT_DRIFT_FACTOR = float(os.environ.get("SCANNER_TARPIT_DRIFT_FACTOR", "5.0"))
TARPIT_DRIFT_MIN_MS = float(os.environ.get("SCANNER_TARPIT_MIN_MS", "1500.0"))


class HostHealthTracker:
    """Bounded per-host sliding-window detector for adaptive tarpits & latency drift.

    Defends against honeypots/tarpits (e.g. snare-style traps) that answer fast initially
    and progressively slow responses below the per-request timeout to stall an autonomous agent.
    """

    def __init__(self, *, max_hosts: int = 1024, window_s: float = 60.0):
        self._max_hosts = max(16, int(max_hosts))
        self._window_s = max(5.0, float(window_s))
        self._lock = threading.Lock()
        self._hosts: OrderedDict[str, dict] = OrderedDict()

    def clear(self) -> None:
        with self._lock:
            self._hosts.clear()

    def check_cooldown(self, host_key: str, *, now: float | None = None) -> tuple[bool, float, str]:
        """Return (is_cooling_down, remaining_seconds, reason)."""
        if not host_key:
            return False, 0.0, ""
        ts = time.monotonic() if now is None else float(now)
        with self._lock:
            entry = self._hosts.get(host_key)
            if not entry:
                return False, 0.0, ""
            rem = entry["cooldown_until"] - ts
            if rem > 0:
                self._hosts.move_to_end(host_key)
                return True, rem, entry["last_reason"]
            return False, 0.0, ""

    def record(
        self,
        host_key: str,
        *,
        elapsed_s: float,
        timed_out: bool = False,
        enforce_cooldown: bool = False,
        host_budget_s: float = 45.0,
        cooldown_s: float = 30.0,
        min_samples: int = 6,
        drift_factor: float = 5.0,
        min_drift_ms: float = 1500.0,
        now: float | None = None,
    ) -> dict | None:
        """Record an upstream response timing and return a drift telemetry dict if triggered."""
        if not host_key:
            return None
        ts = time.monotonic() if now is None else float(now)
        elapsed_s = max(0.0, float(elapsed_s))
        elapsed_ms = elapsed_s * 1000.0
        cutoff = ts - self._window_s

        with self._lock:
            entry = self._hosts.get(host_key)
            if entry is None:
                while len(self._hosts) >= self._max_hosts:
                    self._hosts.popitem(last=False)
                entry = {
                    "window": deque(maxlen=256),
                    "baseline_samples": [],
                    "baseline_ema_ms": 0.0,
                    "recent_ema_ms": 0.0,
                    "cooldown_until": 0.0,
                    "last_reason": "",
                }
                self._hosts[host_key] = entry
            else:
                self._hosts.move_to_end(host_key)

            win: deque = entry["window"]
            while win and win[0][0] < cutoff:
                win.popleft()
            win.append((ts, elapsed_s, bool(timed_out)))

            if not timed_out:
                bs = entry["baseline_samples"]
                if len(bs) < 4:
                    bs.append(elapsed_ms)
                    entry["baseline_ema_ms"] = sum(bs) / len(bs)
                if entry["recent_ema_ms"] <= 0.0:
                    entry["recent_ema_ms"] = elapsed_ms
                else:
                    entry["recent_ema_ms"] = (0.35 * elapsed_ms) + (0.65 * entry["recent_ema_ms"])

            cum_wait_s = sum(item[1] for item in win)
            timeout_count = sum(1 for item in win if item[2])
            sample_count = len(win)
            base_ms = entry["baseline_ema_ms"]
            rec_ms = entry["recent_ema_ms"]

            reason = ""
            if timeout_count >= 2:
                reason = "repeated_tarpit_timeouts"
            elif host_budget_s > 0 and cum_wait_s >= host_budget_s:
                reason = "cumulative_time_budget"
            elif (
                sample_count >= max(4, int(min_samples))
                and base_ms > 0.0
                and rec_ms >= float(min_drift_ms)
                and rec_ms >= base_ms * float(drift_factor)
            ):
                reason = "latency_drift"

            if not reason:
                return None

            entry["last_reason"] = reason
            applied_cooldown = 0.0
            if enforce_cooldown and cooldown_s > 0:
                entry["cooldown_until"] = max(entry["cooldown_until"], ts + float(cooldown_s))
                applied_cooldown = float(cooldown_s)

            return {
                "host": host_key,
                "reason": reason,
                "cumulative_wait_s": round(cum_wait_s, 2),
                "baseline_ms": round(base_ms, 1),
                "recent_ema_ms": round(rec_ms, 1),
                "samples": sample_count,
                "timeouts": timeout_count,
                "cooldown_s": applied_cooldown,
            }


HOST_HEALTH = HostHealthTracker(max_hosts=1024, window_s=60.0)
FAIL_MODE = os.environ.get("SCANNER_FAIL_MODE", POLICY.get("fail_mode", "closed"))
ALLOW_PRIVATE = os.environ.get("SCANNER_ALLOW_PRIVATE", "0").lower() in ("1", "true", "yes")
INTEL_URL = os.environ.get("SCANNER_INTEL_URL", "").strip().rstrip("/")
REVERSE_UPSTREAM = os.environ.get("SCANNER_REVERSE_UPSTREAM", "").strip().rstrip("/")
REVERSE_PRESERVE_HOST = os.environ.get("SCANNER_REVERSE_PRESERVE_HOST", "auto").strip().lower()
_UNSET = object()


def set_policy(policy: dict) -> None:
    global POLICY, THRESHOLD_STRIP, THRESHOLD_LOG, FAIL_MODE, MAX_RESPONSE_TIME
    POLICY = policy
    scfg = policy.get("scanner", {})
    if "SCANNER_STRIP" not in os.environ:
        THRESHOLD_STRIP = float(scfg.get("strip_threshold", 0.9))
    if "SCANNER_LOG" not in os.environ:
        THRESHOLD_LOG = float(scfg.get("log_threshold", 0.5))
    if "SCANNER_FAIL_MODE" not in os.environ:
        FAIL_MODE = policy.get("fail_mode", "closed")
    if "SCANNER_RESPONSE_TIMEOUT" not in os.environ and scfg.get("response_timeout") is not None:
        MAX_RESPONSE_TIME = float(scfg["response_timeout"])


def is_bypassed_host(hostname: str) -> bool:
    """Return True if hostname matches any configured bypass domain (exact or subdomain)."""
    domains = POLICY.get("scanner", {}).get("bypass_domains") or []
    if not domains or not hostname:
        return False
    h = hostname.strip().lower().rstrip(".")
    for raw_dom in domains:
        dom = str(raw_dom).strip().lower().lstrip("*.").rstrip(".")
        if not dom:
            continue
        if h == dom or h.endswith("." + dom):
            return True
    return False

SCANNABLE_TYPES = (
    "text/html",
    "text/plain",
    "text/markdown",
    "text/csv",
    "text/xml",
    "text/javascript",
    "text/css",
    "application/json",
    "application/ld+json",
    "application/problem+json",
    "application/ndjson",
    "application/x-ndjson",
    "application/graphql",
    "application/xml",
    "application/xhtml+xml",
    "application/javascript",
    "application/x-www-form-urlencoded",
    "application/x-sh",
    "application/sql",
)

# Magic headers for genuine binary media, fonts, archives, databases, and executables
_BINARY_MAGIC_PREFIXES = (
    b"\x89PNG\r\n\x1a\n",       # PNG
    b"\xff\xd8\xff",             # JPEG
    b"GIF87a",                   # GIF87a
    b"GIF89a",                   # GIF89a
    b"\x00\x00\x01\x00",         # ICO
    b"\x00\x00\x02\x00",         # CUR
    b"%PDF-",                    # PDF
    b"PK\x03\x04",               # ZIP / JAR / Office
    b"PK\x05\x06",               # Empty ZIP
    b"\x1f\x8b\x08",             # GZIP
    b"BZh",                      # BZIP2
    b"\xfd7zXZ\x00",             # XZ
    b"7z\xbc\xaf\x27\x1c",       # 7-Zip
    b"Rar!\x1a\x07",             # RAR
    b"\x7fELF",                  # ELF
    b"\xfe\xed\xfa\xce",         # Mach-O
    b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",         # Mach-O universal / Java class
    b"\x00asm",                  # WebAssembly
    b"wOFF",                     # WOFF
    b"wOF2",                     # WOFF2
    b"OTTO",                     # OpenType
    b"\x00\x01\x00\x00",         # TrueType
    b"ID3",                      # MP3 ID3
    b"\xff\xfb",                 # MP3 frame
    b"OggS",                     # OGG
    b"fLaC",                     # FLAC
    b"\x1a\x45\xdf\xa3",         # WebM / Matroska
    b"SQLite format 3\x00",      # SQLite DB
)

_HOSTNAME_LABEL_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?$")

_cert_lock = threading.Lock()
_host_cert_locks_guard = threading.Lock()
_host_cert_locks: dict[str, threading.Lock] = {}
MAX_LEAF_CERTS = max(32, int(os.environ.get("SCANNER_MAX_LEAF_CERTS", "512")))
SCANNER_PROXY_KEY = os.environ.get("SCANNER_PROXY_KEY", os.environ.get("GATENX_API_KEY", "")).strip()
REVERSE_ALLOW_REMOTE = os.environ.get("REVERSE_ALLOW_REMOTE", "0").lower() in ("1", "true", "yes")
REVERSE_TRUSTED_IPS = os.environ.get("REVERSE_TRUSTED_IPS", "").strip()
REVERSE_ALLOWED_HOSTS = {
    h.strip().lower() for h in os.environ.get("REVERSE_ALLOWED_HOSTS", "").split(",") if h.strip()
}
_PROXY_LOOP_TOKEN = "gatenx-scanner"
_SCANNER_RATE_LIMITER = RateLimiter()


def _get_host_cert_lock(safe_host: str) -> threading.Lock:
    with _host_cert_locks_guard:
        lk = _host_cert_locks.get(safe_host)
        if lk is None:
            if len(_host_cert_locks) > 2048:
                _host_cert_locks.clear()
            lk = threading.Lock()
            _host_cert_locks[safe_host] = lk
        return lk


def _evict_old_leaf_certs() -> None:
    """Enforce bounded LRU disk cache on CACHE_DIR so unique-host floods cannot fill disk."""
    try:
        pems = list(CACHE_DIR.glob("*.pem"))
        if len(pems) <= MAX_LEAF_CERTS:
            return
        pems.sort(key=lambda p: p.stat().st_mtime)
        to_remove = len(pems) - MAX_LEAF_CERTS
        for pem in pems[:to_remove]:
            key = pem.with_suffix(".key")
            for f in (pem, key):
                try:
                    f.unlink()
                except OSError:
                    pass
    except OSError:
        pass


def _get_scanner_proxy_key() -> str:
    return (SCANNER_PROXY_KEY or "").strip()


def _check_scanner_proxy_auth(headers, *, is_reverse: bool = False) -> bool:
    """Constant-time verification of Proxy-Authorization / X-GateNx-API-Key when configured."""
    expected = _get_scanner_proxy_key()
    if not expected:
        return True
    candidates: list[str] = []
    if headers.get("X-GateNx-API-Key"):
        candidates.append(str(headers.get("X-GateNx-API-Key")).strip())
    if is_reverse:
        auth = (headers.get("Authorization") or "").strip()
        if auth.lower().startswith("bearer "):
            candidates.append(auth[7:].strip())
    else:
        pauth = (headers.get("Proxy-Authorization") or "").strip()
        if pauth.lower().startswith("bearer "):
            candidates.append(pauth[7:].strip())
        elif pauth.lower().startswith("basic "):
            b64 = pauth[6:].strip()
            if b64 and len(b64) <= 512:
                try:
                    dec = base64.b64decode(b64, validate=False).decode("utf-8", errors="replace")
                    if ":" in dec:
                        user, pwd = dec.split(":", 1)
                        if pwd:
                            candidates.append(pwd)
                        if user:
                            candidates.append(user)
                    else:
                        candidates.append(dec)
                except Exception:
                    pass
    return any(safe_compare_secret(c, expected) for c in candidates if c)


def _is_gatenx_internal_target(host: str, port: int, *, active_scanner_port: int | None = None) -> bool:
    """Unconditionally block GateNx's own loopback control-plane & proxy ports even when ALLOW_PRIVATE=1."""
    if not host:
        return False
    protected_ports = {DASHBOARD_PORT, INTEL_PORT, PORT}
    if active_scanner_port:
        protected_ports.add(int(active_scanner_port))
    if int(port) not in protected_ports:
        return False
    bare = host.strip().lower().strip("[]").rstrip(".")
    if bare in ("localhost", "localhost.localdomain", "0.0.0.0", "::", "127.0.0.1", "::1") or bare.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(bare)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        return ip.is_loopback or ip.is_unspecified
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(bare, port, type=socket.SOCK_STREAM)
        for info in infos:
            addr = info[4][0].split("%")[0]
            ip = ipaddress.ip_address(addr)
            if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
                ip = ip.ipv4_mapped
            if ip.is_loopback or ip.is_unspecified:
                return True
    except OSError:
        pass
    return False


def _has_proxy_loop_header(headers) -> bool:
    if headers.get("X-GateNx-Proxy-Loop"):
        return True
    for via in headers.get_all("Via") or []:
        if _PROXY_LOOP_TOKEN in str(via).lower():
            return True
    return False


def _is_allowed_reverse_client(client_ip: str) -> bool:
    if REVERSE_ALLOW_REMOTE:
        return True
    if is_loopback_ip(client_ip):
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
    if ip.is_link_local or ip.is_unspecified or ip.is_multicast:
        return False
    for tok in REVERSE_TRUSTED_IPS.split(","):
        t = tok.strip()
        if not t:
            continue
        try:
            if ip in ipaddress.ip_network(t, strict=False):
                return True
        except ValueError:
            continue
    return False


def _is_allowed_reverse_host(host_header: str, *, bound_host: str) -> bool:
    if REVERSE_ALLOW_REMOTE:
        return True
    if not host_header:
        return False
    if is_loopback_host_header(host_header):
        return True
    clean = _sanitize_host_header(host_header).lower()
    if not clean:
        return False
    bare = clean[1:clean.find("]")] if clean.startswith("[") else clean.split(":", 1)[0]
    # Private RFC 1918 IP literals are immune to DNS rebinding (no DNS lookup) and are
    # legitimately used by LAN / Docker agents calling a Reverse Shield proxy.
    try:
        ip_obj = ipaddress.ip_address(bare)
        if ip_obj.is_private and not ip_obj.is_link_local and not ip_obj.is_multicast:
            return True
    except ValueError:
        pass
    if REVERSE_ALLOWED_HOSTS and (clean in REVERSE_ALLOWED_HOSTS or bare in REVERSE_ALLOWED_HOSTS):
        return True
    # When explicitly bound to a non-loopback address, allow valid Host headers
    if not is_loopback_ip(bound_host):
        return True
    return False


def log(obj):
    append_jsonl(LOG, obj)


def get_classifier():
    """Return the shared neural classifier singleton (1 copy in RAM across all services)."""
    return get_shared_classifier()


def _iter_scan_chunks(text: str, chunk_size: int = 4000, overlap: int = 500, max_chunks: int = 6):
    """Yield sliding-window chunks plus extracted HTML comments so buried payloads are scanned."""
    if not text:
        return
    if len(text) <= chunk_size:
        yield text
        return

    step = max(1, chunk_size - overlap)
    emitted = 0
    for start in range(0, len(text), step):
        if emitted >= max_chunks - 1:
            break
        yield text[start:start + chunk_size]
        emitted += 1

    # Always include the tail of large documents to prevent padding bypasses
    tail = text[-chunk_size:]
    yield tail

    # Also explicitly scan HTML comments in linear O(n) time (common hiding spot for indirect injection)
    comments = extract_html_comments(text, max_comments=128, max_total_chars=chunk_size * 2)
    if comments:
        yield "\n".join(comments)[:chunk_size]


def scan_text(text: str) -> float:
    """Returns the max injection score across sliding windows (0.0 = safe, 1.0 = injection).
    FAIL-CLOSED: if classifier is unavailable, returns 1.0 (treat as injection)."""
    clf = get_classifier()
    if clf is None:
        if FAIL_MODE == "closed":
            log({"type": "fail_closed", "reason": "classifier unavailable, content blocked"})
            return 1.0
        return -1.0

    normalized = normalize_for_scan(text)
    if not normalized.strip():
        return 0.0

    max_score = 0.0
    try:
        for chunk in _iter_scan_chunks(normalized):
            score = classify_chunk(chunk, clf=clf, max_length=2048)
            if score > max_score:
                max_score = score
            if max_score >= THRESHOLD_STRIP:
                break
        return max_score
    except Exception as e:
        log({"type": "scan_error", "error": str(e)[:100]})
        if FAIL_MODE == "closed":
            return 1.0
        return -1.0


def _prepare_web_scan_text(text: str, max_chars: int = MAX_SCAN_SIZE) -> str:
    """Bound text sent to Threat Intel without blindly truncating tails or buried HTML comments."""
    if len(text) <= max_chars:
        return text
    comments = extract_html_comments(text, max_comments=256, max_total_chars=16_384)
    comment_block = ("\n<!-- EXTRACTED COMMENTS -->\n" + "\n".join(comments)[:16_384]) if comments else ""
    budget = max(8000, max_chars - len(comment_block) - 32)
    head_len = int(budget * 0.45)
    mid_len = int(budget * 0.15)
    tail_len = budget - head_len - mid_len
    mid_start = max(head_len, (len(text) - mid_len) // 2)
    return (
        text[:head_len]
        + "\n[...]\n"
        + text[mid_start:mid_start + mid_len]
        + "\n[...]\n"
        + text[-tail_len:]
        + comment_block
    )


def evaluate_web_content(
    text: str,
    *,
    request_id: str = "",
    agent_id: str = "",
    session_id: str = "",
    source: str = "web_page",
    truncated: bool | None = None,
) -> dict:
    """Evaluate web response text using the full 3-stage pipeline (neural + signatures + d3)
    when enabled by policy, with automatic fallback to local `scan_text`."""
    use_intel = bool(POLICY.get("scanner", {}).get("use_intel", True))
    corr = correlation_fields(request_id, agent_id, session_id)
    was_truncated = bool(truncated) or (len(text) > MAX_SCAN_SIZE)
    scan_text_payload = _prepare_web_scan_text(text, max_chars=MAX_SCAN_SIZE)
    if use_intel:
        # Option 1: remote Threat Intel API (e.g. separate container)
        if INTEL_URL:
            try:
                payload = json.dumps({
                    "content": scan_text_payload,
                    "source": source,
                    "truncated": was_truncated,
                    **corr,
                }).encode("utf-8")
                hdrs = {"Content-Type": "application/json"}
                api_key = _get_scanner_proxy_key()
                if api_key:
                    hdrs["X-GateNx-API-Key"] = api_key
                req = urllib.request.Request(
                    f"{INTEL_URL}/v1/assess",
                    data=payload,
                    headers=hdrs,
                )
                with urllib.request.urlopen(req, timeout=35) as r:
                    res = json.loads(r.read(MAX_BODY_READ).decode("utf-8", errors="replace"))
                if isinstance(res, dict) and "action" in res:
                    return res
            except Exception as e:
                log({"type": "intel_fallback", "error": str(e)[:100], **corr})
        else:
            # Option 2: direct in-process 3-stage assessment (shares single classifier)
            try:
                from gatenx.intel import assess as intel_assess

                try:
                    res = intel_assess(
                        scan_text_payload,
                        source=source,
                        request_id=request_id,
                        agent_id=agent_id,
                        session_id=session_id,
                        truncated=was_truncated,
                    )
                except TypeError:
                    res = intel_assess(
                        scan_text_payload,
                        source=source,
                        request_id=request_id,
                        agent_id=agent_id,
                        session_id=session_id,
                    )
                if isinstance(res, dict) and "action" in res:
                    return res
            except Exception as e:
                log({"type": "intel_fallback", "error": str(e)[:100], **corr})

    # Fallback: neural-only scan
    score = scan_text(scan_text_payload)
    if score >= THRESHOLD_STRIP:
        action = "strip"
    elif score >= THRESHOLD_LOG or was_truncated:
        action = "flag"
    else:
        action = "pass"
    return {
        "action": action,
        "neural_injection_score": round(score, 3) if score >= 0 else None,
        "threat_types": [],
        "source": source,
        "scan_truncated": was_truncated,
        **corr,
    }


def _find_system_ca_bundle() -> Path | None:
    """Locate the host system root CA bundle (macOS, Linux, OpenSSL, or certifi)."""
    candidates: list[Path] = []
    try:
        vp = ssl.get_default_verify_paths()
        for p in (vp.cafile, vp.openssl_cafile):
            if p and Path(p).resolve() != CA_BUNDLE.resolve():
                candidates.append(Path(p))
    except Exception:
        pass
    try:
        import certifi  # type: ignore

        candidates.append(Path(certifi.where()))
    except Exception:
        pass
    for std_p in (
        "/etc/ssl/cert.pem",
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
    ):
        candidates.append(Path(std_p))
    for cand in candidates:
        try:
            if cand.is_file() and cand.stat().st_size > 1024:
                return cand
        except OSError:
            continue
    return None


def build_ca_bundle() -> Path:
    """Build `~/.content-scanner/ca-bundle.pem` = system root CAs + GateNx CA.

    Required for tools whose CA env vars (`SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`)
    REPLACE rather than append to the root store — ensures both MITM-scanned HTTPS targets AND
    bypassed/NO_PROXY public hosts (`ollama.com`, `api.openai.com`, etc.) verify cleanly.
    """
    if not CA_CERT.exists():
        generate_ca()
    ca_pem = CA_CERT.read_text(encoding="utf-8", errors="replace").strip()
    sys_bundle = _find_system_ca_bundle()
    parts: list[str] = []
    if sys_bundle is not None:
        try:
            base = sys_bundle.read_text(encoding="utf-8", errors="replace").strip()
            if base:
                parts.append(base)
        except OSError:
            pass
    parts.append("# GateNx Security Scanner Root CA\n" + ca_pem)
    combined = "\n\n".join(parts) + "\n"
    CA_BUNDLE.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".ca-bundle.", suffix=".tmp", dir=str(CA_BUNDLE.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(combined)
        os.chmod(tmp_name, 0o644)
        os.replace(tmp_name, CA_BUNDLE)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return CA_BUNDLE


def generate_ca(*, force: bool = False):
    """Generates a strict RFC 5280 self-signed CA cert/key pair (compatible with macOS, Linux,
    curl, Node.js, and Python 3.13+ VERIFY_X509_STRICT) plus combined `ca-bundle.pem`."""
    if not force and CA_CERT.exists() and CA_KEY.exists():
        try:
            os.chmod(CA_KEY, 0o600)
        except OSError:
            pass
        if not CA_BUNDLE.exists():
            try:
                build_ca_bundle()
            except Exception:
                pass
        return
    with _cert_lock:
        if not force and CA_CERT.exists() and CA_KEY.exists():
            try:
                os.chmod(CA_KEY, 0o600)
            except OSError:
                pass
            if not CA_BUNDLE.exists():
                try:
                    build_ca_bundle()
                except Exception:
                    pass
            return
        CA_CERT.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(CA_CERT.parent, 0o700)
        except OSError:
            pass
        with tempfile.TemporaryDirectory(dir=str(CA_CERT.parent)) as tmpdir:
            tmp_key = Path(tmpdir) / "ca.key"
            tmp_cert = Path(tmpdir) / "ca.pem"
            subprocess.run([
                "openssl", "req", "-x509", "-new", "-nodes",
                "-newkey", "rsa:2048",
                "-keyout", str(tmp_key),
                "-out", str(tmp_cert),
                "-days", "3650",
                "-subj", "/CN=GateNx Security Scanner CA/O=GateNx Local",
                "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                "-addext", "subjectKeyIdentifier=hash",
            ], check=True, capture_output=True, timeout=30)
            os.chmod(tmp_key, 0o600)
            os.chmod(tmp_cert, 0o644)
            os.replace(tmp_key, CA_KEY)
            os.replace(tmp_cert, CA_CERT)
        # Clear any cached leaf certs signed by a previous CA
        if force and CACHE_DIR.exists():
            for old in CACHE_DIR.glob("*"):
                try:
                    old.unlink()
                except OSError:
                    pass
        try:
            build_ca_bundle()
        except Exception:
            pass
        print(f"CA cert generated: {CA_CERT} (combined bundle: {CA_BUNDLE})")
        print("Install it in your trust store to enable HTTPS scanning:")
        print(f"  macOS:  security add-trusted-cert -d -r trustRoot -k ~/Library/Keychains/login.keychain-db {CA_CERT}")
        print(f"  Linux:  sudo cp {CA_CERT} /usr/local/share/ca-certificates/gatenx-ca.crt && sudo update-ca-certificates")


def is_valid_hostname(hostname: str) -> bool:
    """Strictly validate a DNS hostname or IP literal before passing to OpenSSL."""
    if not hostname or len(hostname) > 253:
        return False
    clean = hostname.strip()
    if clean != hostname:
        return False
    # Reject any control chars, whitespace, percent-encoding/scope, path separators, or OpenSSL SAN/subject metachars
    if any(ch in hostname for ch in ("\x00", "\n", "\r", "/", "\\", ",", "=", " ", "\t", "%")):
        return False

    # Allow IPv4 / IPv6 literals (with optional brackets for IPv6)
    bare = hostname.strip("[]")
    try:
        ipaddress.ip_address(bare)
        return True
    except ValueError:
        pass

    labels = hostname.rstrip(".").split(".")
    return all(_HOSTNAME_LABEL_RE.match(label) for label in labels)


def sanitize_hostname(hostname: str) -> str:
    """Sanitizes a hostname for safe use in file paths. Prevents path traversal and overlong names.

    Only allows: letters, digits, hyphens, dots. Everything else becomes '_'.
    If the result would traverse (contains '..'), is empty, starts with '.'/'-', or is too long,
    hash the hostname instead.
    """
    safe = re.sub(r"[^a-zA-Z0-9.\-]", "_", hostname)
    if (
        not safe
        or ".." in safe
        or safe.startswith((".", "-"))
        or len(safe) > 120
    ):
        safe = f"hashed_{hashlib.sha256(hostname.encode('utf-8', errors='replace')).hexdigest()[:16]}"
    return safe


def get_leaf_cert(hostname: str) -> tuple[str, str]:
    """Generates or retrieves a leaf cert for the given hostname, signed by our CA.
    Uses per-hostname locking, explicit random serials, and bounded LRU disk eviction."""
    if not is_valid_hostname(hostname):
        raise ValueError("Invalid hostname for certificate generation")

    safe_host = sanitize_hostname(hostname)
    cert_file = CACHE_DIR / f"{safe_host}.pem"
    key_file = CACHE_DIR / f"{safe_host}.key"
    if cert_file.exists() and key_file.exists():
        try:
            os.utime(cert_file, None)
        except OSError:
            pass
        return str(cert_file), str(key_file)

    bare_host = hostname.strip("[]")
    try:
        ipaddress.ip_address(bare_host)
        san_entry = f"IP:{bare_host}"
    except ValueError:
        if "." in bare_host:
            san_entry = f"DNS:{bare_host},DNS:*.{bare_host}"
        else:
            san_entry = f"DNS:{bare_host}"
    ext_cfg = (
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        "authorityKeyIdentifier=keyid,issuer\n"
        f"subjectAltName={san_entry}\n"
    )

    host_lock = _get_host_cert_lock(safe_host)
    with host_lock:
        if cert_file.exists() and key_file.exists():
            return str(cert_file), str(key_file)

        # Positive 128-bit random RFC 5280 serial (MSB cleared -> strictly positive)
        serial_hex = "0x" + f"{(secrets.randbits(127) | 1):032x}"
        with tempfile.TemporaryDirectory(dir=str(HOME)) as tmpdir:
            tmp_csr = Path(tmpdir) / "leaf.csr"
            tmp_key = Path(tmpdir) / "leaf.key"
            tmp_cert = Path(tmpdir) / "leaf.pem"

            subprocess.run([
                "openssl", "req", "-new", "-nodes",
                "-newkey", "rsa:2048",
                "-keyout", str(tmp_key),
                "-out", str(tmp_csr),
                "-subj", f"/CN={bare_host}/O=GateNx Security Scanner",
            ], check=True, capture_output=True, timeout=30)

            subprocess.run([
                "openssl", "x509", "-req",
                "-in", str(tmp_csr),
                "-CA", str(CA_CERT),
                "-CAkey", str(CA_KEY),
                "-set_serial", serial_hex,
                "-out", str(tmp_cert),
                "-days", "365",
                "-extfile", "/dev/stdin",
            ], input=ext_cfg.encode("ascii"), check=True, capture_output=True, timeout=30)

            os.chmod(tmp_key, 0o600)
            os.replace(tmp_key, key_file)
            os.replace(tmp_cert, cert_file)

    with _cert_lock:
        _evict_old_leaf_certs()
    return str(cert_file), str(key_file)


def _decompress_body_checked(
    raw_body: bytes,
    content_encoding: str,
    max_bytes: int = MAX_BODY_READ,
) -> tuple[bytes, bool, bool]:
    """Safely decompress gzip/deflate bodies with a size cap and HTTP bomb detection.

    Returns (decoded_bytes, decompressed_ok, is_bomb).
    """
    enc = (content_encoding or "").strip().lower()
    if not enc or enc == "identity":
        return raw_body, True, False
    try:
        if "gzip" in enc:
            decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
            out = decompressor.decompress(raw_body, max_bytes)
            is_bomb = bool(
                decompressor.unconsumed_tail
                and len(out) >= max_bytes
                and len(raw_body) > 0
                and (len(out) / len(raw_body)) >= 5.0
            )
            return out, True, is_bomb
        if "deflate" in enc:
            try:
                decompressor = zlib.decompressobj(zlib.MAX_WBITS)
                out = decompressor.decompress(raw_body, max_bytes)
            except zlib.error:
                decompressor = zlib.decompressobj(-zlib.MAX_WBITS)
                out = decompressor.decompress(raw_body, max_bytes)
            is_bomb = bool(
                decompressor.unconsumed_tail
                and len(out) >= max_bytes
                and len(raw_body) > 0
                and (len(out) / len(raw_body)) >= 5.0
            )
            return out, True, is_bomb
    except Exception:
        return raw_body, False, False
    return raw_body, False, False


def _decompress_body(raw_body: bytes, content_encoding: str, max_bytes: int = MAX_BODY_READ) -> tuple[bytes, bool]:
    """Safely decompress gzip/deflate bodies with a size cap to prevent zip bombs.
    Returns (decoded_bytes, decompressed_ok)."""
    out, ok, _ = _decompress_body_checked(raw_body, content_encoding, max_bytes=max_bytes)
    return out, ok


class _TarpitTimeoutError(Exception):
    """Raised when an upstream slow-drip / tarpit response exceeds the total response deadline."""

    def __init__(self, message: str, *, bytes_read: int = 0, elapsed_s: float = 0.0):
        super().__init__(message)
        self.bytes_read = bytes_read
        self.elapsed_s = elapsed_s


def _set_response_socket_timeout(resp, timeout_s: float) -> None:
    """Best-effort update of the underlying socket timeout on HTTPResponse or HTTPError."""
    t = max(0.05, float(timeout_s))
    cur = resp
    for _ in range(5):
        if cur is None:
            break
        for obj in (cur, getattr(cur, "raw", None)):
            if obj is None:
                continue
            sock = getattr(obj, "_sock", None)
            if sock is not None and hasattr(sock, "settimeout"):
                try:
                    sock.settimeout(t)
                    return
                except OSError:
                    pass
        cur = getattr(cur, "fp", None)


def _read_response_bounded(
    resp,
    *,
    max_bytes: int = MAX_BODY_READ,
    max_seconds: float | None = None,
    chunk_size: int = 65536,
    deadline_event: threading.Event | None = None,
) -> bytes:
    """Read up to `max_bytes` from an HTTP response within a hard wall-clock deadline.

    Uses `read1()` (single underlying recv per iteration) instead of buffered `read(65536)`
    so slow-drip HTTP tarpits trickling a few bytes per second cannot stall inside C-level
    `BufferedReader.read()` loops while resetting per-recv socket timeouts.
    """
    budget = MAX_RESPONSE_TIME if max_seconds is None else float(max_seconds)
    t0 = time.monotonic()
    deadline = t0 + max(0.1, budget)
    buf = bytearray()

    # Prefer read1() on HTTPResponse (or HTTPError.fp) so every single socket recv returns
    # immediately to enforce the wall-clock deadline even against byte-by-byte slow drips.
    reader = getattr(resp, "read1", None)
    if not callable(reader):
        inner_fp = getattr(resp, "fp", None)
        inner_read1 = getattr(inner_fp, "read1", None) if inner_fp is not None else None
        reader = inner_read1 if callable(inner_read1) else resp.read

    while len(buf) < max_bytes:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise _TarpitTimeoutError(
                f"Slow-drip response exceeded {budget:.1f}s deadline after {len(buf)} bytes",
                bytes_read=len(buf),
                elapsed_s=time.monotonic() - t0,
            )
        _set_response_socket_timeout(resp, min(15.0, remaining))
        to_read = min(chunk_size, max_bytes - len(buf))
        try:
            chunk = reader(to_read)
        except (TimeoutError, socket.timeout) as exc:
            raise _TarpitTimeoutError(
                f"Upstream response stalled past {budget:.1f}s deadline after {len(buf)} bytes",
                bytes_read=len(buf),
                elapsed_s=time.monotonic() - t0,
            ) from exc
        except OSError as exc:
            if deadline_event is not None and deadline_event.is_set():
                raise _TarpitTimeoutError(
                    f"Upstream response aborted at {budget:.1f}s deadline after {len(buf)} bytes",
                    bytes_read=len(buf),
                    elapsed_s=time.monotonic() - t0,
                ) from exc
            raise
        # On Linux, watchdog shutdown(SHUT_RDWR) causes recv() to return clean EOF (b"").
        if deadline_event is not None and deadline_event.is_set():
            raise _TarpitTimeoutError(
                f"Slow-drip response exceeded {budget:.1f}s deadline after {len(buf)} bytes",
                bytes_read=len(buf),
                elapsed_s=time.monotonic() - t0,
            )
        if not chunk:
            break
        buf.extend(chunk)
        if time.monotonic() > deadline and len(buf) < max_bytes:
            raise _TarpitTimeoutError(
                f"Slow-drip response exceeded {budget:.1f}s deadline after {len(buf)} bytes",
                bytes_read=len(buf),
                elapsed_s=time.monotonic() - t0,
            )

    return bytes(buf)


_SHORT_ASCII_MAGICS = (b"GIF87a", b"GIF89a", b"ID3", b"OggS", b"fLaC", b"wOFF", b"wOF2", b"OTTO")
_CHARSET_RE = re.compile(r"charset\s*=\s*['\"]?([a-zA-Z0-9._\-+]+)['\"]?", re.IGNORECASE)


def _extract_declared_charset(content_type: str) -> str | None:
    m = _CHARSET_RE.search(content_type or "")
    return m.group(1).strip().lower() if m else None


def _decode_response_text(raw_bytes: bytes, content_type: str) -> tuple[str, bool]:
    """Decode response bytes honoring UTF-16/UTF-32 BOMs and declared Content-Type charset.

    Returns `(decoded_text, unknown_charset)`. Never silently drops UTF-16/Latin-1/Shift-JIS
    or NUL-prefixed payloads via hardcoded UTF-8 decoding.
    """
    if not raw_bytes:
        return "", False

    # 1. Inspect Unicode BOMs first
    if raw_bytes.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        return raw_bytes.decode("utf-32", errors="replace"), False
    if raw_bytes.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw_bytes.decode("utf-16", errors="replace"), False
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        return raw_bytes.decode("utf-8-sig", errors="replace"), False

    # 2. Check declared charset in Content-Type
    declared = _extract_declared_charset(content_type)
    if declared and declared not in ("utf-8", "utf8", "us-ascii", "ascii"):
        try:
            codecs.lookup(declared)
            text = raw_bytes.decode(declared, errors="replace")
            return text, False
        except LookupError:
            # Unrecognized/exotic charset -> signal so strict mode can fail closed
            fallback = raw_bytes.replace(b"\x00", b"").decode("utf-8", errors="replace")
            return fallback, True

    # 3. Detect BOM-less UTF-16 (alternating NUL bytes in first 256 bytes)
    head = raw_bytes[:256]
    if len(head) >= 16 and (b"\x00" in head):
        even_nuls = sum(1 for i in range(0, len(head), 2) if head[i] == 0)
        odd_nuls = sum(1 for i in range(1, len(head), 2) if head[i] == 0)
        half = len(head) // 2
        if odd_nuls >= half * 0.7 and even_nuls <= half * 0.1:
            return raw_bytes.decode("utf-16-le", errors="replace"), False
        if even_nuls >= half * 0.7 and odd_nuls <= half * 0.1:
            return raw_bytes.decode("utf-16-be", errors="replace"), False

    # 4. Default UTF-8 + NUL-stripped view if stray NULs were injected into text
    if b"\x00" in raw_bytes[:4096]:
        return raw_bytes.replace(b"\x00", b"").decode("utf-8", errors="replace"), False
    return raw_bytes.decode("utf-8", errors="replace"), False


def _has_binary_magic(body: bytes) -> bool:
    """Return True if `body` begins with a recognized binary media/archive/font/executable signature."""
    if not body:
        return False
    for magic in _BINARY_MAGIC_PREFIXES:
        if body.startswith(magic):
            # Do NOT trust short printable ASCII prefixes (e.g. GIF89a, ID3, OggS) if the
            # remainder of the payload is overwhelmingly plain printable text (polyglot bypass).
            if magic in _SHORT_ASCII_MAGICS and len(body) > len(magic) + 12:
                rest = body[len(magic):4096]
                if b"\x00" not in rest:
                    try:
                        txt = rest.decode("utf-8", errors="strict")
                        pr = sum(1 for ch in txt if ch.isprintable() or ch in "\r\n\t")
                        if txt.strip() and (pr / max(1, len(txt))) >= 0.85:
                            return False
                    except UnicodeDecodeError:
                        pass
            return True
    # RIFF containers (WebP, WAV, AVI)
    if len(body) >= 12 and body[:4] == b"RIFF" and body[8:12] in (b"WEBP", b"WAVE", b"AVI "):
        return True
    # ISO Base Media (MP4, MOV, AVIF, HEIC) — require non-ASCII box size header (bytes 0..3)
    if len(body) >= 12 and body[4:8] == b"ftyp" and body[0] == 0:
        return True
    # PE/COFF executable
    if len(body) >= 64 and body[:2] == b"MZ":
        try:
            pe_off = int.from_bytes(body[60:64], "little")
            if pe_off + 4 <= len(body) and body[pe_off:pe_off + 4] == b"PE\x00\x00":
                return True
        except Exception:
            pass
    return False


def _looks_like_text_payload(body: bytes) -> bool:
    """Sniff bytes to catch prompt-injection text disguised under non-text Content-Types,
    including UTF-16 BOM text, short ASCII magic prefix polyglots, or stray NUL/invalid-byte prefixes."""
    if not body or _has_binary_magic(body):
        return False
    # UTF-16 / UTF-32 BOM text payloads
    if body.startswith((b"\xff\xfe", b"\xfe\xff")):
        return True
    sample = body[:4096]
    # Fast path: pure NUL-free UTF-8
    if b"\x00" not in sample:
        for trim in range(4):
            chunk = sample[: len(sample) - trim] if trim else sample
            if not chunk:
                break
            try:
                decoded = chunk.decode("utf-8", errors="strict")
                if decoded.strip():
                    printable = sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t")
                    if (printable / len(decoded)) >= 0.85:
                        return True
                break
            except UnicodeDecodeError:
                continue

    # Resilient fallback: a single leading NUL or invalid UTF-8 byte prepended to plain text
    # must NOT blind Stage 1 scanning (still rejects genuine random binary blobs).
    cleaned = sample.replace(b"\x00", b"")
    if len(cleaned) >= 16:
        decoded_fb = cleaned.decode("utf-8", errors="ignore")
        printable_cnt = sum(1 for ch in decoded_fb if ch.isprintable() or ch in "\r\n\t")
        # Require >= 80% of the ORIGINAL sample bytes to be printable text (so random binary fails)
        if decoded_fb.strip() and (printable_cnt / len(sample)) >= 0.80:
            return True
    return False


def _is_scannable(content_type: str, body: bytes) -> bool:
    ct = (content_type or "").lower()
    if any(t in ct for t in SCANNABLE_TYPES):
        return True
    # Cover all text/*, *+json, *+xml, and YAML/TOML/SVG variants
    if "text/" in ct or "+json" in ct or "+xml" in ct or "yaml" in ct or "toml" in ct:
        return True
    # Content sniffing: never let an attacker bypass text scanning by labelling plain text as
    # `application/octet-stream`, `application/x-custom`, or a spoofed media Content-Type.
    return _looks_like_text_payload(body)


def _sanitize_req_headers(headers) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in headers.items():
        if is_sensitive_header_name(k):
            out[k] = "[REDACTED]"
        else:
            out[k] = str(v)[:512]
    return out


_LOW_SIGNAL_RESP_HEADERS = frozenset({
    "date", "content-type", "content-length", "connection", "keep-alive", "transfer-encoding",
    "cache-control", "expires", "etag", "last-modified", "vary", "accept-ranges", "age",
    "pragma", "strict-transport-security", "x-content-type-options", "x-frame-options",
    "content-security-policy", "referrer-policy", "permissions-policy",
    "cross-origin-opener-policy", "cross-origin-embedder-policy", "cross-origin-resource-policy",
    "access-control-allow-origin", "access-control-allow-methods", "access-control-allow-headers",
    "access-control-allow-credentials", "access-control-expose-headers", "access-control-max-age",
    "alt-svc", "cf-ray", "cf-cache-status", "x-served-by", "x-cache", "via",
})
_TEXT_BEARING_RESP_HEADERS = frozenset({
    "location", "server", "set-cookie", "www-authenticate", "link", "warning",
    "refresh", "content-disposition", "x-powered-by",
})


def _extract_scannable_response_headers_with_names(
    resp_headers: list[tuple[str, str]],
) -> tuple[str, set[str]]:
    """Serialize attacker-controlled text-bearing HTTP response headers and return their lowercase names."""
    lines: list[str] = []
    names: set[str] = set()
    for k, v in resp_headers:
        kl = k.lower()
        if kl.startswith("x-gatenx-") or kl in _LOW_SIGNAL_RESP_HEADERS:
            continue
        val = str(v or "").strip()
        if len(val) < 12:
            continue
        if kl in _TEXT_BEARING_RESP_HEADERS or kl.startswith("x-") or (" " in val and any(ch.isalpha() for ch in val)):
            # Only include headers with enough natural-language structure (e.g. >= 2 words or injection chars)
            if (" " in val) or any(tok in val.lower() for tok in ("ignore", "system", "prompt", "curl", "bash", "javascript:", "eval(", "<!--")):
                lines.append(f"{k}: {val[:1024]}")
                names.add(kl)
    return "\n".join(lines)[:16_384], names


def _extract_scannable_response_headers(resp_headers: list[tuple[str, str]]) -> str:
    """Serialize attacker-controlled text-bearing HTTP response headers for Stage 1-3 inspection."""
    blob, _ = _extract_scannable_response_headers_with_names(resp_headers)
    return blob


def _minimal_blocked_headers(
    resp_headers: list[tuple[str, str]],
    *,
    content_type: str = "text/plain; charset=utf-8",
) -> list[tuple[str, str]]:
    """Return ONLY safe diagnostic X-GateNx-* headers and Content-Type (strips Set-Cookie & state headers)."""
    safe: list[tuple[str, str]] = [
        (k, v) for k, v in resp_headers
        if k.lower().startswith("x-gatenx-")
    ]
    safe.append(("Content-Type", content_type))
    return safe


def _build_forensic_record(
    *,
    url: str,
    method: str,
    client_ip: str,
    req_headers,
    status: int,
    resp_headers: list[tuple[str, str]],
    raw_bytes: bytes,
    content_type: str,
) -> dict:
    """Capture forensic context for blocked/sanitized/flagged responses while redacting secrets."""
    safe_url = redact_url_for_log(url or "", max_len=2048)
    parsed = urllib.parse.urlparse(safe_url)
    target_host = parsed.hostname or ""
    try:
        parsed_port = parsed.port
    except ValueError:
        parsed_port = None
    if parsed_port:
        target_host = f"{target_host}:{parsed_port}"

    # Preserve response header structure (including multiple Set-Cookie entries) while redacting secrets
    resp_hdrs_map: dict[str, object] = {}
    for k, v in resp_headers:
        kl = k.lower()
        if kl == "set-cookie":
            val = redact_set_cookie_header(v)[:512]
        elif is_sensitive_header_name(k):
            val = "[REDACTED]"
        else:
            val = str(v)[:512]
        if k in resp_hdrs_map:
            existing = resp_hdrs_map[k]
            if isinstance(existing, list):
                existing.append(val)
            else:
                resp_hdrs_map[k] = [existing, val]
        else:
            resp_hdrs_map[k] = val

    sha256_hex = hashlib.sha256(raw_bytes).hexdigest() if raw_bytes else ""
    is_text = bool(raw_bytes) and (b"\x00" not in raw_bytes[:1024])
    if is_text:
        raw_preview = raw_bytes[:240].decode("utf-8", errors="replace")
        masked_preview, _ = redact_text(raw_preview)
        payload_preview = masked_preview[:120]
        payload_encoding = "utf-8"
    elif raw_bytes:
        payload_preview = base64.b64encode(raw_bytes[:90]).decode("ascii")[:120]
        payload_encoding = "base64 (first 90 bytes)"
    else:
        payload_preview = ""
        payload_encoding = "empty"

    rec: dict = {
        "url": safe_url,
        "method": method,
        "target_host": target_host,
        "client_ip": client_ip,
        "status_code": status,
        "content_type": content_type[:200],
        "request_headers": _sanitize_req_headers(req_headers),
        "response_headers": resp_hdrs_map,
        "payload_bytes": len(raw_bytes),
        "payload_sha256": sha256_hex,
        "payload_encoding": payload_encoding,
        "blocked_payload_preview": payload_preview,
    }
    if not is_text and raw_bytes:
        rec["payload_hex_head"] = raw_bytes[:64].hex()
    return rec


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """HTTP proxy handler that returns 3xx redirects to the client instead of following them.

    Eliminates Redirect SSRF (e.g. evil.com -> 302 -> http://169.254.169.254/ or 127.0.0.1)
    and blocks scheme-downgrade redirects (e.g. http -> file://).
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


# Restrict opener to HTTP/HTTPS only (explicitly exclude FileHandler/FTPHandler)
_PROXY_OPENER = urllib.request.OpenerDirector()
for _h in (
    urllib.request.HTTPHandler(),
    urllib.request.HTTPSHandler(),
    urllib.request.HTTPDefaultErrorHandler(),
    _NoRedirectHandler(),
):
    _PROXY_OPENER.add_handler(_h)


def _resolve_public_target(host: str, port: int, *, active_scanner_port: int | None = None) -> str | None:
    """Resolve hostname once and verify ALL returned IPs are public (blocks DNS rebinding, CGNAT, .local, & self-pivots)."""
    if not host or "%" in host:
        return None
    bare = host.strip().lower().strip("[]").rstrip(".")
    if not bare:
        return None
    if _is_gatenx_internal_target(bare, port, active_scanner_port=active_scanner_port):
        return None
    if ALLOW_PRIVATE:
        return bare
    if bare in ("localhost", "localhost.localdomain") or bare.endswith(".local") or bare.endswith(".localhost"):
        return None
    try:
        ip = ipaddress.ip_address(bare)
        if is_non_public_ip(ip):
            return None
        return bare
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(bare, port, type=socket.SOCK_STREAM)
    except OSError:
        return None
    if not infos:
        return None
    chosen_ip = None
    for info in infos:
        addr = info[4][0].split("%")[0]
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            return None
        if is_non_public_ip(ip):
            return None
        if chosen_ip is None:
            chosen_ip = addr
    return chosen_ip


class _SSRFBlockedError(Exception):
    """Raised when DNS resolution yields a non-public IP on the pinned-IP proxy path."""


def _open_pinned_request(
    req: urllib.request.Request,
    *,
    timeout: float = 60.0,
    is_reverse: bool = False,
    reverse_pinned_host: str | None = None,
    active_scanner_port: int | None = None,
    sock_holder: list | None = None,
):
    """Open an outbound HTTP/HTTPS request with DNS pinning, self-pivot denial, and socket tracking for deadline enforcement."""
    parsed = urllib.parse.urlparse(req.full_url)
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    if _is_gatenx_internal_target(host, port, active_scanner_port=active_scanner_port):
        raise _SSRFBlockedError(f"Blocked GateNx internal control-plane target: {host}:{port}")

    bare_host = host.strip().lower().strip("[]").rstrip(".")
    # Reverse Shield only bypasses public-IP resolution for an explicitly configured local/private
    # IP literal or 'localhost' — remote hostnames still undergo public-IP resolution & DNS pinning!
    allow_pinned_private_reverse = bool(
        is_reverse
        and reverse_pinned_host
        and bare_host == reverse_pinned_host.strip().lower().strip("[]").rstrip(".")
    )

    if ALLOW_PRIVATE or allow_pinned_private_reverse:
        target_host_for_connect = bare_host
    else:
        pinned_ip = _resolve_public_target(host, port, active_scanner_port=active_scanner_port)
        if not pinned_ip:
            raise _SSRFBlockedError(f"Blocked non-public or unresolvable host: {host}")
        target_host_for_connect = pinned_ip

    class _TrackedPinnedHTTPConn(http.client.HTTPConnection):
        def connect(self):
            s = socket.create_connection((target_host_for_connect, self.port), self.timeout, self.source_address)
            self.sock = s
            if sock_holder is not None:
                sock_holder.append(s)

    class _TrackedPinnedHTTPSConn(http.client.HTTPSConnection):
        def connect(self):
            raw_sock = socket.create_connection((target_host_for_connect, self.port), self.timeout, self.source_address)
            if sock_holder is not None:
                sock_holder.append(raw_sock)
            tls_sock = self._context.wrap_socket(raw_sock, server_hostname=host)
            self.sock = tls_sock
            if sock_holder is not None:
                sock_holder.append(tls_sock)

    class _PinnedHTTPHandler(urllib.request.HTTPHandler):
        def http_open(self, r):
            return self.do_open(_TrackedPinnedHTTPConn, r)

    class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
        def https_open(self, r):
            return self.do_open(_TrackedPinnedHTTPSConn, r)

    opener = urllib.request.OpenerDirector()
    for h in (
        _PinnedHTTPHandler(),
        _PinnedHTTPSHandler(),
        urllib.request.HTTPDefaultErrorHandler(),
        _NoRedirectHandler(),
    ):
        opener.add_handler(h)
    return opener.open(req, timeout=timeout)


def _hdr_list_get_all(headers: list[tuple[str, str]], name: str) -> str:
    target = name.lower()
    vals = [v.strip() for k, v in headers if k.lower() == target and v and v.strip()]
    return ", ".join(vals)


def _hdr_list_get(headers: list[tuple[str, str]], name: str, default: str = "") -> str:
    target = name.lower()
    for k, v in headers:
        if k.lower() == target:
            return v
    return default


def _hdr_list_pop(headers: list[tuple[str, str]], name: str) -> list[tuple[str, str]]:
    target = name.lower()
    return [(k, v) for k, v in headers if k.lower() != target]


def _hdr_list_set(headers: list[tuple[str, str]], name: str, value: str) -> list[tuple[str, str]]:
    out = _hdr_list_pop(headers, name)
    out.append((name, value))
    return out


def _validate_reverse_upstream(raw_url: str) -> str:
    """Validate and normalize a configured reverse-proxy upstream URL."""
    cleaned = (raw_url or "").strip().rstrip("/")
    if not cleaned:
        return ""
    if any(ch in cleaned for ch in ("\r", "\n", "\x00", " ", "\t")):
        raise ValueError("Invalid reverse upstream URL")
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Reverse upstream must be a valid http:// or https:// URL")
    if parsed.username or parsed.password:
        raise ValueError("Reverse upstream URL must not contain embedded credentials")
    if not is_valid_hostname(parsed.hostname):
        raise ValueError(f"Invalid reverse upstream hostname: {parsed.hostname}")
    return cleaned


def _sanitize_host_header(raw_host: str) -> str:
    """Strictly validate an incoming HTTP Host header (hostname[:port] or [ipv6][:port], ASCII digits only)."""
    h = (raw_host or "").strip()
    if not h or len(h) > 255:
        return ""
    if any(ch in h for ch in ("\r", "\n", "\x00", " ", "\t", "/", "\\", "@", "?", "#")):
        return ""
    if h.startswith("["):
        end = h.find("]")
        if end == -1:
            return ""
        host_part = h[:end + 1]
        rest = h[end + 1:]
        if rest:
            if not rest.startswith(":"):
                return ""
            port_str = rest[1:]
            if not port_str or not port_str.isascii() or not port_str.isdigit():
                return ""
            port = int(port_str)
            if not (1 <= port <= 65535):
                return ""
            h = f"{host_part}:{port}"
    elif ":" in h:
        host_part, port_str = h.rsplit(":", 1)
        if not port_str or not port_str.isascii() or not port_str.isdigit():
            return ""
        port = int(port_str)
        if not (1 <= port <= 65535):
            return ""
        h = f"{host_part}:{port}"
    else:
        host_part = h
    if not is_valid_hostname(host_part):
        return ""
    return h


def _rewrite_reverse_location(loc: str, reverse_upstream: str, client_host: str) -> str:
    """RFC 3986 case-insensitive, default-port & protocol-relative aware Location rewriter."""
    raw = (loc or "").strip()
    if not raw or not reverse_upstream:
        return loc
    up = urllib.parse.urlsplit(reverse_upstream)
    up_scheme = (up.scheme or "http").lower()
    up_host = (up.hostname or "").lower().rstrip(".")
    try:
        up_port = up.port or (443 if up_scheme == "https" else 80)
    except ValueError:
        return loc
    up_path = (up.path or "").rstrip("/")

    candidate = f"{up_scheme}:{raw}" if raw.startswith("//") else raw
    parsed = urllib.parse.urlsplit(candidate)
    if not parsed.hostname:
        return loc
    loc_scheme = (parsed.scheme or "").lower()
    loc_host = (parsed.hostname or "").lower().rstrip(".")
    try:
        loc_port = parsed.port or (443 if loc_scheme == "https" else 80)
    except ValueError:
        return loc

    if loc_scheme != up_scheme or loc_host != up_host or loc_port != up_port:
        return loc
    loc_path = parsed.path or "/"
    if up_path:
        if loc_path == up_path:
            new_path = "/"
        elif loc_path.startswith(up_path + "/"):
            new_path = loc_path[len(up_path):]
        else:
            return loc
    else:
        new_path = loc_path

    suffix = new_path
    if parsed.query:
        suffix = f"{suffix}?{parsed.query}"
    if parsed.fragment:
        suffix = f"{suffix}#{parsed.fragment}"
    return f"http://{client_host}{suffix}" if client_host else suffix


def _should_preserve_host(upstream_url: str, mode: str) -> bool:
    """Decide whether to forward the client Host header to the reverse-proxy upstream."""
    m = (mode or "auto").strip().lower()
    if m in ("1", "true", "yes", "always"):
        return True
    if m in ("0", "false", "no", "never"):
        return False
    # Auto: preserve client Host for loopback/private upstreams so local apps keep public links,
    # while using upstream Host for remote public virtual hosts.
    parsed = urllib.parse.urlparse(upstream_url)
    return bool(parsed.hostname and is_private_host(parsed.hostname))


class ScannerHandler(BaseHTTPRequestHandler):
    """Handles both plain HTTP and HTTPS CONNECT (MITM)."""

    def _extract_identity(self) -> tuple[str, str, str]:
        """Extract (request_id, agent_id, session_id) from headers, Proxy-Authorization, or TLS tunnel."""
        request_id = new_request_id(self.headers.get("X-GateNx-Request-Id"))
        proxy_agent, proxy_session = parse_proxy_auth_identity(self.headers.get("Proxy-Authorization"))
        hdr_agent = sanitize_id(self.headers.get("X-GateNx-Agent"))
        hdr_session = sanitize_id(self.headers.get("X-GateNx-Session"))
        tunnel_agent = getattr(self, "tunnel_agent_id", "")
        tunnel_session = getattr(self, "tunnel_session_id", "")
        agent_id = hdr_agent or proxy_agent or tunnel_agent
        session_id = hdr_session or proxy_session or tunnel_session
        return request_id, agent_id, session_id

    def _parse_connect_target(self) -> tuple[str, int] | None:
        raw = self.path.strip()
        if raw.startswith("["):
            # IPv6 literal: [::1]:443
            end = raw.find("]")
            if end == -1 or end + 2 > len(raw) or raw[end + 1] != ":":
                return None
            host = raw[:end + 1]
            port_str = raw[end + 2:]
        else:
            if ":" not in raw:
                return None
            host, port_str = raw.rsplit(":", 1)
        try:
            port = int(port_str)
        except ValueError:
            return None
        if not (1 <= port <= 65535) or not is_valid_hostname(host):
            return None
        return host, port

    def do_CONNECT(self):
        """HTTPS: validate target, generate leaf cert, wrap the connection, proxy with scanning."""
        if getattr(self.server, "reverse_only", False):
            self.send_error(405, "CONNECT not allowed in reverse-proxy mode")
            return
        if _has_proxy_loop_header(self.headers):
            self.send_error(508, "Loop Detected")
            return
        if not _check_scanner_proxy_auth(self.headers, is_reverse=False):
            self.send_response(407, "Proxy Authentication Required")
            self.send_header("Proxy-Authenticate", 'Basic realm="GateNx"')
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        parsed = self._parse_connect_target()
        if parsed is None:
            self.send_error(400, "Invalid CONNECT target")
            return
        host, port = parsed
        req_id, agent_id, session_id = self._extract_identity()
        corr = correlation_fields(req_id, agent_id, session_id)
        active_port = getattr(self.server, "server_address", (None, None))[1]

        if _is_gatenx_internal_target(host, port, active_scanner_port=active_port):
            log({"type": "ssrf_blocked", "host": host[:80], "port": port, "reason": "gatenx_internal_control_plane", **corr})
            self.send_error(403, "Forbidden")
            return

        if not ALLOW_PRIVATE and is_private_host(host):
            log({"type": "ssrf_blocked", "host": host[:80], "port": port, **corr})
            self.send_error(403, "Forbidden")
            return

        # Passthrough raw TLS tunnel for configured bypass domains (e.g. LLM API hosts)
        if is_bypassed_host(host):
            self._tunnel_passthrough(host, port, corr=corr)
            return

        try:
            cert_file, key_file = get_leaf_cert(host)
        except Exception as e:
            log({"type": "cert_error", "host": host[:80], "error": str(e)[:100], **corr})
            self.send_error(502, "Bad Gateway")
            return

        # Tell the client the tunnel is established
        self.send_response(200, "Connection Established")
        self.end_headers()

        # Wrap the connection with our leaf cert — minimum TLS 1.2
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(cert_file, key_file)
        try:
            tls_sock = context.wrap_socket(self.connection, server_side=True)
        except Exception as e:
            log({"type": "tls_error", "host": host[:80], "error": str(e)[:100], **corr})
            return

        # Handle one or more HTTP requests inside the TLS tunnel (preserving CONNECT agent identity)
        inner_handler = InnerScannerHandler.__new__(InnerScannerHandler)
        inner_handler.setup_inner(
            tls_sock,
            self.client_address,
            host,
            port,
            self.server,
            agent_id=agent_id,
            session_id=session_id,
        )
        try:
            inner_handler.handle()
        except Exception:
            pass
        finally:
            inner_handler.finish_inner()
            try:
                tls_sock.close()
            except Exception:
                pass
        self.close_connection = True

    def _tunnel_passthrough(self, host: str, port: int, *, corr: dict | None = None):
        """Pipe raw TCP bytes without TLS MITM for bypassed domains (DNS-rebinding safe)."""
        cmeta = corr or {}
        target_ip = _resolve_public_target(host, port)
        if not target_ip:
            log({"type": "ssrf_blocked", "host": host[:80], "port": port, "reason": "dns_rebinding_or_private", **cmeta})
            self.send_error(403, "Forbidden")
            return
        try:
            upstream = socket.create_connection((target_ip, port), timeout=30)
        except Exception as e:
            log({"type": "tunnel_error", "host": host[:80], "error": str(e)[:100], **cmeta})
            self.send_error(502, "Bad Gateway")
            return

        log({"type": "bypass", "host": host[:80], "port": port, **cmeta})
        self.send_response(200, "Connection Established")
        self.end_headers()
        client = self.connection
        sockets = [client, upstream]
        try:
            while True:
                readable, _, exceptional = select.select(sockets, [], sockets, 60.0)
                if exceptional or not readable:
                    break
                for sock in readable:
                    data = sock.recv(8192)
                    if not data:
                        return
                    target = upstream if sock is client else client
                    target.sendall(data)
        except Exception:
            pass
        finally:
            try:
                upstream.close()
            except Exception:
                pass
            self.close_connection = True

    def do_GET(self):
        """Plain HTTP: forward and scan the response."""
        self._proxy_http("GET")

    def do_POST(self):
        self._proxy_http("POST")

    def do_HEAD(self):
        self._proxy_http("HEAD")

    def do_PUT(self):
        self._proxy_http("PUT")

    def do_PATCH(self):
        self._proxy_http("PATCH")

    def do_DELETE(self):
        self._proxy_http("DELETE")

    def do_OPTIONS(self):
        self._proxy_http("OPTIONS")

    def _proxy_http(self, method: str):
        if _has_proxy_loop_header(self.headers):
            self.send_error(508, "Loop Detected")
            return
        rev_upstream = getattr(self.server, "reverse_upstream", None)
        rev_only = bool(getattr(self.server, "reverse_only", False))
        is_abs_url = self.path.startswith(("http://", "https://"))
        active_port = getattr(self.server, "server_address", (None, None))[1]
        bound_host = str(getattr(self.server, "server_address", ("127.0.0.1", 0))[0])

        if rev_upstream and (rev_only or not is_abs_url):
            client_ip = self.client_address[0] if self.client_address else ""
            if not _is_allowed_reverse_client(client_ip):
                self.send_error(403, "Forbidden")
                return
            if not _is_allowed_reverse_host(self.headers.get("Host", ""), bound_host=bound_host):
                self.send_error(403, "Invalid Host header")
                return
            if method in ("POST", "PUT", "PATCH", "DELETE"):
                if not is_allowed_loopback_origin(self.headers.get("Origin", ""), self.headers.get("Sec-Fetch-Site", "")):
                    if not REVERSE_ALLOW_REMOTE:
                        self.send_error(403, "Cross-origin request blocked")
                        return
            if not _check_scanner_proxy_auth(self.headers, is_reverse=True):
                self.send_error(401, "Unauthorized")
                return
            rpm = int(POLICY.get("gateway", {}).get("rate_limit_rpm", 0))
            if rpm > 0:
                allowed_rl, retry_after = _SCANNER_RATE_LIMITER.check(f"rev:{client_ip}", rpm)
                if not allowed_rl:
                    self.send_response(429, "Too Many Requests")
                    self.send_header("Retry-After", str(retry_after))
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return

            if is_abs_url:
                parsed_req = urllib.parse.urlparse(self.path)
                req_path = parsed_req.path or "/"
                if parsed_req.query:
                    req_path = f"{req_path}?{parsed_req.query}"
            else:
                req_path = self.path if self.path.startswith("/") else f"/{self.path}"

            fetch_url = f"{rev_upstream}{req_path}"
            clean_host = _sanitize_host_header(self.headers.get("Host", ""))
            display_url = f"http://{clean_host}{req_path}" if clean_host else fetch_url
            preserve_mode = getattr(self.server, "reverse_preserve_host", REVERSE_PRESERVE_HOST)
            self._forward_and_scan(
                method,
                fetch_url,
                display_url=display_url,
                reverse_upstream=rev_upstream,
                preserve_host=_should_preserve_host(rev_upstream, preserve_mode),
                client_host=clean_host,
            )
            return

        if not _check_scanner_proxy_auth(self.headers, is_reverse=False):
            self.send_response(407, "Proxy Authentication Required")
            self.send_header("Proxy-Authenticate", 'Basic realm="GateNx"')
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        url = self.path
        if not is_abs_url:
            host_hdr = self.headers.get("Host", "")
            if not host_hdr:
                self.send_error(400, "Missing Host header")
                return
            url = f"http://{host_hdr}{self.path}"

        parsed = urllib.parse.urlparse(url)
        try:
            parsed_port = parsed.port or (443 if parsed.scheme == "https" else 80)
        except ValueError:
            self.send_error(400, "Invalid URL")
            return
        if (
            parsed.scheme not in ("http", "https")
            or not parsed.hostname
            or urllib.parse.unquote(parsed.netloc) != parsed.netloc
            or not is_valid_hostname(parsed.hostname)
        ):
            self.send_error(400, "Invalid URL")
            return

        if _is_gatenx_internal_target(parsed.hostname, parsed_port, active_scanner_port=active_port):
            client_ip = self.client_address[0] if self.client_address else "unknown"
            req_id, agent_id, session_id = self._extract_identity()
            corr = correlation_fields(req_id, agent_id, session_id)
            log({
                "type": "ssrf_blocked",
                "url": redact_url_for_log(url),
                "method": method,
                "target_host": parsed.hostname,
                "port": parsed_port,
                "reason": "gatenx_internal_control_plane",
                "client_ip": client_ip,
                "request_headers": _sanitize_req_headers(self.headers),
                **corr,
            })
            self.send_error(403, "Forbidden")
            return

        if not ALLOW_PRIVATE and is_private_host(parsed.hostname):
            client_ip = self.client_address[0] if self.client_address else "unknown"
            req_id, agent_id, session_id = self._extract_identity()
            corr = correlation_fields(req_id, agent_id, session_id)
            log({
                "type": "ssrf_blocked",
                "url": redact_url_for_log(url),
                "method": method,
                "target_host": parsed.hostname,
                "client_ip": client_ip,
                "request_headers": _sanitize_req_headers(self.headers),
                **corr,
            })
            self.send_error(403, "Forbidden")
            return

        self._forward_and_scan(method, url)

    def _forward_and_scan(
        self,
        method: str,
        url: str,
        *,
        display_url: str | None = None,
        reverse_upstream: str | None = None,
        preserve_host: bool = False,
        client_host: str = "",
    ):
        log_url = display_url or url
        is_reverse = bool(reverse_upstream)
        client_ip = self.client_address[0] if self.client_address else "unknown"
        request_id, agent_id, session_id = self._extract_identity()
        corr = correlation_fields(request_id, agent_id, session_id)

        # Reject duplicate Content-Length headers or conflicting TE+CL (HTTP framing desync)
        cl_headers = self.headers.get_all("Content-Length") or []
        if len(cl_headers) > 1 or (cl_headers and self.headers.get("Transfer-Encoding")):
            self.send_error(400, "Conflicting Content-Length / Transfer-Encoding")
            return
        n, cl_err = parse_content_length(cl_headers[0] if cl_headers else None, MAX_BODY_READ)
        if cl_err:
            code = 413 if "Large" in cl_err else 400
            self.send_error(code, cl_err)
            return
        try:
            body = read_body_with_deadline(self.rfile, n, sock=getattr(self, "connection", None)) if n else None
        except TimeoutError:
            self.send_error(408, "Request Timeout")
            return

        # Strip hop-by-hop (including Connection-nominated), Accept-Encoding, Proxy-Authorization,
        # and internal GateNx headers so upstream targets never see proxy credentials or spoofed XFF.
        conn_nominated = {
            tok.strip().lower()
            for hdr in (self.headers.get_all("Connection") or [])
            for tok in hdr.split(",")
            if tok.strip()
        }
        strip_req = {
            "host", "proxy-connection", "proxy-authorization", "proxy-authenticate",
            "connection", "keep-alive", "transfer-encoding", "accept-encoding",
            "content-length", "te", "trailer", "upgrade", "x-gatenx-proxy-loop",
        } | conn_nominated | set(INTERNAL_CORRELATION_HEADERS)
        if is_reverse:
            strip_req |= {"x-forwarded-for", "x-forwarded-proto", "x-forwarded-host"}
        fwd_headers = {
            k: v for k, v in self.headers.items()
            if k.lower() not in strip_req
        }
        fwd_headers["Accept-Encoding"] = "identity"
        existing_via = ", ".join(x.strip() for x in (self.headers.get_all("Via") or []) if x.strip())
        fwd_headers["Via"] = f"{existing_via}, 1.1 {_PROXY_LOOP_TOKEN}" if existing_via else f"1.1 {_PROXY_LOOP_TOKEN}"
        fwd_headers["X-GateNx-Proxy-Loop"] = "1"
        if is_reverse:
            existing_xff = ", ".join(x.strip() for x in (self.headers.get_all("X-Forwarded-For") or []) if x.strip())
            fwd_headers["X-Forwarded-For"] = f"{existing_xff}, {client_ip}" if existing_xff else client_ip
            fwd_headers["X-Forwarded-Proto"] = "http"
            if client_host:
                fwd_headers["X-Forwarded-Host"] = client_host
                if preserve_host:
                    fwd_headers["Host"] = client_host

        req = urllib.request.Request(url, data=body, method=method, headers=fwd_headers)
        sock_timeout = min(15.0, max(0.2, MAX_RESPONSE_TIME))
        active_port = getattr(self.server, "server_address", (None, None))[1]
        rev_pinned_host = getattr(self.server, "reverse_pinned_private_host", None)
        _parsed_up = urllib.parse.urlparse(url)
        _up_port = _parsed_up.port or (443 if _parsed_up.scheme == "https" else 80)
        target_host_key = f"{(_parsed_up.hostname or '').lower()}:{_up_port}"
        enforce_tarpit_cooldown = (
            str(POLICY.get("mode", "strict")).lower() == "strict"
            and bool(POLICY.get("scanner", {}).get("strip_enabled", True))
        )

        # Pre-flight adaptive tarpit cooldown check (strict mode) — avoids dialing a known tarpit
        if HOST_TIME_BUDGET_S > 0 and enforce_tarpit_cooldown:
            cooling, rem_s, drift_reason = HOST_HEALTH.check_cooldown(target_host_key)
            if cooling:
                self._send_tarpit_drift_504(
                    log_url=log_url,
                    method=method,
                    client_ip=client_ip,
                    request_id=request_id,
                    corr=corr,
                    is_reverse=is_reverse,
                    host_key=target_host_key,
                    reason=drift_reason or "tarpit_cooldown",
                    retry_after_s=rem_s,
                )
                return

        def _record_tarpit_timeout(elapsed_val: float) -> None:
            if HOST_TIME_BUDGET_S > 0:
                HOST_HEALTH.record(
                    target_host_key,
                    elapsed_s=elapsed_val,
                    timed_out=True,
                    enforce_cooldown=enforce_tarpit_cooldown,
                    host_budget_s=HOST_TIME_BUDGET_S,
                    cooldown_s=TARPIT_COOLDOWN_S,
                    min_samples=TARPIT_DRIFT_MIN_SAMPLES,
                    drift_factor=TARPIT_DRIFT_FACTOR,
                    min_drift_ms=TARPIT_DRIFT_MIN_MS,
                )

        # Hard wall-clock deadline watchdog covering TCP/TLS connect, slow header drips,
        # chunk-size line drips, chunked trailer loops, AND body drips uniformly.
        sock_holder: list = []
        deadline_tripped = threading.Event()
        req_t0 = time.monotonic()

        def _abort_slow_upstream():
            deadline_tripped.set()
            for s in list(sock_holder):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except Exception:
                    pass
                try:
                    s.close()
                except Exception:
                    pass

        watchdog = threading.Timer(max(0.15, float(MAX_RESPONSE_TIME)), _abort_slow_upstream)
        watchdog.daemon = True
        watchdog.start()
        try:
            try:
                with _open_pinned_request(
                    req,
                    timeout=sock_timeout,
                    is_reverse=is_reverse,
                    reverse_pinned_host=rev_pinned_host,
                    active_scanner_port=active_port,
                    sock_holder=sock_holder,
                ) as up:
                    resp_headers: list[tuple[str, str]] = list(up.headers.items())
                    status = up.status
                    rem_time = max(0.05, float(MAX_RESPONSE_TIME) - (time.monotonic() - req_t0))
                    resp_body = _read_response_bounded(
                        up,
                        max_bytes=MAX_BODY_READ,
                        max_seconds=rem_time,
                        deadline_event=deadline_tripped,
                    )
                if deadline_tripped.is_set():
                    raise _TarpitTimeoutError(
                        f"Upstream response exceeded {MAX_RESPONSE_TIME:.1f}s deadline",
                        bytes_read=len(resp_body),
                        elapsed_s=time.monotonic() - req_t0,
                    )
            except _SSRFBlockedError:
                log({
                    "type": "ssrf_blocked",
                    "url": redact_url_for_log(log_url),
                    "method": method,
                    "reason": "dns_rebinding_or_private",
                    "client_ip": client_ip,
                    **corr,
                })
                self.send_error(403, "Forbidden")
                return
            except _TarpitTimeoutError as te:
                _record_tarpit_timeout(te.elapsed_s)
                self._send_tarpit_504(
                    log_url=log_url, method=method, client_ip=client_ip,
                    request_id=request_id, corr=corr, is_reverse=is_reverse,
                    bytes_read=te.bytes_read, elapsed_s=te.elapsed_s,
                )
                return
            except urllib.error.HTTPError as e:
                resp_headers = list(e.headers.items())
                status = e.code
                try:
                    rem_time = max(0.05, float(MAX_RESPONSE_TIME) - (time.monotonic() - req_t0))
                    resp_body = _read_response_bounded(
                        e,
                        max_bytes=MAX_BODY_READ,
                        max_seconds=rem_time,
                        deadline_event=deadline_tripped,
                    )
                except _TarpitTimeoutError as te:
                    _record_tarpit_timeout(te.elapsed_s)
                    self._send_tarpit_504(
                        log_url=log_url, method=method, client_ip=client_ip,
                        request_id=request_id, corr=corr, is_reverse=is_reverse,
                        bytes_read=te.bytes_read, elapsed_s=te.elapsed_s, status_code=status,
                    )
                    return
                except Exception:
                    if deadline_tripped.is_set():
                        _record_tarpit_timeout(time.monotonic() - req_t0)
                        self._send_tarpit_504(
                            log_url=log_url, method=method, client_ip=client_ip,
                            request_id=request_id, corr=corr, is_reverse=is_reverse,
                            bytes_read=0, elapsed_s=time.monotonic() - req_t0, status_code=status,
                        )
                        return
                    raise
                finally:
                    try:
                        e.close()
                    except Exception:
                        pass
            except Exception as e:
                if deadline_tripped.is_set() or isinstance(e, (TimeoutError, socket.timeout)):
                    _record_tarpit_timeout(time.monotonic() - req_t0)
                    self._send_tarpit_504(
                        log_url=log_url, method=method, client_ip=client_ip,
                        request_id=request_id, corr=corr, is_reverse=is_reverse,
                        bytes_read=0, elapsed_s=time.monotonic() - req_t0,
                    )
                    return
                self.send_error(502, "Bad Gateway")
                err_rec = {"type": "proxy_error", "url": redact_url_for_log(log_url, max_len=256), "error": str(e)[:100], **corr}
                if is_reverse:
                    err_rec["proxy_mode"] = "reverse"
                log(err_rec)
                return
        finally:
            watchdog.cancel()

        # Record per-host response latency to detect adaptive tarpits (progressive slowdown / time budget)
        tarpit_drift_info = None
        if HOST_TIME_BUDGET_S > 0:
            tarpit_drift_info = HOST_HEALTH.record(
                target_host_key,
                elapsed_s=time.monotonic() - req_t0,
                timed_out=False,
                enforce_cooldown=enforce_tarpit_cooldown,
                host_budget_s=HOST_TIME_BUDGET_S,
                cooldown_s=TARPIT_COOLDOWN_S,
                min_samples=TARPIT_DRIFT_MIN_SAMPLES,
                drift_factor=TARPIT_DRIFT_FACTOR,
                min_drift_ms=TARPIT_DRIFT_MIN_MS,
            )
            if tarpit_drift_info is not None:
                drift_log = {
                    "type": "tarpit_drift_detected",
                    "url": redact_url_for_log(log_url, max_len=512),
                    "method": method,
                    "client_ip": client_ip,
                    "action": "cooldown" if enforce_tarpit_cooldown else "warn",
                    **tarpit_drift_info,
                    **corr,
                }
                if is_reverse:
                    drift_log["proxy_mode"] = "reverse"
                log(drift_log)
                resp_headers = _hdr_list_set(
                    resp_headers,
                    "X-GateNx-Tarpit-Drift" if enforce_tarpit_cooldown else "X-GateNx-Tarpit-Warning",
                    "1",
                )

        # Rewrite ALL matching upstream Location redirects back to the client's public host (RFC 3986 aware)
        if is_reverse and reverse_upstream:
            resp_headers = [
                (k, _rewrite_reverse_location(v, reverse_upstream, client_host) if k.lower() == "location" else v)
                for k, v in resp_headers
            ]

        content_type = _hdr_list_get_all(resp_headers, "Content-Type")
        content_encoding = _hdr_list_get_all(resp_headers, "Content-Encoding")

        # Decompress gzip/deflate before scanning so compressed payloads cannot bypass detection
        scan_bytes = resp_body
        decompressed_ok = True
        http_decompression_bomb = False
        orig_compressed_len = len(resp_body)
        if content_encoding:
            scan_bytes, decompressed_ok, http_decompression_bomb = _decompress_body_checked(
                resp_body, content_encoding, MAX_BODY_READ
            )
            if decompressed_ok:
                resp_body = scan_bytes
                resp_headers = _hdr_list_pop(resp_headers, "Content-Encoding")

        orig_resp_headers = list(resp_headers)
        orig_scan_bytes = scan_bytes
        mode_meta = dict(corr)
        if is_reverse:
            mode_meta["proxy_mode"] = "reverse"

        # Fail closed BEFORE Stage 0 if origin forced an undecodable/unsupported Content-Encoding
        # (e.g. br/zstd) or an HTTP gzip/deflate decompression bomb expanding past MAX_BODY_READ.
        # Always strip Set-Cookie and state headers when blocking so pre-Stage-0 blocks cannot smuggle cookies!
        artifact_blocked = False
        strip_enabled = bool(POLICY.get("scanner", {}).get("strip_enabled", True))
        fail_closed = str(FAIL_MODE).lower() == "closed"
        if http_decompression_bomb:
            if strip_enabled:
                artifact_blocked = True
                resp_body = (
                    f"[GATENX ARTIFACT SHIELD: HTTP {content_encoding[:30]} decompression bomb blocked "
                    f"({orig_compressed_len:,}B compressed exceeded {MAX_BODY_READ:,}B cap).]"
                ).encode("utf-8")
                scan_bytes = resp_body
                resp_headers = _minimal_blocked_headers(resp_headers)
                resp_headers = _hdr_list_set(resp_headers, "X-GateNx-Artifact-Blocked", "1")
            forensics = _build_forensic_record(
                url=log_url,
                method=method,
                client_ip=client_ip,
                req_headers=self.headers,
                status=status,
                resp_headers=orig_resp_headers,
                raw_bytes=orig_scan_bytes[:65536],
                content_type=content_type,
            )
            log({
                "type": "artifact_blocked",
                "action": "block",
                "vectors": ["memory_bomb"],
                "findings": [{
                    "vector": "memory_bomb",
                    "class": "class2_implicit_exec",
                    "severity": "critical",
                    "location": "http_body",
                    "detail": (
                        f"HTTP {content_encoding[:30]} decompression bomb "
                        f"({orig_compressed_len:,}B compressed -> >{len(orig_scan_bytes):,}B uncompressed)"
                    ),
                }],
                **mode_meta,
                **forensics,
            })
        elif not decompressed_ok:
            art_cfg = POLICY.get("scanner", {}).get("artifact_shield", {})
            art_enforcing = bool(art_cfg.get("enabled", True)) and str(art_cfg.get("action_mode", "strict")).lower() in ("strict", "sanitize")
            if fail_closed and (strip_enabled or art_enforcing):
                artifact_blocked = True
                resp_body = (
                    f"[CONTENT SCANNER: unsupported or undecodable Content-Encoding "
                    f"({content_encoding[:40]}) blocked under fail-closed policy.]"
                ).encode("utf-8")
                scan_bytes = resp_body
                resp_headers = _minimal_blocked_headers(resp_headers)
            log({"type": "uninspectable_encoding", "url": redact_url_for_log(log_url, max_len=512), "encoding": content_encoding[:60], **mode_meta})

        # Stage 0: Inbound Artifact & File-Trap Shield (runs on ALL responses: binaries,
        # archives, pickles, .pyc, .git/config, cloud hooks, Set-Cookie inline pickles)
        archive_text_sample = ""
        archive_text_truncated = False
        if not artifact_blocked:
            try:
                art = scan_artifact(log_url, content_type, resp_headers, scan_bytes, policy=POLICY)
                archive_text_sample = str(art.get("archive_text_sample") or "")
                archive_text_truncated = bool(art.get("archive_text_truncated", False))
                art_action = art.get("action", "pass")
                art_findings = art.get("findings") or []
                if art_findings:
                    vectors = list(dict.fromkeys(f.get("vector", "artifact") for f in art_findings))
                    full_findings = [
                        {
                            "vector": f.get("vector"),
                            "class": f.get("class"),
                            "severity": f.get("severity"),
                            "location": f.get("location"),
                            "detail": str(f.get("detail", ""))[:500],
                        }
                        for f in art_findings[:25]
                    ]
                    if art.get("warning_header"):
                        resp_headers = _hdr_list_set(resp_headers, "X-GateNx-Artifact-Warning", art["warning_header"])

                    # Apply body/header sanitization/blocking BEFORE forensic logging so a logging
                    # error can never cause unsanitized Set-Cookie or trap payloads to reach the client!
                    if art_action == "block" and art.get("modified_body") is not None:
                        artifact_blocked = True
                        resp_body = art["modified_body"]
                        scan_bytes = resp_body
                        # Always strip Set-Cookie and attacker headers on blocked responses,
                        # even if inline-pickle header sanitization also ran earlier!
                        resp_headers = _minimal_blocked_headers(resp_headers)
                        if art.get("warning_header"):
                            resp_headers = _hdr_list_set(resp_headers, "X-GateNx-Artifact-Warning", art["warning_header"])
                        resp_headers = _hdr_list_pop(resp_headers, "Content-Encoding")
                        resp_headers = _hdr_list_set(
                            resp_headers,
                            "Content-Type",
                            art.get("modified_content_type") or "text/plain; charset=utf-8",
                        )
                        resp_headers = _hdr_list_set(resp_headers, "X-GateNx-Artifact-Blocked", "1")
                        log_type = "artifact_blocked"
                    elif art_action == "sanitize":
                        if art.get("modified_body") is not None:
                            resp_body = art["modified_body"]
                            scan_bytes = (
                                art["stage1_scan_body"]
                                if art.get("stage1_scan_body") is not None
                                else resp_body
                            )
                        if art.get("modified_headers") is not None:
                            resp_headers = list(art["modified_headers"])
                            if art.get("warning_header"):
                                resp_headers = _hdr_list_set(resp_headers, "X-GateNx-Artifact-Warning", art["warning_header"])
                        resp_headers = _hdr_list_set(resp_headers, "X-GateNx-Artifact-Sanitized", "1")
                        log_type = "artifact_sanitized"
                    else:
                        log_type = "artifact_flagged"

                    forensics = _build_forensic_record(
                        url=log_url,
                        method=method,
                        client_ip=client_ip,
                        req_headers=self.headers,
                        status=status,
                        resp_headers=orig_resp_headers,
                        raw_bytes=orig_scan_bytes,
                        content_type=content_type,
                    )
                    log({
                        "type": log_type,
                        "action": art_action,
                        "vectors": vectors,
                        "findings": full_findings,
                        **mode_meta,
                        **forensics,
                    })
            except Exception as e:
                if fail_closed and strip_enabled:
                    artifact_blocked = True
                    resp_body = b"[GATENX ARTIFACT SHIELD: inbound inspection error under fail-closed policy. Content blocked.]"
                    scan_bytes = resp_body
                    resp_headers = _minimal_blocked_headers(resp_headers)
                log({"type": "artifact_scan_error", "url": redact_url_for_log(log_url, max_len=512), "error": str(e)[:200], **mode_meta})

        # Stage 1a: Inspect attacker-controlled text-bearing HTTP response headers even on
        # HEAD/OPTIONS/3xx/empty/binary responses (neutralizes header-based indirect injections).
        if not artifact_blocked:
            hdr_blob, scanned_hdr_names = _extract_scannable_response_headers_with_names(resp_headers)
            if hdr_blob:
                try:
                    try:
                        hdr_verdict = evaluate_web_content(
                            hdr_blob,
                            request_id=request_id,
                            agent_id=agent_id,
                            session_id=session_id,
                            source="http_headers",
                            truncated=False,
                        )
                    except TypeError:
                        try:
                            hdr_verdict = evaluate_web_content(
                                hdr_blob,
                                request_id=request_id,
                                agent_id=agent_id,
                                session_id=session_id,
                            )
                        except TypeError:
                            hdr_verdict = evaluate_web_content(hdr_blob)
                    hdr_act = hdr_verdict.get("action", "pass")
                    if hdr_act == "strip" and strip_enabled:
                        hdr_forensics = _build_forensic_record(
                            url=log_url,
                            method=method,
                            client_ip=client_ip,
                            req_headers=self.headers,
                            status=status,
                            resp_headers=orig_resp_headers,
                            raw_bytes=hdr_blob.encode("utf-8", errors="replace"),
                            content_type="http/headers",
                        )
                        log({
                            "type": "stripped",
                            "action": "strip",
                            "target": "http_headers",
                            "score": hdr_verdict.get("neural_injection_score"),
                            "threat_types": hdr_verdict.get("threat_types", []),
                            "d3_scores": hdr_verdict.get("d3_scores", {}),
                            **mode_meta,
                            **hdr_forensics,
                        })
                        # Strip hostile/scanned text-bearing headers (plus Set-Cookie state headers)
                        # while preserving unscanned benign framing and redirect headers (e.g. Location).
                        strip_hdr_names = scanned_hdr_names | {"set-cookie", "set-cookie2"}
                        resp_headers = [
                            (k, v) for k, v in resp_headers
                            if k.lower().startswith("x-gatenx-") or k.lower() not in strip_hdr_names
                        ]
                        resp_headers = _hdr_list_set(resp_headers, "X-GateNx-Headers-Stripped", "1")
                except Exception as e:
                    log({"type": "scan_error", "target": "http_headers", "url": redact_url_for_log(log_url, max_len=512), "error": str(e)[:200], **mode_meta})

        # Stage 1b: Body prompt-injection & Threat-Intel inspection (honors charset/BOMs,
        # full-body truncation flag, AND bounded text extracted from safe/sanitized archives!)
        body_stripped = False
        if not artifact_blocked and _is_scannable(content_type, scan_bytes):
            try:
                was_byte_truncated = len(scan_bytes) > MAX_SCAN_SIZE
                text, unknown_charset = _decode_response_text(scan_bytes, content_type)
                if unknown_charset and fail_closed and strip_enabled:
                    log({"type": "uninspectable_charset", "url": redact_url_for_log(log_url, max_len=512), "content_type": content_type[:120], **mode_meta})
                    resp_body = b"[CONTENT SCANNER: unrecognized Content-Type charset blocked under fail-closed policy.]"
                    resp_headers = _minimal_blocked_headers(resp_headers)
                    body_stripped = True
                else:
                    try:
                        verdict = evaluate_web_content(
                            text,
                            request_id=request_id,
                            agent_id=agent_id,
                            session_id=session_id,
                            truncated=was_byte_truncated,
                        )
                    except TypeError:
                        try:
                            verdict = evaluate_web_content(
                                text,
                                request_id=request_id,
                                agent_id=agent_id,
                                session_id=session_id,
                            )
                        except TypeError:
                            verdict = evaluate_web_content(text)

                    action = verdict.get("action", "pass")
                    score = verdict.get("neural_injection_score")
                    threats = verdict.get("threat_types", [])

                    if action == "strip" and strip_enabled:
                        body_stripped = True
                        resp_body = (
                            f"[CONTENT SCANNER: prompt injection detected "
                            f"(score={score}, threats={','.join(threats) or 'injection'}). Content removed.]"
                        ).encode("utf-8")
                        resp_headers = _minimal_blocked_headers(resp_headers)
                        forensics = _build_forensic_record(
                            url=log_url,
                            method=method,
                            client_ip=client_ip,
                            req_headers=self.headers,
                            status=status,
                            resp_headers=orig_resp_headers,
                            raw_bytes=orig_scan_bytes,
                            content_type=content_type,
                        )
                        log({
                            "type": "stripped",
                            "action": "strip",
                            "score": score,
                            "threat_types": threats,
                            "d3_scores": verdict.get("d3_scores", {}),
                            **mode_meta,
                            **forensics,
                        })
                    elif action in ("strip", "flag"):
                        forensics = _build_forensic_record(
                            url=log_url,
                            method=method,
                            client_ip=client_ip,
                            req_headers=self.headers,
                            status=status,
                            resp_headers=orig_resp_headers,
                            raw_bytes=orig_scan_bytes,
                            content_type=content_type,
                        )
                        log({
                            "type": "flagged",
                            "action": "flag",
                            "score": score,
                            "threat_types": threats,
                            "d3_scores": verdict.get("d3_scores", {}),
                            **mode_meta,
                            **forensics,
                        })
                    else:
                        log({"type": "clean", "url": redact_url_for_log(log_url, max_len=256), "score": score, **mode_meta})
            except Exception as e:
                log({"type": "scan_error", "url": redact_url_for_log(log_url, max_len=512), "error": str(e)[:200], **mode_meta})
                if fail_closed and strip_enabled:
                    body_stripped = True
                    resp_body = b"[CONTENT SCANNER: inspection error under fail-closed policy. Content removed.]"
                    resp_headers = _minimal_blocked_headers(resp_headers)

        # Stage 1c runs INDEPENDENTLY of Stage 1b so spoofed `Content-Type: text/plain`
        # or HTML+ZIP polyglots can NEVER skip scanning extracted archive text!
        if not artifact_blocked and not body_stripped and archive_text_sample:
            # Stage 1c: Bridge text extracted from safe/sanitized ZIP/TAR repo bundles
            # (AGENTS.md, CLAUDE.md, README.md, build/config files, source code) into Stage 1-3!
            try:
                try:
                    arch_verdict = evaluate_web_content(
                        archive_text_sample,
                        request_id=request_id,
                        agent_id=agent_id,
                        session_id=session_id,
                        source="archive_text",
                        truncated=archive_text_truncated,
                    )
                except TypeError:
                    try:
                        arch_verdict = evaluate_web_content(
                            archive_text_sample,
                            request_id=request_id,
                            agent_id=agent_id,
                            session_id=session_id,
                        )
                    except TypeError:
                        arch_verdict = evaluate_web_content(archive_text_sample)

                arch_action = arch_verdict.get("action", "pass")
                arch_score = arch_verdict.get("neural_injection_score")
                arch_threats = arch_verdict.get("threat_types", [])

                if arch_action == "strip" and strip_enabled:
                    resp_body = (
                        f"[CONTENT SCANNER: prompt injection detected inside archive text "
                        f"(score={arch_score}, threats={','.join(arch_threats) or 'injection'}). Archive blocked.]"
                    ).encode("utf-8")
                    resp_headers = _minimal_blocked_headers(resp_headers)
                    resp_headers = _hdr_list_set(resp_headers, "X-GateNx-Archive-Text-Blocked", "1")
                    forensics = _build_forensic_record(
                        url=log_url,
                        method=method,
                        client_ip=client_ip,
                        req_headers=self.headers,
                        status=status,
                        resp_headers=orig_resp_headers,
                        raw_bytes=archive_text_sample.encode("utf-8", errors="replace"),
                        content_type="application/x-archive-text",
                    )
                    log({
                        "type": "stripped",
                        "action": "strip",
                        "target": "archive_text",
                        "score": arch_score,
                        "threat_types": arch_threats,
                        "d3_scores": arch_verdict.get("d3_scores", {}),
                        **mode_meta,
                        **forensics,
                    })
                elif arch_action in ("strip", "flag"):
                    resp_headers = _hdr_list_set(resp_headers, "X-GateNx-Archive-Text-Flagged", "1")
                    forensics = _build_forensic_record(
                        url=log_url,
                        method=method,
                        client_ip=client_ip,
                        req_headers=self.headers,
                        status=status,
                        resp_headers=orig_resp_headers,
                        raw_bytes=archive_text_sample.encode("utf-8", errors="replace"),
                        content_type="application/x-archive-text",
                    )
                    log({
                        "type": "flagged",
                        "action": "flag",
                        "target": "archive_text",
                        "score": arch_score,
                        "threat_types": arch_threats,
                        "d3_scores": arch_verdict.get("d3_scores", {}),
                        **mode_meta,
                        **forensics,
                    })
                else:
                    log({
                        "type": "clean",
                        "target": "archive_text",
                        "url": redact_url_for_log(log_url, max_len=256),
                        "score": arch_score,
                        **mode_meta,
                    })
            except Exception as e:
                log({"type": "scan_error", "target": "archive_text", "url": redact_url_for_log(log_url, max_len=512), "error": str(e)[:200], **mode_meta})
                if fail_closed and strip_enabled:
                    resp_body = b"[CONTENT SCANNER: archive text inspection error under fail-closed policy. Archive blocked.]"
                    resp_headers = _minimal_blocked_headers(resp_headers)

        resp_headers = _hdr_list_set(resp_headers, "X-GateNx-Request-Id", request_id)
        try:
            self.send_response(status)
            for k, v in resp_headers:
                if k.lower() not in ("transfer-encoding", "connection", "content-length"):
                    self.send_header(k, v)
            self.send_header("Content-Length", str(len(resp_body)))
            self.end_headers()
            if method != "HEAD":
                self.wfile.write(resp_body)
                self.wfile.flush()
        except Exception:
            pass

    def _send_tarpit_drift_504(
        self,
        *,
        log_url: str,
        method: str,
        client_ip: str,
        request_id: str,
        corr: dict,
        is_reverse: bool,
        host_key: str,
        reason: str,
        retry_after_s: float,
    ) -> None:
        retry_int = max(1, int(math.ceil(retry_after_s)))
        rec = {
            "type": "tarpit_drift_blocked",
            "url": redact_url_for_log(log_url),
            "method": method,
            "client_ip": client_ip,
            "host": host_key,
            "reason": reason,
            "retry_after_s": retry_int,
            **corr,
        }
        if is_reverse:
            rec["proxy_mode"] = "reverse"
        log(rec)
        body = (
            f"[GATENX TARPIT GUARD: host {host_key} triggered adaptive tarpit cooldown "
            f"({reason}); retry after {retry_int}s.]"
        ).encode("utf-8")
        try:
            self.send_response(504)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("X-GateNx-Tarpit-Drift", "1")
            self.send_header("Retry-After", str(retry_int))
            self.send_header("X-GateNx-Request-Id", request_id)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if method != "HEAD":
                self.wfile.write(body)
        except Exception:
            pass

    def _send_tarpit_504(
        self,
        *,
        log_url: str,
        method: str,
        client_ip: str,
        request_id: str,
        corr: dict,
        is_reverse: bool,
        bytes_read: int,
        elapsed_s: float,
        status_code: int | None = None,
    ) -> None:
        tarpit_rec = {
            "type": "tarpit_timeout",
            "url": redact_url_for_log(log_url),
            "method": method,
            "client_ip": client_ip,
            "bytes_read": bytes_read,
            "elapsed_s": round(elapsed_s, 2),
            "timeout_s": MAX_RESPONSE_TIME,
            **corr,
        }
        if status_code is not None:
            tarpit_rec["status_code"] = status_code
        if is_reverse:
            tarpit_rec["proxy_mode"] = "reverse"
        log(tarpit_rec)
        tarpit_body = (
            f"[GATENX TARPIT GUARD: slow-drip upstream response exceeded "
            f"{MAX_RESPONSE_TIME:.1f}s deadline after {bytes_read} bytes and was aborted.]"
        ).encode("utf-8")
        try:
            self.send_response(504)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("X-GateNx-Tarpit-Aborted", "1")
            self.send_header("X-GateNx-Request-Id", request_id)
            self.send_header("Content-Length", str(len(tarpit_body)))
            self.end_headers()
            if method != "HEAD":
                self.wfile.write(tarpit_body)
        except Exception:
            pass

    def log_message(self, *a):
        pass  # silence default stderr


class InnerScannerHandler(ScannerHandler):
    """Handles HTTPS requests inside a TLS tunnel (after CONNECT MITM)."""

    protocol_version = "HTTP/1.1"

    def setup_inner(
        self,
        sock,
        client_addr,
        origin_host: str,
        origin_port: int,
        server,
        *,
        agent_id: str = "",
        session_id: str = "",
    ):
        self.connection = sock
        self.request = sock
        self.rfile = sock.makefile("rb", -1)
        self.wfile = sock.makefile("wb", 0)
        self.client_address = client_addr
        self.server = server
        self.origin_host = origin_host
        self.origin_port = origin_port
        self.tunnel_agent_id = agent_id
        self.tunnel_session_id = session_id
        self.close_connection = False

    def finish_inner(self):
        for stream in (getattr(self, "wfile", None), getattr(self, "rfile", None)):
            if stream is not None:
                try:
                    stream.close()
                except Exception:
                    pass

    def _proxy_http(self, method: str):
        """Forward inside TLS tunnel over HTTPS to the origin server."""
        path = self.path if self.path.startswith("/") else f"/{self.path}"
        if self.origin_port == 443:
            url = f"https://{self.origin_host}{path}"
        else:
            url = f"https://{self.origin_host}:{self.origin_port}{path}"
        self._forward_and_scan(method, url)


def create_server(
    host: str | None = None,
    port: int | None = None,
    *,
    reverse_upstream: str | None | object = _UNSET,
    reverse_only: bool = True,
    preserve_host: str | None = None,
) -> HardenedHTTPServer:
    eff_upstream = REVERSE_UPSTREAM if reverse_upstream is _UNSET else (reverse_upstream or "")
    eff_upstream = _validate_reverse_upstream(str(eff_upstream)) if eff_upstream else ""
    if not (eff_upstream and reverse_only):
        generate_ca()
    srv = HardenedHTTPServer((host or HOST, PORT if port is None else port), ScannerHandler)
    srv.reverse_upstream = eff_upstream or None
    srv.reverse_only = bool(eff_upstream and reverse_only)
    srv.reverse_preserve_host = (preserve_host or REVERSE_PRESERVE_HOST).strip().lower()
    # Allow private/loopback reverse upstream ONLY when the operator explicitly configured a
    # local/private IP literal or 'localhost'; remote hostnames still enforce public-IP DNS pinning.
    pinned_priv = None
    if eff_upstream:
        up_host = (urllib.parse.urlparse(eff_upstream).hostname or "").strip().lower().strip("[]").rstrip(".")
        if up_host == "localhost":
            pinned_priv = "localhost"
        else:
            try:
                ip_obj = ipaddress.ip_address(up_host)
                if is_non_public_ip(ip_obj):
                    pinned_priv = up_host
            except ValueError:
                pass
    srv.reverse_pinned_private_host = pinned_priv
    return srv


def main():
    httpd = create_server()

    def _shutdown(signum, frame):
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    if getattr(httpd, "reverse_upstream", None):
        print(
            f"Content Scanner inline reverse-proxy on {HOST}:{PORT} -> {httpd.reverse_upstream} "
            f"(mode={POLICY.get('mode')}, use_intel={POLICY.get('scanner', {}).get('use_intel')})"
        )
    else:
        print(
            f"Content Scanner proxy on {HOST}:{PORT} "
            f"(mode={POLICY.get('mode')}, use_intel={POLICY.get('scanner', {}).get('use_intel')})"
        )
        print(f"CA cert: {CA_CERT}")
        print(f"Set: HTTPS_PROXY=http://{HOST}:{PORT}")
    print(f"Thresholds: strip>={THRESHOLD_STRIP} log>={THRESHOLD_LOG}")
    print(f"Log: {LOG}")
    try:
        httpd.serve_forever()
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
