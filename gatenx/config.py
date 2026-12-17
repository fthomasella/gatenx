"""Shared configuration, thread-safe JSONL logging, and text helpers (stdlib only)."""
from http.server import ThreadingHTTPServer
import base64
import ipaddress
import json
import os
import re
import secrets
import socket
import threading
import time
import unicodedata
from pathlib import Path

try:
    import fcntl
except ImportError:  # Windows fallback
    fcntl = None

ROOT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(
    os.environ.get(
        "GATENX_CONFIG_DIR",
        os.environ.get("GATENX_DATA_DIR", str(Path.home() / ".gatenx")),
    )
)
_DEFAULT_LOG_DIR = (
    ROOT_DIR / "logs"
    if (ROOT_DIR / "pyproject.toml").exists()
    else DATA_DIR / "logs"
)
LOG_DIR = Path(os.environ.get("GATENX_LOG_DIR", str(_DEFAULT_LOG_DIR)))
CA_DIR = Path(
    os.environ.get(
        "GATENX_CA_DIR",
        str(Path(os.environ["GATENX_DATA_DIR"]) / "ca")
        if os.environ.get("GATENX_DATA_DIR")
        else str(Path.home() / ".content-scanner"),
    )
)

GATEWAY_LOG = LOG_DIR / "gatenx.jsonl"
INTEL_LOG = LOG_DIR / "threat-intel.jsonl"
SCANNER_LOG = LOG_DIR / "content-scanner.jsonl"

GATEWAY_HOST = os.environ.get("GATENX_HOST", "127.0.0.1")
GATEWAY_PORT = int(os.environ.get("GATENX_PORT", "9099"))

INTEL_HOST = os.environ.get("THREAT_INTEL_HOST", "127.0.0.1")
INTEL_PORT = int(os.environ.get("THREAT_INTEL_PORT", "9097"))

SCANNER_HOST = os.environ.get("SCANNER_HOST", "127.0.0.1")
SCANNER_PORT = int(os.environ.get("SCANNER_PORT", "8888"))
SCANNER_REVERSE_PORT = int(os.environ.get("SCANNER_REVERSE_PORT", "8090"))

DASHBOARD_HOST = os.environ.get("DASHBOARD_HOST", "127.0.0.1")
DASHBOARD_PORT = int(os.environ.get("DASHBOARD_PORT", "9098"))

OLLAMA_URL = os.environ.get(
    "OLLAMA_HOST",
    os.environ.get("OLLAMA", "http://localhost:11434"),
).rstrip("/")

MAX_LOG_BYTES = int(os.environ.get("GATENX_MAX_LOG_BYTES", str(50 * 1024 * 1024)))
MAX_REQUEST_BODY = int(os.environ.get("GATENX_MAX_BODY", str(10 * 1024 * 1024)))
CLIENT_SOCKET_TIMEOUT = float(os.environ.get("GATENX_SOCKET_TIMEOUT", "60"))


class HardenedHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer with Slowloris socket timeout, reuse_address, and daemon threads."""

    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 64

    def get_request(self):
        sock, addr = super().get_request()
        try:
            sock.settimeout(CLIENT_SOCKET_TIMEOUT)
        except OSError:
            pass
        return sock, addr

_log_locks_guard = threading.Lock()
_log_locks: dict[str, threading.Lock] = {}

_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_SAFE_ID_DISALLOWED_RE = re.compile(r"[^a-zA-Z0-9._-]")
_GW_AGENT_PATH_RE = re.compile(
    r"^/a/([a-zA-Z0-9._-]{1,64})(?:/s/([a-zA-Z0-9._-]{1,64}))?(/.*)$"
)
INTERNAL_CORRELATION_HEADERS = frozenset({
    "x-gatenx-agent",
    "x-gatenx-session",
    "x-gatenx-request-id",
    "x-gatenx-api-key",
})


def sanitize_id(raw: object, max_len: int = 64) -> str:
    """Sanitize an agent_id / session_id / request_id for safe logging, headers, and keys."""
    if not isinstance(raw, str):
        return ""
    cleaned = raw.strip()
    if not cleaned:
        return ""
    cleaned = _SAFE_ID_DISALLOWED_RE.sub("_", cleaned)[:max_len]
    cleaned = cleaned.strip("_")
    return cleaned


def new_request_id(incoming: object = None) -> str:
    """Return a sanitized caller-provided request ID or generate a fresh compact ID."""
    existing = sanitize_id(incoming, max_len=64)
    if existing:
        return existing
    return f"gx-{secrets.token_hex(6)}"


def parse_proxy_auth_identity(header_value: object) -> tuple[str, str]:
    """Extract optional (agent_id, session_id) from HTTP `Proxy-Authorization: Basic ...`.

    Lets CLI tools (`curl`, `git`, `ffuf`, `python`, etc.) identify which agent made a
    proxied request simply by setting `HTTP_PROXY=http://<agent_id>@127.0.0.1:8888`
    (or `http://<agent_id>:<session_id>@127.0.0.1:8888`). Never throws on malformed input.
    """
    if not isinstance(header_value, str):
        return "", ""
    val = header_value.strip()
    if not val.lower().startswith("basic "):
        return "", ""
    b64 = val[6:].strip()
    if not b64 or len(b64) > 512:
        return "", ""
    try:
        decoded = base64.b64decode(b64, validate=False).decode("utf-8", errors="replace")
    except Exception:
        return "", ""
    if ":" in decoded:
        user, pwd = decoded.split(":", 1)
    else:
        user, pwd = decoded, ""
    return sanitize_id(user), sanitize_id(pwd)


def extract_gateway_path_agent(path: str) -> tuple[str, str, str]:
    """Strip optional `/a/<agent_id>[/s/<session_id>]` prefix from a Gateway request path.

    Returns `(clean_path, agent_id, session_id)`. If no valid prefix is present, returns
    `(path, "", "")` unchanged.
    """
    if not isinstance(path, str) or not path.startswith("/a/"):
        return path, "", ""
    m = _GW_AGENT_PATH_RE.match(path)
    if not m:
        return path, "", ""
    agent_id = sanitize_id(m.group(1))
    session_id = sanitize_id(m.group(2) or "")
    rest = m.group(3)
    if (
        not agent_id
        or agent_id in (".", "..")
        or session_id in (".", "..")
        or ".." in agent_id
        or ".." in session_id
        or not rest.startswith("/")
        or rest.startswith("//")
    ):
        return path, "", ""
    return rest, agent_id, session_id


def correlation_fields(request_id: str = "", agent_id: str = "", session_id: str = "") -> dict[str, str]:
    """Build a compact dict containing only non-empty correlation fields for JSONL logs."""
    out: dict[str, str] = {}
    if request_id:
        out["request_id"] = request_id
    if agent_id:
        out["agent_id"] = agent_id
    if session_id:
        out["session_id"] = session_id
    return out


def _get_lock(path: Path) -> threading.Lock:
    key = str(path.resolve())
    with _log_locks_guard:
        lock = _log_locks.get(key)
        if lock is None:
            lock = threading.Lock()
            _log_locks[key] = lock
        return lock


def append_jsonl(path: Path, obj: dict) -> None:
    """Thread-safe and process-safe JSONL append with size rotation and 0600 log permissions."""
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    record = dict(obj)
    record["ts"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    line = json.dumps(record, ensure_ascii=False) + "\n"

    lock = _get_lock(path)
    with lock:
        try:
            if MAX_LOG_BYTES > 0 and path.exists() and path.stat().st_size >= MAX_LOG_BYTES:
                backup = path.with_suffix(path.suffix + ".1")
                os.replace(path, backup)
        except OSError:
            pass

        existed = path.exists()
        with open(path, "a", encoding="utf-8") as f:
            if not existed:
                try:
                    os.chmod(path, 0o600)
                except OSError:
                    pass
            if fcntl is not None:
                try:
                    fcntl.flock(f.fileno(), fcntl.LOCK_EX)
                except OSError:
                    pass
            try:
                f.write(line)
                f.flush()
            finally:
                if fcntl is not None:
                    try:
                        fcntl.flock(f.fileno(), fcntl.LOCK_UN)
                    except OSError:
                        pass


def tail_jsonl(path: Path, n: int = 500, max_bytes: int = 2 * 1024 * 1024) -> list[dict]:
    """Read the last `n` valid JSONL entries without loading huge files into RAM."""
    if not path.exists() or n <= 0:
        return []
    try:
        size = path.stat().st_size
        if size == 0:
            return []
        read_size = min(size, max_bytes)
        with open(path, "rb") as f:
            if size > read_size:
                f.seek(size - read_size)
                # Drop partial first line when seeking mid-file
                f.readline()
            raw = f.read().decode("utf-8", errors="replace")
    except OSError:
        return []

    lines = raw.splitlines()[-n:]
    events = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return events


def extract_text_content(content) -> str:
    """Extract text from plain strings, OpenAI/Anthropic content lists, and nested document/search_result blocks."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for item in content:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict):
                text = item.get("text")
                if isinstance(text, str):
                    parts.append(text)
                btype = (item.get("type") or "").lower()
                if btype == "document":
                    src = item.get("source")
                    if isinstance(src, dict):
                        stype = (src.get("type") or "").lower()
                        if stype == "text" and isinstance(src.get("data"), str):
                            parts.append(src["data"])
                        elif stype == "content":
                            nested = extract_text_content(src.get("content"))
                            if nested:
                                parts.append(nested)
                    ctx = item.get("context")
                    if isinstance(ctx, str) and ctx:
                        parts.append(ctx)
                elif btype == "search_result":
                    nested = extract_text_content(item.get("content"))
                    if nested:
                        parts.append(nested)
                elif isinstance(item.get("content"), (str, list)):
                    nested = extract_text_content(item.get("content"))
                    if nested:
                        parts.append(nested)
        return "\n".join(parts)
    return ""


def normalize_for_scan(text: str) -> str:
    """Normalize Unicode compatibility forms and strip zero-width evasion chars."""
    if not text:
        return ""
    cleaned = _ZERO_WIDTH_RE.sub("", text)
    return unicodedata.normalize("NFKC", cleaned)


def parse_content_length(header_value, max_bytes: int = MAX_REQUEST_BODY) -> tuple[int, str | None]:
    """Safely parse Content-Length header (strict ASCII digits). Returns (length, error_message)."""
    if header_value is None:
        return 0, None
    raw = str(header_value).strip()
    if raw == "":
        return 0, None
    if not raw.isascii() or not raw.isdigit():
        return 0, "Invalid Content-Length"
    length = int(raw)
    if length < 0:
        return 0, "Invalid Content-Length"
    if length > max_bytes:
        return 0, "Payload Too Large"
    return length, None


def is_non_public_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if an IP is non-global (blocks loopback, RFC 1918, CGNAT 100.64.0.0/10, IMDS, link-local, etc.)."""
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    return not ip_obj.is_global


def is_private_host(host: str) -> bool:
    """Return True if host is invalid, unresolvable, or resolves to any non-public IP (fail-closed)."""
    if not host:
        return True
    raw = host.strip()
    # Reject percent-encoding, whitespace, control chars, or IPv6 scope suffixes
    if "%" in raw or any(ch.isspace() or ord(ch) < 32 for ch in raw):
        return True
    h = raw.lower().strip("[]")
    if not h or h in ("localhost", "localhost.localdomain") or h.endswith(".local"):
        return True

    # Direct IP literal check first
    try:
        ip = ipaddress.ip_address(h)
        return is_non_public_ip(ip)
    except ValueError:
        pass

    # DNS resolution check (fail closed on unresolvable / OSError)
    try:
        infos = socket.getaddrinfo(h, None)
        if not infos:
            return True
        for info in infos:
            addr = info[4][0].split("%")[0]
            ip = ipaddress.ip_address(addr)
            if is_non_public_ip(ip):
                return True
    except OSError:
        return True
    return False
