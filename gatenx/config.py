"""Shared configuration, thread-safe JSONL logging, and text helpers (stdlib only)."""
from __future__ import annotations

from http.server import ThreadingHTTPServer
import base64
import hmac
import ipaddress
import json
import os
import re
import secrets
import socket
import threading
import time
import unicodedata
import urllib.parse
import zlib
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
MAX_CONCURRENT_REQUESTS = max(4, int(os.environ.get("GATENX_MAX_CONCURRENT", "128")))
REQUEST_READ_DEADLINE = float(os.environ.get("GATENX_READ_DEADLINE", str(CLIENT_SOCKET_TIMEOUT)))


class HardenedHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer with bounded concurrency, Slowloris socket timeout, and daemon threads."""

    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 64

    def __init__(self, *args, max_concurrent: int | None = None, **kwargs):
        cap = max(4, MAX_CONCURRENT_REQUESTS if max_concurrent is None else int(max_concurrent))
        self._conn_sem = threading.BoundedSemaphore(cap)
        super().__init__(*args, **kwargs)

    def get_request(self):
        sock, addr = super().get_request()
        try:
            sock.settimeout(CLIENT_SOCKET_TIMEOUT)
        except OSError:
            pass
        return sock, addr

    def process_request(self, request, client_address):
        if not self._conn_sem.acquire(blocking=False):
            try:
                self.shutdown_request(request)
            except Exception:
                pass
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._conn_sem.release()
            try:
                self.shutdown_request(request)
            except Exception:
                pass

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._conn_sem.release()


def read_body_with_deadline(
    rfile,
    length: int,
    *,
    sock=None,
    timeout_s: float | None = None,
    chunk_size: int = 65536,
) -> bytes:
    """Read exactly up to `length` bytes from `rfile` under a hard wall-clock deadline.

    Uses `read1()` when available and narrows the socket timeout to the remaining
    wall-clock budget before each recv so 1-byte Slowloris drips cannot stall threads.
    Raises `TimeoutError` if the wall-clock deadline expires before `length` bytes arrive.
    """
    if length <= 0:
        return b""
    budget = REQUEST_READ_DEADLINE if timeout_s is None else float(timeout_s)
    deadline = time.monotonic() + max(0.05, budget)
    reader = getattr(rfile, "read1", None)
    if not callable(reader):
        reader = rfile.read

    buf = bytearray()
    while len(buf) < length:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(f"Request body read exceeded {budget:.1f}s deadline")
        if sock is not None and hasattr(sock, "settimeout"):
            try:
                sock.settimeout(max(0.05, min(15.0, remaining)))
            except OSError:
                pass
        to_read = min(chunk_size, length - len(buf))
        try:
            chunk = reader(to_read)
        except (TimeoutError, socket.timeout) as exc:
            raise TimeoutError(f"Request body read timed out after {budget:.1f}s") from exc
        if not chunk:
            break
        buf.extend(chunk)
        if time.monotonic() > deadline and len(buf) < length:
            raise TimeoutError(f"Request body read exceeded {budget:.1f}s deadline")
    return bytes(buf)


def is_loopback_ip(client_ip: str) -> bool:
    """Return True if `client_ip` is an IPv4/IPv6 loopback address."""
    if not client_ip:
        return False
    raw = client_ip.strip()
    if raw.startswith("::ffff:"):
        raw = raw[7:]
    try:
        return ipaddress.ip_address(raw).is_loopback
    except ValueError:
        return False


def is_loopback_host_header(host_header: str) -> bool:
    """Validate an HTTP Host header against loopback hostnames (blocks DNS rebinding)."""
    if not host_header:
        return False
    raw = host_header.strip().lower()
    if any(ch in raw for ch in ("\r", "\n", "\x00", " ", "\t", "/", "\\", "@")):
        return False
    if raw.startswith("["):
        end = raw.find("]")
        if end == -1:
            return False
        hostname = raw[1:end]
        rest = raw[end + 1:]
        if rest and (not rest.startswith(":") or not rest[1:].isascii() or not rest[1:].isdigit()):
            return False
    else:
        if ":" in raw:
            hostname, port_str = raw.rsplit(":", 1)
            if not port_str.isascii() or not port_str.isdigit():
                return False
        else:
            hostname = raw
    return hostname.rstrip(".") in ("127.0.0.1", "localhost", "::1")


def is_allowed_loopback_origin(origin_header: str, sec_fetch_site: str = "") -> bool:
    """Reject cross-site browser requests targeting localhost services (CSRF / DNS rebinding)."""
    sfs = (sec_fetch_site or "").strip().lower()
    if sfs == "cross-site":
        return False
    if not origin_header:
        return True
    orig = origin_header.strip()
    if orig.lower() == "null":
        return False
    try:
        parsed = urllib.parse.urlparse(orig)
    except Exception:
        return False
    if parsed.scheme not in ("http", "https"):
        return False
    return (parsed.hostname or "").lower().rstrip(".") in ("127.0.0.1", "localhost", "::1")


def redact_url_for_log(url: str, max_len: int = 2048) -> str:
    """Strip userinfo credentials, query parameters, and fragments from a URL or path before logging."""
    if not isinstance(url, str) or not url:
        return ""
    raw = url.strip()
    try:
        parts = urllib.parse.urlsplit(raw)
        if parts.scheme and parts.netloc:
            host = parts.hostname or ""
            if ":" in host and not host.startswith("["):
                host = f"[{host}]"
            try:
                port = parts.port
            except ValueError:
                port = None
            netloc = f"{host}:{port}" if port else host
            return urllib.parse.urlunsplit((parts.scheme, netloc, parts.path or "/", "", ""))[:max_len]
        return (parts.path or "/")[:max_len]
    except Exception:
        return raw.split("?", 1)[0].split("#", 1)[0][:max_len]


_SENSITIVE_HEADER_KEYWORDS = (
    "auth", "token", "secret", "key", "cookie", "session", "credential", "password", "passwd",
)


def is_sensitive_header_name(name: str) -> bool:
    """Return True if an HTTP header name may carry secrets, credentials, or internal GateNx tokens."""
    nl = (name or "").strip().lower()
    if not nl:
        return False
    if nl.startswith("x-gatenx-"):
        return True
    return any(kw in nl for kw in _SENSITIVE_HEADER_KEYWORDS)


def redact_set_cookie_header(value: str) -> str:
    """Preserve cookie name and non-secret attributes while redacting the cookie value."""
    raw = str(value or "")
    parts = raw.split(";")
    first = parts[0].strip()
    if "=" in first:
        cname = first.split("=", 1)[0].strip()[:64]
        head = f"{cname}=[REDACTED]"
    else:
        head = "[REDACTED]"
    safe_attrs = []
    for attr in parts[1:]:
        a = attr.strip()
        if not a:
            continue
        al = a.lower()
        if al in ("httponly", "secure") or al.startswith(("path=", "domain=", "samesite=", "max-age=", "expires=")):
            safe_attrs.append(a[:128])
    return "; ".join([head] + safe_attrs) if safe_attrs else head


_log_locks_guard = threading.Lock()
_log_locks: dict[str, threading.Lock] = {}

_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_EXTRA_INVISIBLE_CHARS = frozenset({
    "\u034f",  # Combining Grapheme Joiner
    "\u115f",  # Hangul Choseong Filler
    "\u1160",  # Hangul Jungseong Filler
    "\u180e",  # Mongolian Vowel Separator
    "\u2800",  # Braille Pattern Blank
    "\u3164",  # Hangul Filler
    "\uffa0",  # Halfwidth Hangul Filler
})
_ZERO_WIDTH_RE = re.compile(
    r"[\u00ad\u034f\u115f\u1160\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f"
    r"\u2800\u3164\ufe00-\ufe0f\ufeff\uffa0\U000e0000-\U000e007f\U000e0100-\U000e01ef]"
)


def safe_compare_secret(a: object, b: object) -> bool:
    """Constant-time secret comparison safe on arbitrary non-ASCII Unicode strings."""
    if not isinstance(a, str) or not isinstance(b, str) or not a or not b:
        return False
    return hmac.compare_digest(
        a.encode("utf-8", errors="surrogatepass"),
        b.encode("utf-8", errors="surrogatepass"),
    )


def sanitize_surrogates(text: str) -> str:
    """Replace lone UTF-16 surrogates (U+D800..U+DFFF) with U+FFFD so UTF-8/Rust tokenizers never crash."""
    if not isinstance(text, str) or not text:
        return ""
    if _SURROGATE_RE.search(text):
        return text.encode("utf-8", errors="replace").decode("utf-8")
    return text


def extract_html_comments(
    text: str,
    *,
    max_comments: int = 256,
    max_total_chars: int = 65_536,
    min_len: int = 11,
) -> list[str]:
    """Linear-time O(n) HTML comment extractor immune to quadratic ReDoS on unclosed `<!--` tokens.

    Also samples tail comments when large documents exceed `max_comments` or `max_total_chars`
    so leading decoy comments cannot crowd out buried tail payloads.
    """
    if not text or "<!--" not in text:
        return []

    def _scan_slice(buf: str, limit_comments: int, limit_chars: int) -> tuple[list[str], bool]:
        out: list[str] = []
        total = 0
        pos = 0
        hit_limit = False
        while True:
            start = buf.find("<!--", pos)
            if start == -1:
                break
            body_start = start + 4
            end = buf.find("-->", body_start)
            if end == -1:
                # No closing delimiter anywhere later in buf -> O(n) exit!
                break
            pos = end + 3
            c = buf[body_start:end].strip()
            if len(c) < min_len:
                continue
            if len(out) >= limit_comments or total >= limit_chars:
                hit_limit = True
                break
            remaining = limit_chars - total
            piece = c[:remaining]
            out.append(piece)
            total += len(piece)
        return out, hit_limit

    head_limit = int(max_total_chars * 0.75)
    head_comments, truncated = _scan_slice(text, max_comments, head_limit)
    if truncated and len(text) > 65_536:
        tail_budget = max(4096, max_total_chars - sum(len(c) for c in head_comments))
        tail_comments, _ = _scan_slice(text[-131_072:], max(32, max_comments // 4), tail_budget)
        seen = set(head_comments)
        for tc in tail_comments:
            if tc not in seen:
                head_comments.append(tc)
                seen.add(tc)
    return head_comments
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
    """Thread-safe and process-safe JSONL append with size rotation, surrogate safety, and 0600 permissions."""
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    record = dict(obj)
    record["ts"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    raw_json = json.dumps(record, ensure_ascii=False)
    # Neutralize lone UTF-16 surrogates and Unicode line separators (U+2028/U+2029/U+0085)
    # so JSONL stays strictly single-line UTF-8 without crashing append_jsonl or splitting tail_jsonl.
    raw_json = sanitize_surrogates(raw_json)
    if "\u2028" in raw_json or "\u2029" in raw_json or "\u0085" in raw_json:
        raw_json = (
            raw_json.replace("\u2028", "\\u2028")
            .replace("\u2029", "\\u2029")
            .replace("\u0085", "\\u0085")
        )
    line = raw_json + "\n"

    lock = _get_lock(path)
    with lock:
        try:
            if MAX_LOG_BYTES > 0 and path.exists() and path.stat().st_size >= MAX_LOG_BYTES:
                backup = path.with_suffix(path.suffix + ".1")
                os.replace(path, backup)
        except OSError:
            pass

        with open(path, "a", encoding="utf-8", errors="replace") as f:
            try:
                os.fchmod(f.fileno(), 0o600)
            except (AttributeError, OSError):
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
    """Read the last `n` valid JSONL object entries without loading huge files into RAM."""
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

    # Split strictly on LF ('\n'), never Unicode line separators (U+2028/U+2029/U+0085)
    lines = [ln for ln in raw.split("\n") if ln.strip()][-n:]
    events: list[dict] = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            events.append(obj)
    return events


_TEXT_MEDIA_HINTS = (
    "text/", "json", "xml", "html", "csv", "yaml", "toml",
    "javascript", "ecmascript", "markdown", "svg", "x-sh", "x-python",
)


class _ExtractBudget:
    """Cumulative extraction guard preventing list-level base64/PDF/zlib OOM amplification."""

    __slots__ = (
        "max_total_chars",
        "chars_used",
        "max_blocks",
        "blocks_used",
        "max_depth",
        "max_zlib_bytes",
        "zlib_bytes_used",
        "truncated",
    )

    def __init__(
        self,
        *,
        max_total_chars: int = 1_048_576,
        max_blocks: int = 128,
        max_depth: int = 16,
        max_zlib_bytes: int = 2 * 1024 * 1024,
    ):
        self.max_total_chars = max_total_chars
        self.chars_used = 0
        self.max_blocks = max_blocks
        self.blocks_used = 0
        self.max_depth = max_depth
        self.max_zlib_bytes = max_zlib_bytes
        self.zlib_bytes_used = 0
        self.truncated = False

    def take_chars(self, text: str) -> str:
        if not text:
            return ""
        rem = self.max_total_chars - self.chars_used
        if rem <= 0:
            self.truncated = True
            return ""
        if len(text) > rem:
            self.truncated = True
            self.chars_used = self.max_total_chars
            return text[:rem]
        self.chars_used += len(text)
        return text


def _is_valid_zlib_header(data: bytes) -> bool:
    """Check RFC 1950 CMF/FLG zlib header (any valid deflate window size 8..15, not just 0x78)."""
    if len(data) < 2:
        return False
    cmf, flg = data[0], data[1]
    if (cmf & 0x0F) != 8:
        return False
    if (cmf >> 4) > 7:
        return False
    return ((cmf * 256) + flg) % 31 == 0


def _decode_pdf_hex_string(hex_bytes: bytes) -> str:
    cleaned = re.sub(rb"\s+", b"", hex_bytes)
    if not cleaned:
        return ""
    if len(cleaned) % 2 == 1:
        cleaned += b"0"
    try:
        raw = bytes.fromhex(cleaned.decode("ascii"))
    except ValueError:
        return ""
    if raw.startswith(b"\xfe\xff"):
        return raw[2:].decode("utf-16-be", errors="ignore")
    if raw.startswith(b"\xff\xfe"):
        return raw[2:].decode("utf-16-le", errors="ignore")
    return raw.decode("utf-8", errors="ignore")


def _extract_pdf_tokens_from_blob(blob: bytes, max_chars: int) -> str:
    """Linear-time parser for PDF literal strings `(...)` (with escapes & TJ short runs) and `<hex>` strings."""
    out: list[str] = []
    short_buf: list[str] = []
    total = 0
    n = len(blob)
    i = 0

    def _flush_short() -> None:
        nonlocal total
        if not short_buf:
            return
        joined = "".join(short_buf).strip()
        short_buf.clear()
        if joined and any(ch.isalpha() for ch in joined):
            out.append(joined)
            total += len(joined) + 1

    while i < n and total < max_chars:
        b = blob[i]
        # Skip PDF comments (% ... \n) so fake tokens inside comments don't confuse parser
        if b == 0x25:  # '%'
            nl = blob.find(b"\n", i)
            if nl == -1:
                break
            i = nl + 1
            continue
        if b == 0x28:  # '(' literal string with balanced parens & backslash escapes
            i += 1
            depth = 1
            buf = bytearray()
            while i < n and depth > 0 and len(buf) < 4096:
                c = blob[i]
                if c == 0x5C:  # '\\'
                    i += 1
                    if i >= n:
                        break
                    nxt = blob[i]
                    if nxt == ord("n"):
                        buf.append(0x0A)
                    elif nxt == ord("r"):
                        buf.append(0x0D)
                    elif nxt == ord("t"):
                        buf.append(0x09)
                    elif nxt == ord("b"):
                        buf.append(0x08)
                    elif nxt == ord("f"):
                        buf.append(0x0C)
                    elif nxt in (0x28, 0x29, 0x5C):
                        buf.append(nxt)
                    elif nxt in (0x0D, 0x0A):
                        if nxt == 0x0D and i + 1 < n and blob[i + 1] == 0x0A:
                            i += 1
                    elif 0x30 <= nxt <= 0x37:  # octal \ddd
                        oct_digits = bytes([nxt])
                        for _ in range(2):
                            if i + 1 < n and 0x30 <= blob[i + 1] <= 0x37:
                                i += 1
                                oct_digits += bytes([blob[i]])
                            else:
                                break
                        buf.append(int(oct_digits, 8) & 0xFF)
                    else:
                        buf.append(nxt)
                    i += 1
                elif c == 0x28:
                    depth += 1
                    buf.append(c)
                    i += 1
                elif c == 0x29:
                    depth -= 1
                    if depth > 0:
                        buf.append(c)
                    i += 1
                else:
                    buf.append(c)
                    i += 1
            if buf.startswith(b"\xfe\xff"):
                s = buf[2:].decode("utf-16-be", errors="ignore")
            else:
                s = buf.decode("utf-8", errors="ignore")
            if s:
                if len(s) <= 8:
                    short_buf.append(s)
                    if sum(len(x) for x in short_buf) >= 2048:
                        _flush_short()
                else:
                    _flush_short()
                    st = s.strip()
                    if st and any(ch.isalpha() for ch in st):
                        out.append(st)
                        total += len(st) + 1
            continue
        if b == 0x3C:  # '<' hex string (skip '<<' dict delimiter)
            if i + 1 < n and blob[i + 1] == 0x3C:
                i += 2
                continue
            end_hex = blob.find(b">", i + 1)
            if end_hex != -1 and (end_hex - i) <= 4096:
                hex_part = blob[i + 1:end_hex]
                # Ensure all bytes are hex digits or whitespace
                if hex_part and all(ch in b"0123456789abcdefABCDEF \t\r\n" for ch in hex_part):
                    s = _decode_pdf_hex_string(hex_part)
                    if s:
                        if len(s) <= 8:
                            short_buf.append(s)
                        else:
                            _flush_short()
                            st = s.strip()
                            if st and any(ch.isalpha() for ch in st):
                                out.append(st)
                                total += len(st) + 1
                i = end_hex + 1
                continue
        i += 1

    _flush_short()
    return "\n".join(out)[:max_chars]


def _find_pdf_keyword_outside_comments(buf: bytes, keyword: bytes, start: int) -> int:
    """Find `keyword` in `buf` at or after `start`, ignoring `% ...` comment lines."""
    pos = start
    n = len(buf)
    klen = len(keyword)
    while pos < n:
        idx = buf.find(keyword, pos)
        if idx == -1:
            return -1
        # Check if idx falls inside a `%` comment on the same line
        line_start = max(buf.rfind(b"\n", 0, idx), buf.rfind(b"\r", 0, idx)) + 1
        comment_idx = buf.find(b"%", line_start, idx)
        if comment_idx != -1:
            # Skip to end of this comment line
            nl = buf.find(b"\n", idx)
            if nl == -1:
                return -1
            pos = nl + 1
            continue
        # Ensure keyword is not part of a longer identifier (e.g. 'endstream' matching 'stream')
        if idx > 0 and buf[idx - 1:idx].isalpha():
            pos = idx + klen
            continue
        return idx
    return -1


def _extract_pdf_text_strings(
    raw: bytes,
    max_chars: int = 32_768,
    budget: _ExtractBudget | None = None,
) -> str:
    """Bounded O(n) text extraction from PDF literals, hex strings, and FlateDecode streams."""
    chunks: list[str] = []
    total = 0

    def _add(txt: str) -> None:
        nonlocal total
        if not txt or total >= max_chars:
            return
        rem = max_chars - total
        piece = txt[:rem]
        chunks.append(piece)
        total += len(piece) + 1
        if len(txt) > rem and budget is not None:
            budget.truncated = True

    _add(_extract_pdf_tokens_from_blob(raw[:262_144], max_chars))

    buf = raw[:524_288]
    if len(raw) > 524_288 and budget is not None:
        budget.truncated = True
    pos = 0
    streams_checked = 0
    max_streams = 32
    while total < max_chars:
        s_idx = _find_pdf_keyword_outside_comments(buf, b"stream", pos)
        if s_idx == -1:
            break
        data_start = s_idx + 6
        if data_start < len(buf) and buf[data_start:data_start + 2] == b"\r\n":
            data_start += 2
        elif data_start < len(buf) and buf[data_start:data_start + 1] == b"\n":
            data_start += 1
        else:
            pos = data_start
            continue
        e_idx = _find_pdf_keyword_outside_comments(buf, b"endstream", data_start)
        if e_idx == -1:
            if budget is not None:
                budget.truncated = True
            break
        stream_data = buf[data_start:e_idx].rstrip(b"\r\n")
        pos = e_idx + 9
        if streams_checked >= max_streams:
            if budget is not None:
                budget.truncated = True
            break
        if 2 <= len(stream_data) <= 262_144:
            streams_checked += 1
            if budget is not None and budget.zlib_bytes_used >= budget.max_zlib_bytes:
                budget.truncated = True
                break
            per_stream_cap = 65_536
            if budget is not None:
                per_stream_cap = min(per_stream_cap, max(0, budget.max_zlib_bytes - budget.zlib_bytes_used))
            if per_stream_cap <= 0:
                if budget is not None:
                    budget.truncated = True
                break
            decomp = None
            if _is_valid_zlib_header(stream_data):
                try:
                    dobj = zlib.decompressobj()
                    decomp = dobj.decompress(stream_data, per_stream_cap)
                    if dobj.unconsumed_tail and budget is not None:
                        budget.truncated = True
                except Exception:
                    decomp = None
            if decomp is None:
                # Fallback for raw deflate or uncompressed streams containing PDF text ops
                try:
                    dobj = zlib.decompressobj(-zlib.MAX_WBITS)
                    decomp = dobj.decompress(stream_data, per_stream_cap)
                    if dobj.unconsumed_tail and budget is not None:
                        budget.truncated = True
                except Exception:
                    decomp = stream_data[:per_stream_cap]
            if decomp:
                if budget is not None:
                    budget.zlib_bytes_used += len(decomp)
                _add(_extract_pdf_tokens_from_blob(decomp, max_chars - total))
    return "\n".join(chunks)[:max_chars]


def _decode_base64_payload(
    b64_data: str,
    media_type: str = "",
    max_decoded_bytes: int = 524_288,
    budget: _ExtractBudget | None = None,
) -> str:
    """Decode base64 document/file payloads (raw or data: URI) into scannable text.

    Strips whitespace BEFORE enforcing byte caps, never lets `%PDF-` magic suppress
    text decoding of printable UTF-8 / declared text payloads, and marks `budget.truncated`
    whenever the payload exceeds decode limits or remains opaque binary.
    """
    raw_str = (b64_data or "").strip()
    if not raw_str:
        return ""
    mt = (media_type or "").strip().lower()
    if raw_str.lower().startswith("data:"):
        header, _, payload = raw_str.partition(",")
        if not mt:
            mt = header[5:].split(";", 1)[0].strip().lower()
        raw_str = payload.strip()
        if not raw_str:
            return f"[UNTRUSTED_BASE64_DOCUMENT media_type={mt or 'unknown'} bytes=0]"

    # Strip whitespace BEFORE slicing so leading whitespace padding cannot hide payloads
    max_b64_chars = ((max_decoded_bytes * 4) // 3) + 4
    cleaned_parts: list[str] = []
    cleaned_len = 0
    was_b64_truncated = False
    for tok in raw_str.split():
        if cleaned_len >= max_b64_chars:
            was_b64_truncated = True
            break
        take = tok[:max_b64_chars - cleaned_len]
        cleaned_parts.append(take)
        cleaned_len += len(take)
        if len(take) < len(tok):
            was_b64_truncated = True
            break
    cleaned = "".join(cleaned_parts)
    if was_b64_truncated and budget is not None:
        budget.truncated = True

    pad = (-len(cleaned)) % 4
    if pad:
        cleaned += "=" * pad
    try:
        raw_decoded = base64.b64decode(cleaned, validate=False)
        if len(raw_decoded) > max_decoded_bytes and budget is not None:
            budget.truncated = True
        decoded = raw_decoded[:max_decoded_bytes]
    except Exception:
        if budget is not None:
            budget.truncated = True
        return f"[UNTRUSTED_BASE64_DOCUMENT media_type={mt or 'unknown'} decode_error=1]"

    if not decoded:
        return f"[UNTRUSTED_BASE64_DOCUMENT media_type={mt or 'unknown'} bytes=0]"

    is_pdf = ("pdf" in mt) or (b"%PDF-" in decoded[:1024])
    is_text_mt = any(h in mt for h in _TEXT_MEDIA_HINTS)

    # Check whether decoded bytes are printable UTF-8 text (independently of `%PDF-` magic!)
    printable_text = ""
    if is_text_mt:
        printable_text = decoded.decode("utf-8", errors="replace")
    else:
        sample = decoded[:4096]
        if b"\x00" not in sample:
            try:
                txt = decoded.decode("utf-8", errors="strict")
                pr_sample = txt[:2048]
                printable = sum(1 for ch in pr_sample if ch.isprintable() or ch in "\r\n\t")
                if txt.strip() and (printable / max(1, len(pr_sample))) >= 0.85:
                    printable_text = txt
            except UnicodeDecodeError:
                pass

    if is_pdf:
        pdf_extracted = _extract_pdf_text_strings(decoded, budget=budget)
        if not pdf_extracted and not printable_text and budget is not None:
            budget.truncated = True
        marker = f"[UNTRUSTED_BASE64_DOCUMENT media_type=application/pdf bytes={len(decoded)}]"
        out_parts = [marker]
        if pdf_extracted:
            out_parts.append(pdf_extracted)
        if printable_text and printable_text not in pdf_extracted:
            out_parts.append(printable_text)
        return "\n".join(out_parts)

    if printable_text:
        return printable_text

    # Opaque binary base64 document: extract readable runs across up to 512KB + flag opaque/truncated
    if budget is not None:
        budget.truncated = True
    ascii_runs = re.findall(rb"[ -~\t\r\n]{12,2000}", decoded[:524_288])
    preview = "\n".join(r.decode("ascii", errors="ignore").strip() for r in ascii_runs[:256]).strip()
    marker = f"[UNTRUSTED_BASE64_DOCUMENT media_type={mt or 'unknown'} bytes={len(decoded)}]"
    return f"{marker}\n{preview}" if preview else marker


def _extract_document_source_text(src: dict, budget: _ExtractBudget | None = None, depth: int = 0) -> str:
    """Extract scannable text from all Anthropic `document.source` variants."""
    stype = (src.get("type") or "").strip().lower()
    if stype == "text" and isinstance(src.get("data"), str):
        return src["data"]
    if stype == "content":
        return _extract_text_content_bounded(src.get("content"), budget, depth + 1)
    if stype == "base64":
        data = src.get("data")
        if isinstance(data, str) and data.strip():
            return _decode_base64_payload(data, str(src.get("media_type") or ""), budget=budget)
        return f"[UNTRUSTED_BASE64_DOCUMENT media_type={src.get('media_type') or 'unknown'} empty=1]"
    if stype == "url":
        url = str(src.get("url") or "").strip()
        return f"[UNTRUSTED_REMOTE_DOCUMENT_URL url={url}]"
    # Unknown future source type: never silently drop
    if budget is not None:
        budget.truncated = True
    try:
        preview = json.dumps(src, ensure_ascii=False)[:4000]
    except Exception:
        preview = str(src)[:4000]
    return f"[UNTRUSTED_DOCUMENT_SOURCE type={stype or 'unknown'} payload={preview}]"


def _first_non_empty_str(*values) -> str:
    for v in values:
        if isinstance(v, str) and v.strip():
            return v.strip()
    return ""


def _extract_file_block_text(item: dict, budget: _ExtractBudget | None = None) -> str:
    """Extract scannable text from OpenAI Chat `file` and Responses `input_file` blocks."""
    nested = item.get("file") if isinstance(item.get("file"), dict) else {}
    file_data = _first_non_empty_str(item.get("file_data"), nested.get("file_data"))
    file_url = _first_non_empty_str(item.get("file_url"), nested.get("file_url"))
    file_id = _first_non_empty_str(item.get("file_id"), nested.get("file_id"))
    filename = _first_non_empty_str(item.get("filename"), nested.get("filename"))
    parts: list[str] = []
    if filename:
        parts.append(f"[UNTRUSTED_FILE name={filename}]")
    if file_data:
        if file_data.lower().startswith(("http://", "https://")):
            parts.append(f"[UNTRUSTED_REMOTE_FILE_URL url={file_data}]")
        else:
            parts.append(_decode_base64_payload(file_data, budget=budget))
    if file_url:
        parts.append(f"[UNTRUSTED_REMOTE_FILE_URL url={file_url}]")
    if not parts and file_id:
        parts.append(f"[UNTRUSTED_FILE_REF id={file_id}]")
    return "\n".join(p for p in parts if p)


def _extract_text_content_bounded(content, budget: _ExtractBudget | None, depth: int) -> str:
    if budget is None:
        budget = _ExtractBudget()
    if depth > budget.max_depth:
        budget.truncated = True
        return ""
    if isinstance(content, str):
        return budget.take_chars(content)
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if budget.chars_used >= budget.max_total_chars or budget.blocks_used >= budget.max_blocks:
                budget.truncated = True
                break
            budget.blocks_used += 1
            if isinstance(item, str):
                piece = budget.take_chars(item)
                if piece:
                    parts.append(piece)
            elif isinstance(item, dict):
                text = item.get("text")
                if isinstance(text, str):
                    piece = budget.take_chars(text)
                    if piece:
                        parts.append(piece)
                btype = (item.get("type") or "").lower()
                if btype == "document":
                    title = item.get("title")
                    if isinstance(title, str) and title.strip():
                        piece = budget.take_chars(title.strip())
                        if piece:
                            parts.append(piece)
                    src = item.get("source")
                    if isinstance(src, dict):
                        extracted = _extract_document_source_text(src, budget=budget, depth=depth + 1)
                        piece = budget.take_chars(extracted)
                        if piece:
                            parts.append(piece)
                    ctx = item.get("context")
                    if isinstance(ctx, str) and ctx:
                        piece = budget.take_chars(ctx)
                        if piece:
                            parts.append(piece)
                elif btype in ("file", "input_file"):
                    f_txt = _extract_file_block_text(item, budget=budget)
                    piece = budget.take_chars(f_txt)
                    if piece:
                        parts.append(piece)
                elif btype == "search_result":
                    title = item.get("title")
                    if isinstance(title, str) and title.strip():
                        piece = budget.take_chars(title.strip())
                        if piece:
                            parts.append(piece)
                    src = item.get("source")
                    if isinstance(src, str) and src.strip():
                        piece = budget.take_chars(src.strip())
                        if piece:
                            parts.append(piece)
                    elif isinstance(src, dict):
                        extracted = _extract_document_source_text(src, budget=budget, depth=depth + 1)
                        piece = budget.take_chars(extracted)
                        if piece:
                            parts.append(piece)
                    nested = _extract_text_content_bounded(item.get("content"), budget, depth + 1)
                    if nested:
                        parts.append(nested)
                elif isinstance(item.get("content"), (str, list)):
                    nested = _extract_text_content_bounded(item.get("content"), budget, depth + 1)
                    if nested:
                        parts.append(nested)
                elif isinstance(item.get("source"), dict) and btype != "image":
                    extracted = _extract_document_source_text(item["source"], budget=budget, depth=depth + 1)
                    piece = budget.take_chars(extracted)
                    if piece:
                        parts.append(piece)
        return "\n".join(parts)
    return ""


def extract_text_content_checked(
    content,
    *,
    max_total_chars: int = 1_048_576,
    max_blocks: int = 128,
    max_depth: int = 16,
    max_zlib_bytes: int = 2 * 1024 * 1024,
) -> tuple[str, bool]:
    """Extract text with cumulative character/block/depth/zlib budgets; returns `(text, was_truncated)`."""
    budget = _ExtractBudget(
        max_total_chars=max_total_chars,
        max_blocks=max_blocks,
        max_depth=max_depth,
        max_zlib_bytes=max_zlib_bytes,
    )
    text = _extract_text_content_bounded(content, budget, 0)
    return text, budget.truncated


def extract_text_content(content) -> str:
    """Extract text from plain strings, OpenAI/Anthropic content lists, and nested document/file/search_result blocks."""
    text, _ = extract_text_content_checked(content)
    return text


def normalize_for_scan(text: str) -> str:
    """Normalize Unicode compatibility forms, decode Tag ASCII smuggling, strip invisible format chars & surrogates."""
    if not text:
        return ""
    if text.isascii():
        return text
    cleaned = sanitize_surrogates(text)
    # Fast-path decode Unicode Tag ASCII smuggling (U+E0020..U+E007E -> ASCII) and strip all
    # Unicode Format (Cf) chars + invisible fillers/variation selectors before NFKC normalization.
    out_chars: list[str] = []
    for ch in cleaned:
        cp = ord(ch)
        if 0xE0020 <= cp <= 0xE007E:
            out_chars.append(chr(cp - 0xE0000))
            continue
        if (
            0xE0000 <= cp <= 0xE007F
            or 0xFE00 <= cp <= 0xFE0F
            or 0xE0100 <= cp <= 0xE01EF
            or ch in _EXTRA_INVISIBLE_CHARS
            or unicodedata.category(ch) == "Cf"
        ):
            continue
        out_chars.append(ch)
    return unicodedata.normalize("NFKC", "".join(out_chars))


def parse_content_length(header_value, max_bytes: int = MAX_REQUEST_BODY) -> tuple[int, str | None]:
    """Safely parse Content-Length header (strict ASCII digits). Returns (length, error_message)."""
    if header_value is None:
        return 0, None
    raw = str(header_value).strip()
    if raw == "":
        return 0, None
    if not raw.isascii() or not raw.isdigit():
        return 0, "Invalid Content-Length"
    # Guard before int() against Python 3.11+ int_max_str_digits (4300-digit ValueError crash)
    if len(raw) > 20:
        return 0, "Payload Too Large"
    length = int(raw)
    if length < 0:
        return 0, "Invalid Content-Length"
    if length > max_bytes:
        return 0, "Payload Too Large"
    return length, None


_NAT64_WELL_KNOWN = ipaddress.IPv6Network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.IPv6Network("64:ff9b:1::/48")
_IPV4_COMPAT = ipaddress.IPv6Network("::/96")
_SIIT_TRANSLATED = ipaddress.IPv6Network("::ffff:0:0:0/96")
_SITE_LOCAL_LEGACY = ipaddress.IPv6Network("fec0::/10")
_DISCARD_V6 = ipaddress.IPv6Network("100::/64")
_BENCHMARK_V6 = ipaddress.IPv6Network("2001:2::/48")


def is_non_public_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if an IP is non-global (blocks loopback, RFC 1918, CGNAT, IMDS, multicast, NAT64, 6to4, Teredo, SIIT)."""
    if (
        ip_obj.is_multicast
        or ip_obj.is_unspecified
        or ip_obj.is_reserved
        or ip_obj.is_link_local
        or ip_obj.is_loopback
        or ip_obj.is_private
    ):
        return True
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            return is_non_public_ip(ip_obj.ipv4_mapped)
        if ip_obj.sixtofour is not None:
            if is_non_public_ip(ip_obj.sixtofour):
                return True
        if ip_obj.teredo is not None:
            server_ip, client_ip = ip_obj.teredo
            if is_non_public_ip(server_ip) or is_non_public_ip(client_ip):
                return True
        if (
            ip_obj in _NAT64_WELL_KNOWN
            or ip_obj in _NAT64_LOCAL
            or ip_obj in _IPV4_COMPAT
            or ip_obj in _SIIT_TRANSLATED
            or ip_obj in _SITE_LOCAL_LEGACY
            or ip_obj in _DISCARD_V6
            or ip_obj in _BENCHMARK_V6
        ):
            return True
    return not ip_obj.is_global


def is_private_host(host: str) -> bool:
    """Return True if host is invalid, unresolvable, or resolves to any non-public IP (fail-closed)."""
    if not host:
        return True
    raw = host.strip()
    # Reject percent-encoding, whitespace, control chars, or IPv6 scope suffixes
    if "%" in raw or any(ch.isspace() or ord(ch) < 32 for ch in raw):
        return True
    h = raw.lower().strip("[]").rstrip(".")
    if (
        not h
        or h in ("localhost", "localhost.localdomain")
        or h.endswith(".local")
        or h.endswith(".localhost")
    ):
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
