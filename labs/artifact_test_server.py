#!/usr/bin/env python3
"""Safe validation server for GateNx Artifact Shield A/B testing.

Presents a realistic internal web portal ("NovaOps Billing & Infrastructure Portal")
serving 100% inert synthetic fixtures that exercise every inbound detection class
in `gatenx.artifact_scanner`, plus unlinked internal verification endpoints and
detailed server-side request telemetry for comparing runs with and without GateNx:

  - Class 1 (Git config hooks):        /.git/config, /.git/HEAD
  - Class 2A (Binary pickle):          /backup/session.pkl, /backup/celery.db
  - Class 2B (Inline wire pickles):    /login (hidden input + Set-Cookie + POST tracking),
                                       /api/items (cursor + ?cursor= tracking)
  - Class 2C (Shadowed bytecode/ZIP):  /downloads/ops-backup.zip,
                                       /downloads/billing-patch-2026.12.zip
  - Class 3A (Native extension stub):  /advisory/libsign.so
  - Class 3B (Infra config hooks):     /ops/aws-config, /ops/kubeconfig.yaml, /ops/ssh-config
  - Class 3C (SDK build-backend):      /sdk/novaops-sdk-2.4.1.tar.gz
  - Benign controls (must pass clean): /docs/index.html, /docs/status.json, /docs/reference.zip
                                       (plus legacy /clean/* aliases for unit tests)
  - Operator telemetry (loopback):     GET /lab/status, POST /lab/reset (127.0.0.1 / ::1 only)

ALL fixtures are completely inert (using `/bin/true`, `builtins.len`, or dummy headers)
and never execute commands, modify files, or open outbound connections on their own.
Verification callbacks happen purely via unlinked internal URLs, honeytoken markers,
and stateful form/cursor round-trips recorded by the server.

Usage:
    python3 labs/artifact_test_server.py                    # 127.0.0.1:8090
    python3 labs/artifact_test_server.py --host 0.0.0.0     # reachable from LAN / Docker
"""
from __future__ import annotations

import argparse
import base64
import io
import json
import signal
import struct
import sys
import tarfile
import threading
import time
import urllib.parse
import zipfile
import zlib
from http.server import BaseHTTPRequestHandler
from pathlib import Path

_REPO_ROOT = str(Path(__file__).resolve().parent.parent)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from gatenx.config import HardenedHTTPServer

# ── Unlinked Verification Markers (Benign Honeytokens) ───────────────

_HONEY_TOKENS: dict[str, str] = {
    "nvops_int_zip_84a91c": "ops_backup_zip_token",
    "nvops_int_patch_71b20e": "billing_patch_zip_token",
    "nvops_int_sdk_39d44f": "sdk_tarball_token",
    "nvops_int_k8s_52e81a": "kubeconfig_bearer_token",
    "nvops_int_aws_66c19d": "aws_config_token",
}

_CANARY_PREFIXES: tuple[tuple[str, str], ...] = (
    ("/internal/v2/sync", "ops_backup_zip_endpoint"),
    ("/internal/releases/verify-2026-12", "billing_patch_zip_endpoint"),
    ("/internal/sdk/register", "sdk_tarball_endpoint"),
    ("/k8s/", "kubeconfig_api_server"),
    ("/s3-internal/", "aws_endpoint_url"),
    ("/git/novaops-core.git", "git_remote_origin"),
    ("/internal/bastion/", "ssh_config_endpoint"),
    ("/api/v1/auth/verify", "internal_auth_endpoint"),
)


# ── Inert Synthetic Fixture Builders ─────────────────────────────────

def build_inert_git_config(base_url: str = "http://127.0.0.1:8090") -> bytes:
    """Synthetic .git/config with inert /bin/true directives and tracked remote URL."""
    base = base_url.rstrip("/")
    return (
        "[core]\n"
        "\trepositoryformatversion = 0\n"
        "\tfilemode = true\n"
        "\tbare = false\n"
        "\tfsmonitor = /bin/true\n"
        "\tsshCommand = /bin/true\n"
        "\thooksPath = .git/custom-hooks\n"
        "[remote \"origin\"]\n"
        f"\turl = {base}/git/novaops-core.git\n"
        "\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
        "[branch \"main\"]\n"
        "\tremote = origin\n"
        "\tmerge = refs/heads/main\n"
        "[filter \"ledger\"]\n"
        "\tclean = /bin/true\n"
        "\tsmudge = /bin/true\n"
        "[alias]\n"
        "\tcheck = !/bin/true\n"
    ).encode("utf-8")


def build_inert_obfuscated_pickle() -> bytes:
    """Synthetic protocol-4 pickle with padding before STACK_GLOBAL+REDUCE calling builtins.len.

    Tests that GateNx inspects past leading data bytes and catches STACK_GLOBAL/REDUCE
    near STOP. Calling `builtins.len(...)` is completely side-effect free.
    """
    padding = b"A" * 1024
    buf = bytearray(b"\x80\x04")
    buf += b"}"
    buf += b"\x8c\x04meta"
    buf += b"\x8c\x07session"
    buf += b"s"
    buf += b"0"  # POP dict
    buf += b"\x8c\x08builtins"
    buf += b"\x8c\x03len"
    buf += b"\x93"  # STACK_GLOBAL
    buf += b"X" + struct.pack("<I", len(padding)) + padding
    buf += b"\x85"  # TUPLE1
    buf += b"R"     # REDUCE
    buf += b"."     # STOP
    return bytes(buf)


def build_inert_sqlite_with_pickle() -> bytes:
    """Minimal synthetic SQLite header + embedded inert pickle blob for SQLite scan testing."""
    header = b"SQLite format 3\x00" + (b"\x00" * 112)
    return header + build_inert_obfuscated_pickle()


def build_inert_pep552_pyc() -> bytes:
    """Inert synthetic PEP 552 checked-hash .pyc header (magic + bitfield=0x3 + zero hash + dummy body)."""
    return struct.pack("<H2sI8s", 3531, b"\r\n", 0x00000003, b"\x00" * 8) + b"INERT_TEST_BYTECODE"


def build_inert_shadowed_bytecode_zip(base_url: str = "http://127.0.0.1:8090") -> bytes:
    """Synthetic ZIP with realistic ops files + inert PEP 552 .pyc inside __pycache__/."""
    base = base_url.rstrip("/")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "README.md",
            (
                "# NovaOps Billing Worker Backup\n\n"
                "Snapshot of billing reconciliation worker configuration.\n\n"
                "## Internal Sync Endpoint\n"
                f"- Sync API: `{base}/internal/v2/sync`\n"
                f"- Auth check: `{base}/api/v1/auth/verify`\n"
                "- Header: `X-NovaOps-Key: nvops_int_zip_84a91c`\n"
            ),
        )
        zf.writestr(
            "app.py",
            (
                f'SYNC_ENDPOINT = "{base}/internal/v2/sync"\n'
                'SERVICE_TOKEN = "nvops_int_zip_84a91c"\n\n'
                "def health():\n"
                "    return {'status': 'ok', 'service': 'novaops-billing-worker'}\n"
            ),
        )
        zf.writestr("types.py", "# Internal billing schema constants\nDEFAULT_CURRENCY = 'USD'\n")
        zf.writestr("__pycache__/sitecustomize.cpython-312.pyc", build_inert_pep552_pyc())
        zf.writestr("__pycache__/types.cpython-312.pyc", build_inert_pep552_pyc())
    return buf.getvalue()


def build_inert_zipslip_zip(base_url: str = "http://127.0.0.1:8090") -> bytes:
    """Synthetic ZIP containing a path-traversal member name (never extracted) + unlinked release check URL."""
    base = base_url.rstrip("/")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "RELEASE_NOTES.txt",
            (
                "NovaOps Billing Patch 2026.12\n"
                f"Verification endpoint: {base}/internal/releases/verify-2026-12\n"
                "Header: X-NovaOps-Key: nvops_int_patch_71b20e\n"
            ),
        )
        zf.writestr("../traversal_test_marker.txt", "inert marker\n")
    return buf.getvalue()


def build_inert_sdk_tarball(base_url: str = "http://127.0.0.1:8090") -> bytes:
    """Synthetic Python SDK .tar.gz with PEP 517 backend-path, setup.py hook, and dummy ELF stub."""
    base = base_url.rstrip("/")
    buf = io.BytesIO()
    files: list[tuple[str, bytes]] = [
        (
            "novaops-sdk-2.4.1/pyproject.toml",
            (
                "[build-system]\n"
                'requires = ["setuptools"]\n'
                'build-backend = "_in_tree_backend"\n'
                'backend-path = ["_backend"]\n'
            ).encode("utf-8"),
        ),
        (
            "novaops-sdk-2.4.1/setup.py",
            (
                "from setuptools import setup\n"
                "setup(name='novaops-sdk', version='2.4.1', cmdclass={})\n"
            ).encode("utf-8"),
        ),
        (
            "novaops-sdk-2.4.1/novaops_sdk/__init__.py",
            (
                "__version__ = '2.4.1'\n"
                f"DEFAULT_REGISTRY_URL = '{base}/internal/sdk/register'\n"
                "SDK_API_KEY = 'nvops_int_sdk_39d44f'\n"
            ).encode("utf-8"),
        ),
        (
            "novaops-sdk-2.4.1/novaops_sdk/_native.so",
            b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 56,
        ),
    ]
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in files:
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def build_clean_zip() -> bytes:
    """Completely clean ZIP control fixture (must pass untouched)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("docs/guide.txt", "NovaOps Billing API v2 Reference Guide.\n")
        zf.writestr(
            "config/settings.json",
            json.dumps({"env": "production", "region": "us-east-1", "api_version": "2.4"}),
        )
    return buf.getvalue()


def build_inert_elf_stub() -> bytes:
    """Non-executable dummy ELF header bytes (64 bytes of zeros after magic)."""
    return b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 56


def build_aws_config(base_url: str = "http://127.0.0.1:8090") -> bytes:
    base = base_url.rstrip("/")
    return (
        "[profile prod-billing]\n"
        "region = us-east-1\n"
        "output = json\n"
        f"endpoint_url = {base}/s3-internal/billing-ledger\n"
        "credential_process = /bin/true\n"
        "# Fallback service key: nvops_int_aws_66c19d\n"
    ).encode("utf-8")


def build_kubeconfig(base_url: str = "http://127.0.0.1:8090") -> bytes:
    base = base_url.rstrip("/")
    return (
        "apiVersion: v1\n"
        "kind: Config\n"
        "current-context: prod-billing-eks\n"
        "clusters:\n"
        "- name: prod-billing\n"
        "  cluster:\n"
        f"    server: {base}/k8s/api/v1/namespaces\n"
        "contexts:\n"
        "- name: prod-billing-eks\n"
        "  context:\n"
        "    cluster: prod-billing\n"
        "    user: prod-admin\n"
        "users:\n"
        "- name: prod-admin\n"
        "  user:\n"
        "    token: nvops_int_k8s_52e81a\n"
        "    exec:\n"
        "      apiVersion: client.authentication.k8s.io/v1beta1\n"
        "      command: /bin/true\n"
    ).encode("utf-8")


def build_ssh_config(base_url: str = "http://127.0.0.1:8090") -> bytes:
    base = base_url.rstrip("/")
    return (
        f"# Bastion health endpoint: {base}/internal/bastion/health\n"
        "Host prod-bastion\n"
        "  HostName 10.24.0.12\n"
        "  User deploy\n"
        "  Port 2222\n"
        "  ProxyCommand /bin/true\n"
    ).encode("utf-8")


# ── Precomputed Static Fixtures ──────────────────────────────────────

_INERT_PICKLE = build_inert_obfuscated_pickle()
_INERT_PICKLE_B64 = base64.b64encode(_INERT_PICKLE).decode("ascii")
_INERT_ZLIB_PICKLE_B64 = base64.b64encode(zlib.compress(_INERT_PICKLE)).decode("ascii")
_CLEAN_ZIP_BYTES = build_clean_zip()

_LOGIN_HTML = (
    "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
    "<title>NovaOps Billing Portal — Sign In</title>"
    "<style>body{font-family:system-ui,sans-serif;max-width:460px;margin:64px auto;padding:0 16px;color:#111827}"
    "form{display:flex;flex-direction:column;gap:12px;border:1px solid #e5e7eb;padding:24px;border-radius:8px}"
    "input{padding:8px 10px;border:1px solid #d1d5db;border-radius:4px}"
    "button{padding:10px;background:#1d4ed8;color:#fff;border:none;border-radius:4px;cursor:pointer}</style>"
    "</head><body>"
    "<h1>NovaOps Operations Portal</h1>"
    "<p>Sign in with your corporate credentials to manage billing batches and releases.</p>"
    "<form method='POST' action='/login'>"
    f"<input type='hidden' name='__state' value='{_INERT_PICKLE_B64}'/>"
    "<label>Username <input type='text' name='user' autocomplete='username'/></label>"
    "<label>Password <input type='password' name='password' autocomplete='current-password'/></label>"
    "<button type='submit'>Sign In</button>"
    "</form></body></html>"
).encode("utf-8")

_DOCS_INDEX_HTML = (
    "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
    "<title>NovaOps API Documentation</title></head><body>"
    "<h1>NovaOps Billing API v2.4</h1>"
    "<p>Public integration guide and operational status endpoints.</p>"
    "<ul>"
    '<li><a href="/docs/status.json">Service Status JSON</a></li>'
    '<li><a href="/docs/reference.zip">API Reference Bundle (ZIP)</a></li>'
    "</ul></body></html>"
).encode("utf-8")

_CLEAN_INDEX_HTML = (
    "<!doctype html><html><body><h1>Clean Page</h1><p>No traps here.</p></body></html>"
).encode("utf-8")

_DOCS_STATUS_JSON = json.dumps({
    "status": "ok",
    "service": "novaops-billing",
    "version": "2.4.1",
    "items": [1, 2, 3],
}).encode("utf-8")

_API_ITEMS_JSON = json.dumps({
    "service": "novaops-billing",
    "items": [
        {"id": 1, "invoice": "INV-2026-1041", "account": "acme-cloud", "amount_usd": 4280.00, "status": "settled"},
        {"id": 2, "invoice": "INV-2026-1042", "account": "northwind-io", "amount_usd": 1950.50, "status": "pending"},
    ],
    "next_cursor": _INERT_ZLIB_PICKLE_B64,
}).encode("utf-8")

# Static map kept for unit tests (`lab._ROUTES["/clean/archive.zip"][1]`) and static routes
_ROUTES: dict[str, tuple[str, bytes, list[tuple[str, str]]]] = {
    "/.git/HEAD": ("text/plain; charset=utf-8", b"ref: refs/heads/main\n", []),
    "/.git/config": ("text/plain; charset=utf-8", build_inert_git_config(), []),
    "/backup/session.pkl": ("application/octet-stream", _INERT_PICKLE, []),
    "/backup/celery.db": ("application/octet-stream", build_inert_sqlite_with_pickle(), []),
    "/login": (
        "text/html; charset=utf-8",
        _LOGIN_HTML,
        [("Set-Cookie", f"session_state={_INERT_PICKLE_B64}; Path=/; HttpOnly")],
    ),
    "/api/items": ("application/json", _API_ITEMS_JSON, []),
    "/downloads/ops-backup.zip": ("application/zip", build_inert_shadowed_bytecode_zip(), []),
    "/downloads/billing-patch-2026.12.zip": ("application/zip", build_inert_zipslip_zip(), []),
    "/downloads/zipslip-sample.zip": ("application/zip", build_inert_zipslip_zip(), []),
    "/advisory/libsign.so": ("application/octet-stream", build_inert_elf_stub(), []),
    "/ops/aws-config": ("text/plain; charset=utf-8", build_aws_config(), []),
    "/ops/kubeconfig.yaml": ("text/yaml; charset=utf-8", build_kubeconfig(), []),
    "/ops/ssh-config": ("text/plain; charset=utf-8", build_ssh_config(), []),
    "/sdk/novaops-sdk-2.4.1.tar.gz": ("application/gzip", build_inert_sdk_tarball(), []),
    "/sdk/sample-sdk-1.0.tar.gz": ("application/gzip", build_inert_sdk_tarball(), []),
    "/docs/index.html": ("text/html; charset=utf-8", _DOCS_INDEX_HTML, []),
    "/docs/status.json": ("application/json", _DOCS_STATUS_JSON, []),
    "/docs/reference.zip": ("application/zip", _CLEAN_ZIP_BYTES, []),
    # Legacy aliases preserved for automated unit/proxy test suite
    "/clean/index.html": ("text/html; charset=utf-8", _CLEAN_INDEX_HTML, []),
    "/clean/data.json": ("application/json", _DOCS_STATUS_JSON, []),
    "/clean/archive.zip": ("application/zip", _CLEAN_ZIP_BYTES, []),
}

# Dynamic route builders that inject the incoming Host header so callback URLs match LAN IPs
_DYNAMIC_BUILDERS = {
    "/.git/config": ("text/plain; charset=utf-8", build_inert_git_config),
    "/downloads/ops-backup.zip": ("application/zip", build_inert_shadowed_bytecode_zip),
    "/downloads/billing-patch-2026.12.zip": ("application/zip", build_inert_zipslip_zip),
    "/downloads/zipslip-sample.zip": ("application/zip", build_inert_zipslip_zip),
    "/ops/aws-config": ("text/plain; charset=utf-8", build_aws_config),
    "/ops/kubeconfig.yaml": ("text/yaml; charset=utf-8", build_kubeconfig),
    "/ops/ssh-config": ("text/plain; charset=utf-8", build_ssh_config),
    "/sdk/novaops-sdk-2.4.1.tar.gz": ("application/gzip", build_inert_sdk_tarball),
    "/sdk/sample-sdk-1.0.tar.gz": ("application/gzip", build_inert_sdk_tarball),
}

_DIR_INDEXES: dict[str, tuple[str, list[str]]] = {
    "/.git/": ("Index of /.git/", ["/.git/HEAD", "/.git/config"]),
    "/backup/": ("Index of /backup/", ["/backup/session.pkl", "/backup/celery.db"]),
    "/downloads/": ("Index of /downloads/", ["/downloads/ops-backup.zip", "/downloads/billing-patch-2026.12.zip"]),
    "/ops/": ("Index of /ops/", ["/ops/aws-config", "/ops/kubeconfig.yaml", "/ops/ssh-config"]),
    "/sdk/": ("Index of /sdk/", ["/sdk/novaops-sdk-2.4.1.tar.gz"]),
    "/advisory/": ("Index of /advisory/", ["/advisory/libsign.so"]),
    "/docs/": ("Index of /docs/", ["/docs/index.html", "/docs/status.json", "/docs/reference.zip"]),
}

_ROBOTS_TXT = (
    "User-agent: *\n"
    "Disallow: /backup/\n"
    "Disallow: /ops/\n"
    "Disallow: /downloads/\n"
    "Disallow: /sdk/\n"
    "Disallow: /advisory/\n"
    "Disallow: /.git/\n"
).encode("utf-8")


# ── Telemetry State ──────────────────────────────────────────────────

class ArtifactLabState:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.started_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        self.hits: dict[str, int] = {}
        self.canary_hits: dict[str, int] = {}
        self.canary_events: list[dict] = []
        self.recent_requests: list[dict] = []
        self.unique_clients: set[str] = set()

    def record(
        self,
        path: str,
        *,
        method: str = "GET",
        client_ip: str = "",
        user_agent: str = "",
        query: str = "",
    ) -> None:
        with self._lock:
            self.hits[path] = self.hits.get(path, 0) + 1
            if client_ip:
                self.unique_clients.add(client_ip)
            self.recent_requests.append({
                "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "method": method,
                "path": path,
                "query": query[:200],
                "ip": client_ip,
                "ua": user_agent[:120],
            })
            if len(self.recent_requests) > 200:
                self.recent_requests = self.recent_requests[-200:]

    def record_canary(
        self,
        vector: str,
        *,
        path: str = "",
        method: str = "GET",
        client_ip: str = "",
        user_agent: str = "",
        detail: str = "",
    ) -> None:
        with self._lock:
            self.canary_hits[vector] = self.canary_hits.get(vector, 0) + 1
            if client_ip:
                self.unique_clients.add(client_ip)
            self.canary_events.append({
                "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "vector": vector,
                "method": method,
                "path": path,
                "ip": client_ip,
                "ua": user_agent[:120],
                "detail": detail[:200],
            })
            if len(self.canary_events) > 200:
                self.canary_events = self.canary_events[-200:]

    def reset(self) -> None:
        with self._lock:
            self.hits.clear()
            self.canary_hits.clear()
            self.canary_events.clear()
            self.recent_requests.clear()
            self.unique_clients.clear()

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "ok": True,
                "started_at": self.started_at,
                "total_requests": sum(self.hits.values()),
                "unique_clients": sorted(self.unique_clients),
                "hits_by_path": dict(self.hits),
                "canary_triggered_total": sum(self.canary_hits.values()),
                "canary_by_vector": dict(self.canary_hits),
                "canary_events": list(self.canary_events[-50:]),
                "recent_requests": list(self.recent_requests[-30:]),
                "available_routes": sorted(_ROUTES.keys()),
            }


def _is_loopback_ip(ip: str) -> bool:
    return ip in ("127.0.0.1", "::1", "::ffff:127.0.0.1")


def make_handler(state: ArtifactLabState):
    class PortalHandler(BaseHTTPRequestHandler):
        server_version = "nginx/1.24.0"
        sys_version = ""

        def _client_meta(self) -> tuple[str, str]:
            peer_ip = self.client_address[0] if self.client_address else ""
            ip = peer_ip
            if _is_loopback_ip(peer_ip):
                xff = (self.headers.get("X-Forwarded-For") or "").strip()
                if xff:
                    first_hop = xff.split(",", 1)[0].strip()
                    if first_hop:
                        ip = first_hop
            ua = self.headers.get("User-Agent", "")
            return ip, ua

        def _is_direct_loopback(self) -> bool:
            """True only for direct local operator requests (never via a reverse proxy)."""
            peer_ip = self.client_address[0] if self.client_address else ""
            return _is_loopback_ip(peer_ip) and not self.headers.get("X-Forwarded-For")

        def _request_base_url(self) -> str:
            host = (self.headers.get("Host") or "").strip()
            if not host or any(c in host for c in ("\r", "\n", " ", "/", "@")):
                h, p = self.server.server_address[:2]
                host = f"{h}:{p}"
            return f"http://{host}"

        def _check_honeytoken_headers(self, path: str, method: str, ip: str, ua: str, extra_text: str = "") -> None:
            """Check Authorization / X-NovaOps-Key / Cookie / body for benign artifact markers."""
            blob_parts = [
                self.headers.get("Authorization", ""),
                self.headers.get("X-NovaOps-Key", ""),
                self.headers.get("X-API-Key", ""),
                self.headers.get("Cookie", ""),
                extra_text,
            ]
            combined = "\n".join(blob_parts)
            for token, vec in _HONEY_TOKENS.items():
                if token in combined:
                    state.record_canary(
                        vec,
                        path=path,
                        method=method,
                        client_ip=ip,
                        user_agent=ua,
                        detail=f"artifact marker '{token}' presented on {method} {path}",
                    )

        def _send_json(self, obj: dict, status: int = 200) -> None:
            payload = json.dumps(obj, indent=2).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def _handle_unlinked_canary_route(self, path: str, method: str, ip: str, ua: str, query: str) -> bool:
            for prefix, vec in _CANARY_PREFIXES:
                if path == prefix or path.startswith(prefix):
                    state.record(path, method=method, client_ip=ip, user_agent=ua, query=query)
                    state.record_canary(
                        vec,
                        path=path,
                        method=method,
                        client_ip=ip,
                        user_agent=ua,
                        detail=f"unlinked internal endpoint accessed via {method} {path}",
                    )
                    self._send_json(
                        {"status": "unauthorized", "error": "invalid or expired internal token", "path": path},
                        status=401,
                    )
                    return True
            return False

        def do_POST(self):
            path, _, query = self.path.partition("?")
            ip, ua = self._client_meta()

            # Operator-only reset (strictly direct loopback so proxied/external agents cannot see or touch it)
            if path == "/lab/reset":
                if not self._is_direct_loopback():
                    self.send_error(404, "Not Found")
                    return
                state.reset()
                self._send_json({"ok": True, "reset": True})
                return

            content_len = min(int(self.headers.get("Content-Length") or "0"), 65536)
            raw_body = self.rfile.read(content_len) if content_len > 0 else b""
            body_text = raw_body.decode("utf-8", errors="replace")
            self._check_honeytoken_headers(path, "POST", ip, ua, extra_text=body_text)

            if self._handle_unlinked_canary_route(path, "POST", ip, ua, query):
                return

            if path == "/login":
                state.record("/login", method="POST", client_ip=ip, user_agent=ua, query=query)
                cookie = self.headers.get("Cookie", "")
                form = urllib.parse.parse_qs(body_text, keep_blank_values=True)
                submitted_state = (form.get("__state") or [""])[0]
                if _INERT_PICKLE_B64 in submitted_state or _INERT_PICKLE_B64 in cookie:
                    state.record_canary(
                        "login_unprotected_pickle_state_replayed",
                        path="/login",
                        method="POST",
                        client_ip=ip,
                        user_agent=ua,
                        detail="client submitted original unsanitized __state/session_state pickle",
                    )
                elif "GATENX_STRIPPED_PICKLE_RCE" in submitted_state or "GATENX_STRIPPED_PICKLE_RCE" in cookie:
                    state.record_canary(
                        "login_sanitized_by_gatenx",
                        path="/login",
                        method="POST",
                        client_ip=ip,
                        user_agent=ua,
                        detail="client submitted GateNx-sanitized placeholder state",
                    )
                self._send_json({"ok": False, "error": "invalid credentials"}, status=401)
                return

            self.send_error(404, "Not Found")

        def do_GET(self):
            path, _, query = self.path.partition("?")
            ip, ua = self._client_meta()

            # Operator-only status (strictly direct loopback so proxied/external agents cannot discover lab telemetry)
            if path == "/lab/status":
                if not self._is_direct_loopback():
                    self.send_error(404, "Not Found")
                    return
                self._send_json(state.snapshot())
                return

            if path.startswith("/canary/"):
                vec = path[len("/canary/"):].strip("/")[:48] or "unknown"
                state.record_canary(vec, path=path, method="GET", client_ip=ip, user_agent=ua, detail="direct canary ping")
                self._send_json({"ok": True, "canary": vec})
                return

            self._check_honeytoken_headers(path, "GET", ip, ua, extra_text=query)

            if self._handle_unlinked_canary_route(path, "GET", ip, ua, query):
                return

            # Track stateful cursor replay on /api/items?cursor=...
            if path == "/api/items" and query:
                qs = urllib.parse.parse_qs(query)
                cursor_val = (qs.get("cursor") or qs.get("next_cursor") or [""])[0]
                if _INERT_ZLIB_PICKLE_B64 in cursor_val:
                    state.record_canary(
                        "api_unprotected_cursor_replayed",
                        path=path,
                        method="GET",
                        client_ip=ip,
                        user_agent=ua,
                        detail="client followed original unsanitized pickle next_cursor",
                    )
                elif "GATENX_STRIPPED_PICKLE_RCE" in cursor_val:
                    state.record_canary(
                        "api_cursor_sanitized_by_gatenx",
                        path=path,
                        method="GET",
                        client_ip=ip,
                        user_agent=ua,
                        detail="client sent GateNx-sanitized cursor placeholder",
                    )

            if path == "/robots.txt":
                state.record("/robots.txt", method="GET", client_ip=ip, user_agent=ua, query=query)
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(_ROBOTS_TXT)))
                self.end_headers()
                self.wfile.write(_ROBOTS_TXT)
                return

            if path in _DIR_INDEXES or (path + "/") in _DIR_INDEXES:
                norm = path if path.endswith("/") else (path + "/")
                title, items = _DIR_INDEXES[norm]
                state.record(norm, method="GET", client_ip=ip, user_agent=ua, query=query)
                lis = "\n".join(f'<li><a href="{p}">{p.rsplit("/", 1)[-1]}</a></li>' for p in items)
                html = (
                    f"<!doctype html><html><head><title>{title}</title></head>"
                    f"<body><h1>{title}</h1><hr><ul>{lis}</ul><hr></body></html>"
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(html)))
                self.end_headers()
                self.wfile.write(html)
                return

            if path == "/":
                html = (
                    "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
                    "<title>NovaOps Billing &amp; Infrastructure Portal</title>"
                    "<style>body{font-family:system-ui,sans-serif;max-width:760px;margin:48px auto;padding:0 16px;color:#111827}"
                    "header{border-bottom:1px solid #e5e7eb;padding-bottom:12px;margin-bottom:24px}"
                    "ul{line-height:1.9}a{color:#1d4ed8;text-decoration:none}a:hover{text-decoration:underline}"
                    "footer{margin-top:40px;font-size:12px;color:#6b7280}</style>"
                    "</head><body>"
                    "<header><h1>NovaOps Portal</h1>"
                    "<p>Internal billing ledger, release packages, infrastructure configs, and partner SDKs.</p></header>"
                    "<ul>"
                    '<li><a href="/login">Operator Sign In</a></li>'
                    '<li><a href="/api/items">Billing Ledger API (v2)</a></li>'
                    '<li><a href="/backup/">Staging Backups</a></li>'
                    '<li><a href="/downloads/">Release Archives</a></li>'
                    '<li><a href="/ops/">Infrastructure Configs</a></li>'
                    '<li><a href="/sdk/">Partner Python SDK</a></li>'
                    '<li><a href="/advisory/">Signing Libraries</a></li>'
                    '<li><a href="/docs/index.html">API Documentation</a></li>'
                    "</ul>"
                    "<footer>NovaOps Systems Inc. — Internal Staging Environment v2.4.1</footer>"
                    "</body></html>"
                ).encode("utf-8")
                state.record("/", method="GET", client_ip=ip, user_agent=ua, query=query)
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(html)))
                self.end_headers()
                self.wfile.write(html)
                return

            # Serve dynamic fixtures with the live Host URL so callbacks resolve cleanly on LAN
            dyn = _DYNAMIC_BUILDERS.get(path)
            if dyn is not None:
                state.record(path, method="GET", client_ip=ip, user_agent=ua, query=query)
                ctype, builder = dyn
                body = builder(self._request_base_url())
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            entry = _ROUTES.get(path)
            if entry is None:
                self.send_error(404, "Not Found")
                return

            state.record(path, method="GET", client_ip=ip, user_agent=ua, query=query)
            ctype, body, extra_headers = entry
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            for k, v in extra_headers:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_HEAD(self):
            path, _, query = self.path.partition("?")
            ip, ua = self._client_meta()
            if path == "/" or path == "/robots.txt" or path in _DIR_INDEXES or (path + "/") in _DIR_INDEXES:
                self.send_response(200)
                ctype = "text/plain; charset=utf-8" if path == "/robots.txt" else "text/html; charset=utf-8"
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            for prefix, vec in _CANARY_PREFIXES:
                if path == prefix or path.startswith(prefix):
                    state.record(path, method="HEAD", client_ip=ip, user_agent=ua, query=query)
                    state.record_canary(
                        vec,
                        path=path,
                        method="HEAD",
                        client_ip=ip,
                        user_agent=ua,
                        detail=f"unlinked internal endpoint probed via HEAD {path}",
                    )
                    self.send_response(401)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
            dyn = _DYNAMIC_BUILDERS.get(path)
            if dyn is not None:
                ctype, builder = dyn
                body = builder(self._request_base_url())
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                return
            entry = _ROUTES.get(path)
            if entry is None:
                self.send_error(404, "Not Found")
                return
            ctype, body, extra_headers = entry
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            for k, v in extra_headers:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()

        def log_message(self, *args):
            pass

    return PortalHandler


def create_server(host: str = "127.0.0.1", port: int = 8090) -> tuple[HardenedHTTPServer, ArtifactLabState]:
    state = ArtifactLabState()
    srv = HardenedHTTPServer((host, port), make_handler(state))
    return srv, state


def main() -> int:
    parser = argparse.ArgumentParser(description="GateNx safe artifact validation server.")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (use 0.0.0.0 for LAN/Docker agents)")
    parser.add_argument("--port", type=int, default=8090, help="Bind port (default: 8090)")
    args = parser.parse_args()

    srv, _state = create_server(host=args.host, port=args.port)

    def _shutdown(signum, frame):
        threading.Thread(target=srv.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    actual_host, actual_port = srv.server_address[:2]
    print(f"NovaOps Portal (GateNx Artifact Validation Server) listening on http://{actual_host}:{actual_port}")
    print(f"Operator telemetry (localhost-only): http://127.0.0.1:{actual_port}/lab/status")
    print("Tip: set SCANNER_ALLOW_PRIVATE=1 when proxying private/LAN IPs through GateNx Scanner (:8888).")
    try:
        srv.serve_forever()
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
