"""Lightweight stdlib-only HTTP/1.1 connection pool for warm keep-alive calls (e.g. Ollama d3)."""
from __future__ import annotations

import http.client
import queue
import ssl
import threading
import time
import urllib.parse


class HTTPConnectionPool:
    """Thread-safe per-(scheme, host, port) keep-alive connection pool."""

    def __init__(self, max_per_host: int = 8, idle_ttl: float = 30.0, max_hosts: int = 64):
        self._max_per_host = max_per_host
        self._idle_ttl = idle_ttl
        self._max_hosts = max_hosts
        self._guard = threading.Lock()
        self._pools: dict[tuple[str, str, int], queue.LifoQueue] = {}

    def _get_queue(self, key: tuple[str, str, int]) -> queue.LifoQueue:
        with self._guard:
            q = self._pools.get(key)
            if q is None:
                if len(self._pools) >= self._max_hosts:
                    oldest_key = next(iter(self._pools))
                    old_q = self._pools.pop(oldest_key)
                    while True:
                        try:
                            c, _ = old_q.get_nowait()
                            try:
                                c.close()
                            except Exception:
                                pass
                        except queue.Empty:
                            break
                q = queue.LifoQueue(maxsize=self._max_per_host)
                self._pools[key] = q
            return q

    def _make_conn(self, scheme: str, host: str, port: int, timeout: float) -> http.client.HTTPConnection:
        if scheme == "https":
            ctx = ssl.create_default_context()
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            return http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
        return http.client.HTTPConnection(host, port, timeout=timeout)

    def _acquire(self, scheme: str, host: str, port: int, timeout: float) -> http.client.HTTPConnection:
        q = self._get_queue((scheme, host, port))
        now = time.monotonic()
        while True:
            try:
                conn, ts = q.get_nowait()
            except queue.Empty:
                return self._make_conn(scheme, host, port, timeout)
            if (now - ts) > self._idle_ttl or conn.sock is None:
                try:
                    conn.close()
                except Exception:
                    pass
                continue
            conn.timeout = timeout
            try:
                conn.sock.settimeout(timeout)
            except Exception:
                pass
            return conn

    def _release(self, scheme: str, host: str, port: int, conn: http.client.HTTPConnection) -> None:
        q = self._get_queue((scheme, host, port))
        try:
            q.put_nowait((conn, time.monotonic()))
        except queue.Full:
            try:
                conn.close()
            except Exception:
                pass

    def request(
        self,
        method: str,
        url: str,
        *,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
        timeout: float = 30.0,
        max_read: int = 10 * 1024 * 1024,
    ) -> tuple[int, dict[str, str], bytes]:
        """Execute an HTTP request reusing a pooled keep-alive connection.
        Automatically retries once if a pooled socket was closed by the server."""
        parsed = urllib.parse.urlparse(url)
        scheme = parsed.scheme or "http"
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or (443 if scheme == "https" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query

        req_headers = dict(headers or {})
        req_headers.setdefault("Connection", "keep-alive")

        last_err: Exception | None = None
        for attempt in range(2):
            conn = self._acquire(scheme, host, port, timeout)
            reused = conn.sock is not None
            try:
                conn.request(method, path, body=body, headers=req_headers)
                resp = conn.getresponse()
                data = resp.read(max_read)
                resp_headers = dict(resp.getheaders())
                status = resp.status
                conn_tokens = {tok.strip() for tok in (resp.getheader("Connection") or "").lower().split(",")}
                if "close" in conn_tokens or resp.will_close or not resp.isclosed():
                    conn.close()
                else:
                    self._release(scheme, host, port, conn)
                return status, resp_headers, data
            except (http.client.RemoteDisconnected, BrokenPipeError, ConnectionResetError, http.client.BadStatusLine) as e:
                last_err = e
                try:
                    conn.close()
                except Exception:
                    pass
                if not reused or attempt == 1:
                    raise
            except Exception:
                try:
                    conn.close()
                except Exception:
                    pass
                raise
        assert last_err is not None
        raise last_err


# Default process-wide pool
DEFAULT_POOL = HTTPConnectionPool()
