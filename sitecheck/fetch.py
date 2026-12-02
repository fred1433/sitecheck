"""Polite HTTP fetching: one gate per domain (interval + concurrency), no automatic
redirects, byte caps, back-off on 429. Standard library only."""
from __future__ import annotations

import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone

DEFAULT_UA = "sitecheck/0.2 (read-only public checkup; respects robots.txt)"


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class Response:
    url: str
    method: str
    status: int | None          # None when no HTTP response was received
    headers: dict = field(default_factory=dict)   # lower-cased names
    body: bytes = b""
    truncated: bool = False
    error: str | None = None    # dns | timeout | tls | connection | incomplete (body shorter than announced)
    error_detail: str = ""
    fetched_at: str = ""
    elapsed: float = 0.0
    attempts: int = 1

    @property
    def ok(self) -> bool:
        """2xx and read without error: a body that ended before its Content-Length is not ok."""
        return self.status is not None and 200 <= self.status < 300 and self.error is None

    @property
    def is_redirect(self) -> bool:
        return self.status in (301, 302, 303, 307, 308)

    @property
    def limited(self) -> bool:
        """The checker could not measure (blocked, throttled, timed out): never 'site down'."""
        return self.status in (401, 403, 429, 503) or self.error in ("timeout", "connection", "dns", "tls")

    def text(self) -> str:
        ctype = self.headers.get("content-type", "")
        enc = "utf-8"
        if "charset=" in ctype:
            enc = ctype.split("charset=", 1)[1].split(";")[0].strip() or "utf-8"
        try:
            return self.body.decode(enc, errors="replace")
        except LookupError:
            return self.body.decode("utf-8", errors="replace")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


class DomainGate:
    """At most `concurrency` requests in flight and at least `interval` seconds between starts."""

    def __init__(self, interval: float, concurrency: int, sleep=time.sleep):
        self.interval = interval
        self.sem = threading.BoundedSemaphore(concurrency)
        self.lock = threading.Lock()
        self.next_start = 0.0
        self.sleep = sleep
        self.count = 0

    def __enter__(self):
        self.sem.acquire()
        with self.lock:
            now = time.monotonic()
            start = max(now, self.next_start)
            self.next_start = start + self.interval
            self.count += 1
        wait = start - time.monotonic()
        if wait > 0:
            self.sleep(wait)
        return self

    def __exit__(self, *exc):
        self.sem.release()

    def push_back(self, seconds: float):
        with self.lock:
            self.next_start = max(self.next_start, time.monotonic() + seconds)


class Fetcher:
    def __init__(self, user_agent: str = DEFAULT_UA, timeout: float = 15, interval: float = 1.0,
                 concurrency: int = 1, max_bytes: int = 3_000_000, retries_429: int = 2,
                 max_retry_wait: float = 30, sleep=time.sleep):
        if not 1 <= concurrency <= 2:
            raise ValueError("concurrency per domain must be 1 or 2")
        self.ua = user_agent
        self.timeout = timeout
        self.interval = interval
        self.concurrency = concurrency
        self.max_bytes = max_bytes
        self.retries_429 = retries_429
        self.max_retry_wait = max_retry_wait
        self.sleep = sleep
        self._gates: dict[str, DomainGate] = {}
        self._glock = threading.Lock()
        ctx = ssl.create_default_context()
        self._opener = urllib.request.build_opener(_NoRedirect(), urllib.request.HTTPSHandler(context=ctx))

    def gate(self, key: str) -> DomainGate:
        with self._glock:
            if key not in self._gates:
                self._gates[key] = DomainGate(self.interval, self.concurrency, self.sleep)
            return self._gates[key]

    def requests_made(self, key: str) -> int:
        g = self._gates.get(key)
        return g.count if g else 0

    def fetch(self, url: str, gate_key: str, method: str = "GET", max_bytes: int | None = None) -> Response:
        cap = self.max_bytes if max_bytes is None else max_bytes
        gate = self.gate(gate_key)
        attempts = 0
        while True:
            attempts += 1
            with gate:
                resp = self._once(url, method, cap)
            resp.attempts = attempts
            if resp.status == 429 and attempts <= self.retries_429:
                ra = resp.headers.get("retry-after", "").strip()
                wait = float(ra) if ra.isdigit() else 5.0 * attempts
                wait = min(wait, self.max_retry_wait)
                gate.push_back(wait)
                continue
            return resp

    def _once(self, url: str, method: str, cap: int) -> Response:
        req = urllib.request.Request(url, method=method, headers={
            "User-Agent": self.ua, "Accept": "*/*", "Accept-Encoding": "identity"})
        t0 = time.monotonic()
        stamp = now_iso()
        try:
            with self._opener.open(req, timeout=self.timeout) as r:
                body, trunc = self._read(r, cap, method)
                headers = {k.lower(): v for k, v in r.headers.items()}
                short = _short_by(headers, body, trunc, method)
                return Response(url, method, r.status, headers, body, trunc,
                                error="incomplete" if short else None, error_detail=short,
                                fetched_at=stamp, elapsed=time.monotonic() - t0)
        except urllib.error.HTTPError as e:
            try:
                body, trunc = self._read(e, min(cap, 200_000), method)
            except Exception:  # body unreadable after an error status
                body, trunc = b"", False
            finally:
                e.close()
            return Response(url, method, e.code, {k.lower(): v for k, v in (e.headers or {}).items()},
                            body, trunc, fetched_at=stamp, elapsed=time.monotonic() - t0)
        except urllib.error.URLError as e:
            kind, detail = _classify(e.reason)
            return Response(url, method, None, error=kind, error_detail=detail, fetched_at=stamp,
                            elapsed=time.monotonic() - t0)
        except Exception as e:  # timeouts during read, resets
            kind, detail = _classify(e)
            return Response(url, method, None, error=kind, error_detail=detail, fetched_at=stamp,
                            elapsed=time.monotonic() - t0)

    @staticmethod
    def _read(r, cap: int, method: str):
        if method == "HEAD":
            return b"", False
        data = r.read(cap + 1)
        if len(data) > cap:
            return data[:cap], True
        return data, False


def _short_by(headers: dict, body: bytes, truncated: bool, method: str) -> str:
    """http.client returns a body cut by a closed connection without raising when the length was announced:
    compare with Content-Length. Returns '' when the body is whole (or its length was not announced)."""
    declared = (headers.get("content-length") or "").strip()
    if method == "HEAD" or truncated or not declared.isdigit():
        return ""
    if len(body) < int(declared):
        return f"received {len(body)} of {int(declared)} bytes announced by Content-Length"
    return ""


def _classify(err) -> tuple[str, str]:
    detail = f"{type(err).__name__}: {err}"[:200]
    if isinstance(err, socket.gaierror):
        return "dns", detail
    if isinstance(err, (ssl.SSLError, ssl.CertificateError)):
        return "tls", detail
    if isinstance(err, (TimeoutError, socket.timeout)) or "timed out" in str(err):
        return "timeout", detail
    return "connection", detail
