"""A synthetic website on 127.0.0.1 for tests. Routes map a path (with query) to
(status, headers, body) or to a callable returning that tuple. Every request is logged."""
from __future__ import annotations

import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def page(title="Page", desc="A description.", body="", head=""):
    d = f'<meta name="description" content="{desc}">' if desc is not None else ""
    return (f"<!doctype html><html><head><title>{title}</title>{d}{head}</head>"
            f"<body><h1>{title}</h1>{body}</body></html>")


def urlset(urls):
    return "<?xml version='1.0'?><urlset>" + "".join(f"<url><loc>{u}</loc></url>" for u in urls) + "</urlset>"


def index(urls):
    return "<?xml version='1.0'?><sitemapindex>" + "".join(f"<sitemap><loc>{u}</loc></sitemap>" for u in urls) + "</sitemapindex>"


class _Server(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        import sys
        if not isinstance(sys.exc_info()[1], (ConnectionResetError, BrokenPipeError)):   # a TLS probe that hangs up
            super().handle_error(request, client_address)


class FixtureSite:
    """A header "Content-Length" in a route is sent as given (a server that announces more than it sends).
    tls=(certfile, keyfile) serves HTTPS."""

    def __init__(self, tls=None):
        self.routes: dict = {}
        self.log: list[tuple[str, str, str]] = []   # (method, path, host)
        site = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _serve(self, method):
                site.log.append((method, self.path, self.headers.get("Host", "")))
                route = site.routes.get(self.path)
                if route is None:
                    route = (404, {"Content-Type": "text/html"}, page("Not found"))
                if callable(route):
                    route = route(self, method)
                status, headers, body = route
                data = body.encode() if isinstance(body, str) else body
                try:
                    self.send_response(status)
                    headers = {"Content-Type": "text/html; charset=utf-8", **headers}
                    for k, v in headers.items():
                        self.send_header(k, v)
                    if "Content-Length" not in headers:
                        self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    if method == "GET":
                        self.wfile.write(data)
                except (BrokenPipeError, ConnectionResetError):
                    pass

            def do_GET(self):
                self._serve("GET")

            def do_HEAD(self):
                self._serve("HEAD")

        self.server = _Server(("127.0.0.1", 0), H)
        self.server.daemon_threads = True
        if tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(*tls)
            self.server.socket = ctx.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_address[1]
        self.base = f"{'https' if tls else 'http'}://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def healthy(self):
        b = self.base
        self.routes.update({
            "/robots.txt": (200, {"Content-Type": "text/plain"}, f"User-agent: *\nDisallow: /wp-admin/\nSitemap: {b}/sitemap.xml\n"),
            "/sitemap.xml": (200, {"Content-Type": "application/xml"}, urlset([f"{b}/", f"{b}/about/", f"{b}/products/"])),
            "/": (200, {}, page("Home", "Home page.", f'<a href="/about/">About</a><a href="{b}/products/">Products</a>')),
            "/about/": (200, {}, page("About", "About us.", '<a href="/">Home</a>')),
            "/products/": (200, {}, page("Products", "Our products.", '<a href="/about/">About</a>')),
        })
        return self

    def paths(self, method=None):
        return [p for m, p, _ in self.log if method is None or m == method]

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def slow(seconds):
    def handler(h, method):
        time.sleep(seconds)
        return (200, {}, page("Slow"))
    return handler


def config(*sites, **over):
    cfg = {"interval": 0.0, "timeout": 1.0, "concurrency": 1, "max_retry_wait": 0.2,
           "site": [{"domain": "127.0.0.1", "start": s.base + "/", "name": "Fixture"} for s in sites]}
    cfg.update(over)
    return cfg


def no_dns(domain):
    return {"domain": domain, "checked_at": "2026-01-01T00:00:00Z", "dns": "NOERROR", "a": ["192.0.2.1"],
            "mx": ["10 mx.example."], "rdap_status": 200}
