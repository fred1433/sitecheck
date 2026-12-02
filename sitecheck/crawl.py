"""Crawl one whitelisted site: home and redirects, HTTPS, robots.txt, sitemaps, sitemap pages,
internal links, email domains. Read-only: GET and HEAD only, no forms, no admin paths."""
from __future__ import annotations

import re
import socket
import ssl
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from . import dnscheck, pageparse, rules, sitemap
from .fetch import Fetcher, now_iso
from .robots import Robots

# Links never followed: sessions, carts, admin, actions with side effects, feeds.
ACTION = re.compile(
    r"(/wp-admin|/wp-login\.php|/xmlrpc\.php|/wp-json|logout|log-out|sign-?out|add-to-cart|"
    r"remove_item|[?&]action=|[?&]replytocom=|/cart/?$|/cart/?\?|/checkout(/|$|\?)|/my-account|"
    r"/feed/?$|/comments/feed|[?&]s=|/\?p=\d+&preview|/cdn-cgi/)", re.I)
LIMITING_ERRORS = ("timeout", "connection", "dns", "tls")
ASSET = re.compile(r"\.(jpe?g|png|gif|webp|svg|css|js|ico|woff2?|ttf|mp4|mp3|zip)(\?|$)", re.I)


class SiteRun:
    def __init__(self, cfg: dict, fetcher: Fetcher, opts: dict, resolver=dnscheck.resolve, recheck=(),
                 recheck_targets=()):
        self.domain = cfg["domain"].lower().strip(".")
        self.name = cfg.get("name") or self.domain
        self.start = cfg.get("start") or f"https://{self.domain}/"
        parts = urllib.parse.urlsplit(self.start)
        self.origin = f"{parts.scheme}://{parts.netloc}"
        self.fetcher = fetcher
        self.opts = opts
        self.resolver = resolver
        self.robots: Robots | None = None
        self.cache: dict = {}
        self.html: dict[str, str] = {}
        self.incomplete: list[str] = []
        self.completed: set[str] = set()
        self.notes: list[str] = []
        self.requests = 0
        self.skipped = {"robots": [], "action": [], "scope": []}
        self.streak = 0           # consecutive answers that refuse the checker
        self.stopped: str | None = None
        self.not_read: dict[str, str] = {}   # URL -> why no request was sent
        # pages named by earlier findings, read again even if they left the sitemap (never followed further)
        self.recheck = [u for u in dict.fromkeys(recheck) if self.in_scope(u)]
        # link targets of earlier broken-link findings: checked with a GET, since only a GET can call them fixed
        self.recheck_targets = {u for u in recheck_targets if self.in_scope(u)}

    # ---- scope and transport -------------------------------------------------
    def in_scope(self, url: str) -> bool:
        try:
            host = (urllib.parse.urlsplit(url).hostname or "").lower()
        except ValueError:
            return False
        return host == self.domain or host.endswith("." + self.domain)

    def get(self, url: str, method: str = "GET", max_bytes: int | None = None):
        if not self.in_scope(url):
            self.skipped["scope"].append(url)
            self.not_read.setdefault(url, "outside the configured domain")
            return None
        if self.requests >= self.opts["max_requests"]:
            msg = f"request cap of {self.opts['max_requests']} reached"
            if msg not in self.incomplete:
                self.incomplete.append(msg)
            self.not_read.setdefault(url, msg)
            return None
        if self.stopped:
            self.not_read.setdefault(url, "crawl stopped after refused requests")
            return None
        p = urllib.parse.urlsplit(url)
        path = (p.path or "/") + (("?" + p.query) if p.query else "")
        if self.robots is not None and path != "/robots.txt" and not self.robots.allowed(path):
            self.skipped["robots"].append(url)
            self.not_read.setdefault(url, "robots.txt disallows it")
            return None
        self.requests += 1
        r = self.fetcher.fetch(url, gate_key=self.domain, method=method, max_bytes=max_bytes)
        if r.status in (403, 429, 503) or r.error in ("timeout", "connection"):
            self.streak += 1
            if self.streak >= self.opts.get("stop_after_refusals", 3) and not self.stopped:
                why = f"HTTP {r.status}" if r.status else r.error
                title = _title(r)
                self.stopped = (f"stopped after {self.streak} refused requests in a row ({why}"
                                + (f", page title \u201c{title}\u201d" if title else "") + ")")
                self.incomplete.append(self.stopped)
        else:
            self.streak = 0
        return r

    def follow(self, url: str, max_hops: int = 10, method: str = "GET"):
        """Follow redirects by hand. Returns (chain, final_response, outcome)."""
        chain, seen = [], set()
        cur = url
        for _ in range(max_hops + 1):
            if cur in seen:
                return chain, None, "loop"
            seen.add(cur)
            if not self.in_scope(cur):
                return chain, None, "left_scope"
            r = self.get(cur, method=method)
            if r is None:
                return chain, None, "not_fetched"
            loc = r.headers.get("location")
            chain.append({"url": cur, "status": r.status, "location": loc, "at": r.fetched_at,
                          "error": r.error})
            if r.is_redirect and loc:
                cur = urllib.parse.urljoin(cur, loc)
                continue
            return chain, r, "ok"
        return chain, None, "too_many"

    # ---- checks -----------------------------------------------------------------
    def run(self) -> dict:
        started = now_iso()
        res: dict = {"domain": self.domain, "name": self.name, "start": self.start, "started_at": started}
        self.robots = None
        rr = self.get(self.origin + "/robots.txt")
        res["robots"] = self._robots(rr)
        if self.robots.crawl_delay:
            gate = self.fetcher.gate(self.domain)
            gate.interval = max(gate.interval, min(self.robots.crawl_delay, 10.0))

        chain, home, outcome = self.follow(self.start)
        res["home"] = {"chain": chain, "outcome": outcome,
                       "final": chain[-1]["url"] if chain else self.start,
                       "status": home.status if home else None,
                       "error": home.error if home else (chain[-1]["error"] if chain else None),
                       "title": _title(home) if home is not None and not home.ok else None}
        if outcome == "ok" and home is not None and home.ok:
            self.completed.add("home")
            self._page_record(res.setdefault("pages", {}), res["home"]["final"], home, in_sitemap=False)
        res.setdefault("pages", {})

        res["https"] = self._https()
        sm = sitemap.read_all(self, self.robots.sitemaps, max_urls=self.opts["max_sitemap_urls"])
        res["sitemap"] = {k: v for k, v in sm.items() if k != "urls"}
        res["sitemap"]["url_count"] = len(sm["urls"])
        if any(f.get("status") == 200 and f.get("kind") in ("index", "urlset") for f in sm["files"]):
            self.completed.add("sitemap")
        self.incomplete += sm["incomplete"]
        # The full URL list, and whether it is known to be complete: "left the sitemap" is only ever
        # concluded from two complete lists (every file read, no cap hit, no file out of reach).
        res["sitemap"]["urls"] = list(sm["urls"])
        res["sitemap"]["complete"] = ("sitemap" in self.completed and not sm["incomplete"]
                                      and not any(i.startswith("out of scope") for i in sm["ignored"]))

        self._crawl_pages(res, sm["urls"])
        self._check_links(res)
        self._check_mail_domains(res)

        res["stopped"] = self.stopped
        wanted = set(sm["urls"]) | set(self.recheck)
        res["not_read"] = {u: why for u, why in self.not_read.items() if u in wanted and u not in res["pages"]}
        res["stack"] = sorted({h for t in self.html.values() for h in pageparse.stack_hints(t)})
        res["incomplete"] = self.incomplete
        res["skipped"] = {k: len(v) for k, v in self.skipped.items()}
        res["requests"] = self.requests
        res["completed_checks"] = sorted(self.completed)
        res["finished_at"] = now_iso()
        res["findings"] = rules.evaluate(res, self.html)
        res["status"] = rules.row_status(res)
        return res

    def _robots(self, r) -> dict:
        info = {"url": self.origin + "/robots.txt", "status": r.status if r else None,
                "error": r.error if r else None, "at": r.fetched_at if r else None}
        if r is not None and r.ok:
            self.robots = Robots.parse(r.text())
            info["outcome"] = "parsed"
            self.completed.add("robots")
        elif r is not None and r.status is not None and 400 <= r.status < 500 and r.status != 429:
            self.robots = Robots.allow_all()
            info["outcome"] = "absent (crawl allowed)"
            self.completed.add("robots")
        else:
            self.robots = Robots.disallow_all()
            info["outcome"] = "unreachable (treated as disallow all)"
        if r is not None and not r.ok:
            info["title"] = _title(r)
        info["sitemaps"] = self.robots.sitemaps
        info["blocks_everything"] = self.robots.blocks_everything if info["outcome"] == "parsed" else False
        if info["outcome"] == "parsed":
            info["excerpt"] = "\n".join(r.text().splitlines()[:40])[:1500]
        return info

    def _https(self) -> dict:
        p = urllib.parse.urlsplit(self.start)
        if p.scheme != "https":
            return {"checked": False, "reason": "start URL is not https"}
        out = {"checked": True}
        host = p.hostname
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, p.port or 443), timeout=self.opts["timeout"]) as s:
                with ctx.wrap_socket(s, server_hostname=host) as t:
                    cert = t.getpeercert()
            exp = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
            out.update(valid=True, not_after=exp.strftime("%Y-%m-%d"),
                       days_left=(exp - datetime.now(timezone.utc)).days,
                       issuer=dict(x[0] for x in cert.get("issuer", ())).get("organizationName"),
                       at=now_iso())
            self.completed.add("tls")
        except ssl.SSLCertVerificationError as e:
            out.update(valid=False, error=str(e)[:200], at=now_iso())
            self.completed.add("tls")
        except Exception as e:
            out.update(valid=None, error=f"{type(e).__name__}: {e}"[:200], at=now_iso())
        plain = f"http://{host}/"
        r = self.get(plain)
        if r is not None:
            out["http"] = {"url": plain, "status": r.status, "location": r.headers.get("location"),
                           "at": r.fetched_at, "error": r.error}
            if r.status is not None:
                self.completed.add("http_redirect")
        return out

    def _page_record(self, pages: dict, url: str, r, in_sitemap: bool, recheck: bool = False):
        rec = {"status": r.status, "at": r.fetched_at, "in_sitemap": in_sitemap,
               "location": r.headers.get("location"), "error": r.error, "truncated": r.truncated,
               "x_robots": r.headers.get("x-robots-tag", "")}
        if recheck:
            rec["recheck"] = True
        if r.error:
            rec["error_detail"] = r.error_detail
        if r.error == "incomplete":
            self.incomplete.append(f"{url} ended before its announced length ({r.error_detail}); not judged")
        ctype = r.headers.get("content-type", "")
        if r.ok and "html" in ctype.lower():
            text = r.text()
            self.html[url] = text
            sig = pageparse.parse(text)
            base = urllib.parse.urljoin(url, sig.base) if sig.base else url
            links = []
            for h in sig.links:
                absu = urllib.parse.urljoin(base, h).split("#", 1)[0]
                if absu.startswith(("http://", "https://")):
                    links.append(absu)
            rec.update(title=sig.title, descriptions=sig.descriptions, meta_robots=sig.robots,
                       noindex=sig.noindex or "noindex" in rec["x_robots"].lower(),
                       canonical=urllib.parse.urljoin(url, sig.canonical) if sig.canonical else None,
                       jsonld_types=sorted(set(sig.jsonld_types)), structured_data=sig.structured_data,
                       microdata=bool(sig.microdata_types), rdfa=bool(sig.rdfa_types),
                       mailtos=sorted(set(sig.mailtos)), cf_emails=sig.cf_emails, truncated=r.truncated,
                       internal_links=sorted({u for u in links if self.in_scope(u)}))
        pages[url] = rec

    def _crawl_pages(self, res: dict, sm_urls: dict):
        pages = res["pages"]
        todo = []
        for u in sm_urls:
            if not self.in_scope(u):
                self.skipped["scope"].append(u)
                self.not_read[u] = "outside the configured domain"
            elif ACTION.search(u):
                self.skipped["action"].append(u)
                self.not_read[u] = "cart, account or action address, never requested"
            elif u not in pages:
                todo.append(u)
        cap = self.opts["max_pages"]
        if len(todo) > cap:
            self.incomplete.append(f"checked {cap} of {len(todo)} sitemap pages (page cap)")
            for u in todo[cap:]:
                self.not_read[u] = "beyond the page cap"
            todo = todo[:cap]
        for u in pages:
            pages[u]["in_sitemap"] = u in sm_urls
        again = [u for u in self.recheck if u not in pages and u not in sm_urls and u not in todo]
        for u in [u for u in again if ACTION.search(u)]:
            self.not_read[u] = "cart, account or action address, never requested"
        again = [u for u in again if not ACTION.search(u)]

        def one(u):
            return u, self.get(u)

        with ThreadPoolExecutor(max_workers=self.fetcher.concurrency) as ex:
            for u, r in ex.map(one, todo):
                if r is not None:
                    self._page_record(pages, u, r, in_sitemap=True)
            for u, r in ex.map(one, again):
                if r is not None:
                    self._page_record(pages, u, r, in_sitemap=False, recheck=True)
        if todo:
            self.completed.add("pages")

    def _check_links(self, res: dict):
        pages = res["pages"]
        sources: dict[str, list[str]] = {}
        for src, rec in pages.items():
            if rec.get("recheck"):      # read again for an old finding only: not a source of new link checks
                continue
            for t in rec.get("internal_links", []):
                if ACTION.search(t):
                    self.skipped["action"].append(t)
                    continue
                if ASSET.search(urllib.parse.urlsplit(t).path):
                    continue
                sources.setdefault(t, []).append(src)
        status: dict[str, dict] = {}
        todo = []
        for t in sources:
            rec = pages.get(t)
            if rec is not None and rec.get("status") is not None and not (300 <= rec["status"] < 400):
                # a page refused during the crawl stays "limited": nothing is proven about it
                status[t] = {"status": rec["status"], "via": "page fetch", "method": "GET", "at": rec.get("at"),
                             "limited": rec["status"] in (401, 403, 429, 503) or rec.get("error") in LIMITING_ERRORS}
            else:
                todo.append(t)
        cap = self.opts["max_link_checks"]
        if len(todo) > cap:
            self.incomplete.append(f"checked {cap} of {len(todo)} internal link targets (link cap)")
            todo = todo[:cap]

        def one(t):
            return t, self._link_status(t)

        with ThreadPoolExecutor(max_workers=self.fetcher.concurrency) as ex:
            for t, st in ex.map(one, todo):
                if st is not None:
                    status[t] = st
        res["links"] = {"sources": sources, "status": status, "targets": len(sources), "checked": len(status)}
        self.completed.add("links")

    def _link_status(self, url: str):
        """HEAD first; a refused HEAD (403/405/501/no answer) is retried with a small GET, and so is a HEAD
        that says the target is broken (404/410/5xx): a link is called broken only on a GET. The target of an
        earlier broken-link finding gets the small GET straight away: only a GET can call it fixed."""
        cur, hops = url, []
        for _ in range(6):
            if not self.in_scope(cur):
                return {"status": None, "via": "left scope", "final": cur, "hops": hops}
            if url in self.recheck_targets:
                r = self.get(cur, method="GET", max_bytes=65_536)
                if r is None:
                    return None
            else:
                r = self.get(cur, method="HEAD")
                if r is None:
                    return None
            if r.method == "HEAD" and (r.status in (403, 404, 405, 410, 501) or r.status is None or r.status >= 500):
                r2 = self.get(cur, method="GET", max_bytes=65_536)
                if r2 is None:
                    return None
                r = r2
            if r.is_redirect and r.headers.get("location"):
                hops.append({"url": cur, "status": r.status})
                cur = urllib.parse.urljoin(cur, r.headers["location"])
                continue
            return {"status": r.status, "error": r.error, "method": r.method, "at": r.fetched_at,
                    "final": cur, "hops": hops, "limited": r.limited}
        return {"status": None, "via": "redirect limit", "final": cur, "hops": hops}

    def _check_mail_domains(self, res: dict):
        doms = sorted({d for rec in res["pages"].values() for m in rec.get("mailtos", [])
                       for d in pageparse.mail_domains(m)})
        out = {}
        for d in doms[:20]:
            if not re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", d):
                continue
            out[d] = self.resolver(d)
        res["mail_domains"] = out
        # done only when every lookup gave a DNS answer; a failed lookup proves nothing either way
        if all(dnscheck.conclusive(r) for r in out.values()):
            self.completed.add("mail_domains")
        else:
            self.incomplete.append("email domain lookup failed for "
                                   + ", ".join(d for d, r in out.items() if not dnscheck.conclusive(r)))


def _title(r) -> str:
    m = re.search(rb"<title[^>]*>(.*?)</title>", r.body or b"", re.S | re.I)
    return " ".join(m.group(1).decode("utf-8", "replace").split())[:120] if m else ""


def run_sites(config: dict, resolver=dnscheck.resolve, sleep=time.sleep, recheck=(), recheck_targets=()) -> dict:
    """recheck: page URLs named by earlier findings, read again even when no sitemap lists them any more.
    recheck_targets: link targets of earlier broken-link findings, checked with a GET rather than a HEAD."""
    opts = {
        "max_pages": int(config.get("max_pages", 200)),
        "max_link_checks": int(config.get("max_link_checks", 400)),
        "max_requests": int(config.get("max_requests", 900)),
        "max_sitemap_urls": int(config.get("max_sitemap_urls", 5000)),
        "timeout": float(config.get("timeout", 15)),
    }
    fetcher = Fetcher(user_agent=config.get("user_agent") or "sitecheck/0.2 (read-only public checkup; respects robots.txt)",
                      timeout=opts["timeout"], interval=float(config.get("interval", 1.0)),
                      concurrency=int(config.get("concurrency", 1)),
                      max_bytes=int(config.get("max_page_bytes", 3_000_000)),
                      max_retry_wait=float(config.get("max_retry_wait", 30)), sleep=sleep)
    sites = config["site"]
    started = now_iso()
    with ThreadPoolExecutor(max_workers=min(8, len(sites))) as ex:
        results = list(ex.map(lambda c: SiteRun(c, fetcher, opts, resolver, recheck, recheck_targets).run(), sites))
    return {"tool": "sitecheck", "version": "0.2", "started_at": started, "finished_at": now_iso(),
            "settings": {**opts, "interval": fetcher.interval, "concurrency": fetcher.concurrency,
                         "user_agent": fetcher.ua},
            "sites": results}
