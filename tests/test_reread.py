"""What counts as a positive re-read, at the HTTP level. Six false "resolved (verified)" found by a review,
each rebuilt here on a local site; every test failed before the fix it names.

1. a body shorter than its Content-Length (page or sitemap) is not a full read
2. a sitemap file that answers 200 but is not a sitemap (HTML page, gzip bytes) leaves the list incomplete
3. a mailto with several recipients: every recipient domain is looked up and matched
4. a broken link is called fixed only on a GET of the target, never on a HEAD
5. only a 200 page is a full read, as for the rules that raise findings
6. "Plain HTTP version answers without redirecting" closes only on a redirect to an https:// address of the site
"""
import gzip
import os
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from sitecheck import crawl, diff, fetch, rules
from tests.fixture_server import FixtureSite, config, index, no_dns, page, urlset

FOOT = "<p>" + "lorem ipsum " * 300 + "</p>"          # pushes what follows past the first 1,500 bytes
DEAD = "exampel-typo.com"
MAIL = f'<a href="mailto:info@{DEAD}">mail</a>'
NOINDEX = '<meta name="robots" content="noindex">'


def run(site, resolver=no_dns, recheck=None, recheck_targets=None, **over):
    extra = {}
    if recheck:
        extra["recheck"] = recheck
    if recheck_targets:
        extra["recheck_targets"] = recheck_targets
    res = crawl.run_sites(config(site, **over), resolver=resolver, **extra)
    return res, res["sites"][0]


def nx(domain):
    return {"domain": domain, "checked_at": "2026-01-01T00:00:00Z", "dns": "NXDOMAIN", "a": [], "mx": None,
            "rdap_status": 404, "rdap_url": "https://rdap.verisign.com/com/v1/domain/" + domain}


def dead_only(domain):
    return nx(domain) if domain == DEAD else no_dns(domain)


def cut(body, keep):
    """A route that announces the whole body but sends only its first `keep` bytes."""
    data = body.encode()
    return {"Content-Length": str(len(data))}, data[:keep]


class Base(unittest.TestCase):
    def setUp(self):
        self.site = FixtureSite().healthy()
        self.b = self.site.base

    def tearDown(self):
        self.site.close()

    def row(self, d, rule):
        return next(r for r in d["rows"] if r["key"].startswith(rule))

    def assertNotResolved(self, row):
        self.assertNotEqual(row["state"], "resolved (verified)", row)


class P1BodyShorterThanAnnounced(Base):
    def test_fetch_marks_a_short_body_incomplete(self):
        full = page("About", "About us.", FOOT)
        hd, body = cut(full, 1500)
        self.site.routes["/about/"] = (200, hd, body)
        r = fetch.Fetcher(interval=0).fetch(self.b + "/about/", "t")
        self.assertEqual((r.status, r.error, r.ok), (200, "incomplete", False))
        self.assertIn(f"1500 of {len(full.encode())}", r.error_detail)

    def test_page_cut_mid_transfer_before_the_broken_link(self):
        full = page("About", "About us.", FOOT + '<a href="/gone/">old link</a>')
        self.site.routes["/about/"] = (200, {}, full)
        r1, s1 = run(self.site)
        self.assertIn("broken_internal_link", [f["rule"] for f in s1["findings"]])
        self.site.routes["/about/"] = (200, *cut(full, 1500))
        r2, s2 = run(self.site)
        self.assertEqual(s2["pages"][self.b + "/about/"]["error"], "incomplete")
        row = self.row(diff.compare(r1, r2), "broken_internal_link")
        self.assertEqual(row["state"], "not verified")
        self.assertIn("announced length", row["reason"])

    def test_page_cut_mid_transfer_before_the_email_link(self):
        full = page("About", "About us.", FOOT + MAIL)
        self.site.routes["/about/"] = (200, {}, full)
        r1, _ = run(self.site, resolver=nx)
        self.site.routes["/about/"] = (200, *cut(full, 1500))
        r2, _ = run(self.site, resolver=nx)
        row = self.row(diff.compare(r1, r2), "mailto_dead_domain")
        self.assertEqual(row["state"], "not verified")
        self.assertIn("announced length", row["reason"])

    def test_sitemap_cut_mid_transfer_is_incomplete(self):
        b = self.b
        for i in range(60):
            self.site.routes[f"/p{i}/"] = (200, {}, page(f"P{i}", "d"))
        self.site.routes["/hidden/"] = (200, {}, page("Hidden", "x", head=NOINDEX))
        sm = urlset([f"{b}/", f"{b}/about/"] + [f"{b}/p{i}/" for i in range(60)] + [f"{b}/hidden/"])
        self.site.routes["/sitemap.xml"] = (200, {"Content-Type": "application/xml"}, sm)
        r1, s1 = run(self.site)
        self.assertIn("noindex_in_sitemap", [f["rule"] for f in s1["findings"]])
        self.site.routes["/sitemap.xml"] = (200, *cut(sm, len(sm) // 2))
        r2, s2 = run(self.site)
        self.assertFalse(s2["sitemap"]["complete"])
        self.assertTrue(any("announced length" in i for i in s2["sitemap"]["incomplete"]))
        row = self.row(diff.compare(r1, r2), "noindex_in_sitemap")
        self.assertEqual(row["state"], "not verified")


class P2NotASitemap(Base):
    def setUp(self):
        super().setUp()
        b = self.b
        self.site.routes["/sitemap.xml"] = (200, {}, index([f"{b}/sm-pages.xml", f"{b}/sm-hidden.xml"]))
        self.site.routes["/sm-pages.xml"] = (200, {}, urlset([f"{b}/", f"{b}/about/"]))
        self.site.routes["/sm-hidden.xml"] = (200, {}, urlset([f"{b}/hidden/"]))
        self.site.routes["/hidden/"] = (200, {}, page("Hidden", "x", head=NOINDEX))
        self.r1, s1 = run(self.site)
        self.assertIn("noindex_in_sitemap", [f["rule"] for f in s1["findings"]])

    def check(self, route):
        self.site.routes["/sm-hidden.xml"] = route
        r2, s2 = run(self.site)
        self.assertFalse(s2["sitemap"]["complete"])
        self.assertTrue(any("sm-hidden.xml" in i for i in s2["sitemap"]["incomplete"]))
        self.assertEqual(self.row(diff.compare(self.r1, r2), "noindex_in_sitemap")["state"], "not verified")

    def test_child_answers_200_with_an_html_page(self):
        self.check((200, {}, page("Just a moment...", "x")))

    def test_child_answers_200_with_gzip_bytes(self):
        self.check((200, {"Content-Type": "application/x-gzip"}, gzip.compress(urlset([f"{self.b}/hidden/"]).encode())))

    def test_root_sitemap_answers_200_with_an_html_page(self):
        self.site.routes["/sitemap.xml"] = (200, {}, page("Just a moment...", "x"))
        r2, s2 = run(self.site)
        self.assertFalse(s2["sitemap"]["complete"])
        self.assertNotIn("sitemap", s2["completed_checks"])
        self.assertEqual(self.row(diff.compare(self.r1, r2), "noindex_in_sitemap")["state"], "not verified")


class P3SeveralRecipients(Base):
    def setUp(self):
        super().setUp()
        self.site.routes["/about/"] = (200, {}, page("About", "About us.", MAIL))
        self.r1, _ = run(self.site, resolver=dead_only)

    def check(self, href):
        self.site.routes["/about/"] = (200, {}, page("About", "About us.", f'<a href="{href}">mail</a>'))
        r2, s2 = run(self.site, resolver=dead_only)
        self.assertIn(DEAD, s2["mail_domains"])
        f = next(f for f in s2["findings"] if f["rule"] == "mailto_dead_domain")
        self.assertEqual(f["pages"], [self.b + "/about/"])
        self.assertIn(f"info@{DEAD}", f["title"])
        self.assertNotIn("sales@", f["title"])
        self.assertEqual(self.row(diff.compare(self.r1, r2), "mailto_dead_domain")["state"], "still present")
        # diff alone, on a later run without the finding (as a run where the lookup was not conclusive)
        s2["findings"] = [x for x in s2["findings"] if x["rule"] != "mailto_dead_domain"]
        s2["mail_domains"].pop(DEAD)
        self.assertNotResolved(self.row(diff.compare(self.r1, r2), "mailto_dead_domain"))

    def test_comma_dead_first(self):
        self.check(f"mailto:info@{DEAD},sales@example.com")

    def test_semicolon_dead_first(self):
        self.check(f"mailto:info@{DEAD};sales@example.com")

    def test_encoded_comma_and_cc(self):
        self.check(f"mailto:info@{DEAD}%2Csales@example.com?subject=Hi")
        self.check(f"mailto:sales@example.com?cc=info@{DEAD}")

    def test_dead_address_gone_from_every_recipient_is_resolved(self):
        self.site.routes["/about/"] = (200, {}, page("About", "About us.", '<a href="mailto:a@example.com,b@example.org">m</a>'))
        r2, _ = run(self.site, resolver=dead_only)
        self.assertEqual(self.row(diff.compare(self.r1, r2), "mailto_dead_domain")["state"], "resolved (verified)")


class P4FixedOnlyOnAGet(Base):
    def setUp(self):
        super().setUp()
        self.site.routes["/about/"] = (200, {}, page("About", "About us.", '<a href="/gone/">x</a>'))
        self.r1, s1 = run(self.site)
        self.target = self.b + "/gone/"
        self.assertIn("broken_internal_link", [f["rule"] for f in s1["findings"]])

    def test_head_200_get_404_is_not_resolved(self):
        self.site.routes["/gone/"] = lambda h, m: (200, {}, "") if m == "HEAD" else (404, {}, page("Not found"))
        r2, s2 = run(self.site)
        self.assertEqual(s2["links"]["status"][self.target]["method"], "HEAD")
        row = self.row(diff.compare(self.r1, r2), "broken_internal_link")
        self.assertEqual(row["state"], "not verified")
        self.assertIn("GET", row["reason"])

    def test_recheck_reads_the_old_target_with_a_get(self):
        self.site.routes["/gone/"] = lambda h, m: (200, {}, "") if m == "HEAD" else (404, {}, page("Not found"))
        r2, s2 = run(self.site, recheck_targets=[self.target])
        self.assertEqual(s2["links"]["status"][self.target]["method"], "GET")
        self.assertEqual(self.row(diff.compare(self.r1, r2), "broken_internal_link")["state"], "still present")
        self.site.routes["/gone/"] = (200, {}, page("Back", "x"))
        r3, _ = run(self.site, recheck_targets=[self.target])
        self.assertEqual(self.row(diff.compare(self.r1, r3), "broken_internal_link")["state"], "resolved (verified)")

    def test_cli_recheck_passes_the_old_targets(self):
        import json
        from sitecheck import __main__ as cli
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "r1.json")
            with open(p, "w") as fh:
                json.dump(self.r1, fh)
            self.assertEqual(cli._recheck_urls([p])[1], [self.target])


class P5OnlyA200IsAFullRead(Base):
    def setUp(self):
        super().setUp()
        self.site.routes["/about/"] = (200, {}, page("About", None))
        self.r1, s1 = run(self.site)
        self.assertIn("description_missing", [f["rule"] for f in s1["findings"]])

    def test_203_still_without_description(self):
        self.site.routes["/about/"] = (203, {}, page("About", None))
        r2, _ = run(self.site)
        row = self.row(diff.compare(self.r1, r2), "description_missing")
        self.assertEqual(row["state"], "not verified")
        self.assertIn("203", row["reason"])

    def test_206_partial_content(self):
        self.site.routes["/about/"] = (206, {}, page("About", None))
        r2, _ = run(self.site)
        self.assertEqual(self.row(diff.compare(self.r1, r2), "description_missing")["state"], "not verified")


def _plain_site(domain, http):
    site = {"domain": domain, "start": f"https://{domain}/", "pages": {}, "completed_checks": ["http_redirect"],
            "https": {"checked": True, "http": http}}
    site["findings"] = rules.evaluate(site, {})
    return {"started_at": "2026-01-01T00:00:00Z", "sites": [site]}


class P6RedirectMustReachHttps(unittest.TestCase):
    """diff alone, on the record `_https` writes; the next class does the same over real sockets."""
    D = "example.test"

    def state(self, status, location):
        r1 = _plain_site(self.D, {"url": f"http://{self.D}/", "status": 200, "location": None, "at": "x"})
        self.assertIn("http_not_redirected", [f["rule"] for f in r1["sites"][0]["findings"]])
        r2 = _plain_site(self.D, {"url": f"http://{self.D}/", "status": status, "location": location, "at": "x"})
        return next(r for r in diff.compare(r1, r2)["rows"] if r["key"].startswith("http_not_redirected"))

    def test_redirect_to_another_plain_http_address(self):
        row = self.state(301, f"http://{self.D}/home-plain/")
        self.assertEqual(row["state"], "not verified")
        self.assertIn("https://", row["reason"])

    def test_relative_redirect_stays_on_http(self):
        self.assertEqual(self.state(301, "/home/")["state"], "not verified")

    def test_redirect_to_https_of_another_domain(self):
        self.assertEqual(self.state(301, "https://other.test/")["state"], "not verified")

    def test_redirect_to_https_of_the_site_or_a_subdomain(self):
        self.assertEqual(self.state(301, f"https://{self.D}/")["state"], "resolved (verified)")
        self.assertEqual(self.state(308, f"https://www.{self.D}/")["state"], "resolved (verified)")


@unittest.skipUnless(shutil.which("openssl"), "openssl is needed to make a local test certificate")
class P6OverRealSockets(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        cert, key = os.path.join(self.tmp.name, "cert.pem"), os.path.join(self.tmp.name, "key.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert,
                        "-days", "2", "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"],
                       check=True, capture_output=True)
        self.env = mock.patch.dict(os.environ, {"SSL_CERT_FILE": cert})
        self.env.start()
        self.site = FixtureSite(tls=(cert, key)).healthy()
        self.plain = FixtureSite()          # stands for port 80, which a test cannot bind
        real_get = crawl.SiteRun.get
        port80 = "http://127.0.0.1/"
        self.get = mock.patch.object(crawl.SiteRun, "get", lambda s, url, *a, **k: real_get(
            s, url.replace(port80, self.plain.base + "/") if url.startswith(port80) else url, *a, **k))
        self.get.start()

    def tearDown(self):
        self.get.stop()
        self.env.stop()
        self.site.close()
        self.plain.close()
        self.tmp.cleanup()

    def test_301_to_plain_http_does_not_close_the_finding(self):
        self.plain.routes["/"] = (200, {}, page("Plain", "x"))
        r1, s1 = run(self.site)
        self.assertEqual(s1["https"]["http"]["status"], 200)
        self.assertIn("http_not_redirected", [f["rule"] for f in s1["findings"]])
        self.plain.routes["/"] = (301, {"Location": "http://127.0.0.1/home-plain/"}, "")
        r2, _ = run(self.site)
        row = next(r for r in diff.compare(r1, r2)["rows"] if r["key"].startswith("http_not_redirected"))
        self.assertEqual(row["state"], "not verified")
        self.plain.routes["/"] = (301, {"Location": self.site.base + "/"}, "")
        r3, _ = run(self.site)
        row = next(r for r in diff.compare(r1, r3)["rows"] if r["key"].startswith("http_not_redirected"))
        self.assertEqual(row["state"], "resolved (verified)")


if __name__ == "__main__":
    unittest.main()
