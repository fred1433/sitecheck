"""The five rules behind "resolved (verified)" (see sitecheck/diff.py), one test class each.
Every test here failed on the version before these rules: each is a false "resolved" that used to pass."""
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from sitecheck import __main__ as cli, crawl, diff
from tests.fixture_server import FixtureSite, config, no_dns, page, urlset


def run(site, resolver=no_dns, recheck=None, **over):
    extra = {"recheck": recheck} if recheck else {}
    res = crawl.run_sites(config(site, **over), resolver=resolver, **extra)
    return res, res["sites"][0]


def nx(domain):
    return {"domain": domain, "checked_at": "2026-01-01T00:00:00Z", "dns": "NXDOMAIN", "a": [], "mx": None,
            "rdap_status": 404, "rdap_url": "https://rdap.verisign.com/com/v1/domain/" + domain}


MAIL = '<a href="mailto:info@exampel-typo.com">mail</a>'


class Base(unittest.TestCase):
    def setUp(self):
        self.site = FixtureSite().healthy()
        self.b = self.site.base

    def tearDown(self):
        self.site.close()

    def row(self, d, rule):
        return next(r for r in d["rows"] if r["key"].startswith(rule))

    def with_order_page(self):
        b = self.b
        self.site.routes["/sitemap.xml"] = (200, {}, urlset([f"{b}/", f"{b}/about/", f"{b}/order_status/paid/"]))
        self.site.routes["/order_status/paid/"] = (200, {}, page("Paid", "x"))
        r1, s1 = run(self.site)
        self.assertIn("transactional_indexable", [f["rule"] for f in s1["findings"]])
        return r1


class I1NoAbsenceIsProof(Base):
    def test_a_redirect_is_not_a_reread_of_the_order_page(self):
        r1 = self.with_order_page()
        self.site.routes["/order_status/paid/"] = (301, {"Location": "/"}, "")   # still in the sitemap
        r2, _ = run(self.site)
        row = self.row(diff.compare(r1, r2), "transactional_indexable")
        self.assertEqual(row["state"], "not verified")
        self.assertIn("301", row["reason"])


class I2WhatWasNotReadIsNotVerified(Base):
    def test_case_b_page_now_disallowed_by_robots(self):
        r1 = self.with_order_page()
        self.site.routes["/robots.txt"] = (200, {}, f"User-agent: *\nDisallow: /order_status/\nSitemap: {self.b}/sitemap.xml\n")
        r2, s2 = run(self.site)
        row = self.row(diff.compare(r1, r2), "transactional_indexable")
        self.assertEqual(row["state"], "not verified")
        self.assertIn("robots.txt", row["reason"])
        self.assertEqual(s2["not_read"].get(self.b + "/order_status/paid/"), "robots.txt disallows it")

    def test_case_d_noindex_page_now_answering_500(self):
        b = self.b
        self.site.routes["/sitemap.xml"] = (200, {}, urlset([f"{b}/", f"{b}/about/", f"{b}/hidden/"]))
        self.site.routes["/hidden/"] = (200, {}, page("Hidden", "x", head='<meta name="robots" content="noindex">'))
        r1, _ = run(self.site)
        self.site.routes["/hidden/"] = (500, {}, "err")
        r2, _ = run(self.site)
        row = self.row(diff.compare(r1, r2), "noindex_in_sitemap")
        self.assertEqual(row["state"], "not verified")
        self.assertIn("500", row["reason"])


class I3SitemapProvesItself(Base):
    def test_case_a_order_page_only_dropped_from_the_sitemap(self):
        r1 = self.with_order_page()
        order = self.b + "/order_status/paid/"
        self.site.routes["/sitemap.xml"] = (200, {}, urlset([f"{self.b}/", f"{self.b}/about/"]))
        r2, s2 = run(self.site)
        self.assertEqual(self.row(diff.compare(r1, r2), "transactional_indexable")["state"], "not verified")
        self.assertTrue(s2["sitemap"]["complete"])
        self.assertEqual(s2["sitemap"]["urls"], [f"{self.b}/", f"{self.b}/about/"])
        # read again on purpose: still open to indexing (and now without a description), so still not verified
        self.site.routes["/order_status/paid/"] = (200, {}, page("Paid", None))
        r3, s3 = run(self.site, recheck=[order])
        self.assertTrue(s3["pages"][order].get("recheck"))
        self.assertNotIn("description_missing", [f["rule"] for f in s3["findings"]])   # judged by diff only
        self.assertEqual(self.row(diff.compare(r1, r3), "transactional_indexable")["state"], "not verified")
        # noindex read on the page: now it is resolved
        self.site.routes["/order_status/paid/"] = (200, {}, page("Paid", "x", head='<meta name="robots" content="noindex">'))
        r4, _ = run(self.site, recheck=[order])
        self.assertEqual(self.row(diff.compare(r1, r4), "transactional_indexable")["state"], "resolved (verified)")


class I4SourcePageReadInFull(Base):
    def test_case_e_page_cut_before_the_email_link(self):
        self.site.routes["/about/"] = (200, {}, page("About", "About us.", MAIL))
        r1, _ = run(self.site, resolver=nx)
        self.site.routes["/about/"] = (200, {}, page("About", "About us.", "x" * 5000 + MAIL))
        r2, s2 = run(self.site, resolver=nx, max_page_bytes=2000)
        self.assertTrue(s2["pages"][self.b + "/about/"]["truncated"])
        row = self.row(diff.compare(r1, r2), "mailto_dead_domain")
        self.assertEqual(row["state"], "not verified")
        self.assertIn("byte cap", row["reason"])

    def test_page_cut_before_the_broken_link(self):
        self.site.routes["/about/"] = (200, {}, page("About", "About us.", '<a href="/gone/">x</a>'))
        r1, _ = run(self.site)
        self.site.routes["/about/"] = (200, {}, page("About", "About us.", "x" * 5000 + '<a href="/gone/">x</a>'))
        r2, _ = run(self.site, max_page_bytes=2000)                        # /gone/ still answers 404
        self.assertEqual(self.row(diff.compare(r1, r2), "broken_internal_link")["state"], "not verified")


class I5NotVerifiedIsCarried(Base):
    def test_not_verified_finding_comes_back_as_still_present_or_resolved(self):
        self.site.routes["/about/"] = (200, {}, page("About", "About us.", MAIL))
        r1, _ = run(self.site, resolver=nx)
        self.site.routes["/about/"] = (500, {}, "err")
        r2, _ = run(self.site, resolver=nx)
        d12 = diff.compare(r1, r2)
        self.assertEqual(self.row(d12, "mailto_dead_domain")["state"], "not verified")
        self.site.routes["/about/"] = (200, {}, page("About", "About us.", MAIL))
        r3, _ = run(self.site, resolver=nx)
        d23 = diff.compare(r2, r3, carried=d12["unverified"])
        self.assertEqual(self.row(d23, "mailto_dead_domain")["state"], "still present")   # never "new"
        self.assertEqual(d23["counts"]["new"], 0)
        self.site.routes["/about/"] = (200, {}, page("About", "About us.", '<a href="mailto:info@example.com">m</a>'))
        r4, _ = run(self.site, resolver=no_dns)
        d24 = diff.compare(r2, r4, carried=d12["unverified"])
        self.assertEqual(self.row(d24, "mailto_dead_domain")["state"], "resolved (verified)")
        self.assertEqual(self.row(diff.compare_series([r1, r2, r4]), "mailto_dead_domain")["state"],
                         "resolved (verified)")
        # the same from the command line: a series of runs, or --carry with a saved diff
        with tempfile.TemporaryDirectory() as tmp:
            paths = []
            for i, r in enumerate((r1, r2, r3), 1):
                paths.append(str(Path(tmp) / f"r{i}.json"))
                Path(paths[-1]).write_text(json.dumps(r))
            out = io.StringIO()
            with redirect_stdout(out):
                cli.main(["diff", *paths])
            self.assertIn("still present", out.getvalue())
            self.assertIn("new: 0", out.getvalue())
            dpath = str(Path(tmp) / "d12.json")
            with redirect_stdout(io.StringIO()):
                cli.main(["diff", paths[0], paths[1], "--out", dpath])
            out = io.StringIO()
            with redirect_stdout(out):
                cli.main(["diff", paths[1], paths[2], "--carry", dpath])
            self.assertIn("new: 0", out.getvalue())


if __name__ == "__main__":
    unittest.main()
