"""Tests that try to break the checker against synthetic sites on 127.0.0.1."""
import json
import re
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from sitecheck import crawl, diff, report
from tests.fixture_server import FixtureSite, config, index, no_dns, page, slow, urlset

ROOT = Path(__file__).resolve().parents[1]


def run(site, resolver=no_dns, **over):
    res = crawl.run_sites(config(site, **over), resolver=resolver)
    return res, res["sites"][0]


def rules_of(s):
    return [f["rule"] for f in s["findings"]]


class Base(unittest.TestCase):
    def setUp(self):
        self.site = FixtureSite()

    def tearDown(self):
        self.site.close()


class HealthyAndLimited(Base):
    def test_healthy_site_has_no_finding(self):
        _, s = run(self.site.healthy())
        self.assertEqual(s["findings"], [])
        self.assertEqual(s["status"]["label"], "No confirmed issue on checked pages")

    def test_no_jsonld_and_foreign_canonical_are_not_defects(self):
        self.site.healthy()
        self.site.routes["/about/"] = (200, {}, page("About", "About us.", head='<link rel="canonical" href="/products/">'))
        _, s = run(self.site)
        self.assertEqual(s["findings"], [])
        self.assertTrue(s["pages"][self.site.base + "/about/"]["canonical"].endswith("/products/"))

    def test_unreachable_site_is_not_called_down(self):
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        res = crawl.run_sites({"interval": 0, "timeout": 1, "site": [{"domain": "127.0.0.1", "start": f"http://127.0.0.1:{port}/"}]},
                              resolver=no_dns)
        s = res["sites"][0]
        self.assertEqual(s["status"]["label"], "Could not verify")
        self.assertIn("measurement limited", s["status"]["reason"])
        self.assertNotIn("down", json.dumps(s["status"]).lower())

    def test_timeout_is_measurement_limited(self):
        self.site.healthy()
        self.site.routes["/"] = slow(2.5)
        _, s = run(self.site)
        self.assertEqual(s["status"]["label"], "Could not verify")
        self.assertIn("timeout", s["status"]["reason"])

    def test_403_home_is_measurement_limited(self):
        self.site.healthy()
        self.site.routes["/"] = (403, {}, "blocked by firewall")
        _, s = run(self.site)
        self.assertEqual(s["status"]["label"], "Could not verify")
        self.assertNotIn("home_error", rules_of(s))

    def test_503_home_is_measurement_limited(self):
        self.site.healthy()
        self.site.routes["/"] = (503, {"Retry-After": "3600"}, "<title>Your access to this site has been limited</title>")
        _, s = run(self.site)
        self.assertEqual(s["status"]["label"], "Could not verify")
        self.assertNotIn("home_error", rules_of(s))
        self.assertIn("access to this site has been limited", s["status"]["reason"])

    def test_500_home_is_a_defect(self):
        self.site.healthy()
        self.site.routes["/"] = (500, {}, "fatal error")
        _, s = run(self.site)
        self.assertEqual(s["findings"][0]["rule"], "home_error")

    def test_429_backs_off_then_succeeds(self):
        self.site.healthy()
        calls = {"n": 0}

        def flaky(h, m):
            calls["n"] += 1
            return (429, {"Retry-After": "0"}, "slow down") if calls["n"] == 1 else (200, {}, page("About", "About us."))
        self.site.routes["/about/"] = flaky
        _, s = run(self.site)
        self.assertEqual(s["pages"][self.site.base + "/about/"]["status"], 200)
        self.assertEqual(s["findings"], [])


class Redirects(Base):
    def test_redirect_loop(self):
        self.site.healthy()
        self.site.routes["/"] = (301, {"Location": "/a"}, "")
        self.site.routes["/a"] = (302, {"Location": "/"}, "")
        _, s = run(self.site)
        self.assertEqual(s["home"]["outcome"], "loop")
        self.assertEqual(s["findings"][0]["rule"], "home_redirect_loop")
        self.assertEqual(len(s["home"]["chain"]), 2)

    def test_redirect_out_of_scope_is_not_followed(self):
        self.site.healthy()
        self.site.routes["/"] = (301, {"Location": f"http://localhost:{self.site.port}/"}, "")
        _, s = run(self.site)
        self.assertEqual(s["home"]["outcome"], "left_scope")
        self.assertFalse([h for _, _, h in self.site.log if h.startswith("localhost")])


class RobotsRespected(Base):
    def test_robots_disallow_all_fetches_nothing_else(self):
        self.site.healthy()
        self.site.routes["/robots.txt"] = (200, {"Content-Type": "text/plain"}, "User-agent: *\nDisallow: /\n")
        _, s = run(self.site)
        self.assertEqual(self.site.paths(), ["/robots.txt"])
        self.assertIn("robots_blocks_all", rules_of(s))

    def test_robots_server_error_means_disallow_all(self):
        self.site.healthy()
        self.site.routes["/robots.txt"] = (503, {}, "maintenance")
        _, s = run(self.site)
        self.assertEqual(self.site.paths(), ["/robots.txt"])
        self.assertEqual(s["status"]["label"], "Could not verify")

    def test_robots_404_allows_crawl(self):
        self.site.healthy()
        del self.site.routes["/robots.txt"]
        _, s = run(self.site)
        self.assertIn("/about/", self.site.paths())
        self.assertEqual(s["robots"]["outcome"], "absent (crawl allowed)")

    def test_action_links_are_never_requested(self):
        self.site.healthy()
        self.site.routes["/"] = (200, {}, page("Home", "Home page.",
            '<a href="/my-account/customer-logout/">Out</a><a href="/?add-to-cart=5">Add</a>'
            '<a href="/page/?action=delete">Del</a><a href="/wp-admin/">Admin</a><a href="/wp-login.php">Login</a>'
            '<a href="/cart/">Cart</a><a href="/about/">About</a>'))
        run(self.site)
        hit = " ".join(self.site.paths())
        for bad in ("logout", "add-to-cart", "action=", "wp-admin", "wp-login", "/cart/"):
            self.assertNotIn(bad, hit)


    def test_firewall_refusals_stop_the_crawl(self):
        self.site.healthy()
        b = self.site.base
        self.site.routes["/sitemap.xml"] = (200, {}, urlset([f"{b}/p{i}/" for i in range(50)]))
        for i in range(50):
            self.site.routes[f"/p{i}/"] = (503, {"Retry-After": "3600"}, "<title>Your access to this site has been limited</title>")
        _, s = run(self.site)
        self.assertLess(len(self.site.log), 12)
        self.assertEqual(s["status"]["label"], "Could not verify")
        self.assertIn("access to this site has been limited", s["status"]["reason"])
        self.assertNotIn("sitemap_non200", rules_of(s))
        self.assertNotIn("broken_internal_link", rules_of(s))

    def test_robots_503_reason_quotes_the_page(self):
        self.site.healthy()
        self.site.routes["/robots.txt"] = (503, {}, "<title>Your access to this site has been limited by the site owner</title>")
        _, s = run(self.site)
        self.assertIn("HTTP 503", s["status"]["reason"])
        self.assertIn("limited by the site owner", s["status"]["reason"])


class Sitemaps(Base):
    def test_giant_sitemap_is_capped_and_marked_incomplete(self):
        self.site.healthy()
        b = self.site.base
        self.site.routes["/sitemap.xml"] = (200, {"Content-Type": "application/xml"}, urlset([f"{b}/p{i}/" for i in range(20000)]))
        res = crawl.run_sites(config(self.site, max_sitemap_urls=1000, max_pages=5, max_link_checks=5), resolver=no_dns)
        s = res["sites"][0]
        self.assertEqual(s["sitemap"]["url_count"], 1000)
        self.assertTrue(any("1000 sitemap URLs" in m for m in s["incomplete"]))
        self.assertTrue(any("page cap" in m for m in s["incomplete"]))
        self.assertLess(len(self.site.log), 30)

    def test_recursive_sitemap_index_terminates(self):
        self.site.healthy()
        b = self.site.base
        self.site.routes["/robots.txt"] = (200, {}, f"User-agent: *\nSitemap: {b}/idx.xml\n")
        self.site.routes["/idx.xml"] = (200, {}, index([f"{b}/idx.xml", f"{b}/idx2.xml"]))
        self.site.routes["/idx2.xml"] = (200, {}, index([f"{b}/idx.xml", f"{b}/sitemap.xml"]))
        _, s = run(self.site)
        self.assertEqual(self.site.paths().count("/idx.xml"), 1)
        self.assertEqual(s["sitemap"]["url_count"], 3)
        self.assertTrue(any("repeated reference" in m for m in s["sitemap"]["ignored"]))

    def test_sitemap_missing_reports_where_it_looked(self):
        self.site.healthy()
        self.site.routes["/robots.txt"] = (200, {}, "User-agent: *\nDisallow:\n")
        del self.site.routes["/sitemap.xml"]
        _, s = run(self.site)
        f = next(f for f in s["findings"] if f["rule"] == "sitemap_not_found")
        self.assertIn("/sitemap_index.xml", f["title"])
        self.assertEqual(f["level"], "improvement")

    def test_refused_sitemap_is_not_called_missing(self):
        self.site.healthy()
        self.site.routes["/sitemap.xml"] = (503, {}, "busy")
        _, s = run(self.site)
        self.assertNotIn("sitemap_not_found", rules_of(s))

    def test_sitemap_redirect_entries(self):
        self.site.healthy()
        b = self.site.base
        self.site.routes["/sitemap.xml"] = (200, {}, urlset([f"{b}/", f"{b}/about/", f"{b}/old/"]))
        self.site.routes["/old/"] = (301, {"Location": "/about/"}, "")
        _, s = run(self.site)
        f = next(f for f in s["findings"] if f["rule"] == "sitemap_non200")
        self.assertIn("/old/", f["evidence"][0]["text"])


class Findings(Base):
    def test_head_refused_then_get_ok_is_not_broken(self):
        self.site.healthy()
        self.site.routes["/"] = (200, {}, page("Home", "Home page.", '<a href="/doc/">Doc</a>'))
        self.site.routes["/doc/"] = lambda h, m: (405, {}, "") if m == "HEAD" else (200, {}, page("Doc", "Doc."))
        _, s = run(self.site)
        self.assertNotIn("broken_internal_link", rules_of(s))
        self.assertEqual(s["links"]["status"][self.site.base + "/doc/"]["status"], 200)

    def test_broken_link_has_html_evidence(self):
        self.site.healthy()
        self.site.routes["/about/"] = (200, {}, page("About", "About us.", '<p>See <a href="/gone/">our parts list</a></p>'))
        _, s = run(self.site)
        f = next(f for f in s["findings"] if f["rule"] == "broken_internal_link")
        self.assertEqual(f["page"], self.site.base + "/about/")
        self.assertIn("our parts list", f["evidence"][0]["text"])
        self.assertEqual(s["status"]["label"], "Fix first")

    def test_mail_domain_not_registered(self):
        self.site.healthy()
        self.site.routes["/about/"] = (200, {}, page("About", "About us.", '<a href="mailto:info@exampel-typo.com">info@exampel-typo.com</a>'))

        def resolver(d):
            return {"domain": d, "checked_at": "2026-01-01T00:00:00Z", "dns": "NXDOMAIN", "a": [], "mx": None,
                    "rdap_status": 404, "rdap_url": "https://rdap.verisign.com/com/v1/domain/" + d}
        _, s = run(self.site, resolver=resolver)
        f = s["findings"][0]
        self.assertEqual(f["rule"], "mailto_dead_domain")
        self.assertIn("no registration on record", f["title"])
        self.assertIn("mailto:info@exampel-typo.com", f["evidence"][0]["text"])
        self.assertIn("NXDOMAIN", f["evidence"][1]["text"])

    def test_noindex_listed_in_sitemap_is_flagged_for_confirmation(self):
        self.site.healthy()
        self.site.routes["/products/"] = (200, {"X-Robots-Tag": "noindex"}, page("Products", "Our products."))
        _, s = run(self.site)
        f = next(f for f in s["findings"] if f["rule"] == "noindex_in_sitemap")
        self.assertTrue(f["confirm_with_team"])

    def test_noindex_page_outside_sitemap_is_fine(self):
        self.site.healthy()
        self.site.routes["/about/"] = (200, {}, page("About", "About us.", '<a href="/private/">x</a>'))
        self.site.routes["/private/"] = (200, {}, page("Private", "P.", head='<meta name="robots" content="noindex">'))
        _, s = run(self.site)
        self.assertEqual(s["findings"], [])

    def test_order_pages_open_to_indexing(self):
        self.site.healthy()
        b = self.site.base
        self.site.routes["/sitemap.xml"] = (200, {}, urlset([f"{b}/", f"{b}/order_status/cc-declined/"]))
        self.site.routes["/order_status/cc-declined/"] = (200, {}, page("CC Declined", "x"))
        _, s = run(self.site)
        self.assertIn("transactional_indexable", rules_of(s))

    def test_missing_description_is_only_an_improvement(self):
        self.site.healthy()
        self.site.routes["/about/"] = (200, {}, page("About", None))
        _, s = run(self.site)
        self.assertEqual(rules_of(s), ["description_missing"])
        self.assertEqual(s["status"]["label"], "Improvement")


    def test_cloudflare_protected_email_is_decoded_and_checked(self):
        self.site.healthy()
        key = 0x42
        enc = bytes([key]) + bytes(c ^ key for c in b"sales@exampel-typo.com")
        hexs = enc.hex()
        self.site.routes["/about/"] = (200, {}, page("About", "About us.",
            f'<a href="/cdn-cgi/l/email-protection#{hexs}"><span class="__cf_email__" data-cfemail="{hexs}">[email protected]</span></a>'))

        def resolver(d):
            return {"domain": d, "checked_at": "2026-01-01T00:00:00Z", "dns": "NXDOMAIN", "a": [], "mx": [], "rdap_status": 404}
        _, s = run(self.site, resolver=resolver)
        self.assertNotIn("/cdn-cgi/", " ".join(self.site.paths()))
        f = s["findings"][0]
        self.assertEqual(f["rule"], "mailto_dead_domain")
        self.assertIn("sales@exampel-typo.com", f["title"])
        self.assertIn("decodes to sales@exampel-typo.com", f["evidence"][0]["text"])


class Diff(Base):
    def test_identical_runs_give_zero_new(self):
        self.site.healthy()
        self.site.routes["/about/"] = (200, {}, page("About", "About us.", '<a href="/gone/">x</a>'))
        r1, _ = run(self.site)
        r2, _ = run(self.site)
        d = diff.compare(r1, r2)
        self.assertEqual(d["counts"]["new"], 0)
        self.assertEqual(d["counts"]["still present"], 1)

    def test_check_impossible_later_is_not_verified(self):
        self.site.healthy()
        self.site.routes["/about/"] = (200, {}, page("About", "About us.", '<a href="/gone/">x</a>'))
        r1, _ = run(self.site)
        self.site.routes["/about/"] = (429, {"Retry-After": "0"}, "")
        r2, _ = run(self.site)
        d = diff.compare(r1, r2)
        self.assertEqual(d["counts"]["resolved (verified)"], 0)
        self.assertEqual(d["counts"]["not verified"], 1)

    def test_fixed_link_is_resolved_verified(self):
        self.site.healthy()
        self.site.routes["/about/"] = (200, {}, page("About", "About us.", '<a href="/gone/">x</a>'))
        r1, _ = run(self.site)
        self.site.routes["/gone/"] = (200, {}, page("Back", "Back again."))
        r2, _ = run(self.site)            # the target was only checked with a HEAD: not enough to call it fixed
        self.assertEqual(diff.compare(r1, r2)["counts"]["not verified"], 1)
        res = crawl.run_sites(config(self.site), resolver=no_dns, recheck_targets=[self.site.base + "/gone/"])
        d = diff.compare(r1, res)         # --recheck: the old target read with a GET
        self.assertEqual(d["counts"]["resolved (verified)"], 1)


    def test_page_that_disappears_is_not_verified(self):
        self.site.healthy()
        self.site.routes["/about/"] = (200, {}, page("About", None))
        r1, _ = run(self.site)
        self.site.routes["/about/"] = (404, {}, page("Gone", "x"))
        r2, _ = run(self.site)
        d = diff.compare(r1, r2)
        row = next(x for x in d["rows"] if x["key"].startswith("description_missing"))
        self.assertEqual(row["state"], "not verified")

    def test_redirect_dropped_from_sitemap_is_resolved(self):
        self.site.healthy()
        b = self.site.base
        self.site.routes["/sitemap.xml"] = (200, {}, urlset([f"{b}/", f"{b}/old/"]))
        self.site.routes["/old/"] = (301, {"Location": "/about/"}, "")
        r1, _ = run(self.site)
        self.site.routes["/sitemap.xml"] = (200, {}, urlset([f"{b}/", f"{b}/about/"]))
        r2, _ = run(self.site)
        d = diff.compare(r1, r2)
        self.assertEqual(d["counts"]["resolved (verified)"], 1)


class ReportAndCli(Base):
    def test_script_in_evidence_is_escaped(self):
        self.site.healthy()
        self.site.routes["/about/"] = (200, {}, page("About", "About us.", '<script>alert(1)</script><a href="/gone/">x</a>'))
        r, _ = run(self.site)
        f = r["sites"][0]["findings"][0]
        self.assertIn("<script>", f["evidence"][0]["text"])
        out = report.render(r)
        self.assertNotIn("<script>alert", out)
        self.assertIn("&lt;script&gt;alert", out)

    def test_no_money_language_in_output(self):
        self.site.healthy()
        self.site.routes["/about/"] = (200, {}, page("About", None, '<a href="/gone/">x</a>'))
        r, _ = run(self.site)
        text = json.dumps(r["sites"][0]["findings"]) + report.render(r)
        self.assertIsNone(re.search(r"\b(cost|costly|lost|revenue)\b", text, re.I))

    def cli(self, *args):
        return subprocess.run([sys.executable, "-m", "sitecheck", *args], cwd=ROOT, capture_output=True, text=True)

    def test_cli_errors_are_clean(self):
        self.assertEqual(self.cli().returncode, 2)
        self.assertEqual(self.cli("run", "examples/sites.example.toml").returncode, 2)  # --out missing
        p = self.cli("run", "nope.toml", "--out", "x.json")
        self.assertIn("config file not found", p.stderr)
        p = self.cli("diff", "a.json")
        self.assertEqual(p.returncode, 2)
        with tempfile.TemporaryDirectory() as d:
            bad = Path(d) / "c.toml"
            bad.write_text('concurrency = 3\n[[site]]\ndomain = "example.com"\n')
            self.assertIn("1 or 2", self.cli("run", str(bad), "--out", str(Path(d) / "o.json")).stderr)
            bad.write_text('interval = 0.1\n[[site]]\ndomain = "example.com"\n')
            self.assertIn("refused", self.cli("run", str(bad), "--out", str(Path(d) / "o.json")).stderr)
            bad.write_text("interval = 1\n")
            self.assertIn("at least one", self.cli("run", str(bad), "--out", str(Path(d) / "o.json")).stderr)

    def test_cli_end_to_end_on_local_site(self):
        self.site.healthy()
        self.site.routes["/about/"] = (200, {}, page("About", "About us.", '<a href="/gone/">x</a>'))
        with tempfile.TemporaryDirectory() as d:
            cfg = Path(d) / "c.toml"
            cfg.write_text(f'interval = 0\nallow_fast_local = true\ntimeout = 2\n[[site]]\ndomain = "127.0.0.1"\nstart = "{self.site.base}/"\n')
            a, b = Path(d) / "a.json", Path(d) / "b.json"
            self.assertEqual(self.cli("run", str(cfg), "--out", str(a)).returncode, 0)
            self.assertEqual(self.cli("run", str(cfg), "--out", str(b)).returncode, 0)
            p = self.cli("diff", str(a), str(b))
            self.assertIn("new: 0", p.stdout)
            p = self.cli("report", str(a), "--out", str(Path(d) / "r.html"))
            self.assertEqual(p.returncode, 0)


if __name__ == "__main__":
    unittest.main()
