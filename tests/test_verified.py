"""'resolved (verified)' must rest on a positive re-check, never on a measurement that failed.
Plus the wording rules: journeys by path token, Yoast advice only where Yoast is seen,
HEAD 404 confirmed by GET, registry lookups that prove what they claim."""
import unittest
from unittest import mock

from sitecheck import crawl, diff, dnscheck, rules
from tests.fixture_server import FixtureSite, config, index, no_dns, page, urlset


def run(site, resolver=no_dns, **over):
    res = crawl.run_sites(config(site, **over), resolver=resolver)
    return res, res["sites"][0]


def nx(domain):
    return {"domain": domain, "checked_at": "2026-01-01T00:00:00Z", "dns": "NXDOMAIN", "a": [], "mx": None,
            "rdap_status": 404, "rdap_url": "https://rdap.verisign.com/com/v1/domain/" + domain}


def dns_down(domain):
    return {"domain": domain, "checked_at": "2026-01-01T00:00:00Z", "dns": "error", "a": None, "mx": None,
            "rdap_status": None}


class Base(unittest.TestCase):
    def setUp(self):
        self.site = FixtureSite()

    def tearDown(self):
        self.site.close()

    def state_of(self, d, rule):
        return next(r for r in d["rows"] if r["key"].startswith(rule))["state"]


class FalseResolutions(Base):
    def test_mail_lookup_failure_is_not_resolved(self):
        self.site.healthy()
        self.site.routes["/about/"] = (200, {}, page("About", "About us.", '<a href="mailto:info@exampel-typo.com">mail</a>'))
        r1, s1 = run(self.site, resolver=nx)
        self.assertIn("mailto_dead_domain", [f["rule"] for f in s1["findings"]])
        r2, s2 = run(self.site, resolver=dns_down)          # same page, same link, lookup failed
        self.assertNotIn("mail_domains", s2["completed_checks"])
        self.assertEqual(self.state_of(diff.compare(r1, r2), "mailto_dead_domain"), "not verified")

    def test_mail_link_really_corrected_is_resolved(self):
        self.site.healthy()
        self.site.routes["/about/"] = (200, {}, page("About", "About us.", '<a href="mailto:info@exampel-typo.com">mail</a>'))
        r1, _ = run(self.site, resolver=nx)
        self.site.routes["/about/"] = (200, {}, page("About", "About us.", '<a href="mailto:info@example.com">mail</a>'))
        r2, _ = run(self.site, resolver=no_dns)
        self.assertEqual(self.state_of(diff.compare(r1, r2), "mailto_dead_domain"), "resolved (verified)")

    def test_link_target_now_refused_is_not_resolved(self):
        self.site.healthy()
        b = self.site.base
        self.site.routes["/sitemap.xml"] = (200, {}, urlset([f"{b}/", f"{b}/about/", f"{b}/x/"]))
        self.site.routes["/about/"] = (200, {}, page("About", "About us.", '<a href="/x/">x</a>'))
        self.site.routes["/x/"] = (404, {}, page("Gone"))
        r1, s1 = run(self.site)
        self.assertIn("broken_internal_link", [f["rule"] for f in s1["findings"]])
        self.site.routes["/x/"] = (403, {}, "blocked")      # still linked, now refused: nothing proven
        r2, s2 = run(self.site)
        self.assertTrue(s2["links"]["status"][b + "/x/"].get("limited"))
        self.assertEqual(self.state_of(diff.compare(r1, r2), "broken_internal_link"), "not verified")

    def test_sitemap_child_that_fails_is_not_resolved(self):
        self.site.healthy()
        b = self.site.base
        self.site.routes["/robots.txt"] = (200, {}, f"User-agent: *\nSitemap: {b}/idx.xml\n")
        self.site.routes["/idx.xml"] = (200, {}, index([f"{b}/a.xml", f"{b}/b.xml"]))
        self.site.routes["/a.xml"] = (200, {}, urlset([f"{b}/", f"{b}/about/"]))
        self.site.routes["/b.xml"] = (200, {}, urlset([f"{b}/old/"]))
        self.site.routes["/old/"] = (301, {"Location": "/about/"}, "")
        r1, s1 = run(self.site)
        self.assertIn("sitemap_non200", [f["rule"] for f in s1["findings"]])
        self.site.routes["/b.xml"] = (500, {}, "error")       # the branch listing /old/ cannot be read
        r2, s2 = run(self.site)
        self.assertTrue(any("b.xml" in m for m in s2["incomplete"]))
        self.assertEqual(self.state_of(diff.compare(r1, r2), "sitemap_non200"), "not verified")


class BrokenLinksConfirmed(Base):
    def test_head_404_but_get_200_is_not_broken(self):
        self.site.healthy()
        self.site.routes["/about/"] = (200, {}, page("About", "About us.", '<a href="/doc/">Doc</a>'))
        self.site.routes["/doc/"] = lambda h, m: (404, {}, "") if m == "HEAD" else (200, {}, page("Doc", "Doc."))
        _, s = run(self.site)
        self.assertNotIn("broken_internal_link", [f["rule"] for f in s["findings"]])

    def test_broken_link_evidence_names_the_get(self):
        self.site.healthy()
        self.site.routes["/about/"] = (200, {}, page("About", "About us.", '<a href="/gone/">x</a>'))
        _, s = run(self.site)
        f = next(f for f in s["findings"] if f["rule"] == "broken_internal_link")
        self.assertTrue(f["evidence"][1]["text"].startswith("GET "))


class Wording(Base):
    def test_press_inside_decompression_is_not_a_sales_enquiry(self):
        for p in ("/spinal-decompression-research/", "/lumbar-decompression/", "/compressor-parts-list/"):
            self.assertNotEqual(rules.journey_for("https://x.test" + p, "Navigation"), "Sales enquiry", p)
        self.assertEqual(rules.journey_for("https://x.test/request-a-quote/", "Navigation"), "Sales enquiry")
        self.assertEqual(rules.journey_for("https://x.test/contact-us/", "Navigation"), "Sales enquiry")

    def test_no_yoast_advice_where_yoast_is_not_seen(self):
        self.site.healthy()
        b = self.site.base
        self.site.routes["/about/"] = (200, {}, page("Home", None))
        self.site.routes["/sitemap.xml"] = (200, {}, urlset([f"{b}/", f"{b}/about/", f"{b}/thank-you/"]))
        self.site.routes["/thank-you/"] = (200, {}, page("Thanks", None))
        _, s = run(self.site)
        self.assertTrue(s["findings"])
        for f in s["findings"]:
            self.assertNotIn("Yoast", f["fix"] + f["why_first"], f["rule"])

    def test_order_pages_fix_is_page_by_page(self):
        self.site.healthy()
        b = self.site.base
        self.site.routes["/"] = (200, {}, page("Home", "Home.", head="<!-- This site is optimized with the Yoast SEO plugin -->"))
        self.site.routes["/sitemap.xml"] = (200, {}, urlset([f"{b}/", f"{b}/order_status/paid/", f"{b}/thank-you/"]))
        self.site.routes["/order_status/paid/"] = (200, {}, page("Paid", "x"))
        self.site.routes["/thank-you/"] = (200, {}, page("Thanks", "x"))
        _, s = run(self.site)
        f = next(f for f in s["findings"] if f["rule"] == "transactional_indexable")
        self.assertIn("set these specific pages to noindex", f["fix"])
        self.assertNotIn("Content types", f["fix"])
        self.assertNotIn("product pages", f["why_first"])
        self.assertEqual(len(f["pages"]), 2)          # the confirmation page is covered too

    def test_duplicate_title_asks_about_an_alias_first(self):
        self.site.healthy()
        b = self.site.base
        self.site.routes["/sitemap.xml"] = (200, {}, urlset([f"{b}/", f"{b}/home/"]))
        self.site.routes["/home/"] = (200, {}, page("Home", "Home page."))
        _, s = run(self.site)
        f = next(f for f in s["findings"] if f["rule"] == "title_duplicate")
        self.assertIn("intentional alias", f["fix"])
        self.assertNotIn("look identical", f["why_first"])

    def test_theme_taxonomies_in_sitemap_are_excluded_not_retired(self):
        self.site.healthy()
        b = self.site.base
        self.site.routes["/sitemap.xml"] = (200, {}, urlset([f"{b}/", f"{b}/element_category/columns/",
                                                              f"{b}/fusion_tb_category/header/"]))
        self.site.routes["/element_category/columns/"] = (301, {"Location": "/"}, "")
        self.site.routes["/fusion_tb_category/header/"] = (301, {"Location": "/"}, "")
        _, s = run(self.site)
        f = next(f for f in s["findings"] if f["rule"] == "sitemap_non200")
        self.assertIn("exclude", f["fix"])
        self.assertNotIn("retire", f["fix"])
        self.assertIn("redirect", f["title"])
        self.assertNotIn("fail", f["title"])


class Registry(unittest.TestCase):
    def test_com_lookup_goes_to_the_registry_never_rdap_org(self):
        seen = []

        def fake(url, accept, timeout=10):
            seen.append(url)
            if "dns-query" in url:
                return 200, b'{"Status": 3}'
            return 404, b""
        with mock.patch.object(dnscheck, "_get", fake):
            res = dnscheck.resolve("exampel-typo.com")
        self.assertFalse([u for u in seen if "rdap.org" in u])
        self.assertTrue(any(u.startswith("https://rdap.verisign.com/com/v1/domain/") for u in seen))
        self.assertEqual(dnscheck.verdict(res), "not_registered")

    def test_a_404_from_an_unknown_rdap_source_proves_nothing(self):
        res = {"domain": "x.de", "dns": "NXDOMAIN", "a": [], "mx": None, "rdap_status": 404}
        self.assertEqual(dnscheck.verdict(res), "no_mail_route")

    def test_mx_line_never_poses_as_a_measurement_after_nxdomain(self):
        def fake(url, accept, timeout=10):
            return (200, b'{"Status": 3}') if "dns-query" in url else (404, b"")
        with mock.patch.object(dnscheck, "_get", fake):
            res = dnscheck.resolve("exampel-typo.com")
        lines = "\n".join(dnscheck.evidence_lines(res))
        self.assertIn("MX not queried after NXDOMAIN", lines)
        self.assertNotIn("MX: answers", lines)


if __name__ == "__main__":
    unittest.main()
