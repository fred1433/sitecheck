import unittest

from sitecheck.robots import Robots


class RobotsTests(unittest.TestCase):
    def test_star_groups_are_merged(self):
        r = Robots.parse("User-agent: *\nDisallow: /wp-admin/\n\nUser-agent: *\nDisallow: /private\nDisallow:\n")
        self.assertFalse(r.allowed("/wp-admin/x"))
        self.assertFalse(r.allowed("/private/a"))
        self.assertTrue(r.allowed("/about/"))

    def test_empty_disallow_allows_everything(self):
        self.assertTrue(Robots.parse("User-agent: *\nDisallow:\n").allowed("/anything"))

    def test_wildcard_and_anchor(self):
        r = Robots.parse("User-agent: *\nDisallow: /*?add-to-cart=\nDisallow: /*.pdf$\n")
        self.assertFalse(r.allowed("/shop/?add-to-cart=12"))
        self.assertFalse(r.allowed("/files/a.pdf"))
        self.assertTrue(r.allowed("/files/a.pdf?x=1"))

    def test_longest_match_and_allow_wins_tie(self):
        r = Robots.parse("User-agent: *\nDisallow: /wp-admin/\nAllow: /wp-admin/admin-ajax.php\nDisallow: /a\nAllow: /a\n")
        self.assertTrue(r.allowed("/wp-admin/admin-ajax.php"))
        self.assertFalse(r.allowed("/wp-admin/options.php"))
        self.assertTrue(r.allowed("/a"))

    def test_specific_agent_group_replaces_star(self):
        r = Robots.parse("User-agent: *\nDisallow: /\n\nUser-agent: sitecheck\nDisallow: /x\n")
        self.assertTrue(r.allowed("/y"))
        self.assertFalse(r.allowed("/x"))

    def test_disallow_all_detected(self):
        self.assertTrue(Robots.parse("User-agent: *\nDisallow: /\n").blocks_everything)
        self.assertFalse(Robots.parse("User-agent: *\nDisallow: /wp-admin/\n").blocks_everything)

    def test_sitemaps_and_comments(self):
        r = Robots.parse("# hello\nUser-agent: * # all\nDisallow: /x # no\nSitemap: https://e.com/s.xml\n")
        self.assertEqual(r.sitemaps, ["https://e.com/s.xml"])
        self.assertFalse(r.allowed("/x"))


if __name__ == "__main__":
    unittest.main()
