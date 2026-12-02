"""Qualification rules: turn raw observations into findings with a fixed severity scale.
Each finding carries its observation, evidence (URL, header or HTML excerpt, timestamp),
a proposed fix, how to verify the fix, and what a later run must re-check to call it resolved."""
from __future__ import annotations

import re
import urllib.parse

from . import dnscheck, pageparse

SEVERITY = {
    1: "Site or home page unavailable",
    2: "Certificate or crawler access broken",
    3: "Contact path broken, or indexing signals in conflict",
    4: "Broken internal link or plain-HTTP page",
    5: "Internal pages open to search engines",
    6: "Sitemap lists redirects or errors",
    7: "Metadata improvement",
}

TRANSACTIONAL = re.compile(
    r"/(order[-_]?(status|received|confirmation|complete)|thank-?you|cc-declined|payment-(failed|declined)|"
    r"cancell?ed|declined|wishlist|lost-password)(/|$)", re.I)


# Whole words of the path only: "press" must not match "decompression", nor "part" "department".
JOURNEYS = (
    ("Sales enquiry", re.compile(r"^(contact|quote|quotes|request|inquiry|inquiries|enquiry|enquiries)$")),
    ("After-sales service", re.compile(r"^(part|parts|service|services|support|warranty|manual|manuals|repair|repairs)$")),
    ("Product access", re.compile(r"^(product|products|shop|store|catalog|catalogue)$")),
)
# Theme-builder taxonomies (Avada library and layout sections): not pages, nothing to "retire".
THEME_TAXONOMY = re.compile(r"/(element_category|fusion_tb_category|fusion_element_category|avada_portfolio_category)/", re.I)


def journey_for(url: str, default: str) -> str:
    words = [w for w in re.split(r"[^a-z0-9]+", urllib.parse.urlsplit(url).path.lower()) if w]
    for name, rx in JOURNEYS:
        if any(rx.match(w) for w in words):
            return name
    return default


def _f(site, rule, subject, severity, level, title, page, pages, evidence, journey, why, fix,
       verify, admin_note=False, confirm=False, checks=(), targets=(), label=None):
    return {
        "key": f"{rule}|{site['domain']}|{subject}", "rule": rule, "site": site["domain"],
        "severity": severity, "severity_label": label or SEVERITY[severity], "level": level,
        "title": title, "page": page, "pages": pages, "evidence": evidence, "journey": journey,
        "why_first": why, "fix": fix, "verify": verify,
        "admin_note": admin_note, "confirm_with_team": confirm,
        "requires": {"checks": list(checks), "pages": list(pages), "targets": list(targets)},
    }


def _short(url: str, n: int = 60) -> str:
    p = urllib.parse.urlsplit(url)
    path = urllib.parse.unquote(p.path + (("?" + p.query) if p.query else ""))
    return path if len(path) <= n else path[: n - 3] + "..."


def _ev(kind, url, at, text):
    return {"kind": kind, "url": url, "at": at, "text": text}


def evaluate(site: dict, html: dict) -> list[dict]:
    out: list[dict] = []
    pages = site.get("pages", {})
    home = site.get("home", {})
    stack = set(site.get("stack") or []) | {h for t in html.values() for h in pageparse.stack_hints(t)}
    yoast = "Yoast SEO" in stack
    seo_box = "Yoast box under the editor" if yoast else "in each page's SEO settings"

    # 1. Home page
    chain = home.get("chain", [])
    chain_txt = "\n".join(f"{c['url']}  ->  {c['status']}" + (f"  Location: {c['location']}" if c.get('location') else "")
                          for c in chain)
    if home.get("outcome") in ("loop", "too_many"):
        out.append(_f(site, "home_redirect_loop", "", 1, "defect", "Home page redirects in a loop",
                      site["start"], [site["start"]], [_ev("header", site["start"], chain[-1]["at"] if chain else None, chain_txt)],
                      "Every visit", "Nobody reaches the site while the loop lasts.",
                      "Check the WordPress Address and Site Address settings, then the server or CDN redirect rules.",
                      "The home page answers 200 after at most one redirect.", admin_note=True, checks=["home"]))
    elif home.get("status") is not None and ((home["status"] >= 500 and home["status"] != 503) or home["status"] in (404, 410)):
        out.append(_f(site, "home_error", "", 1, "defect", f"Home page returns HTTP {home['status']}",
                      home.get("final"), [home.get("final")], [_ev("header", home.get("final"), chain[-1]["at"], chain_txt)],
                      "Every visit", "Nobody reaches the site while it fails.",
                      "Read the server error log at that timestamp; restore from the last backup if an update caused it.",
                      "The home page answers 200.", admin_note=True, checks=["home"]))

    # 2. HTTPS
    https = site.get("https", {})
    if https.get("checked") and https.get("valid") is False:
        out.append(_f(site, "tls_invalid", "", 2, "defect", "HTTPS certificate is not accepted by browsers",
                      site["start"], [], [_ev("tls", site["start"], https.get("at"), https.get("error", ""))],
                      "Every visit", "Browsers show a security warning before the page.",
                      "Renew or reissue the certificate at the host or CDN.", "A browser opens the site without warning.",
                      admin_note=True, checks=["tls"]))
    elif https.get("checked") and https.get("days_left") is not None and https["days_left"] < 14:
        out.append(_f(site, "tls_expiring", "", 2, "defect",
                      f"HTTPS certificate expires on {https['not_after']}", site["start"], [],
                      [_ev("tls", site["start"], https.get("at"), f"notAfter {https['not_after']} ({https['days_left']} days)")],
                      "Every visit", "After that date browsers block the site.",
                      "Check that automatic renewal is on at the host or CDN.", "notAfter is more than 30 days away.",
                      admin_note=True, checks=["tls"]))
    http = https.get("http") or {}
    if http.get("status") == 200:
        out.append(_f(site, "http_not_redirected", "", 4, "defect", "Plain HTTP version answers without redirecting to HTTPS",
                      http["url"], [], [_ev("header", http["url"], http.get("at"), f"GET {http['url']}  ->  200 (no Location)")],
                      "Every visit", "Visitors and crawlers can land on the unencrypted copy.",
                      "Add a 301 from http:// to https:// at the server or CDN.", "GET http:// answers 301 to the https:// URL.",
                      admin_note=True, checks=["http_redirect"]))

    # 3. robots.txt
    rob = site.get("robots", {})
    if rob.get("blocks_everything"):
        out.append(_f(site, "robots_blocks_all", "", 2, "defect", "robots.txt blocks every crawler from the whole site",
                      rob["url"], [], [_ev("text", rob["url"], rob.get("at"), rob.get("excerpt", ""))],
                      "Crawling of every page", "Search engines are told to read nothing.",
                      "Remove the blanket Disallow (WordPress: Settings > Reading, untick 'Discourage search engines').",
                      "robots.txt allows /.", confirm=True, checks=["robots"]))

    # 4. Email links to domains that cannot receive mail
    for dom, res in (site.get("mail_domains") or {}).items():
        v = dnscheck.verdict(res)
        if v not in ("not_registered", "no_mail_route"):
            continue
        hit = sorted((u for u, r in pages.items() if any(dom in pageparse.mail_domains(m) for m in r.get("mailtos", []))),
                     key=lambda u: (len(u), u))
        addrs = sorted({a for u in hit for m in pages[u]["mailtos"] for a in pageparse.mail_recipients(m)
                        if "@" in a and a.rsplit("@", 1)[1].strip().lower() == dom})
        ev = []
        if hit:
            raw = html.get(hit[0], "")
            exc = pageparse.excerpt_around(raw, "mailto:" + addrs[0]) or pageparse.excerpt_around(raw, addrs[0])
            enc = (pages[hit[0]].get("cf_emails") or {}).get(addrs[0])
            if not exc and enc:
                exc = (pageparse.excerpt_around(raw, enc) +
                       f"\n(Cloudflare-encoded address, decodes to {addrs[0]})")
            ev.append(_ev("html", hit[0], pages[hit[0]]["at"], exc))
        ev.append(_ev("dns", None, res.get("checked_at"), "\n".join(dnscheck.evidence_lines(res))))
        what = ("has no registration on record at its registry" if v == "not_registered" else
                "does not exist in DNS" if res.get("dns") == "NXDOMAIN" else "has no mail server")
        n = len(hit)
        out.append(_f(site, "mailto_dead_domain", dom, 3, "defect",
                      f"Email link {', '.join(addrs)} points to a domain that {what}",
                      hit[0] if hit else None, hit, ev, journey_for(hit[0] if hit else "", "Sales enquiry"),
                      "A reader who clicks the address writes to an address that cannot receive mail.",
                      f"Confirm the intended address with your team, then correct both the displayed address and the "
                      f"email link on the {n} page{'s' if n != 1 else ''} listed (WordPress editor, or a database "
                      f"search-and-replace after a backup).",
                      f"Re-run the check: each listed page shows and links the address your team confirmed.",
                      checks=["mail_domains"], label="Contact path broken"))

    # pages read again only for an old finding (no longer in the sitemap) are judged by diff, not here
    ok_html = {u: r for u, r in pages.items() if r.get("status") == 200 and "title" in r and not r.get("recheck")}

    # 5. Pages listed in the sitemap but marked noindex
    noidx = sorted(u for u, r in ok_html.items() if r.get("in_sitemap") and r.get("noindex"))
    if noidx:
        u0 = noidx[0]
        src = pages[u0].get("x_robots") or "; ".join(pages[u0].get("meta_robots", []))
        out.append(_f(site, "noindex_in_sitemap", "", 3, "defect",
                      f"{len(noidx)} page{'s' if len(noidx) > 1 else ''} listed in the sitemap but marked noindex",
                      u0, noidx, [_ev("html", u0, pages[u0]["at"], f"robots: {src}")],
                      journey_for(u0, "Crawling of an important page"),
                      "The sitemap asks for indexing and the page refuses it; one of the two is wrong.",
                      "Decide per page: remove noindex" + (" (Yoast: Advanced tab)" if yoast else "")
                      + " or drop the page from the sitemap.",
                      "Each listed page is either indexable or absent from the sitemap.",
                      admin_note=True, confirm=True, checks=["sitemap", "pages"]))

    # 6. Broken internal links
    links = site.get("links", {})
    for target, st in sorted((links.get("status") or {}).items()):
        code = st.get("status")
        if code not in (404, 410) and not (code is not None and code >= 500 and code != 503):
            continue
        srcs = sorted(links["sources"].get(target, []), key=lambda u: (len(u), u))
        if not srcs:
            continue
        s0 = srcs[0]
        raw = html.get(s0, "")
        p = urllib.parse.urlsplit(target)
        exc = ""
        for needle in (target, p.path + (("?" + p.query) if p.query else ""), p.path):
            exc = pageparse.excerpt_around(raw, needle) if needle else ""
            if exc:
                break
        on_get = st.get("method", "GET") == "GET"
        out.append(_f(site, "broken_internal_link", target, 4, "defect",
                      f"Link to {_short(target)} returns HTTP {code}", s0, srcs,
                      [_ev("html", s0, pages[s0]["at"], exc),
                       _ev("header", target, st.get("at"), f"{st.get('method', 'GET')} {target}  ->  {code}")],
                      journey_for(target, journey_for(s0, "Navigation")),
                      "A visitor who follows the link lands on an error page." if on_get else
                      f"HEAD check returned HTTP {code}, to confirm with a GET.",
                      "Edit the link on the source page, or add a 301 from the broken URL to the right page.",
                      "The link target answers 200, or the source page no longer links to it.",
                      checks=["links"], targets=[target]))

    # 7. Internal, transactional pages open to indexing
    trans = sorted(u for u, r in ok_html.items() if r.get("in_sitemap") and not r.get("noindex")
                   and TRANSACTIONAL.search(urllib.parse.urlsplit(u).path))
    if trans:
        u0 = trans[0]
        these = "these pages are" if len(trans) > 1 else "this page is"
        fix = (f"Confirm that {these} only used for order status or confirmation. If so, set "
               + ("these specific pages" if len(trans) > 1 else "this specific page")
               + " to noindex and exclude " + ("them" if len(trans) > 1 else "it") + " from the sitemap"
               + (" (Yoast: the setting on each page's or term's edit screen)." if yoast else ".")
               + " A site-wide switch for a whole content type is only safe once that type is known to hold nothing else.")
        titles = "; ".join(f"{pages[u].get('title')}" for u in trans[:3])
        out.append(_f(site, "transactional_indexable", "", 5, "defect",
                      (f"{len(trans)} internal order or confirmation pages are" if len(trans) > 1 else "1 internal order or confirmation page is") + " in the sitemap and open to indexing",
                      u0, trans, [_ev("html", u0, pages[u0]["at"],
                                      f"robots: {'; '.join(pages[u0].get('meta_robots') or ['(no robots meta)'])} | titles: {titles}")],
                      "Search appearance",
                      "Confirm with your team whether " + ("these pages" if len(trans) > 1 else "this page")
                      + " should appear in search.",
                      fix, "Each page carries noindex and the sitemap no longer lists it.",
                      admin_note=True, confirm=True, checks=["sitemap", "pages"]))

    # 8. Sitemap entries that do not answer 200
    bad = sorted((u, r) for u, r in pages.items() if r.get("in_sitemap") and r.get("status") not in (200, None)
                 and not (r.get("status") in (401, 403, 429, 503)))
    if bad:
        u0 = bad[0][0]
        n = len(bad)
        lines = "\n".join(f"{u}  ->  {r['status']}" + (f"  Location: {r['location']}" if r.get("location") else "")
                          for u, r in bad[:8])
        redirects = all(300 <= (r.get("status") or 0) < 400 for _, r in bad)
        theme = [u for u, _ in bad if THEME_TAXONOMY.search(urllib.parse.urlsplit(u).path)]
        what = ("redirect" if n > 1 else "redirects") if redirects else ("redirect or fail" if n > 1 else "redirects or fails")
        if theme and len(theme) == n:
            fix = ("These addresses are theme-builder taxonomies (" + ", ".join(sorted({THEME_TAXONOMY.search(
                   urllib.parse.urlsplit(u).path).group(1) for u in theme})) + "), not pages: exclude these "
                   "taxonomies from the XML sitemap in the SEO plugin's sitemap settings.")
        else:
            fix = ("Point each sitemap entry at its final address: update the old pages or retire them, "
                   "so the sitemap lists only URLs that answer 200 (a published page behind a redirect keeps its entry).")
        out.append(_f(site, "sitemap_non200", "", 6, "defect",
                      f"Sitemap lists {n} URL{'s' if n > 1 else ''} that {what}",
                      u0, [u for u, _ in bad], [_ev("header", u0, bad[0][1].get("at"), lines)],
                      "Crawling", "Crawlers spend visits on addresses that are not the final page.",
                      fix, "Every sitemap URL answers 200.", admin_note=True, checks=["sitemap", "pages"]))
    sm = site.get("sitemap", {})
    answers = [f.get("status") for f in sm.get("files", [])] + [t.get("status") for t in sm.get("tried", [])]
    really_absent = answers and all(a in (200, 404, 410) for a in answers)
    if (really_absent and not any(f.get("status") == 200 for f in sm.get("files", []))
            and site.get("robots", {}).get("status") is not None):
        where = ", ".join(sm.get("not_found_at", [])) or "robots.txt and usual paths"
        out.append(_f(site, "sitemap_not_found", "", 6, "improvement", f"No XML sitemap found at {where}",
                      site["start"], [], [_ev("text", None, site.get("started_at"), f"Not found at: {where}")],
                      "Crawling", "Crawlers rely on links alone to find pages.",
                      "Enable the XML sitemap" + (" (Yoast: Settings > Site features)" if yoast else "")
                      + " and list it in robots.txt.",
                      "A sitemap URL answers 200 and is listed in robots.txt.", checks=["robots"]))

    # 9. Metadata (improvements, no ranking effect claimed)
    idx = {u: r for u, r in ok_html.items() if not r.get("noindex")}
    no_title = sorted(u for u, r in idx.items() if not r.get("title"))
    if no_title:
        out.append(_f(site, "title_missing", "", 7, "improvement", f"{len(no_title)} indexable page(s) without a title",
                      no_title[0], no_title, [_ev("html", no_title[0], idx[no_title[0]]["at"], "<title> absent or empty")],
                      "Search appearance", "Search results show whatever text the engine picks.",
                      f"Set an SEO title for each page ({seo_box}).", "Each page has a non-empty <title>.",
                      checks=["pages"]))
    by_title: dict[str, list[str]] = {}
    for u, r in idx.items():
        if r.get("title"):
            by_title.setdefault(r["title"], []).append(u)
    for t, us in sorted(by_title.items(), key=lambda kv: -len(kv[1])):
        if len(us) < 2:
            continue
        us = sorted(us, key=lambda u: (len(u), u))
        alias = ", ".join(_short(u) for u in us[1:])
        out.append(_f(site, "title_duplicate", t, 7, "improvement", f"{len(us)} pages share the title “{t}”",
                      us[0], us, [_ev("html", us[0], idx[us[0]]["at"], f"<title>{t}</title> on {len(us)} pages")],
                      "Search appearance", "Two addresses may serve one page: nothing to change until that is confirmed."
                      if len(us) == 2 else "These addresses may serve one page: nothing to change until that is confirmed.",
                      f"Confirm whether {alias} {'is an intentional alias' if len(us) == 2 else 'are intentional aliases'} "
                      f"of {_short(us[0])} before changing anything. If {'it is' if len(us) == 2 else 'they are'} "
                      f"separate, give each page its own SEO title ({seo_box}).",
                      "Titles are unique, or the alias points to the main page.", confirm=True, checks=["pages"]))
    no_desc = sorted(u for u, r in idx.items() if not any(d for d in r.get("descriptions", [])))
    if no_desc:
        out.append(_f(site, "description_missing", "", 7, "improvement",
                      f"{len(no_desc)} indexable page{'s' if len(no_desc) > 1 else ''} without a meta description",
                      no_desc[0], no_desc, [_ev("html", no_desc[0], idx[no_desc[0]]["at"], "<meta name=\"description\"> absent or empty")],
                      "Search appearance", "Optional, no priority: search engines write their own snippet when "
                      "the description is missing.",
                      f"If these pages should stand out in search, write a meta description ({seo_box}).",
                      "Each listed page has a description.",
                      checks=["pages"]))
    out.sort(key=lambda f: (f["severity"], 0 if f["level"] == "defect" else 1, -len(f["pages"])))
    return out


def row_status(site: dict) -> dict:
    fs = site.get("findings", [])
    home = site.get("home", {})
    pages = site.get("pages", {})
    measured = sum(1 for r in pages.values() if r.get("status") not in (None, 401, 403, 429, 503))
    if site.get("stopped") and measured < max(1, len(pages)) / 2:
        return {"label": "Could not verify", "top": fs[0]["key"] if fs else None,
                "reason": f"measurement limited: the site refused the checker, which {site['stopped']}"}
    defects = [f for f in fs if f["level"] == "defect"]
    if defects:
        return {"label": "Fix first", "top": defects[0]["key"]}
    reached = home.get("outcome") == "ok" and home.get("status") is not None and 200 <= home["status"] < 300
    if not reached:
        why = home.get("error") or (f"HTTP {home.get('status')}" if home.get("status") else home.get("outcome"))
        if home.get("title"):
            why += f" with the page \u201c{home['title']}\u201d"
        if site.get("robots", {}).get("outcome", "").startswith("unreachable"):
            rob = site["robots"]
            why = (f"robots.txt answered {('HTTP ' + str(rob['status'])) if rob.get('status') else rob.get('error')}"
                   + (f" with the page \u201c{rob['title']}\u201d" if rob.get("title") else "")
                   + "; treated as disallow all, nothing else requested")
        return {"label": "Could not verify", "top": None, "reason": f"measurement limited ({why})"}
    if fs:
        return {"label": "Improvement", "top": fs[0]["key"]}
    return {"label": "No confirmed issue on checked pages", "top": None}
