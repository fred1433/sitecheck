"""Compare two runs. States: new, still present, resolved (verified), not verified.

`run` only records what it read; only `diff` gives a finding a state. The rules it keeps:

I1  No absence is proof. "resolved (verified)" needs a positive re-read of what produced the finding:
    the page answered 200 (the rules judge only 200 pages), was read to the end (not cut by the byte cap,
    not shorter than its Content-Length) and the condition is now false;
    or the page answered 404/410 and the rule accepts a proven removal (GONE_PROVES: order and
    confirmation pages only).
I2  What was not read stays "not verified": a page missing from the later run, another 2xx, a 5xx, a redirect,
    a timeout, a refusal, a robots.txt disallow, a body cut by the byte cap or ended before its Content-Length.
I3  "Left the sitemap" counts only when both runs read the full URL list of the sitemap. For an order or
    confirmation page it is never enough: noindex must be read on the page, or a 404/410.
I4  An email link or a broken link is resolved only when each source page was read in full without it
    (or the email domain, or the link target, is shown to work: a target only on a GET). Every recipient
    of a mailto counts.
Plain HTTP ("http_not_redirected") is fixed only by a redirect to an https:// address of the site.
I5  A finding left "not verified" is carried into the next comparison (`carried`, or a series of runs),
    where it can be "still present" again or "resolved (verified)" on a positive re-read.
"""
from __future__ import annotations

import urllib.parse

from . import dnscheck, pageparse

SITEMAP_RULES = {"sitemap_non200", "transactional_indexable", "noindex_in_sitemap"}
# Rules for which a page that now answers 404 or 410 proves the defect is gone. Only the order and
# confirmation pages: elsewhere a page that disappears is a new question, not a fix.
GONE_PROVES = {"transactional_indexable"}
STATES = ("new", "still present", "resolved (verified)", "not verified")


def _read(site: dict, url: str) -> tuple[str, str]:
    """How the later run read a page: 'full' (200 HTML read to the end), 'gone' (404/410) or 'unread'.
    The second value says why the page is not 'full'."""
    rec = (site.get("pages") or {}).get(url)
    if rec is None:
        why = (site.get("not_read") or {}).get(url)
        return "unread", f"{url} not read in the later run" + (f" ({why})" if why else "")
    st = rec.get("status")
    if st is None:
        return "unread", f"{url}: no answer ({rec.get('error') or 'not fetched'})"
    if st in (404, 410):
        return "gone", f"{url} answered HTTP {st}"
    if 200 < st < 300:     # the rules judge only pages that answer 200: a 203 or 206 proves nothing either way
        return "unread", f"{url} answered HTTP {st}; only a 200 page counts as a re-read"
    if st != 200:
        return "unread", f"{url} answered HTTP {st}"
    if rec.get("error"):
        detail = rec.get("error_detail") or rec["error"]
        if rec["error"] == "incomplete":
            return "unread", f"{url} ended before its announced length ({detail})"
        return "unread", f"{url}: {detail}"
    if rec.get("truncated"):
        return "unread", f"{url} was cut at the byte cap before the end of the page"
    if "title" not in rec:
        return "unread", f"{url} did not answer with an HTML page"
    return "full", ""


def _sitemap_urls(site: dict | None) -> set | None:
    """The sitemap URL list of a run, or None when it is not known to be complete."""
    sm = (site or {}).get("sitemap") or {}
    if not sm.get("complete") or not isinstance(sm.get("urls"), list):
        return None
    return set(sm["urls"])


def _left_sitemap(old_site, new_site, url) -> bool:
    old, new = _sitemap_urls(old_site), _sitemap_urls(new_site)
    return old is not None and new is not None and url not in new


def _page_fixed(rule: str, url: str, old_site: dict, new_site: dict) -> tuple[bool, str]:
    kind, why = _read(new_site, url)
    rec = (new_site.get("pages") or {}).get(url) or {}
    if kind == "gone":
        return (True, "") if rule in GONE_PROVES else (False, why)
    if rule == "transactional_indexable":
        if kind == "full":
            return (True, "") if rec.get("noindex") else (False, f"{url} read in full and still has no noindex")
        if _left_sitemap(old_site, new_site, url):
            why += "; leaving the sitemap is not enough for an order or confirmation page (noindex or 404/410 needed)"
        return False, why
    if rule == "noindex_in_sitemap":
        if kind == "full" and not rec.get("noindex"):
            return True, ""
        if _left_sitemap(old_site, new_site, url):
            return True, ""
        return False, (f"{url} still noindex and the sitemap list is not known to be complete" if kind == "full" else why)
    if rule == "sitemap_non200":
        if kind == "full" or _left_sitemap(old_site, new_site, url):
            return True, ""
        return False, why
    if kind == "full" and rec.get("recheck"):
        return False, f"{url} is no longer among the checked sitemap pages"
    return (True, "") if kind == "full" else (False, why)


def _mail_fixed(old: dict, new_site: dict) -> tuple[bool, str]:
    """Every listed page re-read in full without a link to the domain, or a conclusive lookup that now
    finds the domain able to receive mail."""
    dom = old["key"].split("|", 2)[2]
    res = (new_site.get("mail_domains") or {}).get(dom)
    if res is not None and dnscheck.verdict(res) == "ok":
        return True, ""
    for u in old.get("requires", {}).get("pages", []):
        kind, why = _read(new_site, u)
        if kind != "full":
            return False, why
        rec = new_site["pages"][u]
        if any(dom in pageparse.mail_domains(m) for m in rec.get("mailtos", [])):
            return False, f"link to @{dom} still on {u} and the domain was not shown to work"
    return True, ""


def _link_fixed(old: dict, new_site: dict) -> tuple[bool, str]:
    """The target answers 2xx to a GET (a HEAD can say 200 where the page says 404), or every source page
    was re-read in full without the link."""
    links = new_site.get("links") or {}
    for t in old.get("requires", {}).get("targets", []):
        st = (links.get("status") or {}).get(t) or {}
        code = st.get("status")
        if code is not None and 200 <= code < 300 and not st.get("limited") and st.get("method", "GET") == "GET":
            continue
        if code is not None and 200 <= code < 300 and st.get("method") == "HEAD":
            shown = f"{t} (200 to a HEAD only; a GET is needed: run with --recheck)" if code == 200 else \
                f"{t} ({code} to a HEAD only; a GET is needed: run with --recheck)"
        else:
            shown = f"{t} ({code if code is not None else 'no answer'})"
        if t in (links.get("sources") or {}):
            return False, f"link target not shown to work: {shown}"
        for u in old.get("requires", {}).get("pages", []):
            kind, why = _read(new_site, u)
            if kind != "full":
                return False, why
            if t in new_site["pages"][u].get("internal_links", []):
                return False, f"{u} still links to {shown}"
    return True, ""


def _verified(old: dict, old_site: dict | None, new_site: dict | None) -> tuple[bool, str]:
    if new_site is None:
        return False, "site not in the later run"
    req = old.get("requires", {})
    done = set(new_site.get("completed_checks", []))
    missing = [c for c in req.get("checks", []) if c not in done]
    if missing:
        return False, f"check not completed: {', '.join(missing)}"
    rule = old.get("rule", "")
    if rule == "mailto_dead_domain":
        return _mail_fixed(old, new_site)
    if rule == "broken_internal_link":
        return _link_fixed(old, new_site)
    if rule == "sitemap_not_found" and "sitemap" not in done:
        return False, "no sitemap file answered 200"
    if rule == "http_not_redirected":
        http = (new_site.get("https") or {}).get("http") or {}
        code = http.get("status")
        if code not in (301, 302, 307, 308):
            return False, f"plain HTTP answered {code if code is not None else 'nothing'}, not a redirect"
        dest = urllib.parse.urljoin(http.get("url") or "", http.get("location") or "")
        host = (urllib.parse.urlsplit(dest).hostname or "").lower()
        dom = (new_site.get("domain") or "").lower()
        if not (dest.lower().startswith("https://") and (host == dom or host.endswith("." + dom))):
            return False, f"plain HTTP answered {code} to {dest or 'no Location'}, not to an https:// address of the site"
    for u in req.get("pages", []):
        ok, why = _page_fixed(rule, u, old_site or {}, new_site)
        if not ok:
            return False, why
    return True, ""


def compare(old_run: dict, new_run: dict, carried=()) -> dict:
    """carried: findings left "not verified" by an earlier comparison (the 'unverified' list it returned)."""
    old_sites = {s["domain"]: s for s in old_run.get("sites", [])}
    new_sites = {s["domain"]: s for s in new_run.get("sites", [])}
    open_: dict[str, dict] = {}
    for dom, s in old_sites.items():
        for f in s.get("findings", []):
            open_.setdefault(dom, {})[f["key"]] = f
    for f in carried:
        open_.setdefault(f["site"], {}).setdefault(f["key"], dict(f, carried=True))
    rows = []
    for dom, ns in new_sites.items():
        prev = open_.get(dom, {})
        for f in ns.get("findings", []):
            rows.append({"key": f["key"], "site": dom, "title": f["title"],
                         "state": "still present" if f["key"] in prev else "new"})
    unverified = []
    for dom, fs in open_.items():
        new_keys = {f["key"] for f in new_sites.get(dom, {}).get("findings", [])}
        for key, f in fs.items():
            if key in new_keys:
                continue
            ok, why = _verified(f, old_sites.get(dom), new_sites.get(dom))
            row = {"key": key, "site": dom, "title": f["title"],
                   "state": "resolved (verified)" if ok else "not verified", "reason": why}
            if f.get("carried"):
                row["carried"] = True
            rows.append(row)
            if not ok:
                unverified.append({k: v for k, v in f.items() if k != "carried"})
    counts = {s: sum(1 for r in rows if r["state"] == s) for s in STATES}
    return {"from": old_run.get("started_at"), "to": new_run.get("started_at"), "counts": counts, "rows": rows,
            "unverified": unverified}


def compare_series(runs: list[dict], carried=()) -> dict:
    """Compare consecutive runs, carrying what stayed "not verified"; returns the last comparison."""
    if len(runs) < 2:
        raise ValueError("a comparison needs at least two runs")
    d: dict = {}
    for a, b in zip(runs, runs[1:]):
        d = compare(a, b, carried)
        carried = d["unverified"]
    return d
