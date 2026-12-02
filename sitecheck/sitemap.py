"""Sitemap discovery and reading with hard limits (files, depth, URLs, bytes).
Uses a tolerant <loc> scan rather than an XML parser: no entity expansion, works on truncated files."""
from __future__ import annotations

import html
import re

LOC = re.compile(r"<loc>\s*(.*?)\s*</loc>", re.S | re.I)
USUAL = ("/sitemap_index.xml", "/sitemap.xml", "/wp-sitemap.xml")


def read_all(site, robots_sitemaps: list[str], max_files: int = 60, max_depth: int = 3,
             max_urls: int = 5000) -> dict:
    out = {"discovered_via": None, "files": [], "urls": {}, "not_found_at": [], "incomplete": [],
           "ignored": []}
    in_scope = [u for u in robots_sitemaps if site.in_scope(u)]
    out["ignored"] += [f"out of scope: {u}" for u in robots_sitemaps if not site.in_scope(u)]
    if in_scope:
        out["discovered_via"] = "robots.txt"
        starts = in_scope
    else:
        out["discovered_via"] = "usual paths"
        starts = []
        for path in USUAL:
            url = site.origin + path
            r = site.get(url)
            out.setdefault("tried", []).append({"url": url, "status": r.status if r is not None else None})
            if r is not None and r.status is not None and 200 <= r.status < 300 and b"<loc" in r.body.lower():
                starts = [url]
                site.cache[url] = r
                break
            out["not_found_at"].append(url)
        if not starts:
            return out
    queue = [(u, 0) for u in starts]
    seen: set[str] = set()
    while queue:
        url, depth = queue.pop(0)
        if url in seen:
            out["ignored"].append(f"repeated reference: {url}")
            continue
        seen.add(url)
        if len(out["files"]) >= max_files:
            out["incomplete"].append(f"stopped after {max_files} sitemap files")
            break
        r = site.cache.pop(url, None) or site.get(url)
        if r is None:
            out["files"].append({"url": url, "status": None, "urls": 0, "note": "not fetched"})
            out["incomplete"].append(f"sitemap file not fetched: {url}")
            continue
        entry = {"url": url, "status": r.status, "urls": 0, "fetched_at": r.fetched_at}
        out["files"].append(entry)
        if r.status is None or not 200 <= r.status < 300:
            if out["discovered_via"] == "robots.txt" and depth == 0 and r.status in (404, 410):
                out["not_found_at"].append(url)
            else:   # a branch that cannot be read: what it listed is unknown, so the reading is partial
                out["incomplete"].append(f"sitemap file {url} answered {r.status or r.error}")
            continue
        if r.body[:2] == b"\x1f\x8b":
            entry["kind"] = "not a sitemap"
            out["incomplete"].append(f"{url} answered {r.status} with compressed bytes, not read (not a sitemap)")
            continue
        text = r.text()
        low = text.lower()
        if "<urlset" not in low and "<sitemapindex" not in low:
            entry["kind"] = "not a sitemap"
            out["incomplete"].append(f"{url} answered {r.status} but is not a sitemap (no <urlset> or <sitemapindex>)")
            continue
        if r.truncated:
            out["incomplete"].append(f"{url} is larger than the byte cap; read partially")
        if r.error == "incomplete":
            out["incomplete"].append(f"{url} ended before its announced length ({r.error_detail}); read partially")
        locs = [html.unescape(x) for x in LOC.findall(text)]
        if "<sitemapindex" in low:
            entry["kind"] = "index"
            if depth + 1 > max_depth:
                out["incomplete"].append(f"index nesting deeper than {max_depth} at {url}")
                continue
            for child in locs:
                if not site.in_scope(child):
                    out["ignored"].append(f"out of scope: {child}")
                elif child not in seen:
                    queue.append((child, depth + 1))
                else:
                    out["ignored"].append(f"repeated reference: {child}")
        else:
            entry["kind"] = "urlset"
            for loc in locs:
                if len(out["urls"]) >= max_urls:
                    out["incomplete"].append(f"stopped at {max_urls} sitemap URLs")
                    queue = []
                    break
                if loc not in out["urls"]:
                    out["urls"][loc] = url
                    entry["urls"] += 1
    return out
