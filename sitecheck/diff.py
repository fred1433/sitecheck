"""Compare two runs. States: new, still present, resolved (verified), not verified.
'resolved (verified)' requires the later run to have re-checked what produced the finding."""
from __future__ import annotations


SITEMAP_RULES = {"sitemap_non200", "transactional_indexable", "noindex_in_sitemap"}


def _evaluated(site: dict, url: str, rule: str) -> bool:
    rec = site.get("pages", {}).get(url)
    if rule in SITEMAP_RULES:
        if rec is None:   # dropped from the sitemap counts only if the sitemap was read in full
            return "sitemap" in site.get("completed_checks", []) and not site.get("incomplete")
        return rec.get("status") is not None and rec.get("status") not in (401, 403, 429, 503)
    return bool(rec) and rec.get("status") == 200


def _verified(old: dict, new_site: dict | None) -> tuple[bool, str]:
    if new_site is None:
        return False, "site not in the later run"
    req = old.get("requires", {})
    done = set(new_site.get("completed_checks", []))
    missing = [c for c in req.get("checks", []) if c not in done]
    if missing:
        return False, f"check not completed: {', '.join(missing)}"
    for u in req.get("pages", []):
        if not _evaluated(new_site, u, old.get("rule", "")):
            return False, f"page not re-checked: {u}"
    links = new_site.get("links", {})
    for t in req.get("targets", []):
        still_linked = t in links.get("sources", {})
        st = links.get("status", {}).get(t)
        if still_linked and (st is None or st.get("status") is None or st.get("limited")):
            return False, f"link target not re-checked: {t}"
    return True, ""


def compare(old_run: dict, new_run: dict) -> dict:
    old_sites = {s["domain"]: s for s in old_run.get("sites", [])}
    new_sites = {s["domain"]: s for s in new_run.get("sites", [])}
    rows = []
    for dom, ns in new_sites.items():
        old_keys = {f["key"] for f in old_sites.get(dom, {}).get("findings", [])}
        for f in ns.get("findings", []):
            rows.append({"key": f["key"], "site": dom, "title": f["title"],
                         "state": "still present" if f["key"] in old_keys else "new"})
    for dom, os_ in old_sites.items():
        new_keys = {f["key"] for f in new_sites.get(dom, {}).get("findings", [])}
        for f in os_.get("findings", []):
            if f["key"] in new_keys:
                continue
            ok, why = _verified(f, new_sites.get(dom))
            rows.append({"key": f["key"], "site": dom, "title": f["title"],
                         "state": "resolved (verified)" if ok else "not verified", "reason": why})
    counts = {s: sum(1 for r in rows if r["state"] == s)
              for s in ("new", "still present", "resolved (verified)", "not verified")}
    return {"from": old_run.get("started_at"), "to": new_run.get("started_at"), "counts": counts, "rows": rows}
