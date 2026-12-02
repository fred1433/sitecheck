"""Does an email domain exist? DNS over HTTPS (A, then MX) plus a lookup at the TLD's own RDAP registry.
One lookup per unique domain; no mail is ever sent. Only the registry's answer counts as proof of
registration status: an aggregator's 404 proves nothing."""
from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request

from .fetch import now_iso

DOH = "https://cloudflare-dns.com/dns-query"
# Registries known by heart; any other TLD is looked up in the IANA bootstrap file (RFC 9224).
REGISTRY = {"com": "https://rdap.verisign.com/com/v1/", "net": "https://rdap.verisign.com/net/v1/"}
IANA_BOOTSTRAP = "https://data.iana.org/rdap/dns.json"
RCODE = {0: "NOERROR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}


def _get(url: str, accept: str, timeout: float = 10) -> tuple[int | None, bytes]:
    req = urllib.request.Request(url, headers={"Accept": accept, "User-Agent": "sitecheck/0.2"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read(2_000_000)
    except urllib.error.HTTPError as e:
        return e.code, b""
    except Exception:
        return None, b""


def registry_base(tld: str) -> str | None:
    tld = tld.lower()
    if tld in REGISTRY:
        return REGISTRY[tld]
    st, body = _get(IANA_BOOTSTRAP, "application/json")
    if st != 200:
        return None
    try:
        services = json.loads(body).get("services", [])
    except ValueError:
        return None
    for tlds, urls in services:
        if tld in [t.lower() for t in tlds] and urls:
            base = next((u for u in urls if u.startswith("https://")), urls[0])
            return base if base.endswith("/") else base + "/"
    return None


def resolve(domain: str) -> dict:
    out = {"domain": domain, "checked_at": now_iso(), "dns": "error", "a": None, "mx": None,
           "rdap_status": None, "rdap_url": None}
    for rtype in ("A", "MX"):
        st, body = _get(f"{DOH}?name={urllib.parse.quote(domain)}&type={rtype}", "application/dns-json")
        if st != 200:
            out["dns"] = "error"
            return out
        try:
            data = json.loads(body)
        except ValueError:
            out["dns"] = "error"
            return out
        code = RCODE.get(data.get("Status"), str(data.get("Status")))
        out["dns"] = code
        answers = [a.get("data") for a in data.get("Answer", []) if a.get("type") in (1, 15)]
        out["a" if rtype == "A" else "mx"] = answers
        if code == "NXDOMAIN":
            out["a"] = []
            out["mx"] = None          # not queried: NXDOMAIN already says the name does not exist
            break
    base = registry_base(domain.rsplit(".", 1)[-1])
    if base:
        out["rdap_url"] = base + "domain/" + urllib.parse.quote(domain)
        out["rdap_status"], _ = _get(out["rdap_url"], "application/rdap+json")
    return out


def conclusive(res: dict) -> bool:
    """The DNS lookup itself gave an answer (the domain exists or does not)."""
    return res.get("dns") in ("NOERROR", "NXDOMAIN")


def verdict(res: dict) -> str:
    """not_registered | no_mail_route | ok | unknown"""
    if res.get("dns") == "NXDOMAIN":
        from_registry = bool(res.get("rdap_url")) and "rdap.org/" not in res["rdap_url"]
        return "not_registered" if from_registry and res.get("rdap_status") == 404 else "no_mail_route"
    if res.get("dns") == "NOERROR" and res.get("mx") == [] and res.get("a") == []:
        return "no_mail_route"
    if res.get("dns") == "NOERROR":
        return "ok"
    return "unknown"


def evidence_lines(res: dict) -> list[str]:
    lines = [f"DNS (DoH {DOH}) {res['domain']} A: {res.get('dns')}, answers {res.get('a')}"]
    if res.get("dns") == "NXDOMAIN" and res.get("mx") is None:
        lines.append(f"DNS {res['domain']} MX not queried after NXDOMAIN")
    elif res.get("mx") is not None:
        lines.append(f"DNS {res['domain']} MX: answers {res.get('mx')}")
    if res.get("rdap_status") is not None:
        lines.append(f"RDAP {res.get('rdap_url')}: HTTP {res.get('rdap_status')}")
    elif res.get("dns") == "NXDOMAIN":
        lines.append("Registry lookup: no RDAP server known for this TLD, registration status not checked")
    return lines
