"""Does an email domain exist? DNS over HTTPS (A and MX) plus RDAP registration status.
One lookup per unique domain; no mail is ever sent."""
from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request

from .fetch import now_iso

DOH = "https://cloudflare-dns.com/dns-query"
RDAP = "https://rdap.org/domain/"
RCODE = {0: "NOERROR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}


def _get(url: str, accept: str, timeout: float = 10) -> tuple[int | None, bytes]:
    req = urllib.request.Request(url, headers={"Accept": accept, "User-Agent": "sitecheck/0.2"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read(200_000)
    except urllib.error.HTTPError as e:
        return e.code, b""
    except Exception:
        return None, b""


def resolve(domain: str) -> dict:
    out = {"domain": domain, "checked_at": now_iso(), "dns": "error", "a": None, "mx": None, "rdap_status": None}
    for rtype in ("A", "MX"):
        st, body = _get(f"{DOH}?name={urllib.parse.quote(domain)}&type={rtype}", "application/dns-json")
        if st != 200:
            return out
        try:
            data = json.loads(body)
        except ValueError:
            return out
        code = RCODE.get(data.get("Status"), str(data.get("Status")))
        out["dns"] = code
        answers = [a.get("data") for a in data.get("Answer", []) if a.get("type") in (1, 15)]
        out["a" if rtype == "A" else "mx"] = answers
        if code == "NXDOMAIN":
            out["a"], out["mx"] = [], []
            break
    st, _ = _get(RDAP + urllib.parse.quote(domain), "application/rdap+json")
    out["rdap_status"] = st
    return out


def verdict(res: dict) -> str:
    """not_registered | no_mail_route | ok | unknown"""
    if res.get("dns") == "NXDOMAIN":
        return "not_registered" if res.get("rdap_status") == 404 else "no_mail_route"
    if res.get("dns") == "NOERROR" and res.get("mx") == [] and res.get("a") == []:
        return "no_mail_route"
    if res.get("dns") == "NOERROR":
        return "ok"
    return "unknown"


def evidence_lines(res: dict) -> list[str]:
    lines = [f"DNS (DoH {DOH}) {res['domain']} A: {res.get('dns')}, answers {res.get('a')}"]
    if res.get("mx") is not None:
        lines.append(f"DNS {res['domain']} MX: answers {res.get('mx')}")
    if res.get("rdap_status") is not None:
        lines.append(f"RDAP {RDAP}{res['domain']}: HTTP {res.get('rdap_status')}")
    return lines
