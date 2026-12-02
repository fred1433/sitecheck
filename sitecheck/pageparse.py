"""Extract the SEO-relevant signals of one HTML page."""
from __future__ import annotations

import json
import re
import urllib.parse
from html.parser import HTMLParser


def mail_recipients(mailto: str) -> list[str]:
    """Every address of a mailto link: several recipients split on ',' and ';' (also %-encoded), plus the
    to, cc and bcc fields of its query. 'mailto:a@x.com,b@y.com?cc=c@z.com' -> [a@x.com, b@y.com, c@z.com]."""
    rest = mailto.split(":", 1)[1] if mailto.lower().startswith("mailto:") else mailto
    head, _, query = rest.partition("?")
    parts = [urllib.parse.unquote(head)]
    for k, v in urllib.parse.parse_qsl(query, keep_blank_values=False):
        if k.lower() in ("to", "cc", "bcc"):
            parts.append(v)
    return [a.strip() for p in parts for a in re.split(r"[,;]", p) if a.strip()]


def mail_domains(mailto: str) -> list[str]:
    """The lower-cased domain of every recipient of a mailto link."""
    return [a.rsplit("@", 1)[1].strip().strip(">").lower() for a in mail_recipients(mailto) if "@" in a]


class PageSignals(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title: str | None = None
        self._in_title = False
        self._title_buf: list[str] = []
        self.descriptions: list[str] = []
        self.robots: list[str] = []
        self.canonical: str | None = None
        self.base: str | None = None
        self.links: list[str] = []
        self.mailtos: list[str] = []
        self.jsonld_types: list[str] = []
        self.jsonld_blocks = 0
        self.jsonld_errors = 0
        self._in_jsonld = False
        self._jsonld_buf: list[str] = []
        self.microdata_types: list[str] = []
        self.rdfa_types: list[str] = []
        self.generator: str | None = None
        self.h1 = 0
        self.cf_emails: dict[str, str] = {}   # decoded address -> encoded hex as it appears in HTML

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "title" and self.title is None:
            self._in_title = True
        elif tag == "meta":
            name = a.get("name", "").lower()
            if name == "description":
                self.descriptions.append(a.get("content", "").strip())
            elif name in ("robots", "googlebot"):
                self.robots.append(a.get("content", "").lower())
            elif name == "generator":
                self.generator = self.generator or a.get("content", "")
        elif tag == "link" and "canonical" in a.get("rel", "").lower().split():
            self.canonical = self.canonical or a.get("href", "").strip()
        elif tag == "base" and self.base is None:
            self.base = a.get("href") or None
        if a.get("data-cfemail"):
            self._cf(a["data-cfemail"])
        if tag == "a" and a.get("href") and "/cdn-cgi/l/email-protection#" in a["href"]:
            self._cf(a["href"].split("#", 1)[1])
        elif tag == "a" and a.get("href"):
            href = a["href"].strip()
            if href.lower().startswith("mailto:"):
                self.mailtos.append(href)
            else:
                self.links.append(href)
        elif tag == "script" and a.get("type", "").lower() == "application/ld+json":
            self._in_jsonld = True
            self._jsonld_buf = []
        elif tag == "h1":
            self.h1 += 1
        if "itemtype" in a:
            self.microdata_types.append(a["itemtype"])
        if "typeof" in a:
            self.rdfa_types.append(a["typeof"])

    def _cf(self, hexstr: str):
        addr = decode_cfemail(hexstr)
        if addr and "@" in addr:
            self.cf_emails[addr] = hexstr
            self.mailtos.append("mailto:" + addr)

    def handle_endtag(self, tag):
        if tag == "title" and self._in_title:
            self._in_title = False
            self.title = " ".join("".join(self._title_buf).split())
        elif tag == "script" and self._in_jsonld:
            self._in_jsonld = False
            self.jsonld_blocks += 1
            try:
                self.jsonld_types.extend(_types(json.loads("".join(self._jsonld_buf))))
            except ValueError:
                self.jsonld_errors += 1

    def handle_data(self, data):
        if self._in_title:
            self._title_buf.append(data)
        elif self._in_jsonld:
            self._jsonld_buf.append(data)

    @property
    def noindex(self) -> bool:
        return any("noindex" in r or "none" == r.strip() for r in self.robots)

    @property
    def structured_data(self) -> bool:
        return bool(self.jsonld_types or self.microdata_types or self.rdfa_types)


def decode_cfemail(hexstr: str) -> str | None:
    """Cloudflare 'email address obfuscation': first byte is the XOR key for the rest."""
    try:
        data = bytes.fromhex(hexstr.strip())
    except ValueError:
        return None
    if len(data) < 2:
        return None
    try:
        return bytes(b ^ data[0] for b in data[1:]).decode("utf-8")
    except UnicodeDecodeError:
        return None


def _types(node) -> list[str]:
    out: list[str] = []
    if isinstance(node, list):
        for n in node:
            out += _types(n)
    elif isinstance(node, dict):
        t = node.get("@type")
        if isinstance(t, str):
            out.append(t)
        elif isinstance(t, list):
            out += [x for x in t if isinstance(x, str)]
        if "@graph" in node:
            out += _types(node["@graph"])
    return out


def parse(html_text: str) -> PageSignals:
    p = PageSignals()
    try:
        p.feed(html_text)
        p.close()
    except Exception:  # malformed markup: keep what was read
        pass
    if p._in_title and p.title is None:
        p.title = " ".join("".join(p._title_buf).split())
    return p


def excerpt_around(html_text: str, needle: str, width: int = 90) -> str:
    """Plain-text slice of raw HTML around `needle`, whitespace collapsed. Never rendered as HTML."""
    i = html_text.find(needle)
    if i < 0:
        return ""
    s = html_text[max(0, i - width): i + len(needle) + width]
    return " ".join(s.split())


def stack_hints(html_text: str) -> list[str]:
    """Platform names seen in public HTML (no versions: asset version strings are unreliable)."""
    low = html_text.lower()
    hints = []
    for label, marker in (("WordPress", "/wp-content/"), ("Elementor", "/plugins/elementor"),
                          ("Divi", "/themes/divi"), ("Avada", "/themes/avada"),
                          ("WooCommerce", "/plugins/woocommerce"), ("Yoast SEO", "yoast seo plugin")):
        if marker in low:
            hints.append(label)
    return hints
