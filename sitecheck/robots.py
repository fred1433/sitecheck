"""robots.txt per RFC 9309: groups for the same agent are merged, longest match wins,
Allow wins a tie, `*` and `$` are honoured. Fetch outcome rules: 2xx parse, 4xx allow all,
5xx / network error / 429 disallow all."""
from __future__ import annotations

import re


class Robots:
    def __init__(self, rules: list[tuple[bool, str]], sitemaps: list[str], mode: str = "parsed",
                 crawl_delay: float | None = None):
        self.rules = rules
        self.sitemaps = sitemaps
        self.mode = mode            # parsed | allow_all | disallow_all
        self.crawl_delay = crawl_delay

    @classmethod
    def allow_all(cls, reason: str = "allow_all"):
        return cls([], [], mode="allow_all")

    @classmethod
    def disallow_all(cls):
        return cls([], [], mode="disallow_all")

    @classmethod
    def parse(cls, text: str, agent: str = "sitecheck") -> "Robots":
        groups: list[dict] = []
        cur = None
        last_agent = False
        sitemaps: list[str] = []
        for raw in text.splitlines():
            line = raw.split("#", 1)[0].strip()
            if ":" not in line:
                continue
            key, val = line.split(":", 1)
            key, val = key.strip().lower(), val.strip()
            if key == "user-agent":
                if cur is None or not last_agent:
                    cur = {"agents": [], "rules": [], "delay": None}
                    groups.append(cur)
                cur["agents"].append(val.lower())
                last_agent = True
                continue
            last_agent = False
            if key in ("allow", "disallow") and cur is not None:
                cur["rules"].append((key == "allow", val))
            elif key == "crawl-delay" and cur is not None:
                try:
                    cur["delay"] = float(val)
                except ValueError:
                    pass
            elif key == "sitemap" and val:
                sitemaps.append(val)
        mine = [g for g in groups if agent.lower() in g["agents"]]
        if not mine:
            mine = [g for g in groups if "*" in g["agents"]]
        rules = [r for g in mine for r in g["rules"] if r[1] != ""]
        delays = [g["delay"] for g in mine if g["delay"] is not None]
        return cls(rules, sitemaps, crawl_delay=max(delays) if delays else None)

    @property
    def blocks_everything(self) -> bool:
        if self.mode == "disallow_all":
            return True
        return not self.allowed("/") and not any(allow for allow, _ in self.rules)

    def allowed(self, path_and_query: str) -> bool:
        if self.mode == "allow_all":
            return True
        if self.mode == "disallow_all":
            return False
        if path_and_query in ("/robots.txt",):
            return True
        best_len, best_allow = -1, True
        for allow, pattern in self.rules:
            if _match(pattern, path_and_query):
                ln = len(pattern)
                if ln > best_len or (ln == best_len and allow):
                    best_len, best_allow = ln, allow
        return best_allow


_cache: dict[str, re.Pattern] = {}


def _match(pattern: str, path: str) -> bool:
    rx = _cache.get(pattern)
    if rx is None:
        anchored = pattern.endswith("$")
        body = pattern[:-1] if anchored else pattern
        rx = re.compile("^" + ".*".join(re.escape(p) for p in body.split("*")) + ("$" if anchored else ""))
        _cache[pattern] = rx
    return rx.match(path) is not None
