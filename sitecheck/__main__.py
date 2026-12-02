"""Command line: run, diff, report."""
from __future__ import annotations

import argparse
import json
import sys
import tomllib
from pathlib import Path

from . import crawl, diff, report


def load_config(path: str) -> dict:
    try:
        cfg = tomllib.loads(Path(path).read_text())
    except FileNotFoundError:
        raise SystemExit(f"error: config file not found: {path}")
    except tomllib.TOMLDecodeError as e:
        raise SystemExit(f"error: config is not valid TOML: {e}")
    sites = cfg.get("site")
    if not isinstance(sites, list) or not sites:
        raise SystemExit("error: the config needs at least one [[site]] with a domain")
    seen = set()
    for s in sites:
        d = str(s.get("domain", "")).lower().strip()
        if not d or "/" in d:
            raise SystemExit(f"error: invalid domain in config: {s.get('domain')!r}")
        if d in seen:
            raise SystemExit(f"error: domain listed twice: {d}")
        seen.add(d)
    if int(cfg.get("concurrency", 1)) not in (1, 2):
        raise SystemExit("error: concurrency per domain must be 1 or 2")
    if float(cfg.get("interval", 1.0)) < 0.5 and not cfg.get("allow_fast_local"):
        raise SystemExit("error: interval below 0.5 s is refused (set allow_fast_local only for local test servers)")
    return cfg


def _read_json(path: str) -> dict:
    try:
        return json.loads(Path(path).read_text())
    except FileNotFoundError:
        raise SystemExit(f"error: file not found: {path}")
    except ValueError:
        raise SystemExit(f"error: not a JSON run file: {path}")


def _recheck_urls(paths: list[str]) -> tuple[list[str], list[str]]:
    """Pages named by the findings of earlier runs, or by the findings a diff left "not verified",
    and the link targets of their broken-link findings."""
    urls, targets = [], []
    for path in paths:
        j = _read_json(path)
        fs = [f for s in j.get("sites", []) for f in s.get("findings", [])] + list(j.get("unverified", []))
        if "sites" not in j and "unverified" not in j:
            raise SystemExit(f"error: {path} is neither a run file nor a diff file")
        urls += [u for f in fs for u in f.get("requires", {}).get("pages", []) if u]
        targets += [u for f in fs for u in f.get("requires", {}).get("targets", []) if u]
    return list(dict.fromkeys(urls)), list(dict.fromkeys(targets))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m sitecheck", description="Polite read-only checkup of whitelisted sites.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="check every site in the config, write a JSON run")
    r.add_argument("config")
    r.add_argument("--out", required=True)
    r.add_argument("--recheck", action="append", default=[], metavar="RUN_OR_DIFF.json",
                   help="also read again the pages named by the findings of this earlier run or diff, "
                        "even if no sitemap lists them any more, and check their broken-link targets with a GET")
    d = sub.add_parser("diff", help="compare runs: new, still present, resolved (verified), not verified")
    d.add_argument("runs", nargs="+", metavar="RUN.json",
                   help="two runs, oldest first; more than two are compared in sequence")
    d.add_argument("--carry", metavar="DIFF.json",
                   help="an earlier diff written with --out: its 'not verified' findings are compared again")
    d.add_argument("--out")
    p = sub.add_parser("report", help="write a plain HTML report from a run")
    p.add_argument("run")
    p.add_argument("--out", required=True)
    a = ap.parse_args(argv)

    if a.cmd == "run":
        cfg = load_config(a.config)
        pages, targets = _recheck_urls(a.recheck)
        res = crawl.run_sites(cfg, recheck=pages, recheck_targets=targets)
        Path(a.out).write_text(json.dumps(res, indent=1, ensure_ascii=False))
        for s in res["sites"]:
            top = next((f for f in s["findings"] if f["key"] == s["status"].get("top")), None)
            print(f"{s['domain']:<36} {s['status']['label']:<38} {top['title'] if top else s['status'].get('reason', '')}")
        print(f"written {a.out}")
    elif a.cmd == "diff":
        if len(a.runs) < 2:
            d.error("needs at least two run files, oldest first")
        carried = []
        if a.carry:
            prev = _read_json(a.carry)
            if "unverified" not in prev:
                raise SystemExit(f"error: {a.carry} is not a diff file written by this version (no 'unverified' list)")
            carried = prev["unverified"]
        res = diff.compare_series([_read_json(x) for x in a.runs], carried)
        for row in res["rows"]:
            print(f"{row['state']:<20} {row['site']:<32} {row['title']}" + (f"  ({row['reason']})" if row.get("reason") else ""))
        print(" ".join(f"{k}: {v}" for k, v in res["counts"].items()))
        if a.out:
            Path(a.out).write_text(json.dumps(res, indent=1, ensure_ascii=False))
    elif a.cmd == "report":
        Path(a.out).write_text(report.render(_read_json(a.run)))
        print(f"written {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
