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


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m sitecheck", description="Polite read-only checkup of whitelisted sites.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="check every site in the config, write a JSON run")
    r.add_argument("config")
    r.add_argument("--out", required=True)
    d = sub.add_parser("diff", help="compare two runs: new, still present, resolved (verified), not verified")
    d.add_argument("old")
    d.add_argument("new")
    d.add_argument("--out")
    p = sub.add_parser("report", help="write a plain HTML report from a run")
    p.add_argument("run")
    p.add_argument("--out", required=True)
    a = ap.parse_args(argv)

    if a.cmd == "run":
        cfg = load_config(a.config)
        res = crawl.run_sites(cfg)
        Path(a.out).write_text(json.dumps(res, indent=1, ensure_ascii=False))
        for s in res["sites"]:
            top = next((f for f in s["findings"] if f["key"] == s["status"].get("top")), None)
            print(f"{s['domain']:<36} {s['status']['label']:<38} {top['title'] if top else s['status'].get('reason', '')}")
        print(f"written {a.out}")
    elif a.cmd == "diff":
        res = diff.compare(_read_json(a.old), _read_json(a.new))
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
