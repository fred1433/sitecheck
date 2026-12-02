"""Plain HTML report from a run file. Every value is escaped: evidence is shown as text."""
from __future__ import annotations

from html import escape


def render(run: dict) -> str:
    out = ["<!doctype html><html lang=en><meta charset=utf-8><meta name=robots content=noindex>",
           f"<title>sitecheck {escape(run.get('started_at', ''))}</title>",
           "<style>body{font:15px/1.45 system-ui;margin:2rem;max-width:70rem}pre{white-space:pre-wrap;background:#f4f4f2;padding:.5rem}"
           "td,th{text-align:left;vertical-align:top;padding:.3rem .6rem;border-bottom:1px solid #ddd}</style>",
           f"<h1>Site checkup, {escape(run.get('started_at', ''))}</h1><table><tr><th>Site<th>Status<th>First to fix<th>Page</tr>"]
    for s in run.get("sites", []):
        top = next((f for f in s.get("findings", []) if f["key"] == s["status"].get("top")), None)
        out.append(f"<tr><td>{escape(s['domain'])}<td>{escape(s['status']['label'])}"
                   f"<td>{escape(top['title']) if top else escape(s['status'].get('reason', ''))}"
                   f"<td>{escape(top['page'] or '') if top else ''}</tr>")
    out.append("</table>")
    for s in run.get("sites", []):
        out.append(f"<h2>{escape(s['domain'])}</h2>")
        for f in s.get("findings", []):
            out.append(f"<h3>{escape(f['title'])}</h3><p>Exact page affected: {escape(f['page'] or '')}</p>")
            for e in f["evidence"]:
                out.append(f"<pre>{escape(e.get('url') or '')} {escape(e.get('at') or '')}\n{escape(e.get('text') or '')}</pre>")
            out.append(f"<p>Proposed fix: {escape(f['fix'])}</p><p>Verify: {escape(f['verify'])}</p>")
    return "\n".join(out) + "</html>"
