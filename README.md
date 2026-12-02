# sitecheck

A polite, read-only technical checkup for a group of websites, run every week from a whitelist.
Python 3.11+, standard library only, no API key, no account.

For each site it records, with the URL, the HTTP answer or HTML excerpt and the time:

- home page status and redirect chain, HTTPS certificate expiry, plain-HTTP redirect
- robots.txt (RFC 9309: groups merged, longest match, `*` and `$`), XML sitemaps (index, nesting, caps)
- every sitemap page: status, `noindex` (meta and `X-Robots-Tag`), canonical, title, description, structured data
- internal links (HEAD first; a link is called broken only after a small GET confirms it)
- email links whose domain cannot receive mail (DNS over HTTPS, then the TLD's own RDAP registry; no mail is sent)

Each finding gets a fixed severity (1 = site unavailable, 7 = metadata), the journey it touches,
a proposed fix, how to verify the fix, and what a later run must re-check before calling it resolved.

## Manners

- Only the domains in the config (and their subdomains) are ever requested; redirects elsewhere stop the trail.
- robots.txt is obeyed. A robots.txt that answers 5xx, 429 or nothing is treated as "disallow all".
- One request per second per domain by default, 1 or 2 in flight, back-off on 429, caps on pages, links, bytes and requests.
- No forms, no login or admin URLs, no cart or logout links.
- 401/403/429 and timeouts are reported as "measurement limited", never as "site down".

## Use

```sh
python3 -m sitecheck run examples/sites.example.toml --out run.json
python3 -m sitecheck diff old-run.json run.json        # new / still present / resolved (verified) / not verified
python3 -m sitecheck report run.json --out report.html # plain HTML, every value escaped
```

`diff` calls a finding "resolved (verified)" only on a positive re-check: the page re-read, the link target
answering 2xx (a refused or failed request proves nothing), the email domain lookup conclusive, the sitemap
read in full. Anything less is "not verified".

## Tests

```sh
python3 -m unittest discover -s tests -t .
```

The tests run synthetic sites on 127.0.0.1 and try to break the checker: unreachable site, timeout,
403, 429 then success, redirect loop, redirect out of scope, robots.txt that forbids everything or answers 503,
a 20,000-URL sitemap, a sitemap index that references itself, HEAD refused then GET fine, HEAD 404 then GET 200,
action links, `<script>` inside an evidence excerpt, two identical runs (zero "new"), and the false resolutions:
a check that fails on the second run, an email lookup that fails while the link is still there, a link target
that now answers 403, a sitemap branch that cannot be read ("not verified", never "resolved").

## Not included

Field Core Web Vitals (the Chrome UX Report API needs a Google Cloud key), Search Console, GA4,
and anything behind a login.
