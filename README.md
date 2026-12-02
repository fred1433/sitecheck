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
python3 -m sitecheck run examples/sites.example.toml --out next.json --recheck run.json  # also re-read the pages of run.json's findings
python3 -m sitecheck diff run.json next.json --out diff.json   # new / still present / resolved (verified) / not verified
python3 -m sitecheck diff run.json next.json later.json        # a series: "not verified" findings are carried along
python3 -m sitecheck diff next.json later.json --carry diff.json
python3 -m sitecheck report run.json --out report.html         # plain HTML, every value escaped
```

`run` only records what it read; `diff` alone gives a finding its state, under five rules (tested one by one
in `tests/test_invariants.py`):

1. No absence is proof. "Resolved (verified)" needs a positive re-read: the page answered 200 (as for the rules
   that raise findings), was read to the end and the problem is gone; a 404/410 counts only for order and
   confirmation pages. Plain HTTP is fixed only by a redirect to an `https://` address of the site.
2. What was not read stays "not verified": page missing from the run, other 2xx, 5xx, redirect, timeout, refusal,
   robots.txt disallow, page cut by the byte cap, body shorter than its `Content-Length`.
3. Each run stores the full sitemap URL list and whether it is complete. A sitemap file cut short, or answering
   200 with something that is not a sitemap (an HTML page, compressed bytes), leaves the list incomplete.
   "Left the sitemap" counts only when both lists are complete, and never alone for an order or confirmation
   page: noindex must be read on the page (`--recheck` reads it even outside the sitemap) or the page must
   answer 404/410.
4. An email link or a broken link is resolved only when each source page was read in full without it, or the
   email domain or the link target is shown to work. Every recipient of a mailto counts (`a@x.com,b@y.com`,
   `;`, `cc=`). A link target counts as working only on a GET: `--recheck` checks old targets with a GET.
5. A "not verified" finding is compared again at the next run: it becomes "still present", never "new", or
   "resolved (verified)" on a positive re-read.

## Tests

```sh
python3 -m unittest discover -s tests -t .
```

The tests run synthetic sites on 127.0.0.1 and try to break the checker: unreachable site, timeout,
403, 429 then success, redirect loop, redirect out of scope, robots.txt that forbids everything or answers 503,
a 20,000-URL sitemap, a sitemap index that references itself, HEAD refused then GET fine, HEAD 404 then GET 200,
action links, `<script>` inside an evidence excerpt, two identical runs (zero "new"), and the false resolutions:
a check that fails on the second run, an email lookup that fails while the link is still there, a link target
that now answers 403, a sitemap branch that cannot be read, an order page only dropped from the sitemap,
a page now disallowed by robots.txt, a noindex page answering 500, a page cut by the byte cap before the link
("not verified", never "resolved"). `tests/test_reread.py` adds what a review broke: a page or sitemap that
announces more bytes than it sends, a sitemap file that is an HTML page or gzip bytes, a dead address second in a
mailto, a target that answers HEAD 200 and GET 404, a page answering 203 or 206, a plain-HTTP redirect to another
http:// address (over real TLS on 127.0.0.1 when `openssl` is available).

## Not included

Field Core Web Vitals (the Chrome UX Report API needs a Google Cloud key), Search Console, GA4,
and anything behind a login.
