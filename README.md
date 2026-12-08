# robots-sitemap-osint

Fetch and summarise a site's `robots.txt` and `sitemap.xml` — in plain
English, in one command.

Every website publishes these two files on purpose: `robots.txt` tells
search engines what not to crawl, and `sitemap.xml` lists the pages the
site wants indexed. Together they reveal a lot about a site — including
when they contradict each other. This tool fetches both, parses them,
and reports the result as a tidy audit: which crawler groups and rules
exist, how many URLs the sitemap lists, and findings worth reviewing,
such as sitemap URLs that robots.txt blocks, stale `lastmod` dates, or
Disallow rules that name sensitive-looking paths.

It is built for auditing your own site: run it after changing your
crawl rules and check that they actually say what you think they say.
It only reads files the site publishes publicly.

## Usage

No installation needed — Python 3.8+ standard library only.

```sh
# Audit a site (domain or full URL)
python3 robots_sitemap_osint.py example.com
python3 robots_sitemap_osint.py https://example.com --json

# Check only one of the two files
python3 robots_sitemap_osint.py example.com --robots-only
python3 robots_sitemap_osint.py example.com --sitemap-only

# Audit local copies instead of fetching (no network)
python3 robots_sitemap_osint.py --robots-file robots.txt --sitemap-file sitemap.xml

# Offline demos (no site needed)
python3 robots_sitemap_osint.py --sample        # a site with findings
python3 robots_sitemap_osint.py --sample-clean  # a tidy site, no findings
```

Exit codes: `0` = no findings, `1` = findings to review,
`2` = usage / input / network error — so you can wire it into a script
that fails a deploy when a site's crawl files disagree.

## What it checks

- **robots.txt** — every `User-agent` group with its Allow/Disallow
  rules and `Crawl-delay`, plus any `Sitemap:` declarations. It flags a
  missing file, a file with no rules, no `*` (all-crawlers) group, a
  whole-site block (`Disallow: /`), and Disallow rules that name
  sensitive-looking paths (`/admin/`, `/login/`, `/.git/` …).
- **sitemap.xml** — follows `Sitemap:` declarations from robots.txt and
  the default `/sitemap.xml`, recurses into sitemap indexes (up to 10
  child sitemaps, 5,000 URLs), and reports the URL count and `lastmod`
  range. It flags a missing or unreadable sitemap, an empty sitemap,
  stale `lastmod` dates (over a year old), URLs without a `lastmod`,
  and — the most useful check — sitemap URLs that robots.txt blocks,
  which means the two files contradict each other.
- **The contradiction check** uses the standard longest-match rule for
  robots.txt patterns, including the `*` wildcard and trailing `$`.

## Example run

```text
$ python3 robots_sitemap_osint.py --sample
robots.txt + sitemap audit — report
========================================
Site: local files: samples/robots.txt, samples/sitemap.xml

robots.txt: found (HTTP 200, 5 rules, 2 crawler groups)
  User-agent: *
    Allow: /
    Disallow: /admin/
    Disallow: /login/
    Disallow: /private/
    Disallow: /backup/
  User-agent: Googlebot
    Crawl-delay: 10
  Sitemap declared: https://sample.example/sitemap.xml

Sitemap: 6 URLs across 1 sitemap
  checked: samples/sitemap.xml
  lastmod range: 2024-01-15 .. 2026-12-08

Verdict: 8 findings to review

Findings:
  [LOW] Crawl-delay of 10s for Googlebot
    Crawl-delay is honoured by some crawlers and ignored by others
    (Google ignores it). It slows crawling, it does not block it.
  [LOW] Disallow rule names a sensitive-looking path: /admin/
    robots.txt is a public file — anything listed in it is visible to
    everyone. A Disallow rule does not hide a path, it only asks search
    engines not to index it. Check that this path is protected by real
    authentication, not just by this rule.
  [LOW] Disallow rule names a sensitive-looking path: /login/
  [LOW] Disallow rule names a sensitive-looking path: /private/
  [LOW] Disallow rule names a sensitive-looking path: /backup/
  [LOW] 1 sitemap URL is stale (lastmod over 365 days ago)
    The oldest listed update is 2024-01-15. Stale lastmod dates make
    search engines trust the sitemap less; remove dead pages or refresh
    the dates.
  [LOW] 1 sitemap URL has no lastmod date
    lastmod is optional, but without it search engines cannot tell which
    pages changed recently.
  [MEDIUM] 1 sitemap URL is blocked by robots.txt
    The sitemap asks search engines to index pages that robots.txt tells
    them not to crawl, e.g. https://sample.example/admin/dashboard.
    Remove those URLs from the sitemap or relax the Disallow rule — the
    two files contradict each other.
```

The bundled clean sample (`--sample-clean`) shows the other side: a
site whose robots.txt allows everything, whose sitemap lists 3 fresh,
dated URLs, and whose verdict is `looks consistent`, exit code `0`.

A live run against `github.com` works the same way: its robots.txt has
889 rules and its sitemap lists 377 URLs — the tool reports the
sensitive-looking Disallow rules, the two `Crawl-delay` declarations,
and that `github.com/sitemap.xml` itself returns HTTP 406 (GitHub only
serves `sitemap_marketing.xml`).

## A note on the sample files

The bundled samples are synthetic files made for this tool. The
`--sample` site (`sample.example`) is deliberately imperfect so the
tool has findings to report; the `--sample-clean` site
(`clean.example`) is deliberately tidy. The same files live in
`samples/` so you can audit them with `--robots-file` / `--sitemap-file`
and compare.

## Authorised use only

Use this tool only on sites you own or are authorised to audit, or on
public files for learning. `robots.txt` and `sitemap.xml` are public by
design, but what they list — disallowed admin paths, staging URLs,
internal directories — is information about someone else's site: do
not use it to probe, crawl aggressively, or access anything the site
owner did not intend to be public. A Disallow rule is a request, not a
security control, and this tool does not bypass it — it only reads what
the site already publishes.
