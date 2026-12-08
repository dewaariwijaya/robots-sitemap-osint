#!/usr/bin/env python3
"""robots-sitemap-osint.py — fetch and summarise a site's robots.txt and sitemap.xml.

A site's robots.txt and sitemap.xml are public files every site publishes
on purpose. Together they tell you, in plain English, what the site asks
search engines not to crawl, which pages it wants indexed, and whether
those two files agree with each other. This tool fetches both, parses
them, and reports the result as a tidy audit — useful when you run your
own site and want to check that your crawl rules actually say what you
think they say.

Python 3.8+ standard library only. No installation needed.

Usage:
    python3 robots_sitemap_osint.py example.com
    python3 robots_sitemap_osint.py https://example.com --json
    python3 robots_sitemap_osint.py example.com --robots-only
    python3 robots_sitemap_osint.py example.com --sitemap-only
    python3 robots_sitemap_osint.py --sample        # offline demo, findings
    python3 robots_sitemap_osint.py --sample-clean  # offline demo, no findings
    python3 robots_sitemap_osint.py --robots-file robots.txt --sitemap-file sitemap.xml

Exit codes: 0 = no findings, 1 = findings (see the report),
2 = usage / input / network error.
"""

import argparse
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import date, datetime, timezone
from pathlib import Path
import xml.etree.ElementTree as ET

VERSION = "1.0.0"
USER_AGENT = "robots-sitemap-osint/1.0 (+https://github.com/dewaariwijaya/robots-sitemap-osint)"
MAX_SITEMAP_URLS = 5000
MAX_CHILD_SITEMAPS = 10
STALE_DAYS = 365

# Path fragments that are normal to see in a Disallow rule, but which are
# worth a second look on your own site: robots.txt is public, so anything
# listed there is visible to everyone, including paths you might have
# assumed were hidden.
SENSITIVE_HINTS = (
    "admin", "login", "wp-admin", "wp-login", "dashboard", "private",
    "internal", "staging", "test", "dev", "backup", "config", "database",
    ".git", ".svn", ".env", "phpmyadmin", "api-key", "secret", "passwd",
    "upload", "tmp", "old", "archive",
)


# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------

def parse_date(value):
    """Parse a sitemap lastmod value (YYYY-MM-DD or full datetime)."""
    if not value:
        return None
    value = value.strip()
    for fmt in ("%Y-%m-%d", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S",
                "%Y-%m-%dT%H:%M:%SZ"):
        try:
            parsed = datetime.strptime(value, fmt)
            return parsed.date()
        except ValueError:
            continue
    # Tolerate a trailing Z or +HH:MM offset on the datetime forms.
    cleaned = re.sub(r"(Z|[+-]\d{2}:?\d{2})$", "", value)
    try:
        return datetime.strptime(cleaned, "%Y-%m-%dT%H:%M:%S").date()
    except ValueError:
        return None


def plural(count, singular, plural_form=None):
    """Return '1 URL' / '2 URLs' style text."""
    if count == 1:
        return f"1 {singular}"
    return f"{count} {plural_form or singular + 's'}"


# --------------------------------------------------------------------------
# robots.txt parsing
# --------------------------------------------------------------------------

class RobotsGroup:
    """One User-agent group inside a robots.txt file."""

    def __init__(self, agents):
        self.agents = agents          # list of agent strings, e.g. ["*"]
        self.allow = []               # list of path patterns
        self.disallow = []            # list of path patterns
        self.crawl_delay = None       # seconds, if declared
        self.noindex = []             # non-standard but seen in the wild

    def __repr__(self):
        return f"<RobotsGroup {self.agents} allow={len(self.allow)} disallow={len(self.disallow)}>"


class RobotsTxt:
    """Parsed robots.txt."""

    def __init__(self, text):
        self.text = text
        self.groups = []
        self.sitemaps = []            # sitemap URLs declared in robots.txt
        self._parse(text)

    def _parse(self, text):
        current = None

        def flush():
            nonlocal current
            if current is not None:
                self.groups.append(current)
            current = None

        for raw_line in text.splitlines():
            line = raw_line.split("#", 1)[0].strip()
            if not line or ":" not in line:
                continue
            field, _, value = line.partition(":")
            field = field.strip().lower()
            value = value.strip()
            if field == "user-agent":
                if current is not None and current.agents and (
                        current.allow or current.disallow or current.crawl_delay is not None):
                    # A new User-agent after rules starts a new group.
                    flush()
                if current is None:
                    current = RobotsGroup([])
                current.agents.append(value)
            elif field == "sitemap":
                self.sitemaps.append(value)
            elif current is None:
                # A rule before any User-agent line: ignore it.
                continue
            elif field == "allow":
                current.allow.append(value)
            elif field == "disallow":
                current.disallow.append(value)
            elif field == "crawl-delay":
                try:
                    current.crawl_delay = float(value)
                except ValueError:
                    pass
            elif field == "noindex":
                current.noindex.append(value)
        flush()

    @property
    def wildcard_group(self):
        """The group that applies to every crawler ('*'), if any."""
        for group in self.groups:
            if "*" in group.agents:
                return group
        return None

    @property
    def rule_count(self):
        return sum(len(g.allow) + len(g.disallow) for g in self.groups)

    def path_allowed(self, path, group=None):
        """True if `path` is crawlable under the given (or '*') group.

        Follows the standard longest-match rule: the longest matching
        Allow/Disallow pattern wins; on a tie, Allow wins.
        """
        group = group or self.wildcard_group
        if group is None:
            return True
        best_len = -1
        best_allowed = True
        for pattern, allowed in [(p, True) for p in group.allow] + \
                             [(p, False) for p in group.disallow]:
            if _pattern_matches(pattern, path) and len(pattern) > best_len:
                best_len = len(pattern)
                best_allowed = allowed
        return best_allowed


def _pattern_matches(pattern, path):
    """Match one robots.txt path pattern against a URL path.

    Supports the two extensions every major crawler honours: '*' as a
    wildcard and a trailing '$' meaning end-of-path. Anything else is a
    plain prefix match (an empty pattern matches nothing).
    """
    if pattern == "":
        return False
    if pattern.endswith("$"):
        regex = "^" + re.escape(pattern[:-1]).replace(r"\*", ".*") + "$"
    else:
        regex = "^" + re.escape(pattern).replace(r"\*", ".*")
    return re.match(regex, path) is not None


# --------------------------------------------------------------------------
# sitemap.xml parsing
# --------------------------------------------------------------------------

class SitemapEntry:
    def __init__(self, loc, lastmod):
        self.loc = loc
        self.lastmod = lastmod  # a date, or None

    def __repr__(self):
        return f"<SitemapEntry {self.loc} {self.lastmod}>"


def _local_tag(tag):
    return tag.rsplit("}", 1)[-1]


def parse_sitemap_xml(text):
    """Parse one sitemap (or sitemap index).

    Returns (entries, child_sitemaps, error):
      entries — list of SitemapEntry (empty for an index)
      child_sitemaps — list of sitemap URLs from an index (empty otherwise)
      error — a string if the XML could not be parsed, else None
    """
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        return [], [], f"not valid XML: {exc}"
    kind = _local_tag(root.tag)
    entries = []
    children = []
    if kind == "sitemapindex":
        for child in root:
            if _local_tag(child.tag) != "sitemap":
                continue
            loc = None
            for elem in child:
                if _local_tag(elem.tag) == "loc":
                    loc = (elem.text or "").strip()
            if loc:
                children.append(loc)
        return entries, children, None
    if kind == "urlset":
        for child in root:
            if _local_tag(child.tag) != "url":
                continue
            loc = None
            lastmod = None
            for elem in child:
                name = _local_tag(elem.tag)
                if name == "loc":
                    loc = (elem.text or "").strip()
                elif name == "lastmod":
                    lastmod = parse_date(elem.text or "")
            if loc:
                entries.append(SitemapEntry(loc, lastmod))
        return entries, children, None
    return [], [], f"unexpected root element <{kind}> (expected <urlset> or <sitemapindex>)"


# --------------------------------------------------------------------------
# Fetching
# --------------------------------------------------------------------------

def fetch_url(url, timeout):
    """Fetch a URL. Returns (status, text, error).

    status is the HTTP status (None on a transport error), text is the
    decoded body ("" when unavailable), error is a short explanation.
    """
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read()
            charset = response.headers.get_content_charset() or "utf-8"
            return response.status, raw.decode(charset, errors="replace"), None
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read()
            text = raw.decode("utf-8", errors="replace")
        except Exception:
            text = ""
        return exc.code, text, None
    except urllib.error.URLError as exc:
        return None, "", f"could not reach {url}: {exc.reason}"
    except (TimeoutError, OSError) as exc:
        return None, "", f"could not reach {url}: {exc}"


# --------------------------------------------------------------------------
# Audit
# --------------------------------------------------------------------------

class Audit:
    """One full robots.txt + sitemap audit for a site."""

    def __init__(self, site_label):
        self.site = site_label
        self.findings = []        # list of dicts: severity, title, detail
        self.robots = None        # RobotsTxt or None
        self.robots_status = None
        self.robots_error = None
        self.sitemap_urls = []    # every sitemap URL we tried
        self.sitemap_attempted = False  # True once a sitemap check ran
        self.sitemap_entries = [] # every SitemapEntry found
        self.sitemap_failed = []  # (url, reason) for sitemaps that failed
        self.sitemap_truncated = False

    def add_finding(self, severity, title, detail=""):
        self.findings.append({"severity": severity, "title": title, "detail": detail})

    # -- analysis ------------------------------------------------------

    def analyse_robots(self):
        robots = self.robots
        if robots is None:
            return
        if not robots.groups:
            self.add_finding(
                "low", "robots.txt has no crawler rules",
                "The file exists but declares no User-agent groups, so it "
                "does not actually tell any crawler what to do.")
        if robots.wildcard_group is None and robots.groups:
            self.add_finding(
                "low", "robots.txt has no '*' (all-crawlers) group",
                "Rules only exist for named crawlers, so any crawler not "
                "listed has no instructions at all.")
        wildcard = robots.wildcard_group
        if wildcard is not None and "/" in wildcard.disallow:
            self.add_finding(
                "medium", "robots.txt blocks the whole site for all crawlers",
                "The '*' group has 'Disallow: /', so well-behaved search "
                "engines will not index any page of this site.")
        seen_sensitive = {}       # path -> number of groups listing it
        for group in robots.groups:
            for path in group.disallow:
                hint = next((h for h in SENSITIVE_HINTS
                             if h in path.lower()), None)
                if hint:
                    seen_sensitive[path] = seen_sensitive.get(path, 0) + 1
            if group.crawl_delay is not None:
                self.add_finding(
                    "low",
                    f"Crawl-delay of {group.crawl_delay:g}s for "
                    f"{', '.join(group.agents)}",
                    "Crawl-delay is honoured by some crawlers and ignored "
                    "by others (Google ignores it). It slows crawling, it "
                    "does not block it.")
        for path, group_count in seen_sensitive.items():
            detail = ("robots.txt is a public file — anything listed in "
                      "it is visible to everyone. A Disallow rule does "
                      "not hide a path, it only asks search engines not "
                      "to index it. Check that this path is protected by "
                      "real authentication, not just by this rule.")
            if group_count > 1:
                detail += (f" (This path is disallowed in {group_count} "
                           "crawler groups.)")
            self.add_finding(
                "low",
                f"Disallow rule names a sensitive-looking path: {path}",
                detail)

    def analyse_sitemaps(self, today):
        if not self.sitemap_urls:
            self.add_finding(
                "low", "No sitemap found",
                "Neither robots.txt nor /sitemap.xml points at a sitemap. "
                "A sitemap is not required, but search engines use it to "
                "discover new and updated pages.")
            return
        if not self.sitemap_entries and not self.sitemap_failed:
            self.add_finding(
                "low", "Sitemap is empty",
                "The sitemap was fetched but lists no URLs.")
        stale = [e for e in self.sitemap_entries
                 if e.lastmod and (today - e.lastmod).days > STALE_DAYS]
        if stale:
            oldest = min(e.lastmod for e in stale)
            self.add_finding(
                "low",
                f"{plural(len(stale), 'sitemap URL is', 'sitemap URLs are')} "
                f"stale (lastmod over {STALE_DAYS} days ago)",
                f"The oldest listed update is {oldest}. Stale lastmod "
                "dates make search engines trust the sitemap less; remove "
                "dead pages or refresh the dates.")
        no_lastmod = [e for e in self.sitemap_entries if e.lastmod is None]
        if self.sitemap_entries and no_lastmod:
            self.add_finding(
                "low",
                f"{plural(len(no_lastmod), 'sitemap URL has', 'sitemap URLs have')} "
                "no lastmod date",
                "lastmod is optional, but without it search engines cannot "
                "tell which pages changed recently.")
        wildcard = self.robots.wildcard_group if self.robots else None
        if wildcard is not None:
            blocked = [e for e in self.sitemap_entries
                       if not self.robots.path_allowed(
                           urllib.parse.urlparse(e.loc).path, wildcard)]
            if blocked:
                examples = ", ".join(e.loc for e in blocked[:3])
                self.add_finding(
                    "medium",
                    f"{plural(len(blocked), 'sitemap URL is', 'sitemap URLs are')} "
                    "blocked by robots.txt",
                    f"The sitemap asks search engines to index pages that "
                    f"robots.txt tells them not to crawl, e.g. {examples}. "
                    "Remove those URLs from the sitemap or relax the "
                    "Disallow rule — the two files contradict each other.")
        for url, reason in self.sitemap_failed:
            self.add_finding(
                "medium", f"Sitemap could not be read: {url}", reason)

    # -- output --------------------------------------------------------

    def to_dict(self):
        robots_summary = None
        if self.robots is not None:
            robots_summary = {
                "groups": [
                    {"user_agents": g.agents,
                     "allow": g.allow, "disallow": g.disallow,
                     "crawl_delay": g.crawl_delay}
                    for g in self.robots.groups
                ],
                "sitemaps_declared": self.robots.sitemaps,
                "rule_count": self.robots.rule_count,
            }
        lastmods = [e.lastmod for e in self.sitemap_entries if e.lastmod]
        return {
            "tool": "robots-sitemap-osint",
            "version": VERSION,
            "site": self.site,
            "robots_txt": {
                "status": self.robots_status,
                "error": self.robots_error,
                "summary": robots_summary,
            },
            "sitemaps": {
                "checked": self.sitemap_urls,
                "failed": [{"url": u, "reason": r}
                           for u, r in self.sitemap_failed],
                "url_count": len(self.sitemap_entries),
                "truncated": self.sitemap_truncated,
                "newest_lastmod": (max(lastmods).isoformat()
                                   if lastmods else None),
                "oldest_lastmod": (min(lastmods).isoformat()
                                   if lastmods else None),
            },
            "findings": self.findings,
            "verdict": ("findings to review" if self.findings
                        else "looks consistent"),
        }

    def render_text(self):
        lines = []
        lines.append("robots.txt + sitemap audit — report")
        lines.append("=" * 40)
        lines.append(f"Site: {self.site}")
        lines.append("")
        # robots.txt section
        if self.robots is None:
            lines.append("robots.txt: NOT FOUND"
                         + (f" ({self.robots_error})" if self.robots_error
                            else f" (HTTP {self.robots_status})"))
        else:
            lines.append(f"robots.txt: found (HTTP {self.robots_status}, "
                         f"{plural(self.robots.rule_count, 'rule')}, "
                         f"{plural(len(self.robots.groups), 'crawler group')})")
            for group in self.robots.groups:
                lines.append(f"  User-agent: {', '.join(group.agents)}")
                for path in group.allow:
                    lines.append(f"    Allow: {path}")
                for path in group.disallow:
                    lines.append(f"    Disallow: {path}")
                if group.crawl_delay is not None:
                    lines.append(f"    Crawl-delay: {group.crawl_delay:g}")
            if self.robots.sitemaps:
                for sitemap in self.robots.sitemaps:
                    lines.append(f"  Sitemap declared: {sitemap}")
        lines.append("")
        # sitemap section
        if not self.sitemap_attempted:
            lines.append("Sitemap: not checked")
        elif not self.sitemap_urls:
            lines.append("Sitemap: none found")
        else:
            lines.append(f"Sitemap: {plural(len(self.sitemap_entries), 'URL')} "
                         f"across {plural(len(self.sitemap_urls), 'sitemap')}")
            for url in self.sitemap_urls:
                lines.append(f"  checked: {url}")
            lastmods = [e.lastmod for e in self.sitemap_entries if e.lastmod]
            if lastmods:
                lines.append(f"  lastmod range: {min(lastmods)} .. {max(lastmods)}")
            if self.sitemap_truncated:
                lines.append(f"  (stopped after {MAX_SITEMAP_URLS} URLs)")
        lines.append("")
        # verdict
        if self.findings:
            lines.append(f"Verdict: {plural(len(self.findings), 'finding')} to review")
            lines.append("")
            lines.append("Findings:")
            for finding in self.findings:
                lines.append(f"  [{finding['severity'].upper()}] {finding['title']}")
                if finding["detail"]:
                    lines.append(f"    {finding['detail']}")
        else:
            lines.append("Verdict: looks consistent — no findings")
        return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------
# Running an audit
# --------------------------------------------------------------------------

def normalise_site(raw):
    """Turn 'example.com', 'www.example.com' or a full URL into a base URL."""
    raw = raw.strip()
    if not raw:
        raise ValueError("empty site")
    if "://" not in raw:
        raw = "https://" + raw
    parsed = urllib.parse.urlparse(raw)
    if not parsed.netloc:
        raise ValueError(f"not a valid site: {raw!r}")
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"unsupported scheme {parsed.scheme!r} "
                         "(use http:// or https://)")
    return f"{parsed.scheme}://{parsed.netloc}", parsed.netloc


def fetch_sitemap_recursive(url, timeout, audit, depth=0):
    """Fetch one sitemap (or index), recursing into indexes.

    Stops after MAX_CHILD_SITEMAPS child sitemaps and MAX_SITEMAP_URLS
    URLs, and records failures on the audit instead of crashing.
    """
    if len(audit.sitemap_entries) >= MAX_SITEMAP_URLS:
        audit.sitemap_truncated = True
        return
    if depth > 2:
        return
    audit.sitemap_urls.append(url)
    status, text, error = fetch_url(url, timeout)
    if error:
        audit.sitemap_failed.append((url, error))
        return
    if status != 200:
        audit.sitemap_failed.append((url, f"HTTP {status}"))
        return
    entries, children, parse_error = parse_sitemap_xml(text)
    if parse_error:
        audit.sitemap_failed.append((url, parse_error))
        return
    audit.sitemap_entries.extend(entries[:MAX_SITEMAP_URLS - len(audit.sitemap_entries)])
    if len(entries) > MAX_SITEMAP_URLS - len(audit.sitemap_entries):
        audit.sitemap_truncated = True
    for child in children[:MAX_CHILD_SITEMAPS]:
        fetch_sitemap_recursive(child, timeout, audit, depth + 1)


def run_live_audit(site_raw, timeout, robots_only=False, sitemap_only=False):
    base_url, _host = normalise_site(site_raw)
    audit = Audit(base_url)
    today = date.today()

    if not sitemap_only:
        robots_url = base_url + "/robots.txt"
        status, text, error = fetch_url(robots_url, timeout)
        audit.robots_status = status
        audit.robots_error = error
        if error:
            audit.add_finding("medium", "robots.txt could not be fetched", error)
        elif status == 404:
            audit.add_finding(
                "low", "robots.txt not found (HTTP 404)",
                "The site has no robots.txt. That is allowed — crawlers "
                "then assume everything may be crawled — but most sites "
                "publish one to keep admin and utility pages out of search "
                "results.")
        elif status != 200:
            audit.add_finding(
                "medium", f"robots.txt returned HTTP {status}",
                "The file could not be read, so its rules cannot be checked.")
        else:
            audit.robots = RobotsTxt(text)
            audit.analyse_robots()

    if not robots_only:
        audit.sitemap_attempted = True
        sitemap_targets = []
        if audit.robots is not None:
            sitemap_targets.extend(audit.robots.sitemaps)
        default = base_url + "/sitemap.xml"
        if default not in sitemap_targets:
            sitemap_targets.append(default)
        for target in sitemap_targets:
            fetch_sitemap_recursive(target, timeout, audit)
        audit.analyse_sitemaps(today)

    return audit


def run_file_audit(robots_path, sitemap_path):
    """Audit local copies of the files (no network)."""
    label = []
    if robots_path:
        label.append(str(robots_path))
    if sitemap_path:
        label.append(str(sitemap_path))
    audit = Audit("local files: " + ", ".join(label))
    today = date.today()
    if robots_path:
        try:
            audit.robots = RobotsTxt(Path(robots_path).read_text(encoding="utf-8"))
            audit.robots_status = 200
            audit.analyse_robots()
        except OSError as exc:
            audit.robots_error = str(exc)
            audit.add_finding("medium", f"Could not read {robots_path}", str(exc))
    if sitemap_path:
        audit.sitemap_attempted = True
        audit.sitemap_urls.append(str(sitemap_path))
        try:
            text = Path(sitemap_path).read_text(encoding="utf-8")
        except OSError as exc:
            audit.sitemap_failed.append((str(sitemap_path), str(exc)))
        else:
            entries, children, parse_error = parse_sitemap_xml(text)
            if parse_error:
                audit.sitemap_failed.append((str(sitemap_path), parse_error))
            else:
                audit.sitemap_entries.extend(entries)
                for child in children:
                    audit.add_finding(
                        "low", f"Sitemap index entry not followed: {child}",
                        "Local-file mode reads one file only; a sitemap "
                        "index's children are listed, not fetched.")
        audit.analyse_sitemaps(today)
    return audit


def run_sample_audit(name):
    """Audit the bundled offline samples."""
    here = Path(__file__).resolve().parent
    # Show sample paths relative to the working directory when possible,
    # so the report reads the same as the README example.
    import os
    def display(path):
        try:
            return Path(os.path.relpath(path))
        except ValueError:
            return path
    if name == "clean":
        return run_file_audit(display(here / "samples" / "robots_clean.txt"),
                              display(here / "samples" / "sitemap_clean.xml"))
    return run_file_audit(display(here / "samples" / "robots.txt"),
                          display(here / "samples" / "sitemap.xml"))


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def build_parser():
    parser = argparse.ArgumentParser(
        prog="robots_sitemap_osint.py",
        description="Fetch and summarise a site's robots.txt and "
                    "sitemap.xml, in plain English.")
    parser.add_argument("site", nargs="?",
                        help="domain or URL to audit, e.g. example.com")
    parser.add_argument("--robots-only", action="store_true",
                        help="check robots.txt only, skip the sitemap")
    parser.add_argument("--sitemap-only", action="store_true",
                        help="check the sitemap only, skip robots.txt")
    parser.add_argument("--json", action="store_true",
                        help="print the report as JSON")
    parser.add_argument("--timeout", type=float, default=15,
                        help="seconds to wait for each fetch (default 15)")
    parser.add_argument("--sample", action="store_true",
                        help="audit the bundled offline sample files "
                             "(a site with findings)")
    parser.add_argument("--sample-clean", action="store_true",
                        help="audit the bundled offline clean sample files")
    parser.add_argument("--robots-file", metavar="PATH",
                        help="audit a local robots.txt file instead of fetching")
    parser.add_argument("--sitemap-file", metavar="PATH",
                        help="audit a local sitemap.xml file instead of fetching")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)

    samples = [args.sample, args.sample_clean]
    if sum(samples) > 1:
        print("error: use only one of --sample / --sample-clean",
              file=sys.stderr)
        return 2
    if (args.sample or args.sample_clean) and args.site:
        print("error: --sample takes no site argument", file=sys.stderr)
        return 2
    if (args.robots_file or args.sitemap_file) and args.site:
        print("error: --robots-file / --sitemap-file take no site argument",
              file=sys.stderr)
        return 2
    if args.robots_only and args.sitemap_only:
        print("error: --robots-only and --sitemap-only cannot be combined",
              file=sys.stderr)
        return 2

    try:
        if args.sample:
            audit = run_sample_audit("default")
        elif args.sample_clean:
            audit = run_sample_audit("clean")
        elif args.robots_file or args.sitemap_file:
            audit = run_file_audit(args.robots_file, args.sitemap_file)
        elif args.site:
            audit = run_live_audit(args.site, args.timeout,
                                   robots_only=args.robots_only,
                                   sitemap_only=args.sitemap_only)
        else:
            print("error: give a site to audit, or use --sample",
                  file=sys.stderr)
            return 2
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(audit.to_dict(), indent=2))
    else:
        print(audit.render_text(), end="")
    return 1 if audit.findings else 0


if __name__ == "__main__":
    sys.exit(main())
