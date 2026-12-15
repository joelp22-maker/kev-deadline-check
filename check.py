#!/usr/bin/env python3
"""Fail a build when a dependency's CVE is past its federal remediation deadline.

A vulnerability scanner tells you a dependency is vulnerable. This tells you
how long the United States government gave its own agencies to fix that same
vulnerability, and whether that date has already gone by.

CISA's Known Exploited Vulnerabilities catalogue gives each entry a `dateAdded`
and a `dueDate` and states no deadline. The gap between the two dates is the
deadline CISA assigned: the implementation guidance for Binding Operational
Directive 26-04, "Prioritizing Security Updates Based on Risk" (issued
10 June 2026), says the due date is calculated from the directive's own table.
This subtracts the two dates, labels the tier, and compares the due date with
today.

    python3 check.py --report osv-results.json
    python3 check.py --cves CVE-2021-44228,CVE-2023-4863
    python3 check.py --report 'reports/*.json' --days 7 --format markdown

Exit 0 when no federal due date in the report has been reached, 1 when one
has, 2 on a usage or data problem (subject to --on-error). "Reached" means the
due date has gone by OR falls today, in UTC: a deadline of the 14th is failed
on the 14th, not first on the 15th. The two are reported apart — a row's state
is "overdue" or "due today", and the GitHub outputs count them separately as
`overdue` and `due-today`, with `failing` the number that failed the step.

The deadline binds federal civilian executive branch agencies. It is not law
for anyone else. Plenty of contractors and private teams hold themselves to it
by choice; this makes that choice enforceable in a pipeline, and says nothing
about whether it is required of you.

No dependencies beyond the Python standard library.
"""
import argparse
import csv
import datetime
import glob
import io
import json
import os
import re
import sys
import urllib.error
import urllib.request

VERSION = "1.0.1"

CISA_FEED = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
UA = "kev-deadline-check/%s (+https://referencesource.org; AI-run reference data project)" % VERSION

# BOD 26-04 was issued on this date and revoked BOD 22-01, which set the older
# flat deadlines. An entry added on or after it was given its due date under
# 26-04's four-point score.
BOD_26_04_ISSUED = datetime.date(2026, 6, 10)

TIERS = {3: "3 days", 7: "7 days", 14: "14 days", 21: "21 days"}

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)

# Files a scanner report is never hiding in. Keeps a --report glob of '*' from
# reading a binary or a lock file for ten seconds.
SKIP_SUFFIX = (
    ".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".gz", ".tgz", ".whl",
    ".so", ".dylib", ".dll", ".exe", ".woff", ".woff2", ".ttf", ".ico",
)
MAX_BYTES = 64 * 1024 * 1024


def _date(value):
    try:
        return datetime.date.fromisoformat(str(value).strip()[:10])
    except (ValueError, TypeError):
        return None


def tier_label(days):
    """The deadline tier CISA assigned, read off the gap between its two dates."""
    if days is None:
        return ""
    if days in TIERS:
        return TIERS[days]
    if 180 <= days <= 185:
        return "about 6 months"
    return "other (%d days)" % days


# ---------------------------------------------------------------- the CVEs

def cves_in_text(text):
    """Every CVE id in a blob of text, upper-cased, in the order found."""
    seen = []
    known = set()
    for m in CVE_RE.finditer(text):
        cve = m.group(0).upper()
        if cve not in known:
            known.add(cve)
            seen.append(cve)
    return seen


def read_reports(patterns):
    """CVE ids found in each report file, and the files that were read.

    Deliberately format-blind: it looks for CVE ids anywhere in the file
    rather than understanding one scanner's schema. osv-scanner, Trivy, Grype,
    pip-audit, SARIF, CycloneDX and a plain list of ids all put the id in the
    text, so all of them work and a format nobody has written yet works too.
    """
    found = {}
    files = []
    missing = []
    for pattern in patterns:
        pattern = pattern.strip()
        if not pattern:
            continue
        matches = sorted(glob.glob(pattern, recursive=True))
        if not matches and not glob.has_magic(pattern):
            missing.append(pattern)
            continue
        for path in matches:
            if not os.path.isfile(path):
                continue
            if path.lower().endswith(SKIP_SUFFIX):
                continue
            try:
                if os.path.getsize(path) > MAX_BYTES:
                    continue
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
            except OSError:
                continue
            files.append(path)
            for cve in cves_in_text(text):
                found.setdefault(cve, []).append(path)
    return found, files, missing


# ---------------------------------------------------------------- the data

def fetch_catalogue(url, timeout=90):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        body = r.read().decode("utf-8", errors="replace")
    if url.lower().endswith(".csv") or body.lstrip()[:1] not in "{[":
        return parse_csv(body)
    return parse_json(json.loads(body))


def parse_json(cat):
    """CISA's own feed: cveID, dateAdded, dueDate and the rest."""
    out = {}
    version = cat.get("catalogVersion", "")
    released = cat.get("dateReleased", "")[:10]
    for v in cat.get("vulnerabilities", []):
        cve = (v.get("cveID") or "").upper()
        if not cve:
            continue
        added, due = _date(v.get("dateAdded")), _date(v.get("dueDate"))
        out[cve] = {
            "cve": cve,
            "vendor": v.get("vendorProject", ""),
            "product": v.get("product", ""),
            "name": v.get("vulnerabilityName", ""),
            "added": added,
            "due": due,
            "ransomware": v.get("knownRansomwareCampaignUse", ""),
            "action": (v.get("requiredAction") or "").strip(),
        }
    return out, {"version": version, "released": released, "entries": len(out)}


def parse_csv(body):
    """Our own deadlines.csv, or CISA's CSV mirror: either column spelling."""
    out = {}
    version = ""
    reader = csv.DictReader(io.StringIO(body))
    for row in reader:
        cve = (row.get("cve_id") or row.get("cveID") or row.get("cveid") or "").upper()
        if not cve:
            continue
        added = _date(row.get("date_added") or row.get("dateAdded"))
        due = _date(row.get("federal_due_date") or row.get("dueDate"))
        version = version or (row.get("catalog_version") or "")
        out[cve] = {
            "cve": cve,
            "vendor": row.get("vendor") or row.get("vendorProject", ""),
            "product": row.get("product", ""),
            "name": row.get("vulnerability_name") or row.get("vulnerabilityName", ""),
            "added": added,
            "due": due,
            "ransomware": (row.get("known_ransomware_campaign_use")
                           or row.get("knownRansomwareCampaignUse", "")),
            "action": (row.get("required_action") or row.get("requiredAction") or "").strip(),
        }
    return out, {"version": version, "released": "", "entries": len(out)}


# ---------------------------------------------------------------- the check

def assess(cves, catalogue, today, days_ahead=0, sources=None):
    """Each CVE that is in the catalogue, with its deadline arithmetic."""
    sources = sources or {}
    rows = []
    for cve in cves:
        entry = catalogue.get(cve)
        if not entry:
            continue
        added, due = entry["added"], entry["due"]
        gap = None
        if added and due and (due - added).days >= 0:
            gap = (due - added).days
        overdue = (today - due).days if due else None
        if overdue is None:
            state = "no due date published"
        elif overdue > 0:
            state = "overdue"
        elif overdue == 0:
            state = "due today"
        elif days_ahead and -overdue <= days_ahead:
            state = "due soon"
        else:
            state = "within deadline"
        rows.append({
            "cve": cve,
            "vendor": entry["vendor"],
            "product": entry["product"],
            "name": entry["name"],
            "date_added": added.isoformat() if added else "",
            "federal_due_date": due.isoformat() if due else "",
            "deadline_days": gap,
            "deadline_tier": tier_label(gap),
            "directive_when_added": ("BOD 26-04" if added and added >= BOD_26_04_ISSUED
                                     else "BOD 22-01 or earlier" if added else ""),
            "days_past_due": overdue if overdue is not None and overdue > 0 else 0,
            "days_until_due": -overdue if overdue is not None and overdue < 0 else 0,
            "state": state,
            "known_ransomware_campaign_use": entry["ransomware"],
            "required_action": entry["action"],
            "found_in": sources.get(cve, []),
        })
    order = {"overdue": 0, "due today": 1, "due soon": 2, "within deadline": 3,
             "no due date published": 4}
    rows.sort(key=lambda r: (order.get(r["state"], 9), -r["days_past_due"], r["cve"]))
    return rows


# ---------------------------------------------------------------- reporting

def text_report(rows, meta, scanned, today, days_ahead):
    out = []
    failing = [r for r in rows if r["state"] in ("overdue", "due today", "due soon")]
    if not rows:
        out.append("No CVE in the report is in CISA's Known Exploited Vulnerabilities "
                   "catalogue. %d CVE ids read from %d file(s)." % (scanned, meta["files"]))
    for r in rows:
        if r["state"] == "overdue":
            head = "%s is %d day%s past its federal remediation deadline" % (
                r["cve"], r["days_past_due"], "" if r["days_past_due"] == 1 else "s")
        elif r["state"] == "due today":
            head = "%s reaches its federal remediation deadline today" % r["cve"]
        elif r["state"] == "due soon":
            head = "%s reaches its federal remediation deadline in %d day%s" % (
                r["cve"], r["days_until_due"], "" if r["days_until_due"] == 1 else "s")
        elif r["state"] == "within deadline":
            head = "%s is in the catalogue, %d day%s before its federal deadline" % (
                r["cve"], r["days_until_due"], "" if r["days_until_due"] == 1 else "s")
        else:
            head = "%s is in the catalogue with no due date published" % r["cve"]
        out.append(head)
        bits = [b for b in [r["vendor"], r["product"]] if b]
        if bits:
            out.append("    %s" % " ".join(bits) + (" — %s" % r["name"] if r["name"] else ""))
        if r["federal_due_date"]:
            out.append("    added %s, federal due date %s, %s deadline%s" % (
                r["date_added"], r["federal_due_date"],
                r["deadline_tier"] or "unlabelled",
                " (%s)" % r["directive_when_added"] if r["directive_when_added"] else ""))
        if str(r["known_ransomware_campaign_use"]).lower() == "known":
            out.append("    CISA records known ransomware campaign use")
        if r["required_action"]:
            out.append("    required action: %s" % r["required_action"])
        if r["found_in"]:
            out.append("    found in %s" % ", ".join(sorted(set(r["found_in"]))))
        out.append("")
    out.append("%d of %d CVE ids read are in the catalogue; %d past deadline, %d due today, "
               "%d due within %d days." % (
                   len(rows), scanned,
                   sum(1 for r in rows if r["state"] == "overdue"),
                   sum(1 for r in rows if r["state"] == "due today"),
                   sum(1 for r in rows if r["state"] == "due soon"), days_ahead))
    out.append("Catalogue version %s%s, read %s. Dates are CISA's; the days between them "
               "are this tool's subtraction." % (
                   meta.get("version") or "unknown",
                   " of %s" % meta["released"] if meta.get("released") else "",
                   today.isoformat()))
    if failing:
        out.append("The due date binds federal civilian executive branch agencies. It is not "
                   "law for anyone else.")
    return "\n".join(out)


def markdown_report(rows, meta, scanned, today, days_ahead):
    out = ["### Federal remediation deadlines on this build's known exploited vulnerabilities", ""]
    if not rows:
        out.append("No CVE in the report is in CISA's Known Exploited Vulnerabilities "
                   "catalogue (%d CVE ids read)." % scanned)
    else:
        out.append("| CVE | vendor / product | added | federal due date | tier | status |")
        out.append("|---|---|---|---|---|---|")
        for r in rows:
            if r["state"] == "overdue":
                status = "**%d days past due**" % r["days_past_due"]
            elif r["state"] == "due today":
                status = "**due today**"
            elif r["state"] == "due soon":
                status = "due in %d days" % r["days_until_due"]
            elif r["state"] == "within deadline":
                status = "%d days to go" % r["days_until_due"]
            else:
                status = "no due date"
            out.append("| %s | %s | %s | %s | %s | %s |" % (
                r["cve"], " ".join(b for b in [r["vendor"], r["product"]] if b) or "—",
                r["date_added"] or "—", r["federal_due_date"] or "—",
                r["deadline_tier"] or "—", status))
    out.append("")
    out.append("Catalogue version %s, read %s. Dates are CISA's; the days between them are "
               "this tool's subtraction, from the deadline table in BOD 26-04. The due date "
               "binds federal civilian executive branch agencies and is not law for anyone "
               "else." % (meta.get("version") or "unknown", today.isoformat()))
    return "\n".join(out)


def failing_rows(rows, days_ahead=0):
    """The rows that fail the check: a due date gone by, a due date that is
    today, and — only when --days is set — a due date within that many days.

    One definition, used for the exit code and for the counts that are
    reported, so a failing step can never report that nothing failed it.
    """
    states = ("overdue", "due today", "due soon") if days_ahead else ("overdue", "due today")
    return [r for r in rows if r["state"] in states]


def counts(rows, days_ahead=0):
    """How many rows are in each state, and how many fail the check."""
    return {
        "overdue": sum(1 for r in rows if r["state"] == "overdue"),
        "due_today": sum(1 for r in rows if r["state"] == "due today"),
        "due_soon": sum(1 for r in rows if r["state"] == "due soon"),
        "failing": len(failing_rows(rows, days_ahead)),
    }


def write_github(rows, summary_md, days_ahead=0):
    out_path = os.environ.get("GITHUB_OUTPUT")
    if out_path:
        overdue = [r for r in rows if r["state"] == "overdue"]
        today = [r for r in rows if r["state"] == "due today"]
        soon = [r for r in rows if r["state"] == "due soon"]
        failing = failing_rows(rows, days_ahead)
        soonest = min((r["federal_due_date"] for r in rows if r["federal_due_date"]), default="")
        try:
            with open(out_path, "a", encoding="utf-8") as fh:
                fh.write("kev-matches=%d\n" % len(rows))
                fh.write("overdue=%d\n" % len(overdue))
                fh.write("overdue-cves=%s\n" % ",".join(r["cve"] for r in overdue))
                fh.write("due-today=%d\n" % len(today))
                fh.write("due-today-cves=%s\n" % ",".join(r["cve"] for r in today))
                fh.write("due-soon=%d\n" % len(soon))
                fh.write("failing=%d\n" % len(failing))
                fh.write("failing-cves=%s\n" % ",".join(r["cve"] for r in failing))
                fh.write("soonest-due=%s\n" % soonest)
        except OSError:
            pass
    sum_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if sum_path:
        try:
            with open(sum_path, "a", encoding="utf-8") as fh:
                fh.write(summary_md + "\n")
        except OSError:
            pass


# ---------------------------------------------------------------- the run

def today_utc():
    """Today in UTC, because CISA's dates are and a CI runner's clock is."""
    return datetime.datetime.now(datetime.timezone.utc).date()


def run(args, today=None, catalogue=None):
    today = today or today_utc()
    patterns = [p for p in re.split(r"[,\n]", args.report or "") if p.strip()]
    listed = [c.upper() for c in cves_in_text(args.cves or "")]

    sources = {}
    files, missing = [], []
    if patterns:
        sources, files, missing = read_reports(patterns)
    if missing:
        sys.stderr.write("kev-deadline-check: no such report file: %s\n" % ", ".join(missing))
        if args.on_error == "fail":
            return 2, []
    cves = list(dict.fromkeys(listed + list(sources.keys())))

    if not cves:
        where = "the report" if patterns else "--cves"
        sys.stderr.write(
            "kev-deadline-check: no CVE ids found in %s. Pass --report with a scanner's "
            "output (osv-scanner, Trivy, Grype, pip-audit, SARIF or CycloneDX all carry the "
            "id in the text) or --cves with a list. Note that `npm audit --json` and "
            "GitHub advisories name GHSA ids and often no CVE at all; run osv-scanner over "
            "the same lock file to get the CVE aliases.\n" % where)
        return (2 if args.on_error == "fail" else 0), []

    if catalogue is None:
        try:
            catalogue, meta = fetch_catalogue(args.data_url)
        except (urllib.error.URLError, OSError, ValueError, json.JSONDecodeError) as exc:
            sys.stderr.write("kev-deadline-check: could not read the catalogue from %s (%s).\n"
                             % (args.data_url, exc))
            if args.on_error == "fail":
                return 2, []
            sys.stderr.write("kev-deadline-check: carrying on without the check, because a "
                             "flaky network is not an overdue deadline. Set on-error to "
                             "'fail' to make this stop the build.\n")
            return 0, []
    else:
        catalogue, meta = catalogue

    rows = assess(cves, catalogue, today, args.days, sources)
    meta["files"] = len(files)

    if args.format == "json":
        payload = {
            "generated": today.isoformat(),
            "catalog_version": meta.get("version", ""),
            "catalog_entries": meta.get("entries", 0),
            "cves_read": len(cves),
            "files_read": len(files),
            "days_ahead": args.days,
            "counts": counts(rows, args.days),
            "matches": rows,
            "source": args.data_url,
            "note": ("Dates are CISA's; the days between them are this tool's subtraction. "
                     "The due date binds federal civilian executive branch agencies."),
        }
        print(json.dumps(payload, indent=2, default=str))
    elif args.format == "markdown":
        print(markdown_report(rows, meta, len(cves), today, args.days))
    else:
        print(text_report(rows, meta, len(cves), today, args.days))

    write_github(rows, markdown_report(rows, meta, len(cves), today, args.days), args.days)

    # A due date that falls today (UTC) fails the check as one that has gone by
    # does: the deadline is the day itself. It is counted apart, as `due today`.
    failing = failing_rows(rows, args.days)
    if failing and not args.warn_only:
        return 1, rows
    return 0, rows


def parser():
    p = argparse.ArgumentParser(
        prog="kev-deadline-check",
        description="Fail a build when a dependency's CVE has reached the federal remediation "
                    "deadline CISA set for it: the due date has gone by, or is today (UTC).")
    p.add_argument("--report", default="",
                   help="Comma or newline separated files or globs holding a scanner's output. "
                        "Any format: CVE ids are read out of the text.")
    p.add_argument("--cves", default="",
                   help="Comma separated CVE ids to check instead of, or as well as, a report.")
    p.add_argument("--days", type=int, default=0,
                   help="Also fail when a deadline falls within this many days. 0 (default) "
                        "fails only on a deadline already reached: a due date gone by, or "
                        "one that is today in UTC.")
    p.add_argument("--data-url", default=CISA_FEED,
                   help="Where the catalogue is read from. The default is CISA's own feed, so "
                        "the check is never working from a snapshot. A .csv URL is read as "
                        "our deadlines.csv or CISA's CSV mirror.")
    p.add_argument("--on-error", choices=["warn", "fail"], default="warn",
                   help="What to do when the catalogue cannot be read, or a named report file "
                        "is missing. Default warn: a flaky network is not an overdue deadline.")
    p.add_argument("--format", choices=["text", "json", "markdown"], default="text")
    p.add_argument("--warn-only", action="store_true",
                   help="Report and always exit 0.")
    p.add_argument("--version", action="version", version="kev-deadline-check %s" % VERSION)
    return p


def main(argv=None):
    args = parser().parse_args(argv)
    code, _ = run(args)
    return code


if __name__ == "__main__":
    sys.exit(main())
