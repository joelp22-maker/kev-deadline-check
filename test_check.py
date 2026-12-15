#!/usr/bin/env python3
"""Proof that the deadline arithmetic and the exit codes are right.

    python3 test_check.py

Every check here is against a fixed catalogue and a fixed date, so the result
does not move when CISA adds an entry. The scanner fixtures are the real
shapes: osv-scanner puts the CVE in `aliases`, Trivy in `VulnerabilityID`,
pip-audit in `aliases`, SARIF in `ruleId`, CycloneDX in `vulnerabilities[].id`.

To see that it proves anything, break check.py on purpose — change the
subtraction in `assess` from `(today - due).days` to `(due - today).days`, or
drop a tier from TIERS — and watch which checks fail.
"""
import datetime
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import check  # noqa: E402

TODAY = datetime.date(2026, 12, 14)

# Four entries chosen to cover both directives and both failure states.
CATALOGUE = {
    "vulnerabilities": [
        {   # added under BOD 26-04, 3-day tier, long past due
            "cveID": "CVE-2026-20001", "vendorProject": "Acme", "product": "Gateway",
            "vulnerabilityName": "Acme Gateway Remote Code Execution Vulnerability",
            "dateAdded": "2026-11-02", "dueDate": "2026-11-05",
            "knownRansomwareCampaignUse": "Known",
            "requiredAction": "Apply mitigations per vendor instructions.",
        },
        {   # added under BOD 26-04, 14-day tier, due exactly today
            "cveID": "CVE-2026-20002", "vendorProject": "Beta", "product": "Server",
            "vulnerabilityName": "Beta Server Path Traversal Vulnerability",
            "dateAdded": "2026-11-30", "dueDate": "2026-12-14",
            "knownRansomwareCampaignUse": "Unknown", "requiredAction": "",
        },
        {   # added under BOD 26-04, 3-day tier, still inside its deadline
            "cveID": "CVE-2026-20003", "vendorProject": "Gamma", "product": "Router",
            "vulnerabilityName": "Gamma Router Command Injection Vulnerability",
            "dateAdded": "2026-12-13", "dueDate": "2026-12-16",
            "knownRansomwareCampaignUse": "Unknown", "requiredAction": "",
        },
        {   # legacy 21-day tier under the revoked directive
            "cveID": "CVE-2021-44228", "vendorProject": "Apache", "product": "Log4j2",
            "vulnerabilityName": "Apache Log4j2 Remote Code Execution Vulnerability",
            "dateAdded": "2021-12-10", "dueDate": "2021-12-24",
            "knownRansomwareCampaignUse": "Known",
            "requiredAction": "Apply updates per vendor instructions.",
        },
    ],
    "catalogVersion": "2026.12.14", "dateReleased": "2026-12-14T12:00:00.0000Z",
}


def args(**kw):
    ns = check.parser().parse_args([])
    for k, v in kw.items():
        setattr(ns, k.replace("-", "_"), v)
    return ns


def run(catalogue=None, **kw):
    cat = check.parse_json(catalogue if catalogue is not None else CATALOGUE)
    return check.run(args(**kw), today=TODAY, catalogue=cat)


class Arithmetic(unittest.TestCase):
    def test_deadline_is_the_gap_between_cisas_two_dates(self):
        cat, _ = check.parse_json(CATALOGUE)
        rows = {r["cve"]: r for r in check.assess(
            ["CVE-2026-20001", "CVE-2026-20002", "CVE-2021-44228"], cat, TODAY)}
        self.assertEqual(rows["CVE-2026-20001"]["deadline_days"], 3)
        self.assertEqual(rows["CVE-2026-20002"]["deadline_days"], 14)
        self.assertEqual(rows["CVE-2021-44228"]["deadline_days"], 14)

    def test_tier_labels(self):
        self.assertEqual(check.tier_label(3), "3 days")
        self.assertEqual(check.tier_label(14), "14 days")
        self.assertEqual(check.tier_label(21), "21 days")
        self.assertEqual(check.tier_label(182), "about 6 months")
        self.assertEqual(check.tier_label(9), "other (9 days)")
        self.assertEqual(check.tier_label(None), "")

    def test_days_past_due_counted_from_today(self):
        cat, _ = check.parse_json(CATALOGUE)
        row = check.assess(["CVE-2026-20001"], cat, TODAY)[0]
        # 2026-11-05 to 2026-12-14 is 39 days.
        self.assertEqual(row["days_past_due"], 39)
        self.assertEqual(row["days_until_due"], 0)
        self.assertEqual(row["state"], "overdue")

    def test_due_today_is_not_days_until_due(self):
        cat, _ = check.parse_json(CATALOGUE)
        row = check.assess(["CVE-2026-20002"], cat, TODAY)[0]
        self.assertEqual(row["state"], "due today")
        self.assertEqual(row["days_past_due"], 0)
        self.assertEqual(row["days_until_due"], 0)

    def test_inside_the_deadline_counts_forwards(self):
        cat, _ = check.parse_json(CATALOGUE)
        row = check.assess(["CVE-2026-20003"], cat, TODAY)[0]
        self.assertEqual(row["state"], "within deadline")
        self.assertEqual(row["days_until_due"], 2)

    def test_which_directive_was_in_force(self):
        cat, _ = check.parse_json(CATALOGUE)
        rows = {r["cve"]: r for r in check.assess(
            ["CVE-2026-20001", "CVE-2021-44228"], cat, TODAY)}
        self.assertEqual(rows["CVE-2026-20001"]["directive_when_added"], "BOD 26-04")
        self.assertEqual(rows["CVE-2021-44228"]["directive_when_added"],
                         "BOD 22-01 or earlier")

    def test_an_entry_with_no_due_date_is_reported_not_failed(self):
        cat, _ = check.parse_json({"vulnerabilities": [
            {"cveID": "CVE-2026-20009", "dateAdded": "2026-12-01", "dueDate": ""}]})
        row = check.assess(["CVE-2026-20009"], cat, TODAY)[0]
        self.assertEqual(row["state"], "no due date published")
        self.assertIsNone(row["deadline_days"])

    def test_a_due_date_before_the_date_added_is_not_a_negative_tier(self):
        cat, _ = check.parse_json({"vulnerabilities": [
            {"cveID": "CVE-2026-20010", "dateAdded": "2026-12-10", "dueDate": "2026-12-01"}]})
        row = check.assess(["CVE-2026-20010"], cat, TODAY)[0]
        self.assertIsNone(row["deadline_days"])
        self.assertEqual(row["state"], "overdue")


class ExitCodes(unittest.TestCase):
    def test_overdue_fails_the_build(self):
        code, rows = run(cves="CVE-2026-20001")
        self.assertEqual(code, 1)
        self.assertEqual(len(rows), 1)

    def test_due_today_fails_the_build(self):
        self.assertEqual(run(cves="CVE-2026-20002")[0], 1)

    def test_inside_the_deadline_passes(self):
        self.assertEqual(run(cves="CVE-2026-20003")[0], 0)

    def test_not_in_the_catalogue_passes(self):
        code, rows = run(cves="CVE-2019-99999")
        self.assertEqual(code, 0)
        self.assertEqual(rows, [])

    def test_days_ahead_brings_a_future_deadline_into_the_failure(self):
        self.assertEqual(run(cves="CVE-2026-20003", days=0)[0], 0)
        self.assertEqual(run(cves="CVE-2026-20003", days=1)[0], 0)
        self.assertEqual(run(cves="CVE-2026-20003", days=2)[0], 1)

    def test_warn_only_always_passes(self):
        code, rows = run(cves="CVE-2026-20001", warn_only=True)
        self.assertEqual(code, 0)
        self.assertEqual(rows[0]["state"], "overdue")

    def test_no_cves_anywhere_warns_by_default_and_fails_on_strict(self):
        self.assertEqual(run(cves="")[0], 0)
        self.assertEqual(run(cves="", on_error="fail")[0], 2)

    def test_a_missing_report_file_obeys_on_error(self):
        self.assertEqual(run(report="no-such-file.json", on_error="fail")[0], 2)
        self.assertEqual(run(report="no-such-file.json", on_error="warn")[0], 0)


class ScannerFormats(unittest.TestCase):
    """The real shapes, each written to a file and read back."""

    def _read(self, name, body):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, name)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(body if isinstance(body, str) else json.dumps(body))
            found, files, missing = check.read_reports([path])
            self.assertEqual(missing, [])
            self.assertEqual(len(files), 1)
            return sorted(found)

    def test_osv_scanner(self):
        body = {"results": [{"source": {"path": "package-lock.json"}, "packages": [
            {"package": {"name": "log4j"}, "vulnerabilities": [
                {"id": "GHSA-jfh8-c2jp-5v3q", "aliases": ["CVE-2021-44228"]}]}]}]}
        self.assertEqual(self._read("osv.json", body), ["CVE-2021-44228"])

    def test_trivy(self):
        body = {"Results": [{"Target": "app", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-2026-20001", "PkgName": "gateway"},
            {"VulnerabilityID": "CVE-2026-20003", "PkgName": "router"}]}]}
        self.assertEqual(self._read("trivy.json", body),
                         ["CVE-2026-20001", "CVE-2026-20003"])

    def test_grype(self):
        body = {"matches": [{"vulnerability": {"id": "CVE-2026-20002"}}]}
        self.assertEqual(self._read("grype.json", body), ["CVE-2026-20002"])

    def test_pip_audit(self):
        body = {"dependencies": [{"name": "urllib3", "vulns": [
            {"id": "PYSEC-2026-1", "aliases": ["CVE-2026-20001"]}]}]}
        self.assertEqual(self._read("pip-audit.json", body), ["CVE-2026-20001"])

    def test_sarif(self):
        body = {"runs": [{"results": [{"ruleId": "CVE-2026-20002", "message": {"text": "x"}}]}]}
        self.assertEqual(self._read("scan.sarif", body), ["CVE-2026-20002"])

    def test_cyclonedx(self):
        body = {"bomFormat": "CycloneDX", "vulnerabilities": [
            {"id": "CVE-2026-20001", "source": {"name": "NVD"}}]}
        self.assertEqual(self._read("bom.json", body), ["CVE-2026-20001"])

    def test_a_plain_list_and_lower_case(self):
        self.assertEqual(self._read("list.txt", "cve-2021-44228\nCVE-2026-20001\n"),
                         ["CVE-2021-44228", "CVE-2026-20001"])

    def test_the_same_cve_twice_is_one_row(self):
        body = {"a": ["CVE-2026-20001"], "b": {"c": "CVE-2026-20001"}}
        self.assertEqual(self._read("dup.json", body), ["CVE-2026-20001"])

    def test_a_report_file_names_the_source_in_the_output(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "osv.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"x": "CVE-2026-20001"}, fh)
            code, rows = run(report=path)
            self.assertEqual(code, 1)
            self.assertEqual(rows[0]["found_in"], [path])

    def test_a_glob_reads_several_files(self):
        with tempfile.TemporaryDirectory() as d:
            for i, cve in enumerate(["CVE-2026-20001", "CVE-2026-20003"]):
                with open(os.path.join(d, "r%d.json" % i), "w", encoding="utf-8") as fh:
                    json.dump({"id": cve}, fh)
            found, files, _ = check.read_reports([os.path.join(d, "*.json")])
            self.assertEqual(sorted(found), ["CVE-2026-20001", "CVE-2026-20003"])
            self.assertEqual(len(files), 2)

    def test_a_malformed_id_is_not_a_cve(self):
        self.assertEqual(check.cves_in_text("CVE-21-4 CVE-2021-4 NOTCVE"), [])


class DataSources(unittest.TestCase):
    def test_our_csv_is_read_as_well_as_cisas_json(self):
        body = ("cve_id,vendor,product,vulnerability_name,date_added,federal_due_date,"
                "deadline_days_ours,deadline_tier_ours,known_ransomware_campaign_use,"
                "required_action,catalog_version\n"
                "CVE-2026-20001,Acme,Gateway,Acme Gateway RCE,2026-11-02,2026-11-05,3,"
                "3 days,Known,Apply mitigations.,2026.12.14\n")
        cat, meta = check.parse_csv(body)
        self.assertEqual(meta["version"], "2026.12.14")
        row = check.assess(["CVE-2026-20001"], cat, TODAY)[0]
        self.assertEqual(row["days_past_due"], 39)
        self.assertEqual(row["deadline_tier"], "3 days")

    def test_cisas_csv_column_spelling_is_read_too(self):
        body = ("cveID,vendorProject,product,vulnerabilityName,dateAdded,shortDescription,"
                "requiredAction,dueDate,knownRansomwareCampaignUse\n"
                "CVE-2021-44228,Apache,Log4j2,Apache Log4j2 RCE,2021-12-10,desc,"
                "Apply updates.,2021-12-24,Known\n")
        cat, _ = check.parse_csv(body)
        row = check.assess(["CVE-2021-44228"], cat, TODAY)[0]
        self.assertEqual(row["deadline_days"], 14)
        self.assertEqual(row["vendor"], "Apache")


class Output(unittest.TestCase):
    def test_json_output_parses_and_carries_the_note(self):
        import contextlib
        buf = __import__("io").StringIO()
        with contextlib.redirect_stdout(buf):
            run(cves="CVE-2026-20001", format="json")
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["matches"][0]["days_past_due"], 39)
        self.assertEqual(payload["catalog_version"], "2026.12.14")
        self.assertIn("federal civilian", payload["note"])

    def test_text_output_says_how_far_past_due(self):
        import contextlib
        buf = __import__("io").StringIO()
        with contextlib.redirect_stdout(buf):
            run(cves="CVE-2026-20001")
        text = buf.getvalue()
        self.assertIn("39 days past its federal remediation deadline", text)
        self.assertIn("known ransomware campaign use", text)
        self.assertIn("not law for anyone else", text)

    def test_markdown_output_is_a_table(self):
        import contextlib
        buf = __import__("io").StringIO()
        with contextlib.redirect_stdout(buf):
            run(cves="CVE-2026-20001,CVE-2026-20003", format="markdown")
        md = buf.getvalue()
        self.assertIn("| CVE | vendor / product |", md)
        self.assertIn("**39 days past due**", md)
        self.assertIn("2 days to go", md)

    def test_github_output_and_summary_files_are_written(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "out")
            summary = os.path.join(d, "summary.md")
            os.environ["GITHUB_OUTPUT"] = out
            os.environ["GITHUB_STEP_SUMMARY"] = summary
            try:
                import contextlib
                with contextlib.redirect_stdout(__import__("io").StringIO()):
                    run(cves="CVE-2026-20001,CVE-2026-20003")
            finally:
                os.environ.pop("GITHUB_OUTPUT", None)
                os.environ.pop("GITHUB_STEP_SUMMARY", None)
            written = open(out, encoding="utf-8").read()
            self.assertIn("kev-matches=2", written)
            self.assertIn("overdue=1", written)
            self.assertIn("overdue-cves=CVE-2026-20001", written)
            self.assertIn("| CVE |", open(summary, encoding="utf-8").read())

    def _outputs(self, **kw):
        """The step outputs of one run, as a dict, with the exit code."""
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "out")
            os.environ["GITHUB_OUTPUT"] = out
            try:
                import contextlib
                with contextlib.redirect_stdout(__import__("io").StringIO()):
                    code, _ = run(**kw)
            finally:
                os.environ.pop("GITHUB_OUTPUT", None)
            pairs = [line.split("=", 1) for line in
                     open(out, encoding="utf-8").read().splitlines() if "=" in line]
            return code, dict(pairs)

    def test_a_step_that_fails_on_the_due_date_says_what_failed_it(self):
        # Due today fails the step. It is not counted as overdue, so the step
        # has to report it somewhere: `due-today`, and `failing`.
        code, out = self._outputs(cves="CVE-2026-20002")
        self.assertEqual(code, 1)
        self.assertEqual(out["overdue"], "0")
        self.assertEqual(out["due-today"], "1")
        self.assertEqual(out["due-today-cves"], "CVE-2026-20002")
        self.assertEqual(out["failing"], "1")
        self.assertEqual(out["failing-cves"], "CVE-2026-20002")

    def test_failing_is_never_zero_on_a_failing_step(self):
        for kw in ({"cves": "CVE-2026-20001"}, {"cves": "CVE-2026-20002"},
                   {"cves": "CVE-2026-20003", "days": 2},
                   {"cves": "CVE-2026-20001,CVE-2026-20002,CVE-2026-20003", "days": 7}):
            code, out = self._outputs(**kw)
            self.assertEqual(code, 1, kw)
            self.assertGreater(int(out["failing"]), 0, kw)
        code, out = self._outputs(cves="CVE-2026-20003")
        self.assertEqual(code, 0)
        self.assertEqual(out["failing"], "0")
        # due soon is reported but does not fail the step unless --days asked for it
        code, out = self._outputs(cves="CVE-2026-20001,CVE-2026-20002,CVE-2026-20003", days=7)
        self.assertEqual((out["overdue"], out["due-today"], out["due-soon"], out["failing"]),
                         ("1", "1", "1", "3"))

    def test_json_output_counts_each_state(self):
        import contextlib
        buf = __import__("io").StringIO()
        with contextlib.redirect_stdout(buf):
            run(cves="CVE-2026-20001,CVE-2026-20002,CVE-2026-20003", format="json")
        self.assertEqual(json.loads(buf.getvalue())["counts"],
                         {"overdue": 1, "due_today": 1, "due_soon": 0, "failing": 2})

    def test_worst_first(self):
        _, rows = run(cves="CVE-2026-20003,CVE-2026-20002,CVE-2026-20001")
        self.assertEqual([r["cve"] for r in rows],
                         ["CVE-2026-20001", "CVE-2026-20002", "CVE-2026-20003"])


class CommandLine(unittest.TestCase):
    def test_the_script_runs_and_reports_its_version(self):
        out = subprocess.run([sys.executable, os.path.join(HERE, "check.py"), "--version"],
                             capture_output=True, text=True)
        self.assertEqual(out.returncode, 0)
        self.assertIn("kev-deadline-check", out.stdout + out.stderr)

    def test_no_arguments_explains_itself_without_crashing(self):
        out = subprocess.run([sys.executable, os.path.join(HERE, "check.py")],
                             capture_output=True, text=True)
        self.assertEqual(out.returncode, 0)
        self.assertIn("no CVE ids found", out.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
