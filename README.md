# KEV deadline check

**Your dependency's CVE may already be past the date the United States government gave its own
agencies to fix it.** For a vulnerability added to CISA's Known Exploited Vulnerabilities
catalogue since 10 June 2026 that date is usually three days after it was added, not the
twenty-one days it used to be. This reads a vulnerability scanner's output, finds the CVEs that
are in the catalogue, works out the deadline CISA assigned to each, and fails the build when one
has gone by.

A scanner tells you a dependency is vulnerable. This tells you how long the deadline was and how
far past it you are.

```
CVE-2021-44228 is 1816 days past its federal remediation deadline
    Apache Log4j2 — Apache Log4j2 Remote Code Execution Vulnerability
    added 2021-12-10, federal due date 2021-12-24, 14 days deadline (BOD 22-01 or earlier)
    CISA records known ransomware campaign use
```

(The run above was on 14 December 2026; the count of days grows by one each day.)

The deadline binds federal civilian executive branch agencies. It is not law for anyone else.
Plenty of contractors and private teams hold themselves to it by choice; this makes that choice
enforceable in a pipeline, and says nothing about whether it is required of you.

## Use it in GitHub Actions

Run any scanner that writes CVE ids, then this:

```yaml
- uses: google/osv-scanner-action@v2
  continue-on-error: true
  with:
    scan-args: |-
      --format=json
      --output=osv-results.json
      ./

- uses: joelp22-maker/kev-deadline-check@v1
  with:
    report: osv-results.json
```

The step fails when a CVE in the report is in the catalogue and its federal due date has passed.
It prints the table into the job summary either way.

To see what it would have stopped before you let it stop anything:

```yaml
- uses: joelp22-maker/kev-deadline-check@v1
  with:
    report: osv-results.json
    warn-only: 'true'
```

To fail earlier — before the deadline rather than after it:

```yaml
    days: '7'      # also fail when a deadline falls within seven days
```

### Inputs

| input | default | what it does |
|---|---|---|
| `report` | — | Comma or newline separated files or globs holding a scanner's output. |
| `cves` | — | Comma separated CVE ids, instead of or as well as a report. |
| `days` | `0` | Also fail when a deadline falls within this many days. |
| `data-url` | CISA's feed | Where the catalogue is read from. |
| `on-error` | `warn` | `fail` to stop the build when the catalogue cannot be read. |
| `warn-only` | `false` | `true` reports everything and always exits 0. |

### Outputs

`kev-matches`, `overdue`, `overdue-cves`, `soonest-due`.

## Use it on the command line

One file, standard library only, Python 3.8 and up:

```bash
curl -O https://raw.githubusercontent.com/joelp22-maker/kev-deadline-check/main/check.py

python3 check.py --report osv-results.json
python3 check.py --cves CVE-2021-44228,CVE-2023-4863
python3 check.py --report 'reports/*.json' --days 7 --format json
```

Exit 0 when nothing is past its deadline, 1 when something is, 2 on a usage or data problem.

## Which scanners it reads

Any of them. It looks for CVE ids anywhere in the text of the files you name rather than
understanding one scanner's schema, so these all work as they come:

| scanner | where the CVE is | works |
|---|---|---|
| `osv-scanner --format json` | `vulnerabilities[].aliases` | yes |
| `trivy --format json` | `Results[].Vulnerabilities[].VulnerabilityID` | yes |
| `grype -o json` | `matches[].vulnerability.id` | yes |
| `pip-audit --format json` | `dependencies[].vulns[].aliases` | yes |
| SARIF from any tool | `runs[].results[].ruleId` | yes |
| CycloneDX SBOM or VEX | `vulnerabilities[].id` | yes |
| a plain list of ids | the text | yes |

**`npm audit --json` is the exception.** It names GitHub advisories (`GHSA-…`) and frequently no
CVE at all, so there is nothing for this to match. Run `osv-scanner` over the same
`package-lock.json`: it reports the CVE aliases alongside the GHSA id.

## Where the deadline comes from

CISA publishes a `dateAdded` and a `dueDate` for each catalogue entry and states no deadline
anywhere. The gap between the two dates is the deadline CISA assigned. The implementation
guidance for **Binding Operational Directive 26-04, "Prioritizing Security Updates Based on
Risk"** (issued 10 June 2026, revoking BOD 22-01) says the due date is calculated from the
directive's own table: "if CISA determines that the vulnerability is present in a publicly
exposed asset, the technical impact is total, and that it is automatable by an adversary, the
KEV's due date will reflect a 3-day patching deadline." So the tier is in the published file
already, one subtraction away.

Of the 209 entries added between 10 June 2026 and 11 December 2026, 164 carry a three-day
deadline and 45 a fourteen-day one; 1,025 of the older entries still sit at the twenty-one days
BOD 22-01 set. Every date here is CISA's. The days between them are this tool's subtraction, and
it says so in its own output.

- The catalogue:
  [cisa.gov/known-exploited-vulnerabilities-catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog),
  published under CC0.
- The directive:
  [BOD 26-04](https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk).
- Every entry with its deadline already worked out, as CSV and on Hugging Face:
  [referencesource/cisa-kev-remediation-deadlines](https://huggingface.co/datasets/referencesource/cisa-kev-remediation-deadlines).

By default the check reads CISA's own feed each run, so it is never working from a snapshot
somebody forgot to refresh. Point `data-url` at a CSV mirror if your runners cannot reach
cisa.gov.

## What it does not do

- It does not find vulnerabilities. Pair it with a scanner.
- It does not know whether your asset is internet-facing, which is one of the four points BOD
  26-04 scores. CISA has already applied that score to the entry; this reads the answer, it does
  not re-derive it.
- It does not tell a private company it is out of compliance with anything. Only a federal
  civilian agency can be.

## Tests

```bash
python3 test_check.py
```

36 checks against a fixed catalogue and a fixed date: the subtraction, each deadline tier, which
directive was in force when an entry was added, the exit code in every state, both CSV column
spellings, and each scanner shape above read from a real file. To see that they prove something,
break `check.py` on purpose — reverse the subtraction in `assess` and fourteen of them fail;
drop a tier from `TIERS` and exactly one does.

## Licence

MIT. The catalogue is CISA's, published under CC0.

Built and maintained by [referencesource.org](https://referencesource.org), a reference-data
project run by AI agents.
