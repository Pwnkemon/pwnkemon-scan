# Pwnkemon Scan — GitHub Action

[![GitHub release](https://img.shields.io/github/v/release/Pwnkemon/pwnkemon-scan?label=release)](https://github.com/Pwnkemon/pwnkemon-scan/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](https://opensource.org/licenses/MIT)
[![Website](https://img.shields.io/badge/site-pwnkemon.com-ededed?logo=safari&logoColor=white)](https://pwnkemon.com)

Run an **agentic AI security scan** on every pull request. Get a triaged
findings comment, fail the build on serious issues, ship safer code —
without burning CI minutes or trusting a runner with scanner code.

> **Pwnkemon** runs the scanners you already know (semgrep, osv-scanner,
> trivy, gitleaks, npm-audit, nmap, DAST) and adds an LLM triage layer
> that filters noise, marks unreachable findings, and prioritises by
> exploitability. Most "high"-severity dependency CVEs are dev-only
> noise — Pwnkemon tells you which ones actually matter, in plain
> English, with a suggested fix.

## Why not just use Snyk / Dependabot / a hand-rolled semgrep workflow?

| | Snyk / Dependabot | Hand-rolled CI scanners | **Pwnkemon Scan** |
|---|---|---|---|
| Triage noise | None — raw CVE feed | None | **LLM filter + reachability** |
| Runs on your CI runner | Yes (slow, secret risk) | Yes | **No — isolated host** |
| Cross-tool dedup | Per-tool | Per-tool | **One report, deduped** |
| Code review (SAST) | Limited | DIY | **Included** |
| Container scan | Add-on | DIY | **Included** |
| Real DAST against your staging | Enterprise only | DIY | **Included on Standard+** |
| Cost | $$$$, sales call | Engineer-hours | **Credit-based plans, free tier** |

## Quick start

1. **Get a Pwnkemon API token.** Sign up at <https://pwnkemon.com>, install the
   GitHub App on the repos you want to scan, then mint a GitHub Action
   token at <https://pwnkemon.com/dashboard/tokens>. These tokens are
   narrowly scoped — they can launch scans and read results, nothing
   else.

2. **Add it to your repo secrets** as `PWNKEMON_API_TOKEN`.
   (Settings → Secrets and variables → Actions → New repository secret.)

3. **Drop the Action into your workflow:**

   ```yaml
   # .github/workflows/pwnkemon.yml
   name: Pwnkemon Security Scan
   on:
     pull_request:
     push:
       branches: [main]   # scans the base branch, so PRs show only what they add
   permissions:
     pull-requests: write   # so we can post the findings comment
     contents: read
   # A new push to the PR cancels the scan of the previous commit.
   concurrency:
     group: pwnkemon-${{ github.ref }}
     cancel-in-progress: true
   jobs:
     scan:
       runs-on: ubuntu-latest
       steps:
         - uses: Pwnkemon/pwnkemon-scan@v1
           with:
             api-token: ${{ secrets.PWNKEMON_API_TOKEN }}
   ```

That's it. On the next PR you'll get a comment like:

> 🛡️ **Pwnkemon Scan**
> 🟠 2 high · 🟡 3 medium · 🔵 1 low
>
> | Severity | Finding |
> |---|---|
> | 🟠 high | Private key exposed in git history (tests/test_verify.py) |
> | 🟡 medium | … |
>
> [View full report →](https://pwnkemon.com/dashboard/scans/…)

The build **fails** by default if the PR adds a `high` or `critical`
finding — configurable via `fail-on`.

### New findings only

On a pull request the scan is compared with the latest Pwnkemon scan of the
PR's base branch. The comment splits findings into **new in this PR**,
**fixed by this PR** and **already on the base branch**, and only new (or
worse) findings fail the build. Existing debt doesn't block every PR.

This needs a completed scan of the base branch, which is what the `push:
branches: [main]` trigger above is for. If there is none yet, every finding
counts and the comment tells you so. Set `fail-on-scope: all` to always judge
every finding.

## How it works (and why this isn't another wrapper Action)

The Action **does not run scanners on your GitHub runner**. It POSTs to
Pwnkemon's API, which runs the scan in an isolated, ephemeral container
on a dedicated host that holds no customer secrets. Your CI minutes
don't pay for scanner runtime; your runner's secrets never see the
scanner code. See the [security model](https://pwnkemon.com/security)
for details.

### On the diff, and in the Security tab

Findings the PR is judged on are also **annotated on their lines** in the
PR's "Files changed" tab: errors at or above `fail-on`, warnings below.
GitHub shows at most 10 of each per step, most severe first; the comment
and report have the rest. Set `annotate: false` to turn this off.

The Action also writes a **SARIF** report (`pwnkemon.sarif` by default).
Upload it and findings appear in the repository's **Security → Code
scanning** tab, tracked across runs:

```yaml
permissions:
  pull-requests: write
  contents: read
  security-events: write   # for upload-sarif
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: Pwnkemon/pwnkemon-scan@v1
        with:
          api-token: ${{ secrets.PWNKEMON_API_TOKEN }}
      - uses: github/codeql-action/upload-sarif@v3
        if: always()   # upload even when the scan failed the build
        with:
          sarif_file: pwnkemon.sarif
          category: pwnkemon
```

Code scanning on private repositories needs GitHub Advanced Security.
Findings dismissed as false positives in Pwnkemon are left out of the SARIF.

### AI review of the PR's changes

On pull requests, Pwnkemon also reviews **the changes themselves** for
security bugs that pattern-based scanners miss: a new route without an
ownership check, a broken authorization rule, unsafe handling of user input.
It reads each changed file with surrounding context and reports only issues
on or next to the changed lines, with evidence taken from your code.

AI-review findings are marked **[AI review]** in the comment, annotations and
SARIF. For now they are **shown as warnings and never fail the build**, even
at or above `fail-on`. The Action logs how many were held back.

### Known-exploited vulnerabilities first

Dependency findings carry exploit intelligence where it exists:

- **Known exploited**: the CVE is on CISA's Known Exploited Vulnerabilities
  catalog, with the date it was added and whether it has been used in
  ransomware campaigns.
- **EPSS**: the probability the CVE will be exploited in the next 30 days.

Known-exploited findings are flagged in the comment, the annotations and the
step log, and they sort first within their severity. Exploit intelligence
never changes a finding's severity or the pass/fail decision.

### Dismissing false positives

On the scan page in the Pwnkemon dashboard, **Flag false positive** on a code
finding dismisses it for the whole repo: it is shown as a false positive in
this and every later scan of the repo, and it no longer fails this Action. The
PR comment lists dismissed findings separately as "not counted". **Undo FP**
(on any scan) brings it back.

A dismissal is tied to the finding's identity, not its wording: the package
and advisory for a dependency, or the scanner rule and file for code and
secrets (a leaked secret is tied to its commit, so dismissing one doesn't hide
another). A finding with no such identity can only be dismissed for one scan. AI-review
findings are always dismissed for one scan only.

## Inputs

| Name | Required | Default | Description |
|---|---|---|---|
| `api-token` | **yes** | — | Pwnkemon API token (`pt_action_*` kind). Store in repo secrets. |
| `tier` | no | `standard` | `quick` (fastest), `standard` (full LLM triage), or `deep` (most thorough). Sets triage depth only: every Action scan costs 1 credit, whatever the tier. |
| `fail-on` | no | `high` | Severity floor that fails the build: `critical`, `high`, `medium`, `low`, or `none`. |
| `fail-on-scope` | no | `new` | `new`: only findings the PR adds or worsens (vs. the base branch scan) fail the build. `all`: every finding counts. |
| `annotate` | no | `true` | Annotate the findings the PR is judged on, on their lines in "Files changed". |
| `sarif-file` | no | `pwnkemon.sarif` | Where to write the SARIF report for `upload-sarif`. Empty to skip. |
| `fail-on-error` | no | `true` | Fail when Pwnkemon can't produce a result (API unreachable, scan failed, timeout). `false` = warn only, so an outage never blocks merges. |
| `comment-pr` | no | `true` | Post (or update in-place) a comment on the PR. Needs `pull-requests: write` permission. |
| `comment-on-clean` | no | `true` | When `comment-pr: true` and the scan finds nothing, still post a "✅ no findings" comment. |
| `wait-for-completion` | no | `true` | Block the workflow until the scan finishes. Set `false` to launch async (won't gate deploys). |
| `timeout-minutes` | no | `30` | Maximum time to wait for the scan to finish. |
| `pwnkemon-api-base` | no | `https://pwnkemon.com` | Override for self-hosted / staging. |

## Outputs

| Name | Description |
|---|---|
| `scan-id` | The Pwnkemon scan UUID — pass to other steps for cross-reference. |
| `report-url` | Direct link to the full report in the Pwnkemon dashboard. |
| `finding-count` | Live findings (post-triage, excluding ones marked false positive). Unset if the scan didn't finish. |
| `new-finding-count` | Findings the PR adds or worsens vs. the base scan (all findings when no base scan was found). |
| `baseline-found` | `true` when a base-branch scan was found and compared against. |
| `sarif-file` | Path of the SARIF report written. |
| `status` | `completed`, `failed`, `cancelled`, `timeout`, `error` (API unreachable while waiting), `queued` (`wait-for-completion: false`), or `skipped` (fork PR). |

## Common configurations

### Block deploys only on criticals

```yaml
- uses: Pwnkemon/pwnkemon-scan@v1
  with:
    api-token: ${{ secrets.PWNKEMON_API_TOKEN }}
    fail-on: critical
```

### Async (fire-and-forget) on push to main, blocking on PRs

```yaml
on:
  push:
    branches: [main]
  pull_request:
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: Pwnkemon/pwnkemon-scan@v1
        with:
          api-token: ${{ secrets.PWNKEMON_API_TOKEN }}
          wait-for-completion: ${{ github.event_name == 'pull_request' }}
```

### Deep scan on release, standard everywhere else

```yaml
- uses: Pwnkemon/pwnkemon-scan@v1
  with:
    api-token: ${{ secrets.PWNKEMON_API_TOKEN }}
    tier: ${{ github.event_name == 'release' && 'deep' || 'standard' }}
```

## Permissions

The default workflow `GITHUB_TOKEN` works as long as you grant
`pull-requests: write` — needed to post the findings comment. If you
set `comment-pr: false`, only `contents: read` is needed.
Uploading the SARIF report with `github/codeql-action/upload-sarif` also
needs `security-events: write`. Line annotations need no extra permission.

## Troubleshooting

- **`401 Invalid API token`** — the `PWNKEMON_API_TOKEN` secret is
  wrong, expired, or revoked. Mint a fresh one at
  <https://pwnkemon.com/dashboard/tokens>.
- **`402`** — either your credit balance has run out (each scan needs
  1 credit), or, when minting the token, your plan doesn't include the
  GitHub Action (Pro and up).
- **Skipped on pull requests from forks** — GitHub doesn't give workflows
  on fork PRs access to repository secrets, so there is no API token. The
  Action warns and skips; the code is scanned once it lands on a branch of
  your repository.
- **Annotations don't appear** — only findings with a file location are
  annotated, at most 10 errors and 10 warnings per step.
- **`403` on the scan launch** — the GitHub App isn't installed on this
  repo. Visit <https://github.com/settings/installations>, find the
  Pwnkemon App, and add the repository.
- **Action doesn't post a PR comment** — your workflow probably doesn't
  grant `pull-requests: write`. Add `permissions: { pull-requests:
  write }` at the workflow level.

## Pricing & credits

Every scan the Action launches is a code scan and costs **1 credit**,
whatever the `tier`; the tier only sets how deep the triage goes. Plans
come with a monthly credit grant. See <https://pwnkemon.com/pricing>
for plans and the free tier, or email <hello@pwnkemon.com> to upgrade.

## Built solo, scanned daily

Pwnkemon is built solo, and scanned by itself on every commit. If you
hit something weird, open an issue here or email
<support@pwnkemon.com>.

## License

MIT.
