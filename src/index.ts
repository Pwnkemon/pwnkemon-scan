/**
 * Pwnkemon Scan — GitHub Action entrypoint.
 *
 * What this does (and only this):
 *   1. Read inputs from action.yml.
 *   2. POST /api/scans to launch a code scan on Pwnkemon, authenticated
 *      with the pt_action_* token supplied by the user. On a PR it also
 *      sends the PR base, so findings are compared with the base branch.
 *   3. Poll GET /api/scans/{id} until terminal.
 *   4. Report: job summary, PR comment (updated in place), line
 *      annotations on the PR diff, and a SARIF file for code scanning.
 *   5. Exit non-zero when findings cross the configured `fail-on`
 *      severity floor (by default only findings the PR adds).
 *
 * What this is NOT:
 *   - The Action does not run scanners locally. It hands the work to
 *     Pwnkemon's isolated execution host (R-4). The GitHub runner just
 *     waits and reports.
 *
 * Report logic lives in report.ts (pure, unit-tested).
 */

import * as core from "@actions/core";
import * as github from "@actions/github";
import { writeFileSync } from "fs";

import {
  ScanResult,
  atFailOn,
  buildReport,
  isKev,
  isQuiet,
  offenders,
  parseBool,
  parseFailOn,
  parseFailOnScope,
  parseTier,
  planAnnotations,
  reportMarkdown,
  severityRank,
  toSarif,
} from "./report";

const VERSION = "1.1.0";

// ─── Pwnkemon API client ────────────────────────────────────────────

class PwnkemonClient {
  constructor(
    private readonly base: string,
    private readonly token: string,
  ) {}

  private async req<T>(path: string, init: RequestInit = {}): Promise<T> {
    const url = `${this.base.replace(/\/$/, "")}${path}`;
    const r = await fetch(url, {
      ...init,
      headers: {
        ...(init.headers || {}),
        Authorization: `Bearer ${this.token}`,
        "Content-Type": "application/json",
        "User-Agent": `pwnkemon-scan-action/${VERSION}`,
      },
    });
    const text = await r.text();
    if (!r.ok) {
      // Surface a readable error. Don't echo the body verbatim if it's
      // suspiciously long (could be an HTML error page from a misrouted
      // request — happens if pwnkemon-api-base is wrong).
      const snippet = text.length > 300 ? text.slice(0, 300) + "…" : text;
      throw new Error(`Pwnkemon API ${r.status} on ${path}: ${snippet}${hintFor(r.status)}`);
    }
    return text ? (JSON.parse(text) as T) : ({} as T);
  }

  launchScan(payload: {
    scan_type: "code";
    tier: "quick" | "standard" | "deep";
    repo_url: string;
    repo_ref?: string;
    commit_sha?: string;
    baseline_ref?: string;
    baseline_sha?: string;
  }): Promise<ScanResult> {
    return this.req<ScanResult>("/api/scans", { method: "POST", body: JSON.stringify(payload) });
  }

  getScan(id: string): Promise<ScanResult> {
    return this.req<ScanResult>(`/api/scans/${id}`);
  }
}

function hintFor(status: number): string {
  switch (status) {
    case 401:
      return " — the api-token is wrong, expired or revoked; mint a new one at https://pwnkemon.com/dashboard/tokens.";
    case 402:
      return " — not enough credits for this tier, or the plan doesn't include the GitHub Action (Pro and up).";
    case 403:
      return " — the Pwnkemon GitHub App isn't installed on this repository.";
    default:
      return "";
  }
}

// ─── PR comment upsert (post-or-edit-in-place) ──────────────────────

// Hidden HTML marker so the next run finds and edits THIS comment
// rather than posting a new one.
const COMMENT_MARKER = "<!-- pwnkemon-scan-action:comment -->";

async function upsertPRComment(body: string, token: string, createIfMissing: boolean): Promise<void> {
  const ctx = github.context;
  const pr = ctx.payload.pull_request;
  if (!pr) {
    core.info("Not a pull-request event — skipping PR comment.");
    return;
  }
  const octokit = github.getOctokit(token);
  const { owner, repo } = ctx.repo;
  const issue_number = pr.number;
  const markedBody = `${COMMENT_MARKER}\n${body}`;

  // Paginate: a busy PR has more than 100 comments and missing ours would
  // post a duplicate.
  const comments = await octokit.paginate(octokit.rest.issues.listComments, {
    owner,
    repo,
    issue_number,
    per_page: 100,
  });
  const existing = comments.find((c) => (c.body || "").includes(COMMENT_MARKER));
  if (!existing && !createIfMissing) {
    core.info("Nothing to report and comment-on-clean=false — not posting a comment.");
    return;
  }
  if (existing) {
    await octokit.rest.issues.updateComment({ owner, repo, comment_id: existing.id, body: markedBody });
    core.info(`Updated existing PR comment #${existing.id}.`);
  } else {
    const { data } = await octokit.rest.issues.createComment({ owner, repo, issue_number, body: markedBody });
    core.info(`Created PR comment #${data.id}.`);
  }
}

// ─── Polling ────────────────────────────────────────────────────────

const TERMINAL = new Set(["completed", "failed", "cancelled"]);

class ScanTimeout extends Error {}

async function pollUntilDone(client: PwnkemonClient, scanId: string, timeoutMs: number): Promise<ScanResult> {
  const deadline = Date.now() + timeoutMs;
  let lastStatus = "";
  // Backoff: start at 3s, grow to 10s. Quick code scans finish in ~30s;
  // standard in 1–3 min. No point hammering the API.
  let intervalMs = 3000;
  while (Date.now() < deadline) {
    const scan = await client.getScan(scanId);
    if (scan.status !== lastStatus) {
      core.info(`Scan ${scanId}: ${scan.status}`);
      lastStatus = scan.status;
    }
    if (TERMINAL.has(scan.status)) return scan;
    await sleep(intervalMs);
    intervalMs = Math.min(intervalMs + 1000, 10000);
  }
  throw new ScanTimeout(
    `Timed out waiting for scan ${scanId} to complete (status: ${lastStatus}). ` +
      `The scan continues in Pwnkemon's backend — view at the report URL.`,
  );
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

// ─── Main ───────────────────────────────────────────────────────────

/** Errors where Pwnkemon couldn't produce a verdict (API down, scan failed,
 * timeout). With fail-on-error=false they warn instead of failing the build,
 * so an outage never blocks merges. Findings always fail per fail-on. */
class NoVerdict extends Error {}

async function run(): Promise<void> {
  const ctx = github.context;
  const pr = ctx.payload.pull_request;

  const apiToken = core.getInput("api-token");
  if (!apiToken) {
    // GitHub withholds secrets from workflows triggered by PRs from forks.
    const fromFork = !!pr && pr.head?.repo?.full_name && pr.head.repo.full_name !== pr.base?.repo?.full_name;
    if (fromFork) {
      core.warning(
        "Skipping the Pwnkemon scan: this pull request comes from a fork, and GitHub does not give " +
          "workflows on fork PRs access to repository secrets (PWNKEMON_API_TOKEN). The scan runs " +
          "once the change lands on a branch of this repository.",
      );
      core.setOutput("status", "skipped");
      return;
    }
    throw new Error(
      "api-token is empty. Store a Pwnkemon GitHub Action token as the PWNKEMON_API_TOKEN repository " +
        "secret and pass `api-token: ${{ secrets.PWNKEMON_API_TOKEN }}`.",
    );
  }
  if (!apiToken.startsWith("pt_")) {
    // If a user pastes the wrong thing (a Clerk session token, a GitHub
    // PAT) the API would 401 with an opaque error. Catch it up front.
    core.warning(
      "api-token does not look like a Pwnkemon token (expected a pt_action_ prefix). " +
        "If this fails, double-check the value in your repo secrets.",
    );
  }

  const apiBase = core.getInput("pwnkemon-api-base") || "https://pwnkemon.com";
  const tier = parseTier(core.getInput("tier"));
  const failOn = parseFailOn(core.getInput("fail-on"));
  const failOnScope = parseFailOnScope(core.getInput("fail-on-scope"));
  const commentPR = parseBool(core.getInput("comment-pr"), true);
  const commentOnClean = parseBool(core.getInput("comment-on-clean"), true);
  const annotate = parseBool(core.getInput("annotate"), true);
  const sarifPath = core.getInput("sarif-file");
  const waitForCompletion = parseBool(core.getInput("wait-for-completion"), true);
  const timeoutMinutes = parseInt(core.getInput("timeout-minutes") || "30", 10);

  const repoUrl = `https://github.com/${ctx.repo.owner}/${ctx.repo.repo}`;

  // Resolve (branch, commit) from the trigger event. The scanner needs a
  // BRANCH for `git clone --branch` AND a COMMIT for the post-clone
  // checkout. For PRs we want the head SHA (the code *in* the PR) and send
  // the base so the backend can compare against the base branch's scan.
  let branchRef: string | undefined;
  let commitSha: string;
  let baselineRef: string | undefined;
  let baselineSha: string | undefined;
  if (pr) {
    branchRef = pr.head?.ref;
    commitSha = pr.head?.sha || ctx.sha;
    baselineRef = pr.base?.ref;
    baselineSha = pr.base?.sha;
  } else {
    const ref = ctx.ref || "";
    if (ref.startsWith("refs/heads/")) branchRef = ref.substring("refs/heads/".length);
    else if (ref.startsWith("refs/tags/")) branchRef = ref.substring("refs/tags/".length);
    else branchRef = undefined; // unknown ref shape — scanner uses the default branch
    commitSha = ctx.sha;
  }

  core.info(
    `Launching ${tier} code scan on ${repoUrl} ` +
      `(branch: ${branchRef ?? "default"}, commit: ${commitSha.slice(0, 7)})`,
  );
  const client = new PwnkemonClient(apiBase, apiToken);
  let launched: ScanResult;
  try {
    launched = await client.launchScan({
      scan_type: "code",
      tier,
      repo_url: repoUrl,
      repo_ref: branchRef,
      commit_sha: commitSha,
      baseline_ref: baselineRef,
      baseline_sha: baselineSha,
    });
  } catch (e: any) {
    throw new NoVerdict(e?.message || String(e));
  }

  core.setOutput("scan-id", launched.id);
  const reportUrl = `${apiBase.replace(/\/$/, "")}/dashboard/scans/${launched.id}`;
  core.setOutput("report-url", reportUrl);
  core.info(`Scan ${launched.id} queued — report URL: ${reportUrl}`);

  if (!waitForCompletion) {
    // Counts are unknown until the scan finishes: leave them unset rather
    // than report a misleading 0.
    core.info("wait-for-completion=false; not blocking on scan result.");
    core.setOutput("status", "queued");
    return;
  }

  let final: ScanResult;
  try {
    final = await pollUntilDone(client, launched.id, timeoutMinutes * 60 * 1000);
  } catch (e: any) {
    core.setOutput("status", e instanceof ScanTimeout ? "timeout" : "error");
    throw new NoVerdict(e?.message || String(e));
  }

  core.setOutput("status", final.status);
  if (final.status !== "completed") {
    throw new NoVerdict(
      `Scan ${launched.id} ended with status "${final.status}"` +
        (final.error ? `: ${final.error}` : "") +
        `. See ${reportUrl} for details.`,
    );
  }

  const rep = buildReport(final);
  core.setOutput("finding-count", String(rep.live.length));
  core.setOutput("new-finding-count", String(rep.introduced.length));
  core.setOutput("baseline-found", String(rep.hasBaseline));

  const md = reportMarkdown(rep, reportUrl);
  // Job summary: always rendered, shows on the run page even without a PR.
  await core.summary.addRaw(md).write();

  if (sarifPath) {
    try {
      writeFileSync(sarifPath, JSON.stringify(toSarif(rep, { version: VERSION, reportUrl }), null, 2));
      core.setOutput("sarif-file", sarifPath);
      core.info(`Wrote SARIF to ${sarifPath} (upload it with github/codeql-action/upload-sarif).`);
    } catch (e: any) {
      core.warning(`Could not write SARIF to ${sarifPath}: ${e?.message || e}`);
    }
  }

  if (commentPR) {
    const ghToken = core.getInput("github-token") || process.env.GITHUB_TOKEN || "";
    if (!ghToken) {
      core.warning(
        "comment-pr=true but no GitHub token is available; skipping PR comment. " +
          "Pass `github-token: ${{ github.token }}` (default) and add " +
          "`permissions: { pull-requests: write }` to your workflow.",
      );
    } else {
      try {
        // Always refresh an existing comment (so a fixed PR doesn't keep a
        // stale table); only skip CREATING one on a quiet run.
        await upsertPRComment(md, ghToken, !isQuiet(rep) || commentOnClean);
      } catch (e: any) {
        // PR commenting is a UX nicety; never fail the build over it.
        core.warning(`Failed to post PR comment: ${e?.message || e}`);
      }
    }
  }

  // Line annotations: the findings the PR is judged on, placed on their
  // lines in "Files changed". Everything else goes to the log only.
  const annotations = annotate ? planAnnotations(rep, failOn, failOnScope) : [];
  for (const a of annotations) {
    const props = { title: a.title, file: a.file, startLine: a.startLine };
    if (a.level === "error") core.error(a.message, props);
    else core.warning(a.message, props);
  }
  if (rep.live.length > 0) {
    core.startGroup(`Findings (${rep.live.length})`);
    const introduced = new Set(rep.introduced);
    for (const f of [...rep.live].sort((a, b) => severityRank(b.severity) - severityRank(a.severity))) {
      const tag = rep.hasBaseline ? (introduced.has(f) ? " (new)" : " (already on base)") : "";
      const where = f.file ? ` — ${f.file}${f.line ? `:${f.line}` : ""}` : "";
      const kev = isKev(f) ? "[Known exploited] " : "";
      core.info(`[${f.severity}] ${kev}${f.title}${tag}${where}`);
    }
    core.endGroup();
  } else {
    core.info("No findings.");
  }

  // Pass/fail decision.
  if (failOn === "none") {
    core.info("fail-on=none — not failing the build regardless of severity.");
    return;
  }
  const bad = offenders(rep, failOn, failOnScope);
  const scopeWord = failOnScope === "new" && rep.hasBaseline ? "new " : "";
  const aiHeld = atFailOn(rep, failOn, failOnScope).length - bad.length;
  if (aiHeld > 0) {
    core.warning(`${aiHeld} AI-review finding(s) at ${failOn} or above are shown for review and do not fail the build.`);
  }
  if (bad.length > 0) {
    core.setFailed(`Pwnkemon found ${bad.length} ${scopeWord}finding(s) at ${failOn} or above. See ${reportUrl}`);
  } else {
    core.info(`No ${scopeWord}findings at ${failOn} or above. ${rep.live.length} finding(s) reported in total.`);
  }
}

run().catch((err) => {
  const msg = err?.message ? err.message : String(err);
  if (err instanceof NoVerdict && !parseBool(core.getInput("fail-on-error"), true)) {
    core.warning(`Pwnkemon could not produce a result (fail-on-error=false, not failing the build): ${msg}`);
    return;
  }
  // Anything else — a transport error, bad input — fails the build.
  core.setFailed(msg);
});
