/**
 * Pure report logic for the Pwnkemon Scan Action: what the PR is judged on,
 * the PR comment, line annotations, SARIF, and the pass/fail decision.
 *
 * No @actions/* imports here, so it is unit-tested directly (test/).
 */

import { createHash } from "crypto";

export type Severity = "critical" | "high" | "medium" | "low" | "info" | "unknown";
export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

// fail-on accepts the severities AND the literal "none" (never fail).
export type FailOn = Severity | "none";
export type FailOnScope = "new" | "all";

export interface Finding {
  severity: string;
  title: string;
  description?: string | null;
  evidence?: string | null;
  recommendation?: string | null;
  // Repo-relative location (null for some dependency findings).
  file?: string | null;
  line?: number | null;
  // Structured identity (scanner data, never model text).
  package?: string | null;
  cve?: string | null;
  rule_id?: string | null;
  // reachable | unreachable | unknown — dependency findings only.
  reachability?: string | null;
  // Delta vs the PR base scan: new | unchanged | regressed | resolved.
  // "resolved" = gone since the base; not a live finding. Absent when no
  // base scan was found.
  state?: string | null;
  previous_severity?: string | null;
  // "false_positive" when dismissed in the dashboard — for this scan, or
  // (fp_scope "repo") for every scan of the repo. Never judged.
  fp_status?: string | null;
  fp_scope?: string | null;
  // Exploit intel (CVE findings only; absent on older scans). `kev`: the CVE
  // is on CISA's Known Exploited Vulnerabilities list. `epss`: exploit
  // prediction score — probability (0..1) of exploitation in the next 30 days.
  kev?: Kev | null;
  // Set on findings from the AI review of a pull request's changes.
  ai_review?: AiReview | null;
  epss?: Epss | null;
}

export interface AiReview {
  category: string;
  confidence: string;
}

export interface Kev {
  cve: string;
  date_added?: string | null;
  due_date?: string | null;
  ransomware?: boolean | null;
  name?: string | null;
}

export interface Epss {
  cve: string;
  score: number;
  percentile?: number | null;
}

export interface Delta {
  baseline?: { scan_id: string; ref: string | null; sha: string | null; exact: boolean } | null;
  requested?: { ref: string | null; sha: string | null };
  new?: number;
  unchanged?: number;
  regressed?: number;
  resolved?: number;
}

export interface ScanResult {
  id: string;
  status: "queued" | "running" | "completed" | "failed" | "cancelled";
  created_at: string;
  started_at: string | null;
  completed_at: string | null;
  error: string | null;
  commit_sha?: string | null;
  results?: Array<{ findings?: Finding[]; raw_data?: { delta?: Delta | null } | null }>;
}

// ─── Input parsing ──────────────────────────────────────────────────

export function parseBool(raw: string, fallback: boolean): boolean {
  if (!raw) return fallback;
  return ["1", "true", "yes", "on"].includes(raw.toLowerCase());
}

export function parseFailOn(raw: string): FailOn {
  const v = (raw || "high").toLowerCase();
  if (v === "none") return "none";
  if (SEVERITIES.includes(v as Severity)) return v as Severity;
  throw new Error(`fail-on must be one of: critical, high, medium, low, info, none (got "${raw}")`);
}

export function parseFailOnScope(raw: string): FailOnScope {
  const v = (raw || "new").toLowerCase();
  if (v === "new" || v === "all") return v;
  throw new Error(`fail-on-scope must be new or all (got "${raw}")`);
}

export function parseTier(raw: string): "quick" | "standard" | "deep" {
  const v = (raw || "standard").toLowerCase();
  if (v === "quick" || v === "standard" || v === "deep") return v;
  throw new Error(`tier must be quick, standard, or deep (got "${raw}")`);
}

/** Severity rank — higher number = worse. Unknown never trips fail-on. */
export function severityRank(s: string): number {
  switch ((s || "").toLowerCase()) {
    case "critical":
      return 5;
    case "high":
      return 4;
    case "medium":
      return 3;
    case "low":
      return 2;
    case "info":
      return 1;
    default:
      return 0;
  }
}

/** True when the finding's CVE is on the CISA KEV list. */
export function isKev(f: Finding): boolean {
  return !!(f.kev && typeof f.kev === "object" && f.kev.cve);
}

/** The finding's AI-review info, or null when absent/malformed. */
export function aiReviewOf(f: Finding): AiReview | null {
  const a = f.ai_review;
  return a && typeof a === "object" && typeof a.category === "string" && a.category ? a : null;
}

/** EPSS score in [0,1], or null when absent/malformed. */
export function epssScore(f: Finding): number | null {
  const s = f.epss && typeof f.epss === "object" ? f.epss.score : null;
  return typeof s === "number" && Number.isFinite(s) && s >= 0 && s <= 1 ? s : null;
}

/** Scores at or above this are called out (matches the dashboard/report). */
export const HIGH_EPSS = 0.1;

/** "EPSS 42%" — sub-1% scores read "<1%" rather than a misleading 0%. */
export function epssLabel(score: number): string {
  const pct = Math.round(score * 100);
  return `EPSS ${score > 0 && pct < 1 ? "<1" : String(pct)}%`;
}

// ─── What the PR is judged on ───────────────────────────────────────

export interface Report {
  live: Finding[]; // present in this scan, not resolved ghosts, not dismissed
  dismissed: Finding[]; // marked false positive in the dashboard
  introduced: Finding[]; // new + regressed (== live when no baseline)
  existing: Finding[]; // unchanged — already on the base
  fixed: Finding[]; // resolved — on the base, gone now
  delta: Delta | null;
  hasBaseline: boolean;
}

export function buildReport(scan: ScanResult): Report {
  const all: Finding[] = (scan.results || []).flatMap((r) => r.findings || []);
  const delta = (scan.results || []).map((r) => r.raw_data?.delta).find((d) => d) || null;
  const hasBaseline = !!delta?.baseline;
  const present = all.filter((f) => f.state !== "resolved");
  const isFp = (f: Finding) => f.fp_status === "false_positive";
  const dismissed = present.filter(isFp);
  const live = present.filter((f) => !isFp(f));
  if (!hasBaseline) {
    return { live, dismissed, introduced: live, existing: [], fixed: [], delta, hasBaseline };
  }
  return {
    live,
    dismissed,
    introduced: live.filter((f) => f.state === "new" || f.state === "regressed"),
    existing: live.filter((f) => f.state === "unchanged"),
    fixed: all.filter((f) => f.state === "resolved"),
    delta,
    hasBaseline,
  };
}

/** The findings that fail the build. fail-on-scope=new judges only what
 * the PR added — when a base scan was found; without one every live
 * finding counts (introduced == live). */
export function offenders(rep: Report, failOn: FailOn, scope: FailOnScope): Finding[] {
  return atFailOn(rep, failOn, scope).filter((f) => AI_REVIEW_BLOCKS || !aiReviewOf(f));
}

/** AI-review findings are shown (warning annotations, comment, SARIF) but
 * don't fail the build until their false-positive rate on real PRs is
 * known. Same rule as the GitHub App check (app/core/github_checks.py). */
export const AI_REVIEW_BLOCKS = false;

/** Findings at or above fail-on in the judged scope, AI review included. */
export function atFailOn(rep: Report, failOn: FailOn, scope: FailOnScope): Finding[] {
  if (failOn === "none") return [];
  const judged = scope === "new" ? rep.introduced : rep.live;
  const floor = severityRank(failOn);
  return judged.filter((f) => severityRank(f.severity) >= floor);
}

/** Nothing worth a NEW PR comment (an existing one is still refreshed). */
export function isQuiet(rep: Report): boolean {
  return rep.hasBaseline
    ? rep.introduced.length === 0 && rep.fixed.length === 0
    : rep.live.length === 0;
}

// ─── Markdown ───────────────────────────────────────────────────────

export function severityEmoji(s: string): string {
  switch ((s || "").toLowerCase()) {
    case "critical":
      return "🔴";
    case "high":
      return "🟠";
    case "medium":
      return "🟡";
    case "low":
      return "🔵";
    case "info":
      return "⚪";
    default:
      return "·";
  }
}

/** Worst first; within a severity, known-exploited first, then by EPSS. */
export function bySeverity(a: Finding, b: Finding): number {
  const r = severityRank(b.severity) - severityRank(a.severity);
  if (r !== 0) return r;
  const k = Number(isKev(b)) - Number(isKev(a));
  if (k !== 0) return k;
  const e = (epssScore(b) ?? -1) - (epssScore(a) ?? -1);
  if (e !== 0) return e;
  return (a.title || "").localeCompare(b.title || "");
}

export function escapeCell(s: string, max = 140): string {
  // Cell content can break Markdown tables: collapse newlines, escape
  // pipes. Truncate to keep the PR comment scannable.
  // Titles quote repo content: neutralise HTML too, or a finding could close
  // our <details> or put an <img> in the PR comment.
  const collapsed = (s || "").replace(/\s+/g, " ").trim();
  const escaped = collapsed
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/\|/g, "\\|");
  return escaped.length > max ? escaped.slice(0, max - 3) + "…" : escaped;
}

/** Repo text inside the comment: neutralise HTML so a finding can't close
 * our <details> or inject markup, and cap the length. */
export function escapeBlock(s: string | null | undefined, max = 1200): string {
  const t = (s || "").trim().replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  return t.length > max ? t.slice(0, max - 1) + "…" : t;
}

function location(f: Finding): string {
  if (!f.file) return "";
  const loc = f.line ? `${f.file}:${f.line}` : f.file;
  return "`" + loc.replace(/`/g, "'").replace(/\|/g, "\\|") + "`";
}

function rowsTable(findings: Finding[]): string[] {
  const rows = [...findings].sort(bySeverity).map((f) => {
    const sev = `${severityEmoji(f.severity)} ${f.severity}`;
    const note =
      f.state === "regressed" && f.previous_severity ? ` (was ${escapeCell(f.previous_severity)})` : "";
    return `| ${sev}${note} | ${exploitPrefix(f)}${escapeCell(f.title)} | ${location(f)} |`;
  });
  return ["| Severity | Finding | Location |", "|---|---|---|", ...rows];
}

/** Table-cell prefix: KEV is the strongest signal, so it is spelled out. */
function exploitPrefix(f: Finding): string {
  return isKev(f) ? "**Known exploited** · " : "";
}

/** "2 known exploited (CISA KEV) · 1 with high exploit likelihood" or "". */
export function exploitLine(findings: Finding[]): string {
  const kev = findings.filter(isKev).length;
  const hot = findings.filter((f) => (epssScore(f) ?? 0) >= HIGH_EPSS).length;
  const parts: string[] = [];
  if (kev) parts.push(`🚨 **${kev} known exploited** (CISA KEV)`);
  if (hot) parts.push(`${hot} with high exploit likelihood (EPSS ≥ ${Math.round(HIGH_EPSS * 100)}%)`);
  return parts.join(" · ");
}

function countsLine(findings: Finding[]): string {
  const counts: Record<string, number> = {};
  for (const f of findings) {
    const k = (f.severity || "").toLowerCase();
    counts[k] = (counts[k] || 0) + 1;
  }
  return SEVERITIES.filter((s) => counts[s])
    .map((s) => `${severityEmoji(s)} ${counts[s]} ${s}`)
    .join(" · ");
}

function details(summary: string, body: string[]): string[] {
  return ["<details>", `<summary>${summary}</summary>`, "", ...body, "", "</details>", ""];
}

const REACHABILITY_NOTE: Record<string, string> = {
  reachable: "Your code imports this package.",
  unreachable: "No code path from your source reaches this package — rated for hygiene.",
};

/** "Known exploited (CISA KEV, added 2021-12-10; used in ransomware) · EPSS 97%". */
function exploitIntel(f: Finding): string {
  const parts: string[] = [];
  if (isKev(f)) {
    const k = f.kev!;
    const extra = [
      k.date_added ? `added ${escapeCell(String(k.date_added), 20)}` : "",
      k.ransomware === true ? "used in ransomware campaigns" : "",
    ].filter(Boolean);
    parts.push(`Known exploited (CISA KEV${extra.length ? ", " + extra.join("; ") : ""})`);
  }
  const e = epssScore(f);
  if (e !== null) parts.push(`${epssLabel(e)} chance of exploitation in the next 30 days`);
  return parts.join(" · ");
}

/** One collapsible block per finding the PR is judged on: what it is, where,
 * and how to fix it — so the reviewer needn't leave the PR. */
function findingDetails(findings: Finding[], cap: number): string[] {
  const out: string[] = [];
  const sorted = [...findings].sort(bySeverity);
  for (const f of sorted.slice(0, cap)) {
    const body: string[] = [];
    const where = location(f);
    if (where) body.push(`**Where:** ${where}`);
    const pkg = [f.package, f.cve].filter(Boolean).map((v) => escapeCell(String(v), 80));
    if (pkg.length) body.push(`**Package / advisory:** ${pkg.join(" · ")}`);
    const reach = REACHABILITY_NOTE[(f.reachability || "").toLowerCase()];
    if (reach) body.push(`**Reachability:** ${reach}`);
    const intel = exploitIntel(f);
    if (intel) body.push(`**Exploitation:** ${intel}`);
    if (f.description) body.push("", escapeBlock(f.description));
    if (f.recommendation) body.push("", `**Fix:** ${escapeBlock(f.recommendation, 600)}`);
    const summary = `${severityEmoji(f.severity)} ${isKev(f) ? "<b>Known exploited</b> · " : ""}${escapeBlock(f.title, 140)}`;
    out.push(...details(summary, body));
  }
  if (sorted.length > cap) out.push(`…and ${sorted.length - cap} more in the full report.`, "");
  return out;
}

function withLine(line: string): string[] {
  return line ? [line, ""] : [];
}

// GitHub rejects comment bodies over 65,536 characters.
export const MAX_COMMENT_CHARS = 60000;

export function reportMarkdown(rep: Report, reportUrl: string, detailCap = 20): string {
  const footer = `[View full report (with descriptions, evidence, fixes) →](${reportUrl})`;
  const head: string[] = [];
  const sections: string[][] = [];
  if (rep.hasBaseline) {
    const b = rep.delta!.baseline!;
    const baseName = b.ref ? "`" + escapeCell(b.ref) + "`" : "the base branch";
    const at = b.sha ? ` @ \`${b.sha.slice(0, 7)}\`` : "";
    head.push(
      rep.introduced.length
        ? `## 🛡️ Pwnkemon Scan — ${rep.introduced.length} new in this PR`
        : "## 🛡️ Pwnkemon Scan — nothing new in this PR",
      "",
      `Compared with the latest scan of ${baseName}${at}` +
        (b.exact
          ? "."
          : " (not the PR's exact base commit, so a few items may be from other changes on that branch)."),
      `**${rep.introduced.length} new** · ${rep.fixed.length} fixed · ${rep.existing.length} already on ${baseName}`,
      "",
    );
    if (rep.introduced.length) {
      head.push(countsLine(rep.introduced), "", ...withLine(exploitLine(rep.introduced)), ...rowsTable(rep.introduced), "");
      sections.push(findingDetails(rep.introduced, detailCap));
    }
    if (rep.fixed.length) sections.push(details(`✅ Fixed by this PR (${rep.fixed.length})`, rowsTable(rep.fixed)));
    if (rep.existing.length)
      sections.push(details(`Already on ${baseName} (${rep.existing.length})`, rowsTable(rep.existing)));
  } else if (rep.live.length === 0) {
    head.push("## 🛡️ Pwnkemon Scan — no findings", "", "No security issues found in this scan.", "");
  } else {
    head.push("## 🛡️ Pwnkemon Scan", "", countsLine(rep.live), "", ...withLine(exploitLine(rep.live)), ...rowsTable(rep.live), "");
    const req = rep.delta?.requested;
    if (req) {
      const name = req.ref ? "`" + escapeCell(req.ref) + "`" : "the base branch";
      head.push(
        `> ℹ️ This shows every finding in the repo, not just this PR's: there is no completed scan of ${name} to compare with. ` +
          `Add \`push: { branches: [${req.ref ? escapeCell(req.ref) : "main"}] }\` to this workflow so the base branch is scanned, ` +
          "and later PRs will show only what they add.",
        "",
      );
    }
    sections.push(findingDetails(rep.live, detailCap));
  }
  if (rep.dismissed.length) {
    sections.push(details(`Marked false positive (${rep.dismissed.length}) — not counted`, rowsTable(rep.dismissed)));
  }

  // Keep under GitHub's comment limit: drop whole trailing sections first,
  // then hard-truncate the head (a huge findings table) as a last resort.
  let body = head.join("\n");
  let omitted = 0;
  for (const s of sections) {
    const next = body + "\n" + s.join("\n");
    if (next.length + footer.length + 200 > MAX_COMMENT_CHARS) {
      omitted++;
      continue;
    }
    body = next;
  }
  if (body.length + footer.length + 200 > MAX_COMMENT_CHARS) {
    body = body.slice(0, MAX_COMMENT_CHARS - footer.length - 200) + "\n…";
    omitted = Math.max(omitted, 1);
  }
  if (omitted) body += "\n\n_Some sections were left out to fit GitHub's comment size limit._";
  return body + "\n" + footer;
}

// ─── Line annotations ───────────────────────────────────────────────

export interface Annotation {
  level: "error" | "warning" | "notice";
  message: string;
  title: string;
  file: string;
  startLine?: number;
}

// GitHub shows at most 10 error + 10 warning (+ 10 notice) annotations per
// step; extras are dropped silently, so we pick the most severe first.
export const ANNOTATIONS_PER_LEVEL = 10;

/** Annotations on the lines the PR is judged on — they show inline in
 * "Files changed". At/above fail-on → error, otherwise warning. Findings
 * without a file can't be placed and stay in the comment/log only. */
export function planAnnotations(rep: Report, failOn: FailOn, scope: FailOnScope): Annotation[] {
  const pool = (scope === "new" ? rep.introduced : rep.live).filter((f) => f.file);
  const floor = failOn === "none" ? Infinity : severityRank(failOn);
  const out: Annotation[] = [];
  const used: Record<string, number> = { error: 0, warning: 0 };
  for (const f of [...pool].sort(bySeverity)) {
    const blocks = AI_REVIEW_BLOCKS || !aiReviewOf(f);
    const level: Annotation["level"] = blocks && severityRank(f.severity) >= floor ? "error" : "warning";
    if (used[level] >= ANNOTATIONS_PER_LEVEL) continue;
    used[level]++;
    const fix = f.recommendation ? `\nFix: ${oneLine(f.recommendation, 300)}` : "";
    out.push({
      level,
      title: `Pwnkemon ${f.severity}: ${isKev(f) ? "[Known exploited] " : ""}${aiReviewOf(f) ? "[AI review] " : ""}${oneLine(f.title, 120)}`,
      message: (oneLine(f.description || f.title, 500) + fix).trim(),
      file: f.file as string,
      startLine: f.line && f.line > 0 ? f.line : undefined,
    });
  }
  return out;
}

function oneLine(s: string, max: number): string {
  const t = (s || "").replace(/\s+/g, " ").trim();
  return t.length > max ? t.slice(0, max - 1) + "…" : t;
}

// ─── SARIF 2.1.0 (GitHub code scanning) ─────────────────────────────

// GitHub derives the alert's severity from `security-severity` (CVSS-like).
const SECURITY_SEVERITY: Record<string, string> = {
  critical: "9.5",
  high: "8.0",
  medium: "5.5",
  low: "3.0",
  info: "0.0",
};

function sarifLevel(sev: string): "error" | "warning" | "note" {
  const r = severityRank(sev);
  return r >= 4 ? "error" : r === 3 ? "warning" : "note";
}

/** Stable rule id: the scanner rule, else the advisory, else the title. */
export function sarifRuleId(f: Finding): string {
  if (f.rule_id) return f.rule_id;
  if (f.cve) return `advisory/${f.cve}`;
  const slug = (f.title || "finding")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-|-$/g, "")
    .slice(0, 80);
  return `pwnkemon/${slug || "finding"}`;
}

/** Fingerprint GitHub uses to track one alert across runs — scanner data,
 * not wording, so a reworded finding stays the same alert. */
export function sarifFingerprint(f: Finding): string {
  const basis =
    f.package && f.cve
      ? ["dep", f.package.toLowerCase(), f.cve.toUpperCase()]
      : [sarifRuleId(f), f.file || "", f.rule_id ? "" : (f.title || "").toLowerCase()];
  return createHash("sha256").update(basis.join("\u0000")).digest("hex").slice(0, 32);
}

export function toSarif(rep: Report, meta: { version: string; reportUrl: string }): object {
  const rules = new Map<string, object>();
  // Code scanning rejects results without a location, so findings with no
  // file (rare) stay in the comment and report only.
  const results = rep.live.filter((f) => f.file).sort(bySeverity).map((f) => {
    const ruleId = sarifRuleId(f);
    if (!rules.has(ruleId)) {
      rules.set(ruleId, {
        id: ruleId,
        name: ruleId.replace(/[^A-Za-z0-9]/g, "_").slice(0, 100),
        shortDescription: { text: oneLine(f.title, 200) },
        helpUri: meta.reportUrl,
        properties: {
          "security-severity": SECURITY_SEVERITY[(f.severity || "").toLowerCase()] || "0.0",
          tags: ["security"],
        },
      });
    }
    const text = [(isKev(f) ? "[Known exploited] " : "") + oneLine(f.title, 300), f.recommendation ? `Fix: ${oneLine(f.recommendation, 500)}` : ""]
      .filter(Boolean)
      .join(" — ");
    const result: Record<string, unknown> = {
      ruleId,
      level: sarifLevel(f.severity),
      message: { text },
      partialFingerprints: { "pwnkemon/v1": sarifFingerprint(f) },
      properties: {
        severity: f.severity,
        ...(f.state ? { state: f.state } : {}),
        ...(f.reachability ? { reachability: f.reachability } : {}),
        ...(isKev(f)
          ? {
              kev: true,
              ...(f.kev!.date_added ? { kev_date_added: f.kev!.date_added } : {}),
              ...(f.kev!.ransomware === true ? { kev_ransomware: true } : {}),
            }
          : {}),
        ...(aiReviewOf(f)
          ? { ai_review_category: aiReviewOf(f)!.category, ai_review_confidence: String(aiReviewOf(f)!.confidence) }
          : {}),
        ...(epssScore(f) !== null
          ? { epss: epssScore(f), ...(typeof f.epss!.percentile === "number" ? { epss_percentile: f.epss!.percentile } : {}) }
          : {}),
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: f.file, uriBaseId: "%SRCROOT%" },
            // Code scanning needs a region; manifest-level findings point at line 1.
            region: { startLine: f.line && f.line > 0 ? f.line : 1 },
          },
        },
      ],
    };
    return result;
  });
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "Pwnkemon",
            informationUri: "https://pwnkemon.com",
            version: meta.version,
            rules: [...rules.values()],
          },
        },
        results,
      },
    ],
  };
}
