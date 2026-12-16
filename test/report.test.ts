import { test } from "node:test";
import assert from "node:assert/strict";

import {
  ANNOTATIONS_PER_LEVEL,
  Finding,
  MAX_COMMENT_CHARS,
  ScanResult,
  buildReport,
  bySeverity,
  epssLabel,
  epssScore,
  isKev,
  aiReviewOf,
  atFailOn,
  isQuiet,
  offenders,
  planAnnotations,
  reportMarkdown,
  sarifFingerprint,
  toSarif,
} from "../src/report";

const BASE = { scan_id: "b", ref: "main", sha: "a".repeat(40), exact: true };

function scan(findings: Finding[], baseline: typeof BASE | null = BASE): ScanResult {
  return {
    id: "s1",
    status: "completed",
    created_at: "",
    started_at: null,
    completed_at: null,
    error: null,
    results: [{ findings, raw_data: { delta: baseline ? { baseline } : { baseline: null, requested: { ref: "main", sha: null } } } }],
  };
}

const NEW_CRIT: Finding = { severity: "critical", title: "Hardcoded key", file: "app/k.py", line: 3, state: "new", rule_id: "gitleaks:aws@abc" };
const OLD_HIGH: Finding = { severity: "high", title: "SQL injection", file: "app/db.py", line: 42, state: "unchanged" };
const FIXED: Finding = { severity: "low", title: "Weak hash", file: "app/h.py", state: "resolved" };
const FP: Finding = { severity: "high", title: "Dismissed", file: "app/x.py", state: "new", fp_status: "false_positive", fp_scope: "repo" };
const DEP: Finding = { severity: "medium", title: "requests CVE", file: "requirements.txt", package: "requests", cve: "CVE-2024-1", state: "new", reachability: "reachable" };

test("buildReport splits by state and drops ghosts and dismissed", () => {
  const r = buildReport(scan([NEW_CRIT, OLD_HIGH, FIXED, FP]));
  assert.deepEqual(r.introduced, [NEW_CRIT]);
  assert.deepEqual(r.existing, [OLD_HIGH]);
  assert.deepEqual(r.fixed, [FIXED]);
  assert.deepEqual(r.dismissed, [FP]);
  assert.deepEqual(r.live, [NEW_CRIT, OLD_HIGH]);
});

test("without a baseline every live finding is judged", () => {
  const r = buildReport(scan([OLD_HIGH], null));
  assert.equal(r.hasBaseline, false);
  assert.deepEqual(offenders(r, "high", "new"), [OLD_HIGH]);
});

test("fail-on-scope new ignores debt; all does not; none never fails", () => {
  const r = buildReport(scan([OLD_HIGH, FP]));
  assert.deepEqual(offenders(r, "high", "new"), []);
  assert.deepEqual(offenders(r, "high", "all"), [OLD_HIGH]);
  assert.deepEqual(offenders(buildReport(scan([NEW_CRIT])), "none", "all"), []);
});

test("isQuiet", () => {
  assert.equal(isQuiet(buildReport(scan([OLD_HIGH]))), true);
  assert.equal(isQuiet(buildReport(scan([FIXED]))), false);
  assert.equal(isQuiet(buildReport(scan([], null))), true);
});

test("comment has per-finding details with fix and reachability", () => {
  const md = reportMarkdown(buildReport(scan([{ ...DEP, description: "desc", recommendation: "upgrade" }])), "https://x/r");
  assert.match(md, /<summary>🟡 requests CVE<\/summary>/);
  assert.match(md, /\*\*Fix:\*\* upgrade/);
  assert.match(md, /Your code imports this package/);
  assert.match(md, /requests · CVE-2024-1/);
});

test("repo text cannot inject HTML into the comment", () => {
  const evil: Finding = { ...NEW_CRIT, title: "</summary></details><img src=x>", description: "<script>x</script>" };
  const md = reportMarkdown(buildReport(scan([evil])), "https://x/r");
  assert.doesNotMatch(md, /<img|<script/);
  assert.match(md, /&lt;img src=x&gt;/);
});

test("comment stays under GitHub's size limit and says so", () => {
  const many: Finding[] = Array.from({ length: 3000 }, (_, i) => ({
    severity: "high", title: `Finding ${i} ` + "x".repeat(100), file: `f${i}.py`, line: 1, state: "new",
    description: "d".repeat(1000),
  }));
  const md = reportMarkdown(buildReport(scan(many)), "https://x/r");
  assert.ok(md.length <= MAX_COMMENT_CHARS, `length ${md.length}`);
  assert.match(md, /comment size limit/);
  assert.match(md, /View full report/);
});

test("annotations: judged findings only, error at/above fail-on, capped per level", () => {
  const r = buildReport(scan([NEW_CRIT, OLD_HIGH, DEP, FP]));
  const a = planAnnotations(r, "high", "new");
  assert.deepEqual(a.map((x) => [x.level, x.file, x.startLine]), [
    ["error", "app/k.py", 3],
    ["warning", "requirements.txt", undefined],
  ]);
  const lots = Array.from({ length: 25 }, (_, i): Finding => ({ severity: "high", title: `t${i}`, file: "a.py", line: i + 1, state: "new" }));
  const capped = planAnnotations(buildReport(scan(lots)), "high", "new");
  assert.equal(capped.length, ANNOTATIONS_PER_LEVEL);
  assert.equal(planAnnotations(buildReport(scan([{ ...NEW_CRIT, file: null }])), "high", "new").length, 0);
});

test("SARIF: live findings with a file, stable fingerprints, severity", () => {
  const r = buildReport(scan([NEW_CRIT, OLD_HIGH, DEP, FP, FIXED, { severity: "low", title: "nowhere", state: "new" }]));
  const s: any = toSarif(r, { version: "1.1.0", reportUrl: "https://x/r" });
  const results = s.runs[0].results;
  assert.equal(s.version, "2.1.0");
  assert.deepEqual(results.map((x: any) => x.locations[0].physicalLocation.artifactLocation.uri), ["app/k.py", "app/db.py", "requirements.txt"]);
  assert.equal(results[2].locations[0].physicalLocation.region.startLine, 1);
  assert.equal(results[0].level, "error");
  const rule = s.runs[0].tool.driver.rules.find((x: any) => x.id === "gitleaks:aws@abc");
  assert.equal(rule.properties["security-severity"], "9.5");
  // Rewording a dependency finding keeps it the same alert.
  assert.equal(sarifFingerprint(DEP), sarifFingerprint({ ...DEP, title: "reworded" }));
});

// ─── Exploit intel (CISA KEV + EPSS) ────────────────────────────────

const KEV_DEP: Finding = {
  ...DEP,
  title: "log4j RCE",
  package: "log4j-core",
  cve: "CVE-2021-44228",
  kev: { cve: "CVE-2021-44228", date_added: "2021-12-10", due_date: null, ransomware: true, name: "Log4j" },
  epss: { cve: "CVE-2021-44228", score: 0.97, percentile: 0.999 },
};
const HOT_DEP: Finding = { ...DEP, title: "hot", cve: "CVE-2024-2", epss: { cve: "CVE-2024-2", score: 0.4, percentile: 0.9 } };
const COLD_DEP: Finding = { ...DEP, title: "aaa cold", cve: "CVE-2024-3", epss: { cve: "CVE-2024-3", score: 0.0004, percentile: 0.1 } };

test("exploit intel: helpers tolerate absent and malformed data", () => {
  assert.equal(isKev(DEP), false);
  assert.equal(isKev({ ...DEP, kev: null }), false);
  assert.equal(isKev(KEV_DEP), true);
  assert.equal(epssScore(DEP), null);
  assert.equal(epssScore({ ...DEP, epss: { cve: "x", score: Number.NaN } }), null);
  assert.equal(epssScore({ ...DEP, epss: { cve: "x", score: 7 } }), null);
  assert.equal(epssScore(HOT_DEP), 0.4);
  assert.equal(epssLabel(0.97), "EPSS 97%");
  assert.equal(epssLabel(0.0004), "EPSS <1%");
  assert.equal(epssLabel(0), "EPSS 0%");
});

test("exploit intel: KEV first, then EPSS desc, within a severity", () => {
  const sorted = [COLD_DEP, DEP, HOT_DEP, KEV_DEP].sort(bySeverity).map((f) => f.title);
  assert.deepEqual(sorted, ["log4j RCE", "hot", "aaa cold", "requests CVE"]);
  // Severity still dominates.
  assert.deepEqual([KEV_DEP, NEW_CRIT].sort(bySeverity).map((f) => f.title), ["Hardcoded key", "log4j RCE"]);
});

test("exploit intel: PR comment marks KEV and counts it", () => {
  const md = reportMarkdown(buildReport(scan([KEV_DEP, HOT_DEP, DEP])), "https://x/r");
  assert.match(md, /🚨 \*\*1 known exploited\*\* \(CISA KEV\) · 2 with high exploit likelihood/);
  assert.match(md, /\| \*\*Known exploited\*\* · log4j RCE \|/);
  assert.match(md, /<summary>🟡 <b>Known exploited<\/b> · log4j RCE<\/summary>/);
  assert.match(md, /\*\*Exploitation:\*\* Known exploited \(CISA KEV, added 2021-12-10; used in ransomware campaigns\) · EPSS 97%/);
  // No intel → no exploit line at all.
  assert.doesNotMatch(reportMarkdown(buildReport(scan([DEP])), "https://x/r"), /known exploited|Exploitation:/i);
});

test("exploit intel: KEV date can't inject markup", () => {
  const evil: Finding = { ...KEV_DEP, kev: { cve: "CVE-1", date_added: "<img src=x>" } };
  const md = reportMarkdown(buildReport(scan([evil])), "https://x/r");
  assert.doesNotMatch(md, /<img/);
});

test("exploit intel: annotations and SARIF carry KEV/EPSS", () => {
  const r = buildReport(scan([KEV_DEP, DEP]));
  const a = planAnnotations(r, "high", "new");
  assert.match(a[0].title, /^Pwnkemon medium: \[Known exploited\] log4j RCE$/);
  assert.doesNotMatch(a[1].title, /Known exploited/);
  const s: any = toSarif(r, { version: "1.1.0", reportUrl: "https://x/r" });
  const [kev, plain] = s.runs[0].results;
  assert.equal(kev.properties.kev, true);
  assert.equal(kev.properties.kev_date_added, "2021-12-10");
  assert.equal(kev.properties.kev_ransomware, true);
  assert.equal(kev.properties.epss, 0.97);
  assert.equal(kev.properties.epss_percentile, 0.999);
  assert.match(kev.message.text, /^\[Known exploited\] log4j RCE/);
  assert.equal("kev" in plain.properties, false);
  assert.equal("epss" in plain.properties, false);
  // Exploit intel never changes the alert's identity.
  assert.equal(sarifFingerprint(KEV_DEP), sarifFingerprint({ ...KEV_DEP, kev: null, epss: null }));
});

test("exploit intel: never changes pass/fail", () => {
  const r = buildReport(scan([KEV_DEP]));
  assert.deepEqual(offenders(r, "high", "new"), []);
});

// ─── AI review of the changes ───────────────────────────────────────

const AI_FINDING: Finding = {
  ...DEP,
  title: "Missing ownership check",
  ai_review: { category: "access-control", confidence: "medium" },
};

test("AI review: annotation title and SARIF properties", () => {
  assert.equal(aiReviewOf(DEP), null);
  assert.equal(aiReviewOf({ ...DEP, ai_review: { category: "", confidence: "high" } }), null);
  const r = buildReport(scan([AI_FINDING, DEP]));
  const a = planAnnotations(r, "high", "new");
  const ai = a.find((x) => /Missing ownership/.test(x.title))!;
  assert.match(ai.title, /^Pwnkemon medium: \[AI review\] Missing ownership check$/);
  assert.doesNotMatch(a.find((x) => !/Missing ownership/.test(x.title))!.title, /AI review/);
  const s: any = toSarif(r, { version: "1.1.0", reportUrl: "https://x/r" });
  const props = s.runs[0].results.map((x: any) => x.properties);
  const withAi = props.find((p: any) => "ai_review_category" in p);
  assert.equal(withAi.ai_review_category, "access-control");
  assert.equal(withAi.ai_review_confidence, "medium");
  assert.equal(props.filter((p: any) => "ai_review_category" in p).length, 1);
  assert.deepEqual(offenders(buildReport(scan([AI_FINDING])), "high", "new"), []);
});

test("AI review: shown as a warning, never fails the build yet", () => {
  const crit: Finding = { ...AI_FINDING, severity: "critical",
    ai_review: { category: "injection", confidence: "high" } };
  const r = buildReport(scan([crit, NEW_CRIT]));
  assert.deepEqual(offenders(r, "high", "new").map((f) => f.title), ["Hardcoded key"]);
  assert.equal(atFailOn(r, "high", "new").length, 2);
  const levels = Object.fromEntries(planAnnotations(r, "high", "new").map((a) => [a.title, a.level]));
  assert.equal(levels["Pwnkemon critical: [AI review] Missing ownership check"], "warning");
  assert.equal(levels["Pwnkemon critical: Hardcoded key"], "error");
});
