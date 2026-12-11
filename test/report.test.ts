import { test } from "node:test";
import assert from "node:assert/strict";

import {
  ANNOTATIONS_PER_LEVEL,
  Finding,
  MAX_COMMENT_CHARS,
  ScanResult,
  buildReport,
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
