// Prints a conformance summary of purl.js against the vendored purl-spec test suite.
//   node scripts/conformance.mjs [--json] [--verbose]
import { loadCases, runCase, KNOWN_CONFLICTS } from '../test/suite.mjs';

const cases = loadCases();
const by = {};
const failures = [];
for (const t of cases) {
  const r = runCase(t);
  const key = `${t.test_group}/${t.test_type}`;
  by[key] ??= { pass: 0, fail: 0 };
  by[key][r.ok ? 'pass' : 'fail']++;
  if (!r.ok) failures.push({ id: t.test_case_id, group: t.test_group, type: t.test_type, known: KNOWN_CONFLICTS[t.test_case_id] || null, detail: r.detail });
}
const total = cases.length;
const passed = total - failures.length;
const reqTotal = cases.filter((t) => t.test_group === 'required').length;
const reqFailed = failures.filter((f) => f.group === 'required').length;
const summary = { total, passed, failed: failures.length, required: { total: reqTotal, passed: reqTotal - reqFailed }, recommended: { total: total - reqTotal, passed: total - reqTotal - (failures.length - reqFailed) }, by, failures };

if (process.argv.includes('--json')) {
  console.log(JSON.stringify(summary, null, 2));
} else {
  console.log(`purl-spec test suite: ${passed}/${total} passed`);
  console.log(`  required:    ${summary.required.passed}/${summary.required.total}`);
  console.log(`  recommended: ${summary.recommended.passed}/${summary.recommended.total}`);
  for (const [k, v] of Object.entries(by).sort()) console.log(`  ${k.padEnd(22)} ${v.pass} pass, ${v.fail} fail`);
  for (const f of failures) {
    console.log(`\nFAIL ${f.id} (${f.group} ${f.type})${f.known ? ' [known conflict]' : ''}`);
    if (f.known) console.log(`  why: ${f.known}`);
    if (process.argv.includes('--verbose') || !f.known) console.log(`  ${f.detail}`);
  }
}
