// Runs every case of the official purl-spec test suite (vendored in test/purl-spec/,
// pinned commit in test/purl-spec/README.md) against docs/purl.js.
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { loadCases, runCase, KNOWN_CONFLICTS } from './suite.mjs';

const cases = loadCases();
const tally = { pass: 0, fail: 0, todo: 0 };

for (const t of cases) {
  const name = `${t.test_case_id} [${t.test_group} ${t.test_type}] ${t.description}`;
  const known = KNOWN_CONFLICTS[t.test_case_id];
  test(name, known ? { todo: known } : {}, () => {
    const r = runCase(t);
    if (r.ok) tally.pass++;
    else if (known) tally.todo++;
    else tally.fail++;
    assert.ok(r.ok, r.detail);
  });
}

test('the suite is complete (no case silently skipped)', () => {
  assert.ok(cases.length >= 596, `expected at least 596 cases, found ${cases.length}`);
  const ids = new Set(cases.map((t) => `${t.file}:${t.test_case_id}`));
  assert.equal(ids.size, cases.length, 'duplicate test_case_id in suite');
});

after(() => {
  console.log(`\npurl-spec suite: ${tally.pass}/${cases.length} passed, ${tally.todo} known conflicts (todo), ${tally.fail} unexpected failures`);
});
