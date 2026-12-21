// Shared logic to run the official purl-spec test suite against purl.js.
// Used by test/spec-suite.test.mjs (node --test) and scripts/conformance.mjs.
import { readFileSync, readdirSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse, build, canonicalize } from '../docs/purl.js';

const here = dirname(fileURLToPath(import.meta.url));
export const SUITE_DIR = join(here, 'purl-spec', 'tests');

/**
 * Test cases whose expectation contradicts another part of the suite or the
 * spec, so no implementation can pass both. They still run and are reported
 * as "todo" (with the reason) instead of being hidden or deleted.
 */
export const KNOWN_CONFLICTS = {
  'maven-014':
    'Expects a successful strict parse of the qualifier key "repositorY_url", but gem-002 and rpm-002 '
    + '(also "required") expect uppercase qualifier keys to FAIL, per ECMA-427 5.6.6 ("shall be composed only '
    + 'of lowercase ASCII letters..."). See purl-spec issue #942 (open). purl.js follows the spec text; '
    + 'its lenient mode (used for "recommended" tests and the suggested fix in the UI) lowercases the key.',
  'git-001':
    'Recommended test that lowercases a git namespace and name, while the git type definition says both are '
    + 'case_sensitive: true. purl.js follows the type definition.',
};

export function loadCases() {
  const cases = [];
  for (const dir of ['spec', 'types']) {
    for (const f of readdirSync(join(SUITE_DIR, dir)).filter((x) => x.endsWith('.json')).sort()) {
      const data = JSON.parse(readFileSync(join(SUITE_DIR, dir, f), 'utf8'));
      for (const t of data.tests) cases.push({ file: `${dir}/${f}`, ...t });
    }
  }
  return cases;
}

function dropNulls(obj) {
  if (obj == null) return null;
  const out = {};
  for (const [k, v] of Object.entries(obj)) if (v != null) out[k] = v;
  return Object.keys(out).length ? out : null;
}

function normComponents(c) {
  return {
    type: c.type ?? null,
    namespace: c.namespace ?? null,
    name: c.name ?? null,
    version: c.version ?? null,
    qualifiers: dropNulls(c.qualifiers),
    subpath: c.subpath ?? null,
  };
}

function stableJson(x) {
  if (x && typeof x === 'object' && !Array.isArray(x)) {
    return '{' + Object.keys(x).sort().map((k) => JSON.stringify(k) + ':' + stableJson(x[k])).join(',') + '}';
  }
  return JSON.stringify(x);
}

/**
 * Run one case. Returns { ok, detail }.
 * "required" cases run in strict mode, "recommended" cases in lenient mode
 * (recommended cases are about remediating common mistakes).
 * A qualifier whose expected value is null is treated as absent.
 */
export function runCase(t) {
  const lenient = t.test_group === 'recommended';
  const expectFail = t.expected_failure === true;
  let actual;
  try {
    if (t.test_type === 'parse') actual = normComponents(parse(t.input, { lenient }));
    else if (t.test_type === 'build') actual = build(t.input, { lenient });
    else if (t.test_type === 'validate') actual = canonicalize(t.input, { lenient });
    else return { ok: false, detail: `unknown test_type ${t.test_type}` };
  } catch (e) {
    if (e.name !== 'PurlError') return { ok: false, detail: `unexpected exception: ${e.stack}` };
    return expectFail ? { ok: true, detail: `failed as expected: ${e.message}` }
      : { ok: false, detail: `unexpected PurlError: ${e.message}` };
  }
  if (expectFail) return { ok: false, detail: `expected a failure, got ${stableJson(actual)}` };
  const expected = t.test_type === 'parse' ? normComponents(t.expected_output) : t.expected_output;
  const ok = stableJson(actual) === stableJson(expected);
  return { ok, detail: ok ? '' : `expected ${stableJson(expected)}\n     actual ${stableJson(actual)}` };
}
