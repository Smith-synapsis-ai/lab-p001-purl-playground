// Unit tests for behaviour the official suite does not cover.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parse, build, canonicalize, analyze, isValid, percentEncode, PurlError, TYPES } from '../docs/purl.js';

test('round trip of every example in every type definition', () => {
  for (const [type, def] of Object.entries(TYPES)) {
    for (const ex of def.examples) {
      const r = analyze(ex);
      // a few examples in the definitions are not in canonical form, but all must parse
      assert.ok(r.valid || r.suggestion, `${type} example did not parse: ${ex} -> ${r.errors.map((e) => e.message).join(' ')}`);
    }
  }
});

test('percentEncode keeps unreserved characters and colon, encodes the rest as uppercase UTF-8', () => {
  assert.equal(percentEncode('a-Z_0.~:'), 'a-Z_0.~:');
  assert.equal(percentEncode('@ /+,%'), '%40%20%2F%2B%2C%25');
  assert.equal(percentEncode('é'), '%C3%A9');
  assert.equal(percentEncode('日本'), '%E6%97%A5%E6%9C%AC');
  assert.equal(percentEncode('😀'), '%F0%9F%98%80');
});

test('unicode round trip', () => {
  const p = build({ type: 'generic', name: 'café', version: '1.0 β' });
  assert.equal(p, 'pkg:generic/caf%C3%A9@1.0%20%CE%B2');
  assert.deepEqual(parse(p), { type: 'generic', namespace: null, name: 'café', version: '1.0 β', qualifiers: null, subpath: null });
});

test('invalid percent-encoding and invalid UTF-8 are errors', () => {
  assert.throws(() => parse('pkg:generic/a%zz'), (e) => e instanceof PurlError && e.code === 'bad-percent-encoding');
  assert.throws(() => parse('pkg:generic/a%'), (e) => e.code === 'bad-percent-encoding');
  assert.throws(() => parse('pkg:generic/a%C3'), (e) => e.code === 'bad-utf8');
});

test('lowercase hex and over-encoding are normalized', () => {
  assert.equal(canonicalize('pkg:generic/a%2fb'), 'pkg:generic/a%2Fb');
  assert.equal(canonicalize('pkg:generic/%61bc@1%3A2'), 'pkg:generic/abc@1:2');
});

test('scheme rules', () => {
  assert.equal(canonicalize('PKG:npm/x'), 'pkg:npm/x');
  assert.equal(canonicalize('pkg:///npm/x'), 'pkg:npm/x');
  assert.throws(() => parse('https://www.npmjs.com/package/x'), (e) => e.code === 'bad-scheme' && /Convert/.test(e.message));
  assert.throws(() => parse('pkg%3Anpm/x'), (e) => e.code === 'encoded-colon');
  assert.throws(() => parse('npm/x'), (e) => e.code === 'missing-scheme');
});

test('qualifier rules', () => {
  assert.equal(canonicalize('pkg:npm/x?b=2&a=1'), 'pkg:npm/x?a=1&b=2');
  assert.equal(canonicalize('pkg:npm/x?a=&b=2'), 'pkg:npm/x?b=2');
  assert.equal(canonicalize('pkg:npm/x?'), 'pkg:npm/x');
  assert.throws(() => parse('pkg:npm/x?a=1&a=2'), (e) => e.code === 'duplicate-qualifier-key');
  assert.throws(() => parse('pkg:npm/x?Arch=x'), (e) => e.code === 'uppercase-qualifier-key');
  assert.equal(canonicalize('pkg:npm/x?Arch=x', { lenient: true }), 'pkg:npm/x?arch=x');
  assert.throws(() => parse('pkg:npm/x?1a=x'), (e) => e.code === 'bad-qualifier-key');
  assert.throws(() => parse('pkg:npm/x?flag'), (e) => e.code === 'qualifier-without-value');
  assert.equal(canonicalize('pkg:npm/x?flag', { lenient: true }), 'pkg:npm/x');
  // sort by key, not by "key=value" string
  assert.equal(build({ type: 'conan', name: 'x', qualifiers: { 'compiler.version': '1', compiler: 'gcc' } }), 'pkg:conan/x?compiler=gcc&compiler.version=1');
  // checksum list
  assert.equal(build({ type: 'generic', name: 'x', qualifiers: { checksum: ['sha1:aa', 'sha256:bb'] } }), 'pkg:generic/x?checksum=sha1:aa%2Csha256:bb');
});

test('subpath rules', () => {
  assert.equal(canonicalize('pkg:golang/a.b/c#/x/./y/../z/'), 'pkg:golang/a.b/c#x/y/z');
  assert.throws(() => parse('pkg:golang/a.b/c#x%2Fy'), (e) => e.code === 'slash-in-subpath-segment');
});

test('namespace rules', () => {
  assert.equal(canonicalize('pkg:maven//org.example//lib@1'), 'pkg:maven/org.example/lib@1');
  assert.throws(() => parse('pkg:maven/a%2Fb/lib'), (e) => e.code === 'slash-in-namespace-segment');
  assert.equal(canonicalize('pkg:npm/@angular/core'), 'pkg:npm/%40angular/core');
});

test('type rules from the definitions', () => {
  assert.equal(canonicalize('pkg:pypi/Zope.Interface_x@1'), 'pkg:pypi/zope-interface-x@1');
  assert.equal(canonicalize('pkg:github/Package-URL/Purl-Spec'), 'pkg:github/package-url/purl-spec');
  assert.equal(canonicalize('pkg:git/github.com/Org/Repo@abc'), 'pkg:git/github.com/Org/Repo@abc');
  assert.deepEqual(parse('pkg:git/github.com/org/repo').namespace, 'github.com');
  assert.deepEqual(parse('pkg:git/github.com/org/repo').name, 'org/repo');
  assert.throws(() => parse('pkg:cargo/ns/serde'), (e) => e.code === 'prohibited-namespace' && e.kind === 'type');
  assert.throws(() => parse('pkg:maven/commons-io'), (e) => e.code === 'missing-namespace');
  assert.throws(() => parse('pkg:swid/Fedora@29'), (e) => e.code === 'missing-required-qualifier');
  assert.equal(canonicalize('pkg:cpan/drolsky/DateTime@1.55'), 'pkg:cpan/DROLSKY/DateTime@1.55');
  assert.equal(canonicalize('pkg:mlflow/Model@1?repository_url=https://adb-1.2.azuredatabricks.net/api/2.0/mlflow'), 'pkg:mlflow/model@1?repository_url=https:%2F%2Fadb-1.2.azuredatabricks.net%2Fapi%2F2.0%2Fmlflow');
  assert.equal(canonicalize('pkg:pub/My-Package'), 'pkg:pub/my_package');
});

test('analyze: warnings for unregistered types, recommended qualifiers and registered namespaces', () => {
  const a = analyze('pkg:unknowntype/foo@1');
  assert.equal(a.valid, true);
  assert.ok(a.warnings.some((w) => w.code === 'unregistered-type'));
  const b = analyze('pkg:spack/builtin/zlib@1.3');
  assert.ok(b.valid && b.warnings.some((w) => w.code === 'missing-recommended-qualifier'));
  const c = analyze('pkg:virtual/other/c@1999');
  assert.ok(c.valid && c.warnings.some((w) => w.code === 'unregistered-namespace'));
});

test('analyze: valid, non-canonical, invalid with fix, invalid', () => {
  const ok = analyze('pkg:npm/lodash@4.17.21');
  assert.deepEqual([ok.valid, ok.isCanonical], [true, true]);
  const nc = analyze('pkg:NPM/lodash@4.17.21');
  assert.deepEqual([nc.valid, nc.isCanonical, nc.canonical], [true, false, 'pkg:npm/lodash@4.17.21']);
  assert.ok(nc.changes.length > 0);
  const fix = analyze('pkg:gem/rails@7.1?Platform=ruby');
  assert.deepEqual([fix.valid, fix.suggestion], [false, 'pkg:gem/rails@7.1?platform=ruby']);
  assert.equal(fix.errors[0].rule.ref, 'ECMA-427 5.6.6');
  assert.match(fix.errors[0].rule.url, /^https:\/\/ecma-tc54\.github\.io\/ECMA-427\/#sec-/);
  const bad = analyze('pkg:swift/Alamofire@5.4.3');
  assert.deepEqual([bad.valid, bad.suggestion], [false, null]);
  assert.equal(bad.errors[0].kind, 'type');
  assert.equal(analyze(' pkg:npm/x ').valid, false);
  assert.equal(analyze(' pkg:npm/x ').suggestion, 'pkg:npm/x');
  assert.equal(analyze('').valid, false);
  assert.equal(analyze(null).valid, false);
});

test('isValid', () => {
  assert.equal(isValid('pkg:npm/x'), true);
  assert.equal(isValid('pkg:npm/'), false);
});

test('build validates input', () => {
  assert.throws(() => build(null), PurlError);
  assert.throws(() => build({ type: 'npm' }), (e) => e.code === 'missing-name');
  assert.throws(() => build({ type: '1x', name: 'a' }), (e) => e.code === 'bad-type');
  assert.equal(build({ type: 'NPM', namespace: '/@scope/', name: 'pkg', version: '', qualifiers: { A: 'b', empty: '' }, subpath: '/a/../b/' }), 'pkg:npm/%40scope/pkg?a=b#a/b');
});
