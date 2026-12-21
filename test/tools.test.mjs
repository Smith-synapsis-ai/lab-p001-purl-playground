// Tests for convert.js (URL <-> purl) and sbom.js (SBOM extraction and batch checks).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { urlToPurl, purlToUrl } from '../docs/convert.js';
import { extractPurls, checkAll, toCsv } from '../docs/sbom.js';
import { parse } from '../docs/purl.js';

const fixture = (f) => readFileSync(new URL(`./fixtures/${f}`, import.meta.url), 'utf8');

test('urlToPurl: supported ecosystems', () => {
  const cases = [
    ['https://www.npmjs.com/package/lodash', 'pkg:npm/lodash'],
    ['https://www.npmjs.com/package/lodash/v/4.17.21', 'pkg:npm/lodash@4.17.21'],
    ['https://www.npmjs.com/package/@angular/core/v/17.0.0', 'pkg:npm/%40angular/core@17.0.0'],
    ['https://registry.npmjs.org/@babel/core/-/core-7.24.0.tgz', 'pkg:npm/%40babel/core@7.24.0'],
    ['https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz', 'pkg:npm/lodash@4.17.21'],
    ['https://pypi.org/project/Django/4.2.11/', 'pkg:pypi/django@4.2.11'],
    ['pypi.org/project/zope.interface', 'pkg:pypi/zope-interface'],
    ['https://central.sonatype.com/artifact/org.apache.commons/commons-lang3/3.14.0', 'pkg:maven/org.apache.commons/commons-lang3@3.14.0'],
    ['https://central.sonatype.com/artifact/org.apache.commons/commons-lang3/overview', 'pkg:maven/org.apache.commons/commons-lang3'],
    ['https://mvnrepository.com/artifact/com.google.guava/guava/33.0.0-jre', 'pkg:maven/com.google.guava/guava@33.0.0-jre'],
    ['https://repo1.maven.org/maven2/org/apache/commons/commons-lang3/3.14.0/commons-lang3-3.14.0.jar', 'pkg:maven/org.apache.commons/commons-lang3@3.14.0'],
    ['https://repo1.maven.org/maven2/org/apache/commons/commons-lang3/3.14.0/commons-lang3-3.14.0-sources.jar', 'pkg:maven/org.apache.commons/commons-lang3@3.14.0?classifier=sources'],
    ['https://repo.maven.apache.org/maven2/org/apache/commons/commons-lang3/3.14.0/commons-lang3-3.14.0.pom', 'pkg:maven/org.apache.commons/commons-lang3@3.14.0?type=pom'],
    ['https://crates.io/crates/serde/1.0.197', 'pkg:cargo/serde@1.0.197'],
    ['https://rubygems.org/gems/rails/versions/7.1.3', 'pkg:gem/rails@7.1.3'],
    ['https://www.nuget.org/packages/Newtonsoft.Json/13.0.3', 'pkg:nuget/Newtonsoft.Json@13.0.3'],
    ['https://pkg.go.dev/github.com/gorilla/mux@v1.8.1', 'pkg:golang/github.com/gorilla/mux@v1.8.1'],
    ['https://github.com/package-url/purl-spec', 'pkg:github/package-url/purl-spec'],
    ['https://github.com/Package-URL/Purl-Spec/commit/70765e8fb475604072b9d476c2aae2d5df469a5b', 'pkg:github/package-url/purl-spec@70765e8fb475604072b9d476c2aae2d5df469a5b'],
    ['https://github.com/jqlang/jq/releases/tag/jq-1.7.1', 'pkg:github/jqlang/jq@jq-1.7.1'],
    ['https://github.com/jqlang/jq.git', 'pkg:github/jqlang/jq'],
    ['https://hub.docker.com/_/nginx', 'pkg:docker/nginx'],
    ['https://hub.docker.com/r/bitnami/redis', 'pkg:docker/bitnami/redis'],
    ['https://packagist.org/packages/laravel/framework#v10.0.0', 'pkg:composer/laravel/framework@v10.0.0'],
  ];
  for (const [url, purl] of cases) assert.equal(urlToPurl(url).purl, purl, url);
});

test('urlToPurl: refuses what it cannot convert with certainty', () => {
  assert.throws(() => urlToPurl('https://example.com/foo'), /Not a supported URL/);
  assert.throws(() => urlToPurl('https://pkg.go.dev/fmt'), /standard library/);
  assert.throws(() => urlToPurl('https://github.com/orgs/package-url'), /Not a supported URL/);
  assert.throws(() => urlToPurl('https://repo1.maven.org/maven2/org/apache/commons/commons-lang3/3.14.0/'), /file inside/);
  assert.throws(() => urlToPurl('not a url at all ::'), /URL/);
});

test('purlToUrl', () => {
  const u = (p) => purlToUrl(parse(p)).url;
  assert.equal(u('pkg:npm/%40angular/core@17.0.0'), 'https://www.npmjs.com/package/@angular/core/v/17.0.0');
  assert.equal(u('pkg:pypi/django@4.2.11'), 'https://pypi.org/project/django/4.2.11/');
  assert.equal(u('pkg:maven/org.apache.commons/commons-lang3@3.14.0'), 'https://central.sonatype.com/artifact/org.apache.commons/commons-lang3/3.14.0');
  assert.equal(u('pkg:golang/github.com/gorilla/mux@v1.8.1'), 'https://pkg.go.dev/github.com/gorilla/mux@v1.8.1');
  assert.equal(u('pkg:docker/library/nginx@1.25'), 'https://hub.docker.com/_/nginx');
  assert.equal(u('pkg:maven/a/b@1?repository_url=https://repo.example.com'), null);
  assert.equal(u('pkg:rpm/fedora/curl@1'), null);
  // round trip URL -> purl -> URL for the main ecosystems
  for (const url of ['https://crates.io/crates/serde/1.0.197', 'https://rubygems.org/gems/rails/versions/7.1.3', 'https://www.nuget.org/packages/Newtonsoft.Json/13.0.3']) {
    assert.equal(purlToUrl(parse(urlToPurl(url).purl)).url, url);
  }
});

test('CycloneDX extraction includes nested components and flags missing purls', () => {
  const ex = extractPurls(fixture('cyclonedx-small.json'));
  assert.equal(ex.format, 'CycloneDX 1.6 JSON');
  assert.equal(ex.entries.length, 9);
  const res = checkAll(ex);
  assert.deepEqual(
    { valid: res.counts.valid, nc: res.counts['non-canonical'], invalid: res.counts.invalid, missing: res.counts.missing, dup: res.counts.duplicates },
    { valid: 3, nc: 3, invalid: 2, missing: 1, dup: 1 },
  );
  const rails = res.rows.find((r) => r.input.includes('rails'));
  assert.equal(rails.status, 'invalid');
  assert.equal(rails.canonical, 'pkg:gem/rails@7.1.3?platform=ruby');
  assert.ok(res.rows.some((r) => r.where === 'components[5].components[0]' && r.status === 'invalid'));
});

test('SPDX 2.3 extraction', () => {
  const res = checkAll(extractPurls(fixture('spdx23-small.json')));
  assert.equal(res.format, 'SPDX-2.3 JSON');
  assert.deepEqual([res.counts.total, res.counts.valid, res.counts.invalid, res.counts.missing], [4, 2, 1, 1]);
});

test('SPDX 3 extraction', () => {
  const res = checkAll(extractPurls(fixture('spdx3-small.json')));
  assert.equal(res.format, 'SPDX 3 JSON-LD');
  assert.deepEqual([res.counts.total, res.counts.valid, res.counts.missing], [3, 2, 1]);
});

test('plain text and generic JSON scan', () => {
  const t = extractPurls('# comment\npkg:npm/a@1\n\n  pkg:pypi/B@2  \nnot-a-purl\n');
  assert.equal(t.format, 'text');
  assert.equal(t.entries.length, 3);
  const res = checkAll(t);
  assert.deepEqual([res.counts.valid, res.counts['non-canonical'], res.counts.invalid], [1, 1, 1]);
  const j = extractPurls('{"deps":[{"id":"pkg:npm/a@1"},{"id":"x"}]}');
  assert.equal(j.entries.length, 1);
  assert.throws(() => extractPurls('{"broken": '), /could not be parsed/);
  assert.throws(() => extractPurls('<bom xmlns="http://cyclonedx.org/schema/bom/1.6"/>'), /XML/);
});

test('CSV export escapes quotes, commas and formula prefixes', () => {
  const csv = toCsv([{ n: 1, status: 'invalid', input: '=HYPERLINK("x")', canonical: '', message: 'a, "b"', where: 'line 1', label: '' }]);
  assert.match(csv, /^n,status,input,canonical,message,where,label\r\n/);
  assert.match(csv, /"'=HYPERLINK\(""x""\)"/);
  assert.match(csv, /"a, ""b"""/);
});
