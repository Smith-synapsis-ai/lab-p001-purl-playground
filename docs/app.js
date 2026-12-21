// app.js - the purl playground page. All processing is local; see purl.js.
// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Smith-synapsis-ai / Synapsis Analytics
import { analyze, build, parse, percentEncode, TYPES, COMMON_QUALIFIERS, PURL_SPEC_COMMIT } from './purl.js';
import { urlToPurl, purlToUrl, URL_PATTERNS } from './convert.js';
import { extractPurls, checkAll, toCsv } from './sbom.js';

const $ = (id) => document.getElementById(id);

/** Tiny element builder. Strings become text nodes (never HTML). */
function h(tag, props = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children.flat()) {
    if (c == null || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

function copyText(text, btn) {
  const done = () => {
    if (!btn) return;
    const old = btn.textContent;
    btn.textContent = 'Copied';
    setTimeout(() => { btn.textContent = old; }, 1400);
  };
  if (navigator.clipboard && window.isSecureContext) {
    navigator.clipboard.writeText(text).then(done, () => fallbackCopy(text, done));
  } else fallbackCopy(text, done);
}
function fallbackCopy(text, done) {
  const ta = h('textarea', { class: 'visually-hidden', 'aria-hidden': 'true' });
  ta.value = text;
  document.body.append(ta);
  ta.select();
  try { document.execCommand('copy'); done(); } catch { /* ignore */ }
  ta.remove();
}

function ruleLink(rule) {
  if (!rule) return null;
  return h('a', { class: 'rule', href: rule.url, target: '_blank', rel: 'noopener noreferrer' }, `${rule.ref}: ${rule.title}`);
}

/** The canonical string, with each component in its own colour. */
function coloredPurl(c) {
  const parts = [h('span', { class: 'c-scheme' }, 'pkg'), h('span', { class: 'sep' }, ':'), h('span', { class: 'c-type' }, c.type), h('span', { class: 'sep' }, '/')];
  if (c.namespace) parts.push(h('span', { class: 'c-namespace' }, c.namespace.split('/').map(percentEncode).join('/')), h('span', { class: 'sep' }, '/'));
  parts.push(h('span', { class: 'c-name' }, c.type === 'git' ? c.name.split('/').map(percentEncode).join('/') : percentEncode(c.name)));
  if (c.version) parts.push(h('span', { class: 'sep' }, '@'), h('span', { class: 'c-version' }, percentEncode(c.version)));
  if (c.qualifiers) {
    const keys = Object.keys(c.qualifiers).sort();
    parts.push(h('span', { class: 'sep' }, '?'), h('span', { class: 'c-qualifiers' }, keys.map((k) => `${k}=${percentEncode(c.qualifiers[k])}`).join('&')));
  }
  if (c.subpath) parts.push(h('span', { class: 'sep' }, '#'), h('span', { class: 'c-subpath' }, c.subpath.split('/').map(percentEncode).join('/')));
  return h('code', { class: 'colored' }, parts);
}

function canonBox(label, c, text, extraButton) {
  const btn = h('button', { type: 'button', class: 'secondary small', onclick: (e) => copyText(text, e.currentTarget) }, 'Copy');
  return h('div', { class: 'canon' },
    h('div', { class: 'label' }, label),
    h('div', { class: 'canonbox' }, c ? coloredPurl(c) : h('code', {}, text), btn, extraButton || null));
}

function issueList(items, kindLabel, cls) {
  if (!items.length) return null;
  return h('ul', { class: 'issues' }, items.map((x) => h('li', { class: cls },
    h('span', { class: 'kind' }, kindLabel), x.message, ruleLink(x.rule))));
}

// ---------------------------------------------------------------------------
// Tabs and routing

const TABS = ['validate', 'batch', 'build', 'convert'];
function activate(name, { focus = false, push = true } = {}) {
  for (const t of TABS) {
    const on = t === name;
    $(`tab-${t}`).setAttribute('aria-selected', String(on));
    $(`tab-${t}`).tabIndex = on ? 0 : -1;
    $(`panel-${t}`).hidden = !on;
  }
  if (focus) $(`tab-${name}`).focus();
  if (push) setHash(name === 'validate' && $('purl-input').value ? { purl: $('purl-input').value } : name === 'validate' ? {} : { tab: name });
}
for (const t of TABS) {
  $(`tab-${t}`).addEventListener('click', () => activate(t));
  $(`tab-${t}`).addEventListener('keydown', (e) => {
    const i = TABS.indexOf(t);
    let j = null;
    if (e.key === 'ArrowRight') j = (i + 1) % TABS.length;
    if (e.key === 'ArrowLeft') j = (i - 1 + TABS.length) % TABS.length;
    if (e.key === 'Home') j = 0;
    if (e.key === 'End') j = TABS.length - 1;
    if (j !== null) { e.preventDefault(); activate(TABS[j], { focus: true }); }
  });
}

function setHash(params) {
  const s = Object.entries(params).map(([k, v]) => `${k}=${encodeURIComponent(v)}`).join('&');
  const url = `${location.pathname}${location.search}${s ? `#${s}` : ''}`;
  history.replaceState(null, '', url);
}
function readHash() {
  const out = {};
  for (const part of location.hash.replace(/^#/, '').split('&')) {
    const eq = part.indexOf('=');
    if (eq < 0) continue;
    try { out[part.slice(0, eq)] = decodeURIComponent(part.slice(eq + 1)); } catch { /* ignore bad hash */ }
  }
  return out;
}
function route() {
  const p = readHash();
  if (p.purl !== undefined) {
    $('purl-input').value = p.purl;
    activate('validate', { push: false });
    renderValidate();
  } else if (p.tab && TABS.includes(p.tab)) {
    activate(p.tab, { push: false });
  }
}
window.addEventListener('hashchange', route);

// ---------------------------------------------------------------------------
// Validate

const GENERIC = {
  scheme: 'Always "pkg". It marks the string as a Package URL.',
  type: 'The package ecosystem or protocol.',
  namespace: 'A name prefix: for example a Maven groupId, an npm scope, a Linux distribution or a GitHub owner.',
  name: 'The name of the package.',
  version: 'The version of the package. Treated as an opaque string.',
  qualifiers: 'Extra key=value data such as OS, architecture or repository.',
  subpath: 'A path inside the package, relative to its root.',
};

function compTags(def, comp) {
  const d = def && def[comp];
  const tags = [];
  if (!d) return tags;
  if (d.requirement && d.requirement !== 'optional') tags.push(h('span', { class: `tag${d.requirement === 'required' ? ' req' : ''}` }, d.requirement));
  if (d.case_sensitive === false) tags.push(h('span', { class: 'tag' }, 'not case sensitive (lowercased)'));
  if (d.native_name) tags.push(h('span', { class: 'tag' }, `${def.type}: ${d.native_name}`));
  return tags;
}

function componentsTable(c) {
  const def = TYPES[c.type];
  const row = (comp, value, explain) => h('tr', {},
    h('td', { class: 'comp' }, h('span', { class: `c-${comp}` }, comp)),
    h('td', { class: 'val' }, value == null ? h('span', { class: 'muted' }, '(none)') : value),
    h('td', { class: 'explain' }, explain));
  const note = (comp) => {
    const d = def && def[comp];
    return [h('p', {}, ...compTags(def, comp)), d && d.note ? h('p', {}, d.note) : h('p', {}, GENERIC[comp])];
  };
  const typeExplain = def
    ? [h('p', {}, h('strong', {}, def.type_name || def.type), def.description ? ` - ${def.description}` : ''),
      def.repository && def.repository.default_repository_url ? h('p', {}, `Default repository: ${def.repository.default_repository_url}`) : null]
    : [h('p', {}, 'Not a registered type: only the general syntax rules apply.')];
  const qualExplain = [];
  if (c.qualifiers) {
    for (const k of Object.keys(c.qualifiers).sort()) {
      const qd = def && (def.qualifiers || []).find((q) => q.key === k);
      const desc = (qd && qd.description) || COMMON_QUALIFIERS[k] || 'Not defined by the type definition or by ECMA-427 Annex B. Allowed, but tools may ignore it.';
      qualExplain.push(h('div', { class: 'qual' }, h('code', {}, k), ' = ', h('span', { class: 'mono' }, c.qualifiers[k]), h('br'), desc,
        qd && qd.default_value ? ` (default: ${qd.default_value})` : ''));
    }
  } else qualExplain.push(h('p', {}, GENERIC.qualifiers));
  return h('table', { class: 'comps' },
    h('thead', {}, h('tr', {}, h('th', {}, 'Component'), h('th', {}, 'Decoded value'), h('th', {}, 'What it means'))),
    h('tbody', {},
      row('scheme', 'pkg', GENERIC.scheme),
      row('type', c.type, typeExplain),
      row('namespace', c.namespace, note('namespace')),
      row('name', c.name, note('name')),
      row('version', c.version, note('version')),
      row('qualifiers', c.qualifiers ? `${Object.keys(c.qualifiers).length} key(s)` : null, qualExplain),
      row('subpath', c.subpath, def && def.subpath && def.subpath.note ? def.subpath.note : GENERIC.subpath)));
}

function renderValidate() {
  const input = $('purl-input').value;
  const out = $('validate-result');
  out.replaceChildren();
  if (!input.trim()) {
    out.append(h('div', { class: 'status idle' }, 'Paste a purl above, or pick an example. The result updates as you type.'));
    return;
  }
  const r = analyze(input);
  let status;
  if (r.valid && r.isCanonical) status = h('div', { class: 'status ok' }, h('span', { class: 'icon', 'aria-hidden': 'true' }, '✓'), 'Valid purl, already in canonical form');
  else if (r.valid) status = h('div', { class: 'status warn' }, h('span', { class: 'icon', 'aria-hidden': 'true' }, '✓'), 'Valid purl, but not in canonical form');
  else if (r.suggestion) status = h('div', { class: 'status bad' }, h('span', { class: 'icon', 'aria-hidden': 'true' }, '✗'), 'Invalid purl, with one obvious fix (shown below)');
  else status = h('div', { class: 'status bad' }, h('span', { class: 'icon', 'aria-hidden': 'true' }, '✗'), 'Invalid purl');
  out.append(status);

  if (r.valid) {
    out.append(canonBox(r.isCanonical ? 'Canonical form' : 'Canonical form (use this one)', r.components, r.canonical));
  } else if (r.suggestion) {
    const use = h('button', { type: 'button', class: 'secondary small', onclick: () => { $('purl-input').value = r.suggestion; onPurlInput(); } }, 'Use it');
    out.append(canonBox('Suggested fix', null, r.suggestion, use));
  }

  out.append(issueList(r.errors, 'Error:', 'error') || '');
  out.append(issueList(r.warnings, 'Warning:', 'warning') || '');
  if (r.valid && !r.isCanonical && r.changes.length) {
    out.append(h('h3', {}, 'What canonicalization changed'), issueList(r.changes, '', 'change'));
  }
  if (!r.valid && r.suggestion && r.suggestionChanges.length) {
    out.append(h('h3', {}, 'What the fix changes'), issueList(r.suggestionChanges, '', 'change'));
  }
  out.append(issueList(r.infos, 'Note:', 'info') || '');

  const comps = r.components || (r.suggestion ? parse(r.suggestion, { lenient: true }) : null);
  if (comps) {
    out.append(h('h3', {}, r.valid ? 'Components' : 'Components (of the suggested fix)'), componentsTable(comps));
    const link = purlToUrl(comps);
    out.append(h('p', {}, link.url
      ? ['Package page: ', h('a', { href: link.url, target: '_blank', rel: 'noopener noreferrer' }, link.url), h('span', { class: 'muted' }, ' (link only; not fetched)')]
      : h('span', { class: 'muted' }, `Package page: ${link.reason}`)));
  }
}

let vTimer = null;
function onPurlInput() {
  clearTimeout(vTimer);
  vTimer = setTimeout(() => {
    renderValidate();
    const v = $('purl-input').value;
    setHash(v ? { purl: v } : {});
  }, 80);
}
$('purl-input').addEventListener('input', onPurlInput);
document.querySelectorAll('.chip[data-purl]').forEach((b) => b.addEventListener('click', () => {
  $('purl-input').value = b.dataset.purl;
  onPurlInput();
  $('purl-input').focus();
}));
$('share-btn').addEventListener('click', (e) => {
  const v = $('purl-input').value;
  setHash(v ? { purl: v } : {});
  copyText(location.href, e.currentTarget);
});

// ---------------------------------------------------------------------------
// Batch & SBOM

const EXAMPLE_SBOM = JSON.stringify({
  bomFormat: 'CycloneDX',
  specVersion: '1.6',
  version: 1,
  metadata: { component: { type: 'application', name: 'example-app', version: '1.0.0', purl: 'pkg:npm/example-app@1.0.0' } },
  components: [
    { type: 'library', name: 'lodash', version: '4.17.21', purl: 'pkg:npm/lodash@4.17.21' },
    { type: 'library', group: '@babel', name: 'core', version: '7.24.0', purl: 'pkg:npm/@babel/core@7.24.0' },
    { type: 'library', name: 'Django', version: '4.2.11', purl: 'pkg:pypi/Django@4.2.11' },
    { type: 'library', name: 'rails', version: '7.1.3', purl: 'pkg:gem/rails@7.1.3?Platform=ruby' },
    { type: 'library', group: 'org.apache.commons', name: 'commons-lang3', version: '3.14.0', purl: 'pkg:maven/org.apache.commons/commons-lang3@3.14.0' },
    { type: 'library', name: 'guava', version: '33.0.0-jre', purl: 'pkg:maven/guava@33.0.0-jre' },
    { type: 'library', name: 'serde', version: '1.0.197', purl: 'pkg:cargo/serde@1.0.197' },
    { type: 'library', name: 'no-purl-component', version: '0.1.0' },
    { type: 'container', name: 'nginx', version: '1.25', purl: 'pkg:docker/library/nginx@1.25?repository_url=docker.io' },
  ],
}, null, 2);

const MAX_ROWS = 3000;
const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
let batchState = null;

function runBatch(text, sourceLabel) {
  const out = $('batch-result');
  out.replaceChildren();
  if (!text.trim()) { out.append(h('div', { class: 'status idle' }, 'Nothing to check yet.')); return; }
  let res;
  try {
    res = checkAll(extractPurls(text));
  } catch (e) {
    out.append(h('div', { class: 'status bad' }, e.message));
    return;
  }
  batchState = { res, filter: 'all', source: sourceLabel || '' };
  renderBatch();
}

function renderBatch() {
  const out = $('batch-result');
  out.replaceChildren();
  const { res, filter } = batchState;
  const c = res.counts;
  if (!c.total) { out.append(h('div', { class: 'status idle' }, `No purls found (${res.format}).`)); return; }
  const summary = c.invalid || c.missing
    ? h('div', { class: 'status bad' }, `${c.invalid} invalid, ${c['non-canonical']} not canonical, ${c.valid} valid and canonical${c.missing ? `, ${plural(c.missing, 'component')} without a purl` : ''}`)
    : c['non-canonical']
      ? h('div', { class: 'status warn' }, `All ${c.total} purls are valid; ${c['non-canonical']} are not in canonical form`)
      : h('div', { class: 'status ok' }, `All ${c.total} purls are valid and canonical`);
  out.append(summary);
  out.append(h('p', { class: 'muted' }, `Read as ${res.format}${batchState.source ? ` from ${batchState.source}` : ''}. ${c.duplicates ? `${plural(c.duplicates, 'entry', 'entries')} ${c.duplicates === 1 ? 'names' : 'name'} the same package as an earlier row (after canonicalization). ` : ''}${c.warnings ? `${plural(c.warnings, 'valid purl')} ${c.warnings === 1 ? 'has' : 'have'} warnings (for example an unregistered type).` : ''}`));

  const filters = [['all', 'All', c.total], ['invalid', 'Invalid', c.invalid], ['non-canonical', 'Not canonical', c['non-canonical']], ['valid', 'Valid', c.valid], ['missing', 'No purl', c.missing]];
  out.append(h('div', { class: 'counts', role: 'group', 'aria-label': 'Filter rows' }, filters.filter(([k, , n]) => k === 'all' || n).map(([k, label, n]) =>
    h('button', { type: 'button', 'aria-pressed': String(filter === k), onclick: () => { batchState.filter = k; renderBatch(); } }, `${label} `, h('b', {}, String(n))))));

  const csv = () => toCsv(res.rows);
  out.append(h('div', { class: 'actions' },
    h('button', { type: 'button', class: 'secondary small', onclick: () => {
      const blob = new Blob([csv()], { type: 'text/csv;charset=utf-8' });
      const a = h('a', { href: URL.createObjectURL(blob), download: 'purl-check.csv' });
      document.body.append(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    } }, 'Download CSV'),
    h('button', { type: 'button', class: 'secondary small', onclick: (e) => copyText(csv(), e.currentTarget) }, 'Copy CSV'),
    h('button', { type: 'button', class: 'secondary small', onclick: (e) => copyText(res.rows.filter((r) => r.canonical).map((r) => r.canonical).join('\n') + '\n', e.currentTarget) }, 'Copy canonical purls'),
  ));

  const rows = res.rows.filter((r) => filter === 'all' || r.status === filter);
  const shown = rows.slice(0, MAX_ROWS);
  const label = { valid: 'valid', 'non-canonical': 'not canonical', invalid: 'invalid', missing: 'no purl' };
  out.append(h('div', { class: 'tablewrap' }, h('table', {},
    h('thead', {}, h('tr', {}, h('th', {}, '#'), h('th', {}, 'Status'), h('th', {}, 'purl'), h('th', {}, 'Canonical / fix'), h('th', {}, 'Notes'), h('th', {}, 'Where'))),
    h('tbody', {}, shown.map((r) => h('tr', {},
      h('td', {}, String(r.n)),
      h('td', {}, h('span', { class: `st ${r.status}` }, label[r.status])),
      h('td', { class: 'val' }, r.input ? h('a', { href: `#purl=${encodeURIComponent(r.input)}`, title: 'Open in Validate' }, r.input) : h('span', { class: 'muted' }, r.label || '')),
      h('td', { class: 'val' }, r.status === 'valid' ? h('span', { class: 'muted' }, 'same') : r.canonical),
      h('td', { class: 'msg' }, r.message),
      h('td', { class: 'where' }, r.where)))))));
  if (rows.length > shown.length) out.append(h('p', { class: 'muted' }, `Showing the first ${MAX_ROWS} of ${rows.length} rows. The CSV contains all of them.`));
}

$('batch-run').addEventListener('click', () => runBatch($('batch-input').value, 'the text box'));
$('batch-example').addEventListener('click', () => {
  $('batch-input').value = EXAMPLE_SBOM;
  $('batch-file-note').textContent = '';
  runBatch(EXAMPLE_SBOM, 'the example CycloneDX SBOM');
});

function readFile(file) {
  if (!file) return;
  if (file.size > 100 * 1024 * 1024) { $('batch-file-note').textContent = 'That file is over 100 MB; please split it.'; return; }
  const fr = new FileReader();
  fr.onload = () => {
    const text = String(fr.result || '');
    $('batch-file-note').textContent = `${file.name} (${Math.round(file.size / 1024)} KB, read locally)`;
    $('batch-input').value = text.length > 200000 ? `${text.slice(0, 200000)}\n… (file truncated in this box only; the whole file was checked)` : text;
    runBatch(text, file.name);
  };
  fr.onerror = () => { $('batch-file-note').textContent = 'Could not read the file.'; };
  fr.readAsText(file);
}
$('batch-file').addEventListener('change', (e) => readFile(e.target.files[0]));
const dz = $('dropzone');
['dragenter', 'dragover'].forEach((ev) => dz.addEventListener(ev, (e) => { e.preventDefault(); dz.classList.add('over'); }));
['dragleave', 'drop'].forEach((ev) => dz.addEventListener(ev, () => dz.classList.remove('over')));
dz.addEventListener('drop', (e) => { e.preventDefault(); readFile(e.dataTransfer.files[0]); });
window.addEventListener('dragover', (e) => e.preventDefault());
window.addEventListener('drop', (e) => e.preventDefault());

// ---------------------------------------------------------------------------
// Build

const typeSel = $('b-type');
for (const t of Object.keys(TYPES).sort()) typeSel.append(h('option', { value: t }, `${t} - ${TYPES[t].type_name || t}`));
typeSel.append(h('option', { value: '__other' }, 'other (unregistered type)'));
typeSel.value = 'npm';

function addQualRow(key = '', value = '', def = null) {
  const keyIn = h('input', { type: 'text', value: key, placeholder: 'key', 'aria-label': 'Qualifier key', spellcheck: 'false' });
  const valIn = h('input', { type: 'text', value, placeholder: def && def.default_value ? `default: ${def.default_value}` : 'value', 'aria-label': `Value for ${key || 'qualifier'}`, spellcheck: 'false' });
  const rm = h('button', { type: 'button', class: 'secondary small', 'aria-label': 'Remove qualifier', onclick: () => { row.remove(); renderBuild(); } }, 'Remove');
  const help = def ? h('p', { class: 'help' }, def.requirement && def.requirement !== 'optional' ? h('span', { class: 'req' }, def.requirement) : '', ` ${def.description || ''}`) : null;
  const row = h('div', { class: 'qrow' }, keyIn, valIn, rm, help);
  keyIn.addEventListener('input', renderBuild);
  valIn.addEventListener('input', renderBuild);
  $('b-quals').append(row);
  return row;
}

function setHelp(id, def, comp) {
  const d = def && def[comp];
  const el = $(`b-${comp}-help`);
  if (!el) return;
  const bits = [];
  if (d && d.native_name && d.native_name !== comp) bits.push(`${def.type} calls this "${d.native_name}".`);
  if (d && d.case_sensitive === false) bits.push('Not case sensitive: it will be lowercased.');
  if (d && d.normalization_rules) bits.push(...d.normalization_rules);
  if (d && d.permitted_characters) bits.push(`Must match ${d.permitted_characters}.`);
  if (d && d.note) bits.push(d.note);
  if (d && d.registered_values) bits.push(`Registered values: ${d.registered_values.map((r) => r.value).join(', ')}.`);
  el.textContent = bits.join(' ');
}

function onTypeChange() {
  const t = typeSel.value;
  const other = t === '__other';
  $('b-type-other').hidden = !other;
  const def = other ? null : TYPES[t];
  const desc = def && def.description ? def.description.trim().replace(/([^.])$/, '$1.') : '';
  $('b-type-help').textContent = def
    ? `${desc}${def.repository && def.repository.default_repository_url ? ` Default repository: ${def.repository.default_repository_url}` : ''}`
    : 'An unregistered type only has to follow the general syntax rules. Tools will warn about it.';
  const nsReq = def && def.namespace ? def.namespace.requirement : 'optional';
  $('b-namespace').disabled = nsReq === 'prohibited';
  if (nsReq === 'prohibited') $('b-namespace').value = '';
  $('b-namespace-req').textContent = nsReq === 'optional' ? '' : nsReq;
  $('b-version-req').textContent = def && def.version && def.version.requirement && def.version.requirement !== 'optional' ? def.version.requirement : '';
  for (const comp of ['namespace', 'name', 'version']) setHelp(null, def, comp);
  $('b-quals').replaceChildren();
  for (const q of (def && def.qualifiers) || []) addQualRow(q.key, '', q);
  if (def && def.examples && def.examples.length) {
    const ex = h('span', { class: 'exlist' }, 'Start from an example: ', def.examples.slice(0, 4).map((e) => h('button', { type: 'button', class: 'chip mono', onclick: () => fillBuild(e) }, e)));
    $('b-type-help').append(ex);
  }
  renderBuild();
}

function fillBuild(purl) {
  let c;
  try { c = parse(purl, { lenient: true }); } catch { return; }
  typeSel.value = TYPES[c.type] ? c.type : '__other';
  onTypeChange();
  if (!TYPES[c.type]) $('b-type-other').value = c.type;
  $('b-namespace').value = c.namespace || '';
  $('b-name').value = c.name || '';
  $('b-version').value = c.version || '';
  $('b-subpath').value = c.subpath || '';
  const rows = [...$('b-quals').children];
  for (const [k, v] of Object.entries(c.qualifiers || {})) {
    const existing = rows.find((r) => r.querySelector('input').value === k);
    if (existing) existing.querySelectorAll('input')[1].value = v;
    else addQualRow(k, v);
  }
  renderBuild();
}

function renderBuild() {
  const out = $('build-result');
  out.replaceChildren();
  const type = typeSel.value === '__other' ? $('b-type-other').value.trim() : typeSel.value;
  const qualifiers = {};
  const dup = [];
  for (const row of $('b-quals').children) {
    const [k, v] = [...row.querySelectorAll('input')].map((i) => i.value);
    if (!k.trim() || !v) continue;
    if (Object.prototype.hasOwnProperty.call(qualifiers, k.trim())) dup.push(k.trim());
    qualifiers[k.trim()] = v;
  }
  const comps = { type, namespace: $('b-namespace').value, name: $('b-name').value, version: $('b-version').value, qualifiers, subpath: $('b-subpath').value };
  if (!comps.name.trim()) {
    out.append(h('div', { class: 'status idle' }, 'Fill in at least the name to see the purl.'));
    return;
  }
  try {
    const purl = build(comps);
    const r = analyze(purl);
    out.append(h('div', { class: 'status ok' }, h('span', { class: 'icon', 'aria-hidden': 'true' }, '✓'), 'Your purl'));
    out.append(canonBox('purl (canonical)', r.components, purl,
      h('a', { class: 'secondary small', href: `#purl=${encodeURIComponent(purl)}` }, 'Explain')));
    out.append(issueList(r.warnings, 'Warning:', 'warning') || '');
    if (dup.length) out.append(issueList(dup.map((k) => ({ message: `The qualifier '${k}' is listed twice; the last value was used.` })), 'Warning:', 'warning'));
    out.append(issueList(r.infos, 'Note:', 'info') || '');
  } catch (e) {
    if (e.name !== 'PurlError') throw e;
    out.append(h('div', { class: 'status bad' }, h('span', { class: 'icon', 'aria-hidden': 'true' }, '✗'), 'Not a valid purl yet'));
    out.append(issueList(e.issues, 'Error:', 'error'));
  }
}

typeSel.addEventListener('change', onTypeChange);
for (const id of ['b-type-other', 'b-namespace', 'b-name', 'b-version', 'b-subpath']) $(id).addEventListener('input', renderBuild);
$('b-add-qual').addEventListener('click', () => { const r = addQualRow(); r.querySelector('input').focus(); });
$('build-form').addEventListener('submit', (e) => e.preventDefault());

// ---------------------------------------------------------------------------
// Convert

for (const [eco, pat] of URL_PATTERNS) $('url-patterns').append(h('li', {}, h('strong', {}, eco), ': ', h('span', { class: 'mono' }, pat)));

function renderUrl() {
  const out = $('url-result');
  out.replaceChildren();
  const v = $('url-input').value.trim();
  if (!v) return;
  try {
    const r = urlToPurl(v);
    const c = parse(r.purl);
    out.append(canonBox(`purl (${r.ecosystem})`, c, r.purl, h('a', { class: 'secondary small', href: `#purl=${encodeURIComponent(r.purl)}` }, 'Explain')));
    if (r.notes.length) out.append(h('ul', { class: 'notes' }, r.notes.map((n) => h('li', {}, n))));
  } catch (e) {
    out.append(h('div', { class: 'status bad' }, e.message));
  }
}
function renderPurl2Url() {
  const out = $('purl2url-result');
  out.replaceChildren();
  const v = $('purl2url-input').value.trim();
  if (!v) return;
  const r = analyze(v);
  const c = r.components || (r.suggestion ? parse(r.suggestion, { lenient: true }) : null);
  if (!c) { out.append(h('div', { class: 'status bad' }, `Invalid purl: ${r.errors[0].message}`)); return; }
  const link = purlToUrl(c);
  out.append(link.url
    ? h('p', {}, `${link.label}: `, h('a', { href: link.url, target: '_blank', rel: 'noopener noreferrer' }, link.url))
    : h('div', { class: 'status idle' }, link.reason));
}
$('url-input').addEventListener('input', renderUrl);
$('purl2url-input').addEventListener('input', renderPurl2Url);

// ---------------------------------------------------------------------------
// Start

$('spec-commit').textContent = PURL_SPEC_COMMIT.slice(0, 7);
onTypeChange();
renderValidate();
route();
