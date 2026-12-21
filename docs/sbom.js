// sbom.js - pull purls out of SBOM documents and plain text, then check them.
// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Smith-synapsis-ai / Synapsis Analytics
//
// Supported inputs (all parsed locally, nothing is uploaded):
//   - CycloneDX JSON (any spec version): metadata.component, components[] (nested), each "purl"
//   - SPDX 2.x JSON: packages[].externalRefs[] with referenceType "purl"
//   - SPDX 3.x JSON-LD: elements with "software_packageUrl", or externalIdentifier of type "packageUrl"
//   - anything else that is JSON: every string value that starts with "pkg:" (reported as "scan")
//   - plain text: one purl per line (blank lines and lines starting with '#' or '//' are skipped)
import { analyze } from './purl.js';

/** Detect the format and return { format, entries: [{ purl, where, label }] }. */
export function extractPurls(text) {
  const trimmed = String(text || '').replace(/^﻿/, '').trim();
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    let doc;
    try { doc = JSON.parse(trimmed); } catch (e) {
      if (trimmed.startsWith('{')) throw new Error(`This looks like JSON but could not be parsed: ${e.message}`);
      doc = undefined;
    }
    if (doc !== undefined) return extractFromJson(doc);
  }
  if (/^\s*</.test(trimmed)) throw new Error('XML SBOMs are not supported yet. Please use CycloneDX JSON or SPDX JSON, or paste the purls one per line.');
  const entries = [];
  trimmed.split(/\r?\n/).forEach((line, i) => {
    const s = line.trim();
    if (!s || s.startsWith('#') || s.startsWith('//')) return;
    entries.push({ purl: s, where: `line ${i + 1}`, label: '' });
  });
  return { format: 'text', entries };
}

function extractFromJson(doc) {
  if (doc && typeof doc === 'object' && !Array.isArray(doc)) {
    if (doc.bomFormat === 'CycloneDX' || (doc.specVersion && (doc.components || doc.metadata))) return cyclonedx(doc);
    if (doc.spdxVersion || (Array.isArray(doc.packages) && doc.SPDXID)) return spdx2(doc);
    if (doc['@graph'] || (doc['@context'] && String(JSON.stringify(doc['@context'])).includes('spdx'))) return spdx3(doc);
  }
  return scan(doc);
}

function cyclonedx(doc) {
  const entries = [];
  const visit = (comp, where) => {
    if (!comp || typeof comp !== 'object') return;
    const label = [comp.group, comp.name].filter(Boolean).join('/') + (comp.version ? `@${comp.version}` : '');
    if (typeof comp.purl === 'string' && comp.purl.trim() !== '') entries.push({ purl: comp.purl, where, label });
    else entries.push({ purl: null, where, label, missing: true });
    (comp.components || []).forEach((c, i) => visit(c, `${where}.components[${i}]`));
  };
  if (doc.metadata && doc.metadata.component) visit(doc.metadata.component, 'metadata.component');
  (doc.components || []).forEach((c, i) => visit(c, `components[${i}]`));
  const v = doc.specVersion ? ` ${doc.specVersion}` : '';
  return { format: `CycloneDX${v} JSON`, entries };
}

function spdx2(doc) {
  const entries = [];
  (doc.packages || []).forEach((pkg, i) => {
    const label = (pkg.name || pkg.SPDXID || '') + (pkg.versionInfo ? `@${pkg.versionInfo}` : '');
    const refs = (pkg.externalRefs || []).filter((r) => r && String(r.referenceType).toLowerCase() === 'purl');
    if (!refs.length) entries.push({ purl: null, where: `packages[${i}]`, label, missing: true });
    refs.forEach((r) => entries.push({ purl: String(r.referenceLocator || ''), where: `packages[${i}] (${pkg.SPDXID || 'no SPDXID'})`, label }));
  });
  return { format: `${doc.spdxVersion || 'SPDX 2'} JSON`, entries };
}

function spdx3(doc) {
  const entries = [];
  const graph = Array.isArray(doc['@graph']) ? doc['@graph'] : Array.isArray(doc.element) ? doc.element : [];
  graph.forEach((el, i) => {
    if (!el || typeof el !== 'object') return;
    const type = el.type || el['@type'] || '';
    const label = (el.name || el.spdxId || el['@id'] || '') + (el.software_packageVersion ? `@${el.software_packageVersion}` : '');
    const found = [];
    if (typeof el.software_packageUrl === 'string') found.push(el.software_packageUrl);
    for (const x of el.externalIdentifier || []) {
      if (x && /packageurl/i.test(String(x.externalIdentifierType || '')) && x.identifier) found.push(String(x.identifier));
    }
    if (found.length) found.forEach((p) => entries.push({ purl: p, where: `@graph[${i}] ${type}`.trim(), label }));
    else if (/software_Package/i.test(String(type))) entries.push({ purl: null, where: `@graph[${i}] ${type}`, label, missing: true });
  });
  return { format: 'SPDX 3 JSON-LD', entries };
}

function scan(doc) {
  const entries = [];
  const walk = (x, path) => {
    if (typeof x === 'string') { if (/^pkg:/i.test(x.trim())) entries.push({ purl: x, where: path || '(root)', label: '' }); return; }
    if (Array.isArray(x)) { x.forEach((y, i) => walk(y, `${path}[${i}]`)); return; }
    if (x && typeof x === 'object') for (const [k, v] of Object.entries(x)) walk(v, path ? `${path}.${k}` : k);
  };
  walk(doc, '');
  return { format: 'JSON (scanned for "pkg:" strings)', entries };
}

/**
 * Check every entry. Returns { format, rows, counts } where each row is
 * { n, where, label, input, status, canonical, message } and status is one of
 * 'valid', 'non-canonical', 'invalid', 'missing'.
 */
export function checkAll(extracted) {
  const rows = [];
  const counts = { total: 0, valid: 0, 'non-canonical': 0, invalid: 0, missing: 0, warnings: 0, duplicates: 0 };
  const seen = new Map();
  extracted.entries.forEach((e, i) => {
    const row = { n: i + 1, where: e.where, label: e.label || '', input: e.purl ?? '', status: '', canonical: '', message: '' };
    if (e.missing) {
      row.status = 'missing';
      row.message = 'No purl on this component';
    } else {
      const r = analyze(e.purl);
      if (r.valid) {
        row.status = r.isCanonical ? 'valid' : 'non-canonical';
        row.canonical = r.canonical;
        row.message = r.isCanonical ? '' : r.changes.map((c) => c.message).join('; ');
        if (r.warnings.length) {
          counts.warnings++;
          row.message = [row.message, ...r.warnings.map((w) => `warning: ${w.message.split('. Registered types:')[0]}`)].filter(Boolean).join('; ');
        }
        const prev = seen.get(r.canonical);
        if (prev) { counts.duplicates++; row.message = [row.message, `same package as row ${prev}`].filter(Boolean).join('; '); } else seen.set(r.canonical, row.n);
      } else {
        row.status = 'invalid';
        row.message = r.errors.map((x) => x.message).join(' ');
        if (r.suggestion) { row.canonical = r.suggestion; row.message += ' (fix shown in the canonical column)'; }
      }
    }
    counts.total++;
    counts[row.status]++;
    rows.push(row);
  });
  return { format: extracted.format, rows, counts };
}

/** RFC 4180 CSV of the rows. */
export function toCsv(rows) {
  const cols = ['n', 'status', 'input', 'canonical', 'message', 'where', 'label'];
  const esc = (v) => {
    let s = String(v ?? '');
    if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`; // avoid spreadsheet formula injection
    return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  return [cols.join(','), ...rows.map((r) => cols.map((c) => esc(r[c])).join(','))].join('\r\n') + '\r\n';
}
