// purl.js - parse, validate, normalize and build Package URLs (purl)
// per ECMA-427 2nd edition (December 2026) and the registered purl type
// definitions of package-url/purl-spec.
//
// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Smith-synapsis-ai / Synapsis Analytics
//
// No dependencies, no network access. Works in browsers and Node (ES module).
//
//   import { parse, build, canonicalize, analyze } from './purl.js';
//   parse('pkg:npm/%40angular/animation@12.3.1')
//   // -> { type: 'npm', namespace: '@angular', name: 'animation', version: '12.3.1', qualifiers: null, subpath: null }
//   build({ type: 'pypi', name: 'Django_Package', version: '1.0' })  // -> 'pkg:pypi/django-package@1.0'
//   canonicalize('pkg:Maven/org.apache.commons/io')                   // -> 'pkg:maven/org.apache.commons/io'
//   analyze('pkg:gem/rails?Platform=ruby')  // full report: errors, warnings, changes, suggested fix

import { TYPES, PURL_SPEC_COMMIT } from './purl-types.js';

export { TYPES, PURL_SPEC_COMMIT };
export const STANDARD = 'ECMA-427 2nd edition (December 2026)';
export const SPEC_URL = 'https://ecma-tc54.github.io/ECMA-427/';

const RULES = {
  url: ['5.1', 'A PURL is a URL', 'sec-purl-specification-purl-is-a-url'],
  permitted: ['5.2', 'Permitted characters', 'sec-purl-specification-permitted-characters'],
  encoding: ['5.4', 'Character encoding', 'sec-purl-specification-character-encoding'],
  scheme: ['5.6.1', 'Scheme', 'sec-purl-specification-rules-scheme'],
  type: ['5.6.2', 'Type', 'sec-purl-specification-rules-type'],
  namespace: ['5.6.3', 'Namespace', 'sec-purl-specification-rules-namespace'],
  name: ['5.6.4', 'Name', 'sec-purl-specification-rules-name'],
  version: ['5.6.5', 'Version', 'sec-purl-specification-rules-version'],
  qualifiers: ['5.6.6', 'Qualifiers', 'sec-purl-specification-rules-qualifiers'],
  subpath: ['5.6.7', 'Subpath', 'sec-purl-specification-rules-subpath'],
  typedefs: ['5.7', 'PURL type definitions', 'sec-purl-specification-type-definitions'],
  annexB: ['Annex B', 'Recommended qualifiers', 'sec-recommended-qualifiers-recommended-qualifiers'],
};

/** A reference to the rule an issue comes from: { ref, title, url }. */
export function specRule(key) {
  const [ref, title, anchor] = RULES[key];
  return { ref: `ECMA-427 ${ref}`, title, url: `${SPEC_URL}#${anchor}` };
}

function typeRule(type, what) {
  return {
    ref: `Type definition: ${type}`,
    title: what,
    url: `https://github.com/package-url/purl-spec/blob/${PURL_SPEC_COMMIT}/types/${type}-definition.json`,
  };
}

/** Error thrown by parse(), build() and canonicalize(). `issues` lists every problem found. */
export class PurlError extends Error {
  constructor(issues) {
    const first = issues[0];
    super(first.message);
    this.name = 'PurlError';
    this.code = first.code;
    this.component = first.component;
    this.rule = first.rule;
    this.kind = first.kind; // 'syntax' or 'type' (type-specific rule)
    this.issues = issues;
  }
}

class Stop extends Error {}

// Collects issues and changes while parsing/building.
class Ctx {
  constructor(lenient) {
    this.lenient = !!lenient;
    this.errors = [];
    this.warnings = [];
    this.infos = [];
    this.changes = [];
    this.partial = {};
  }
  error(code, component, message, rule, extra = {}) {
    this.errors.push({ level: 'error', code, component, message, rule, kind: extra.kind || 'syntax', ...extra });
  }
  fatal(code, component, message, rule, extra) {
    this.error(code, component, message, rule, extra);
    throw new Stop();
  }
  warn(code, component, message, rule) {
    this.warnings.push({ level: 'warning', code, component, message, rule });
  }
  info(code, component, message, rule) {
    this.infos.push({ level: 'info', code, component, message, rule });
  }
  change(component, message) {
    this.changes.push({ component, message });
  }
}

// ---------------------------------------------------------------------------
// Percent-encoding (ECMA-427 5.4)

const encoder = new TextEncoder();
const SAFE = /^[A-Za-z0-9.\-_~:]$/;

/** Percent-encode one component string the canonical way (UTF-8, uppercase hex; ':' stays literal). */
export function percentEncode(str) {
  let out = '';
  for (const ch of str) {
    if (SAFE.test(ch)) out += ch;
    else for (const b of encoder.encode(ch)) out += '%' + b.toString(16).toUpperCase().padStart(2, '0');
  }
  return out;
}

function percentDecode(str, component, ctx) {
  if (!str.includes('%')) return str;
  const bytes = [];
  for (let i = 0; i < str.length;) {
    if (str[i] === '%') {
      const hex = str.slice(i + 1, i + 3);
      if (!/^[0-9A-Fa-f]{2}$/.test(hex)) {
        ctx.fatal('bad-percent-encoding', component,
          `Invalid percent-encoding in the ${component}: '%' must be followed by two hex digits, found '%${hex}'. A literal '%' is written '%25'.`,
          specRule('encoding'));
      }
      bytes.push(parseInt(hex, 16));
      i += 3;
    } else {
      const cp = str.codePointAt(i);
      const ch = String.fromCodePoint(cp);
      for (const b of encoder.encode(ch)) bytes.push(b);
      i += ch.length;
    }
  }
  try {
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(new Uint8Array(bytes));
  } catch {
    ctx.fatal('bad-utf8', component,
      `The percent-encoded bytes in the ${component} are not valid UTF-8.`, specRule('encoding'));
  }
  return str; // unreachable
}

// ---------------------------------------------------------------------------
// Parsing a purl string into decoded components

const TYPE_RE = /^[A-Za-z][A-Za-z0-9.-]*$/;
const KEY_RE = /^[a-z][a-z0-9._-]*$/;

function checkType(raw, ctx) {
  if (raw === '') ctx.fatal('missing-type', 'type', "The type is missing: a purl looks like 'pkg:<type>/<name>', for example 'pkg:npm/lodash'.", specRule('type'));
  if (raw.includes('%')) ctx.fatal('encoded-type', 'type', `The type '${raw}' is percent-encoded; the type must be plain ASCII.`, specRule('type'));
  if (!/^[A-Za-z]/.test(raw)) ctx.fatal('bad-type', 'type', `The type '${raw}' must start with an ASCII letter.`, specRule('type'));
  if (!TYPE_RE.test(raw)) {
    const bad = [...raw].find((c) => !/[A-Za-z0-9.-]/.test(c));
    ctx.fatal('bad-type', 'type', `The type '${raw}' contains '${bad}'. A type may only contain ASCII letters, digits, '.' and '-'.`, specRule('type'));
  }
  const type = raw.toLowerCase();
  if (type !== raw) ctx.change('type', `type lowercased: '${raw}' -> '${type}'`);
  return type;
}

function parseQualifiers(raw, ctx) {
  const out = {};
  const parts = raw.split('&');
  let prevKey = null;
  let sorted = true;
  for (const part of parts) {
    if (part === '') { ctx.change('qualifiers', "removed an empty '&' segment"); continue; }
    const eq = part.indexOf('=');
    if (eq < 0) {
      if (ctx.lenient) { ctx.change('qualifiers', `dropped '${part}' (no '=' and no value)`); continue; }
      ctx.error('qualifier-without-value', 'qualifiers', `The qualifier '${part}' has no '='. Qualifiers are key=value pairs separated by '&'.`, specRule('qualifiers'));
      continue;
    }
    let key = part.slice(0, eq);
    const rawValue = part.slice(eq + 1);
    if (key === '') { ctx.error('empty-qualifier-key', 'qualifiers', `The qualifier '${part}' has an empty key.`, specRule('qualifiers')); continue; }
    if (key.includes('%')) {
      ctx.error('encoded-qualifier-key', 'qualifiers', `The qualifier key '${key}' is percent-encoded. Keys must not be encoded and may only use lowercase letters, digits, '.', '-' and '_'.`, specRule('qualifiers'));
      continue;
    }
    if (!/^[A-Za-z][A-Za-z0-9._-]*$/.test(key)) {
      const why = /^[A-Za-z]/.test(key) ? `contains '${[...key].find((c) => !/[A-Za-z0-9._-]/.test(c))}'` : 'does not start with a letter';
      ctx.error('bad-qualifier-key', 'qualifiers', `The qualifier key '${key}' ${why}. Keys may only use lowercase letters, digits, '.', '-' and '_', and must start with a letter.`, specRule('qualifiers'));
      continue;
    }
    if (!KEY_RE.test(key)) {
      const lower = key.toLowerCase();
      if (ctx.lenient) {
        ctx.change('qualifiers', `qualifier key lowercased: '${key}' -> '${lower}'`);
      } else {
        ctx.error('uppercase-qualifier-key', 'qualifiers', `The qualifier key '${key}' must be lowercase ('${lower}'). ECMA-427 says keys "shall be composed only of lowercase ASCII letters and numbers, period, dash and underscore".`, specRule('qualifiers'), { fix: lower });
      }
      key = lower;
    }
    if (Object.prototype.hasOwnProperty.call(out, key)) {
      ctx.error('duplicate-qualifier-key', 'qualifiers', `The qualifier key '${key}' appears more than once; each key must be unique.`, specRule('qualifiers'));
      continue;
    }
    const value = percentDecode(rawValue, 'qualifiers', ctx);
    if (value === '') { ctx.change('qualifiers', `dropped '${key}' because its value is empty (an empty value means the qualifier is absent)`); continue; }
    if (prevKey !== null && key < prevKey) sorted = false;
    prevKey = key;
    out[key] = value;
  }
  if (!sorted) ctx.change('qualifiers', 'qualifiers sorted by key');
  return Object.keys(out).length ? out : null;
}

function parseSubpath(raw, ctx) {
  const segs = [];
  for (const seg of raw.split('/')) {
    if (seg === '' || seg === '.' || seg === '..') {
      if (seg !== '') ctx.change('subpath', `removed '${seg}' segment from the subpath`);
      continue;
    }
    const d = percentDecode(seg, 'subpath', ctx);
    if (d.includes('/')) ctx.fatal('slash-in-subpath-segment', 'subpath', `The subpath segment '${seg}' decodes to a value containing '/', which is not allowed.`, specRule('subpath'));
    if (d === '.' || d === '..') { ctx.change('subpath', `removed '${seg}' segment from the subpath`); continue; }
    segs.push(d);
  }
  if (/^\/|\/$/.test(raw)) ctx.change('subpath', "removed leading/trailing '/' from the subpath");
  return segs.length ? segs.join('/') : null;
}

function parseString(input, ctx) {
  if (typeof input !== 'string') ctx.fatal('not-a-string', 'purl', 'A purl must be a string.', specRule('url'));
  let s = input;
  if (s.trim() !== s) {
    if (!ctx.lenient) ctx.fatal('whitespace', 'purl', 'The purl has leading or trailing whitespace.', specRule('permitted'));
    s = s.trim();
    ctx.change('purl', 'removed leading/trailing whitespace');
  }
  if (s === '') ctx.fatal('empty', 'purl', 'The input is empty.', specRule('url'));

  let subpathRaw = null;
  let qualRaw = null;
  let i = s.indexOf('#');
  if (i >= 0) { subpathRaw = s.slice(i + 1); s = s.slice(0, i); }
  i = s.indexOf('?');
  if (i >= 0) { qualRaw = s.slice(i + 1); s = s.slice(0, i); }

  i = s.indexOf(':');
  if (i < 0) {
    if (/^pkg%3a/i.test(s)) ctx.fatal('encoded-colon', 'scheme', "The ':' after 'pkg' is percent-encoded as '%3A'. The scheme must be followed by a literal ':'.", specRule('scheme'));
    ctx.fatal('missing-scheme', 'scheme', "A purl must start with the scheme 'pkg:' (for example 'pkg:npm/lodash@4.17.21').", specRule('scheme'));
  }
  const scheme = s.slice(0, i);
  if (scheme.toLowerCase() !== 'pkg') {
    const looksUrl = /^(https?|ftp|file|git|svn|hg|ssh|git\+\w+)$/i.test(scheme);
    ctx.fatal('bad-scheme', 'scheme', looksUrl
      ? `'${scheme}:' is a URL scheme, not a purl. A purl starts with 'pkg:'. Try the Convert tab to turn a registry URL into a purl.`
      : `The scheme is '${scheme}', but a purl must start with 'pkg:'.`, specRule('scheme'));
  }
  if (scheme !== 'pkg') ctx.change('scheme', `scheme lowercased: '${scheme}' -> 'pkg'`);
  let rest = s.slice(i + 1);
  if (rest.startsWith('/')) {
    rest = rest.replace(/^\/+/, '');
    ctx.change('scheme', "removed the '/' characters after 'pkg:' (parsers accept 'pkg://' but the canonical form has none)");
  }

  i = rest.indexOf('/');
  if (i < 0) {
    if (rest === '') ctx.fatal('missing-type', 'type', "The type is missing: a purl looks like 'pkg:<type>/<name>', for example 'pkg:npm/lodash'.", specRule('type'));
    const t = rest.split(/[@?#]/)[0];
    if (TYPE_RE.test(t) && TYPES[t.toLowerCase()]) ctx.fatal('missing-name', 'name', `No '/' after the type '${t}', so there is no name. A purl needs at least 'pkg:<type>/<name>'.`, specRule('name'));
    if (TYPE_RE.test(t)) ctx.fatal('missing-name', 'name', `No '/' after '${t}'. A purl needs at least 'pkg:<type>/<name>'; if '${t}' is the package name, the type is missing (for example 'pkg:npm/${t}').`, specRule('name'));
    ctx.fatal('missing-type', 'type', `'${rest}' is not a type followed by '/<name>'. A purl needs at least 'pkg:<type>/<name>', for example 'pkg:nuget/EnterpriseLibrary.Common@6.0.1304'.`, specRule('type'));
  }
  const type = checkType(rest.slice(0, i), ctx);
  ctx.partial.type = type;
  rest = rest.slice(i + 1);

  // version: split once from the right on '@' (as in the purl-spec "How to parse").
  // If that leaves no name (e.g. 'pkg:npm/@babel/core', an unencoded npm scope),
  // only an '@' inside the last path segment can start the version.
  let versionRaw = null;
  let at = rest.lastIndexOf('@');
  if (at >= 0 && (at === 0 || rest[at - 1] === '/') && rest.indexOf('/', at) >= 0) {
    const lastSlash = rest.lastIndexOf('/');
    at = rest.slice(lastSlash + 1).lastIndexOf('@');
    at = at >= 0 ? lastSlash + 1 + at : -1;
  }
  if (at >= 0) { versionRaw = rest.slice(at + 1); rest = rest.slice(0, at); }

  const ls = rest.lastIndexOf('/');
  const nameRaw = rest.slice(ls + 1);
  const nsRaw = ls >= 0 ? rest.slice(0, ls) : null;
  if (nameRaw === '') {
    ctx.fatal('missing-name', 'name', rest === ''
      ? `The name is missing: nothing between 'pkg:${type}/' and ${versionRaw !== null ? "'@'" : 'the end'}.`
      : `The name is missing: '${rest}' ends with '/'. A name is required after the namespace.`, specRule('name'));
  }
  const name = percentDecode(nameRaw, 'name', ctx);
  ctx.partial.name = name;

  let namespace = null;
  if (nsRaw !== null) {
    const raw = nsRaw.split('/');
    const segs = [];
    for (const seg of raw) {
      if (seg === '') continue;
      const d = percentDecode(seg, 'namespace', ctx);
      if (d.includes('/')) ctx.fatal('slash-in-namespace-segment', 'namespace', `The namespace segment '${seg}' decodes to a value containing '/', which is not allowed.`, specRule('namespace'));
      segs.push(d);
    }
    if (segs.length !== raw.length) ctx.change('namespace', "removed empty '/' segments from the namespace");
    namespace = segs.length ? segs.join('/') : null;
  }
  ctx.partial.namespace = namespace;

  let version = null;
  if (versionRaw !== null) {
    if (versionRaw === '') ctx.change('version', "removed the empty version after '@'");
    else version = percentDecode(versionRaw, 'version', ctx);
  }
  ctx.partial.version = version;

  const qualifiers = qualRaw === null ? null : parseQualifiers(qualRaw, ctx);
  if (qualRaw === '') ctx.change('qualifiers', "removed the empty '?'");
  ctx.partial.qualifiers = qualifiers;
  const subpath = subpathRaw === null ? null : parseSubpath(subpathRaw, ctx);
  if (subpathRaw !== null && subpath === null && subpathRaw === '') ctx.change('subpath', "removed the empty '#'");
  ctx.partial.subpath = subpath;

  return { type, namespace, name, version, qualifiers, subpath };
}

// ---------------------------------------------------------------------------
// Type-specific rules (ECMA-427 5.7 + the registered type definitions)

const COMPONENTS = ['namespace', 'name', 'version', 'subpath'];

function lowerIf(c, comp, def, ctx) {
  const v = c[comp];
  if (v == null || !def[comp] || def[comp].case_sensitive !== false) return;
  const lower = v.toLowerCase();
  if (lower !== v) {
    ctx.change(comp, `${comp} lowercased: '${v}' -> '${lower}' (the ${c.type} type definition says the ${comp} is not case sensitive)`);
    c[comp] = lower;
  }
}

function normalizeWith(c, comp, fn, why, ctx) {
  const v = c[comp];
  if (v == null) return;
  const n = fn(v);
  if (n !== v) { ctx.change(comp, `${comp} normalized: '${v}' -> '${n}' (${why})`); c[comp] = n; }
}

/** Apply the registered type definition: requirements, case folding, normalization, permitted characters. */
function applyTypeRules(c, ctx) {
  const def = TYPES[c.type];
  if (!def) {
    ctx.warn('unregistered-type', 'type', `'${c.type}' is not a registered purl type, so only the general syntax rules were checked. Registered types: ${Object.keys(TYPES).join(', ')}.`, specRule('typedefs'));
    return c;
  }
  const T = c.type;

  // git: the namespace is the host; everything after it is the repository path (name)
  if (T === 'git' && c.namespace && c.namespace.includes('/')) {
    const [host, ...rest] = c.namespace.split('/');
    c.name = `${rest.join('/')}/${c.name}`;
    c.namespace = host;
  }

  for (const comp of COMPONENTS) lowerIf(c, comp, def, ctx);

  // Normalization rules written in prose in the type definitions
  if (T === 'pypi') normalizeWith(c, 'name', (v) => v.replace(/[-_.]+/g, '-'), "PyPI names: runs of '-', '_' and '.' become a single '-'", ctx);
  if (T === 'pub') normalizeWith(c, 'name', (v) => v.replace(/[^a-z0-9_]/g, '_'), "pub names: characters other than a-z, 0-9 and '_' become '_'", ctx);
  if (T === 'virtual') normalizeWith(c, 'name', (v) => v.replace(/ /g, '-'), 'virtual names: spaces become dashes', ctx);
  if (T === 'cpan') normalizeWith(c, 'namespace', (v) => v.toUpperCase(), 'a CPAN author ID namespace shall be uppercase', ctx);
  if (T === 'mlflow') {
    const repo = c.qualifiers && c.qualifiers.repository_url;
    if (repo && /databricks/i.test(repo)) normalizeWith(c, 'name', (v) => v.toLowerCase(), 'Databricks model names are case insensitive and shall be lowercased', ctx);
  }
  if (T === 'cpan' && c.name && c.name.includes('::')) {
    ctx.error('cpan-module-name', 'name', `'${c.name}' looks like a Perl module name. A cpan purl uses the distribution name, which never contains '::' (for example '${c.name.replace(/::/g, '-')}').`, typeRule(T, 'name: no "::"'), { kind: 'type' });
  }

  // Requirements
  for (const comp of COMPONENTS) {
    const req = def[comp] && def[comp].requirement;
    const has = c[comp] != null && c[comp] !== '';
    const native = def[comp] && def[comp].native_name ? ` (${def[comp].native_name})` : '';
    if (req === 'required' && !has) {
      ctx.error(`missing-${comp}`, comp, `${T} purls require a ${comp}${native}.`, typeRule(T, `${comp} is required`), { kind: 'type' });
    }
    if (req === 'prohibited' && has) {
      ctx.error(`prohibited-${comp}`, comp, `${T} purls must not have a ${comp}, but found '${c[comp]}'.`, typeRule(T, `${comp} is prohibited`), { kind: 'type' });
    }
  }

  // Permitted characters
  for (const comp of COMPONENTS) {
    const pc = def[comp] && def[comp].permitted_characters;
    if (!pc || c[comp] == null) continue;
    let re;
    try { re = new RegExp(pc); } catch { continue; }
    if (!re.test(c[comp])) {
      ctx.error(`bad-${comp}-characters`, comp, `The ${comp} '${c[comp]}' does not match the pattern ${pc} that the ${T} type definition requires.`, typeRule(T, `${comp} permitted characters`), { kind: 'type' });
    }
  }

  // Registered namespace values (2nd edition): warning only
  const reg = def.namespace && def.namespace.registered_values;
  if (reg && c.namespace && !reg.some((r) => r.value === c.namespace)) {
    ctx.warn('unregistered-namespace', 'namespace', `The namespace '${c.namespace}' is not one of the registered values for ${T}: ${reg.map((r) => r.value).join(', ')}.`, typeRule(T, 'namespace registered values'));
  }

  // Qualifiers defined by the type
  const q = c.qualifiers || {};
  for (const qd of def.qualifiers || []) {
    if (qd.requirement === 'required' && !q[qd.key]) {
      ctx.error('missing-required-qualifier', 'qualifiers', `${T} purls require the qualifier '${qd.key}'${qd.description ? ` (${qd.description.replace(/\.$/, '')})` : ''}.`, typeRule(T, `qualifier ${qd.key} is required`), { kind: 'type' });
    }
    if (qd.requirement === 'recommended' && !q[qd.key]) {
      ctx.warn('missing-recommended-qualifier', 'qualifiers', `The qualifier '${qd.key}' is recommended for ${T} purls but is missing.`, typeRule(T, `qualifier ${qd.key} is recommended`));
    }
    if (qd.default_value != null && q[qd.key] === qd.default_value) {
      ctx.info('default-qualifier-value', 'qualifiers', `'${qd.key}=${qd.default_value}' is the default value for ${T}; it can be left out.`, typeRule(T, `qualifier ${qd.key} default`));
    }
  }
  return c;
}

function stringify(c) {
  let s = `pkg:${c.type}/`;
  if (c.namespace) s += c.namespace.split('/').map(percentEncode).join('/') + '/';
  s += c.type === 'git' ? c.name.split('/').map(percentEncode).join('/') : percentEncode(c.name);
  if (c.version) s += '@' + percentEncode(c.version);
  if (c.qualifiers) {
    const keys = Object.keys(c.qualifiers).sort();
    if (keys.length) s += '?' + keys.map((k) => `${k}=${percentEncode(c.qualifiers[k])}`).join('&');
  }
  if (c.subpath) s += '#' + c.subpath.split('/').map(percentEncode).join('/');
  return s;
}

function finish(ctx, fn) {
  let result = null;
  try {
    result = fn();
  } catch (e) {
    if (!(e instanceof Stop)) throw e;
  }
  return result;
}

function runParse(input, lenient) {
  const ctx = new Ctx(lenient);
  const comps = finish(ctx, () => applyTypeRules(parseString(input, ctx), ctx));
  return { ctx, comps };
}

// ---------------------------------------------------------------------------
// Public API

/**
 * Parse a purl string into decoded, normalized components.
 * Throws PurlError if the purl is invalid.
 * options.lenient: accept common mistakes that have a single obvious fix
 *   (uppercase qualifier keys, qualifiers without '=', surrounding whitespace).
 */
export function parse(input, options = {}) {
  const { ctx, comps } = runParse(input, options.lenient);
  if (ctx.errors.length) throw new PurlError(ctx.errors);
  return comps;
}

/** Build a canonical purl string from components {type, namespace, name, version, qualifiers, subpath}. */
export function build(components, options = {}) {
  const ctx = new Ctx(options.lenient);
  const res = finish(ctx, () => {
    if (!components || typeof components !== 'object') ctx.fatal('bad-input', 'purl', 'build() expects an object of components.', specRule('url'));
    const { type, namespace, name, version, qualifiers, subpath } = components;
    if (type == null || type === '') ctx.fatal('missing-type', 'type', 'The type is required.', specRule('type'));
    const t = checkType(String(type), ctx);
    let ns = null;
    if (namespace != null && namespace !== '') {
      const segs = String(namespace).split('/').filter((x) => x !== '');
      ns = segs.length ? segs.join('/') : null;
    }
    if (name == null || String(name).replace(/^\/+|\/+$/g, '') === '') ctx.fatal('missing-name', 'name', 'The name is required.', specRule('name'));
    const n = String(name).replace(/^\/+|\/+$/g, '');
    const v = version == null || version === '' ? null : String(version);
    let q = null;
    if (qualifiers && typeof qualifiers === 'object') {
      q = {};
      for (const [k0, v0] of Object.entries(qualifiers)) {
        if (v0 == null || v0 === '' || (Array.isArray(v0) && v0.length === 0)) continue;
        const k = String(k0).toLowerCase();
        if (!KEY_RE.test(k)) {
          ctx.error('bad-qualifier-key', 'qualifiers', `The qualifier key '${k0}' is not valid. Keys may only use lowercase letters, digits, '.', '-' and '_', and must start with a letter.`, specRule('qualifiers'));
          continue;
        }
        if (Object.prototype.hasOwnProperty.call(q, k)) {
          ctx.error('duplicate-qualifier-key', 'qualifiers', `The qualifier key '${k}' appears more than once.`, specRule('qualifiers'));
          continue;
        }
        q[k] = Array.isArray(v0) ? v0.join(',') : String(v0);
      }
      if (!Object.keys(q).length) q = null;
    }
    let sp = null;
    if (subpath != null && subpath !== '') {
      const segs = String(subpath).split('/').filter((x) => x !== '' && x !== '.' && x !== '..');
      sp = segs.length ? segs.join('/') : null;
    }
    return applyTypeRules({ type: t, namespace: ns, name: n, version: v, qualifiers: q, subpath: sp }, ctx);
  });
  if (ctx.errors.length) throw new PurlError(ctx.errors);
  return stringify(res);
}

/** Return the canonical form of a purl string. Throws PurlError if it is invalid. */
export function canonicalize(input, options = {}) {
  return stringify(parse(input, options));
}

/** True if the string is a valid purl (strict mode). */
export function isValid(input) {
  return runParse(input, false).ctx.errors.length === 0;
}

/**
 * Full report for one purl string, never throws:
 * {
 *   input, valid, canonical, isCanonical, components,
 *   errors[], warnings[], infos[], changes[],   // changes = what canonicalization changed
 *   suggestion,                                 // canonical form of a lenient parse when strict parse fails
 *   suggestionChanges[], partial                // partial components when invalid
 * }
 */
export function analyze(input) {
  const out = {
    input, valid: false, canonical: null, isCanonical: false, components: null,
    errors: [], warnings: [], infos: [], changes: [], suggestion: null, suggestionChanges: [], partial: null,
  };
  const strict = runParse(input, false);
  out.errors = strict.ctx.errors;
  out.warnings = strict.ctx.warnings;
  out.infos = strict.ctx.infos;
  out.changes = strict.ctx.changes;
  if (!strict.ctx.errors.length && strict.comps) {
    out.valid = true;
    out.components = strict.comps;
    out.canonical = stringify(strict.comps);
    out.isCanonical = out.canonical === input;
    if (!out.isCanonical) out.changes = out.changes.concat(encodingChanges(input, out.canonical, out.changes));
    return out;
  }
  out.partial = strict.ctx.partial;
  const lenient = runParse(input, true);
  if (!lenient.ctx.errors.length && lenient.comps) {
    out.suggestion = stringify(lenient.comps);
    out.suggestionChanges = lenient.ctx.changes;
  }
  return out;
}

// Split a purl string into its raw (still encoded) parts, without validating.
function rawParts(str) {
  let s = str.trim();
  const out = { namespace: [], name: '', version: null, qualifiers: {}, subpath: null };
  let i = s.indexOf('#');
  if (i >= 0) { out.subpath = s.slice(i + 1).replace(/^\/+|\/+$/g, ''); s = s.slice(0, i); }
  i = s.indexOf('?');
  if (i >= 0) {
    for (const part of s.slice(i + 1).split('&')) {
      const eq = part.indexOf('=');
      if (eq > 0) out.qualifiers[part.slice(0, eq).toLowerCase()] = part.slice(eq + 1);
    }
    s = s.slice(0, i);
  }
  s = s.slice(s.indexOf(':') + 1).replace(/^\/+/, '');
  s = s.slice(s.indexOf('/') + 1);
  let at = s.lastIndexOf('@');
  if (at >= 0 && (at === 0 || s[at - 1] === '/') && s.indexOf('/', at) >= 0) {
    const ls0 = s.lastIndexOf('/');
    at = s.slice(ls0 + 1).lastIndexOf('@');
    at = at >= 0 ? ls0 + 1 + at : -1;
  }
  if (at >= 0) { out.version = s.slice(at + 1); s = s.slice(0, at); }
  const ls = s.lastIndexOf('/');
  out.name = s.slice(ls + 1);
  out.namespace = ls >= 0 ? s.slice(0, ls).split('/').filter(Boolean) : [];
  return out;
}

// Explain differences in percent-encoding between the input and its canonical form.
function encodingChanges(input, canonical, known) {
  if (typeof input !== 'string') return [];
  const a = rawParts(input);
  const b = rawParts(canonical);
  const explained = new Set(known.filter((c) => !/sorted|removed/.test(c.message)).map((c) => c.component));
  const out = [];
  const note = (component, from, to) => {
    if (explained.has(component) || from === to || from == null || to == null) return;
    if (safeDecode(from) === null) return;
    out.push({ component, message: `${component} percent-encoding normalized: '${from}' -> '${to}'` });
  };
  if (a.namespace.length === b.namespace.length) note('namespace', a.namespace.join('/'), b.namespace.join('/'));
  note('name', a.name, b.name);
  note('version', a.version, b.version);
  for (const [k, v] of Object.entries(b.qualifiers)) {
    if (a.qualifiers[k] !== undefined && a.qualifiers[k] !== v && !explained.has('qualifiers')) {
      out.push({ component: 'qualifiers', message: `qualifier ${k} percent-encoding normalized: '${a.qualifiers[k]}' -> '${v}'` });
    }
  }
  note('subpath', a.subpath, b.subpath);
  if (!out.length && !known.length) out.push({ component: 'purl', message: 'percent-encoding normalized to the canonical form' });
  return out;
}

function safeDecode(s) {
  try { return decodeURIComponent(s); } catch { return null; }
}

/** Describe a type: the registered definition or null. */
export function typeDefinition(type) {
  return TYPES[String(type || '').toLowerCase()] || null;
}

/** Common qualifiers from ECMA-427 Annex B. */
export const COMMON_QUALIFIERS = {
  checksum: 'One or more checksums as a comma-separated list of algorithm:hex values, e.g. sha256:4f2a...',
  download_url: 'A direct download URL for the package, when it cannot be derived from the purl.',
  file_name: 'The file name of a package archive.',
  repository_url: 'A URL for a package or software repository, when it is not the default one for the type.',
  vcs_url: "A version control location, e.g. git+https://github.com/org/repo@<commit>.",
  vers: 'A VERS version range, used instead of a single version.',
};
