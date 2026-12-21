// convert.js - registry/repository URL <-> purl for common ecosystems.
// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Smith-synapsis-ai / Synapsis Analytics
//
// Only pure string conversions: nothing is fetched. Supported URL shapes are
// listed in URL_PATTERNS (and shown on the page), so users know what to expect.
import { build } from './purl.js';

export const URL_PATTERNS = [
  ['npm', 'https://www.npmjs.com/package/<name>[/v/<version>]  (also @scope/name, registry.npmjs.org tarballs)'],
  ['pypi', 'https://pypi.org/project/<name>[/<version>]'],
  ['maven', 'https://central.sonatype.com/artifact/<group>/<artifact>[/<version>], https://mvnrepository.com/artifact/..., https://repo1.maven.org/maven2/<group path>/<artifact>/<version>/<file>'],
  ['cargo', 'https://crates.io/crates/<name>[/<version>]'],
  ['gem', 'https://rubygems.org/gems/<name>[/versions/<version>]'],
  ['nuget', 'https://www.nuget.org/packages/<id>[/<version>]'],
  ['golang', 'https://pkg.go.dev/<module path>[@<version>]'],
  ['github', 'https://github.com/<owner>/<repo>[/tree/<ref> | /commit/<sha> | /releases/tag/<tag>]'],
  ['docker', 'https://hub.docker.com/_/<image> or https://hub.docker.com/r/<namespace>/<image>'],
  ['composer', 'https://packagist.org/packages/<vendor>/<package>[#<version>]'],
];

const GITHUB_RESERVED = new Set(['orgs', 'settings', 'marketplace', 'topics', 'sponsors', 'features', 'about',
  'pricing', 'login', 'join', 'explore', 'notifications', 'search', 'collections', 'trending', 'apps', 'enterprise',
  'organizations', 'users', 'issues', 'pulls', 'codespaces', 'site', 'security', 'customer-stories', 'readme', 'team']);

function segs(pathname) {
  return pathname.split('/').filter(Boolean).map((s) => {
    try { return decodeURIComponent(s); } catch { return s; }
  });
}

/**
 * Convert a registry or repository URL to a purl.
 * Returns { purl, components, ecosystem, notes[] } or throws Error with a plain message.
 */
export function urlToPurl(input) {
  const text = String(input || '').trim();
  let u;
  try {
    u = new URL(/^[a-z]+:\/\//i.test(text) ? text : `https://${text}`);
  } catch {
    throw new Error('That does not look like a URL.');
  }
  const host = u.hostname.toLowerCase().replace(/^www\./, '');
  const p = segs(u.pathname);
  const notes = [];
  let c = null;
  let eco = null;

  if (host === 'npmjs.com' && p[0] === 'package') {
    eco = 'npm';
    let rest = p.slice(1);
    let ns = null;
    if (rest[0] && rest[0].startsWith('@')) { ns = rest[0]; rest = rest.slice(1); }
    const name = rest[0];
    const version = rest[1] === 'v' ? rest[2] : null;
    if (name) c = { type: 'npm', namespace: ns, name, version };
  } else if (host === 'registry.npmjs.org' || host === 'registry.yarnpkg.com') {
    eco = 'npm';
    let rest = p;
    let ns = null;
    if (rest[0] && rest[0].includes('/')) { [ns, rest[0]] = rest[0].split('/'); } // @scope%2fname
    else if (rest[0] && rest[0].startsWith('@')) { ns = rest[0]; rest = rest.slice(1); }
    const name = rest[0];
    let version = null;
    if (rest[1] === '-' && rest[2]) {
      const m = rest[2].match(new RegExp(`^${name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}-(.+)\\.tgz$`));
      if (m) version = m[1];
    } else if (rest[1] && rest[1] !== '-') version = rest[1];
    if (name) c = { type: 'npm', namespace: ns, name, version };
  } else if (host === 'pypi.org' && p[0] === 'project' && p[1]) {
    eco = 'pypi';
    c = { type: 'pypi', name: p[1], version: p[2] || null };
  } else if (host === 'central.sonatype.com' && p[0] === 'artifact' && p[1] && p[2]) {
    eco = 'maven';
    const v = p[3] && !['overview', 'versions', 'dependencies', 'dependents'].includes(p[3]) ? p[3] : null;
    c = { type: 'maven', namespace: p[1], name: p[2], version: v };
  } else if (host === 'mvnrepository.com' && p[0] === 'artifact' && p[1] && p[2]) {
    eco = 'maven';
    c = { type: 'maven', namespace: p[1], name: p[2], version: p[3] || null };
  } else if (host === 'search.maven.org' && p[0] === 'artifact' && p[1] && p[2]) {
    eco = 'maven';
    c = { type: 'maven', namespace: p[1], name: p[2], version: p[3] || null };
  } else if ((host === 'repo1.maven.org' || host === 'repo.maven.apache.org') && p[0] === 'maven2' && p.length >= 5) {
    eco = 'maven';
    const file = p[p.length - 1];
    const version = p[p.length - 2];
    const artifact = p[p.length - 3];
    const group = p.slice(1, p.length - 3).join('.');
    const prefix = `${artifact}-${version}`;
    if (!file.startsWith(prefix)) throw new Error('For repo1.maven.org, paste the URL of a file inside a version folder (for example .../commons-lang3/3.14.0/commons-lang3-3.14.0.jar).');
    const tail = file.slice(prefix.length); // e.g. ".jar", "-sources.jar", ".pom"
    const m = tail.match(/^(?:-([^.]+))?\.(.+)$/);
    if (!m) throw new Error('Could not read the artifact file name.');
    const qualifiers = {};
    if (m[1]) qualifiers.classifier = m[1];
    if (m[2] !== 'jar') qualifiers.type = m[2];
    c = { type: 'maven', namespace: group, name: artifact, version, qualifiers };
  } else if (host === 'crates.io' && p[0] === 'crates' && p[1]) {
    eco = 'cargo';
    c = { type: 'cargo', name: p[1], version: p[2] || null };
  } else if (host === 'rubygems.org' && p[0] === 'gems' && p[1]) {
    eco = 'gem';
    c = { type: 'gem', name: p[1], version: p[2] === 'versions' ? p[3] || null : null };
    if (c.version && /-[a-z]/i.test(c.version)) notes.push('This RubyGems version contains a platform suffix; you may want to move it to a "platform" qualifier.');
  } else if (host === 'nuget.org' && p[0] === 'packages' && p[1]) {
    eco = 'nuget';
    c = { type: 'nuget', name: p[1], version: p[2] || null };
  } else if (host === 'pkg.go.dev') {
    eco = 'golang';
    let path = u.pathname.replace(/^\/+|\/+$/g, '');
    let version = null;
    const at = path.indexOf('@');
    if (at >= 0) { version = path.slice(at + 1).split('/')[0]; path = path.slice(0, at); }
    const parts = path.split('/').filter(Boolean);
    if (parts.length < 2) throw new Error('This looks like a Go standard library package; golang purls need a module path such as github.com/owner/repo.');
    c = { type: 'golang', namespace: parts.slice(0, -1).join('/'), name: parts[parts.length - 1], version };
    notes.push('pkg.go.dev also shows packages inside modules. If this path is a package inside a module, use the module path as namespace/name and put the package path in the subpath.');
  } else if (host === 'github.com' && p[0] && p[1] && !GITHUB_RESERVED.has(p[0].toLowerCase())) {
    eco = 'github';
    const repo = p[1].replace(/\.git$/, '');
    let version = null;
    if (p[2] === 'commit' && p[3]) version = p[3];
    else if (p[2] === 'tree' && p[3] && p.length === 4) version = p[3];
    else if (p[2] === 'releases' && p[3] === 'tag' && p[4]) version = p[4];
    else if (p[2] === 'tree' && p.length > 4) notes.push('The ref in this URL contains "/" (or a folder path), so it was left out; add the commit or tag as the version.');
    c = { type: 'github', namespace: p[0], name: repo, version };
  } else if (host === 'hub.docker.com') {
    eco = 'docker';
    if (p[0] === '_' && p[1]) c = { type: 'docker', name: p[1] };
    else if (p[0] === 'r' && p[1] && p[2]) c = { type: 'docker', namespace: p[1], name: p[2] };
    if (c) notes.push('Docker Hub pages have no version in the URL; add a tag or, better, the image digest (sha256:...) as the version.');
  } else if (host === 'packagist.org' && p[0] === 'packages' && p[1] && p[2]) {
    eco = 'composer';
    const v = u.hash ? decodeURIComponent(u.hash.slice(1)) : null;
    c = { type: 'composer', namespace: p[1], name: p[2], version: v || null };
  }

  if (!c) {
    throw new Error(`Not a supported URL. Supported: npm, PyPI, Maven Central, crates.io, RubyGems, NuGet, pkg.go.dev, GitHub, Docker Hub and Packagist package pages.`);
  }
  const purl = build(c);
  return { purl, ecosystem: eco, notes };
}

/**
 * Link to the package page for a parsed purl, or null with a reason.
 * Returns { url, label } or { url: null, reason }.
 */
export function purlToUrl(c) {
  if (!c) return { url: null, reason: 'Invalid purl.' };
  const q = c.qualifiers || {};
  if (q.repository_url) return { url: null, reason: `This purl points to a custom repository (${q.repository_url}), so a public registry link would be wrong.` };
  const e = encodeURIComponent;
  const ns = c.namespace;
  const v = c.version;
  switch (c.type) {
    case 'npm':
      return { url: `https://www.npmjs.com/package/${ns ? `${ns}/` : ''}${c.name}${v ? `/v/${e(v)}` : ''}`, label: 'npmjs.com' };
    case 'pypi':
      return { url: `https://pypi.org/project/${e(c.name)}/${v ? `${e(v)}/` : ''}`, label: 'pypi.org' };
    case 'maven':
      return ns ? { url: `https://central.sonatype.com/artifact/${e(ns)}/${e(c.name)}${v ? `/${e(v)}` : ''}`, label: 'Maven Central' } : { url: null, reason: 'Maven purls need a namespace (groupId).' };
    case 'cargo':
      return { url: `https://crates.io/crates/${e(c.name)}${v ? `/${e(v)}` : ''}`, label: 'crates.io' };
    case 'gem':
      return { url: `https://rubygems.org/gems/${e(c.name)}${v ? `/versions/${e(v)}` : ''}`, label: 'rubygems.org' };
    case 'nuget':
      return { url: `https://www.nuget.org/packages/${e(c.name)}${v ? `/${e(v)}` : ''}`, label: 'nuget.org' };
    case 'golang':
      return ns ? { url: `https://pkg.go.dev/${ns}/${c.name}${c.subpath ? `/${c.subpath}` : ''}${v ? `@${e(v)}` : ''}`, label: 'pkg.go.dev' } : { url: null, reason: 'golang purls need a namespace.' };
    case 'github':
      return ns ? { url: `https://github.com/${e(ns)}/${e(c.name)}${v ? `/tree/${e(v)}` : ''}`, label: 'github.com' } : { url: null, reason: 'github purls need a namespace.' };
    case 'docker':
      if (ns && ns.includes('.')) return { url: null, reason: `The namespace '${ns}' looks like a registry host, not Docker Hub.` };
      return { url: !ns || ns === 'library' ? `https://hub.docker.com/_/${e(c.name)}` : `https://hub.docker.com/r/${e(ns)}/${e(c.name)}`, label: 'Docker Hub' };
    case 'composer':
      return ns ? { url: `https://packagist.org/packages/${e(ns)}/${e(c.name)}`, label: 'packagist.org' } : { url: null, reason: 'composer purls need a namespace (vendor).' };
    case 'hex':
      return { url: `https://hex.pm/packages/${ns ? `${e(ns)}/` : ''}${e(c.name)}${v ? `/${e(v)}` : ''}`, label: 'hex.pm' };
    case 'pub':
      return { url: `https://pub.dev/packages/${e(c.name)}${v ? `/versions/${e(v)}` : ''}`, label: 'pub.dev' };
    case 'cocoapods':
      return { url: `https://cocoapods.org/pods/${e(c.name)}`, label: 'cocoapods.org' };
    case 'huggingface':
      return ns ? { url: `https://huggingface.co/${e(ns)}/${e(c.name)}${v ? `/tree/${e(v)}` : ''}`, label: 'huggingface.co' } : { url: null, reason: 'huggingface purls need a namespace.' };
    case 'cran':
      return { url: `https://cran.r-project.org/package=${e(c.name)}`, label: 'CRAN' };
    case 'hackage':
      return { url: `https://hackage.haskell.org/package/${e(c.name)}${v ? `-${e(v)}` : ''}`, label: 'Hackage' };
    case 'cpan':
      return { url: `https://metacpan.org/dist/${e(c.name)}`, label: 'MetaCPAN' };
    case 'vscode-extension':
      return ns ? { url: `https://marketplace.visualstudio.com/items?itemName=${e(ns)}.${e(c.name)}`, label: 'VS Code Marketplace' } : { url: null, reason: 'vscode-extension purls need a namespace (publisher).' };
    case 'bitbucket':
      return ns ? { url: `https://bitbucket.org/${e(ns)}/${e(c.name)}`, label: 'bitbucket.org' } : { url: null, reason: 'bitbucket purls need a namespace.' };
    default:
      return { url: null, reason: `No registry link for the '${c.type}' type in this tool.` };
  }
}
