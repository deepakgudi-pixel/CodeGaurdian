import fs from 'node:fs';
import * as pep440 from '@renovatebot/pep440';
import semver from 'semver';

const bundled = {
  count: 1,
  packages: { lodash: [{ id: 'GHSA-35jh-r3h4-6jhm', ranges: [[{ introduced: '0' }, { fixed: '4.17.21' }]] }] }
};

function database(name) {
  try {
    const db = JSON.parse(fs.readFileSync(new URL('../../.guardian-data/' + name + '.json', import.meta.url), 'utf8'));
    if (!db.packages || !db.count || !db.imported) throw Error('Invalid advisory index');
    return db;
  } catch (error) {
    if (error.code === 'ENOENT') return name === 'npm' ? bundled : {count:0,packages:{}};
    throw error;
  }
}
const feeds = Object.fromEntries(['npm','PyPI','Go'].map(name => [name, database(name)]));
export const advisoryStatus = Object.fromEntries(Object.entries(feeds).map(([name,{count,imported}]) =>
  [name,{count,imported}]));

export function affected(version, advisory, versions = semver) {
  if (!versions.valid(version)) return false;
  if (advisory.versions?.includes(version)) return true;
  return advisory.ranges.some(events => {
    if (events.some(e => Object.values(e).some(v => v !== '0' && v !== '*' && !versions.valid(v)))) return false;
    let active = false;
    for (const event of events) {
      if ('introduced' in event) {
        active = event.introduced === '0' || versions.gte(version, event.introduced);
      } else if (active) {
        if (event.last_affected && versions.lte(version, event.last_affected)) return true;
        const upper = event.fixed || event.limit;
        if (upper && (upper === '*' || versions.lt(version, upper))) return true;
        active = false;
      }
    }
    return active;
  });
}

export const manifest = /(?:^|\/)(?:package(?:-lock)?\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|go\.(?:mod|sum)|requirements(?:[-_.][\w.-]+)?\.txt|Pipfile\.lock|poetry\.lock|uv\.lock)$/i;
export function ecosystem(file) {
  if (!manifest.test(file)) return;
  if (/go\.(?:mod|sum)$/i.test(file)) return 'Go';
  return /(?:package(?:-lock)?\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml)$/i.test(file) ? 'npm' : 'PyPI';
}

export function pinnedVersions(file, source, inspect) {
  if (/Pipfile\.lock$/i.test(file)) {
    let data;
    try { data = JSON.parse(source); } catch { return false; }
    if (!data || typeof data !== 'object') return false;
    for (const group of ['default','develop']) {
      for (const [name, item] of Object.entries(data[group] || {})) {
        if (typeof item?.version === 'string' && item.version.startsWith('==')) inspect(name, item.version.slice(2), name);
      }
    }
    return true;
  }
  if (/yarn\.lock$/i.test(file)) {
    let pkg = null;
    let entryLine = 1;
    for (const [i, line] of source.split(/\r?\n/).entries()) {
      if (!line.trim() || /^\s*#/.test(line)) continue;
      if (!/^\s/.test(line)) {
        const first = line.trim().replace(/:$/, '').split(',')[0].trim().replace(/^["']|["']$/g, '');
        pkg = first === '__metadata' ? null : /^((?:@[^/@]+\/)?[^@]+)@/.exec(first)?.[1] || null;
        entryLine = i + 1;
      } else if (pkg) {
        const ver = /^\s+version(?:\s*:|\s+)\s*["']?([^"'\s]+)["']?/.exec(line);
        if (ver) { inspect(pkg, ver[1], entryLine); pkg = null; }
      }
    }
    return true;
  }
  if (/pnpm-lock\.yaml$/i.test(file)) {
    let inPackages = false;
    let indent = null;
    for (const [i, line] of source.split(/\r?\n/).entries()) {
      if (!line.trim() || /^\s*#/.test(line)) continue;
      if (/^[^\s]/.test(line)) { inPackages = /^packages\s*:/.test(line); indent = null; continue; }
      if (!inPackages) continue;
      const spaces = line.match(/^\s+/)?.[0].length || 0;
      if (indent === null) indent = spaces;
      if (spaces !== indent) continue;
      const entry = /^\s*['"]?\/?((?:@[^/@()'":\s]+\/)?[^@()'":\s/]+)[@/]([^()'":\s]+?)(?:_[^()'":\s]*)?(?:\([^)]*\))?['"]?\s*:/.exec(line);
      if (entry) inspect(entry[1], entry[2], i + 1);
    }
    return true;
  }
  let block = false;
  let item;
  for (const [i,line] of source.split(/\r?\n/).entries()) {
    if (/go\.mod$/i.test(file)) {
      if (/^\s*require\s*\(/.test(line)) { block = true; continue; }
      if (/^\s*\)/.test(line)) block = false;
      const pin = (block ? /^\s*([^\s]+)\s+v([^\s]+)/ : /^\s*require\s+([^\s]+)\s+v([^\s]+)/).exec(line);
      if (pin) inspect(pin[1],pin[2],i+1);
    } else if (/go\.sum$/i.test(file)) {
      const pin = /^\s*([^\s]+)\s+v([^\s/]+)(?:\/go\.mod)?\s+/.exec(line);
      if (pin) inspect(pin[1], pin[2], i + 1);
    } else if (/\.lock$/i.test(file)) {
      if (/^\s*\[/.test(line)) {
        item = /^\s*\[\[package\]\]/.test(line) ? {} : undefined;
        continue;
      }
      const field = /^\s*(name|version)\s*=\s*["']([^"']+)["']/.exec(line);
      if (item && field) {
        item[field[1]] = field[2];
        if (item.name && item.version) {
          inspect(item.name,item.version,i+1);
          item = undefined;
        }
      }
    } else {
      const pin = /^\s*([\w.-]+)(?:\[[^\]]+\])?\s*==\s*([^\s;#]+)/.exec(line);
      if (pin) inspect(pin[1],pin[2],i+1);
    }
  }
  return true;
}

export function dependencyFindings(file, source, { denyPackages = [] } = {}) {
  if (!manifest.test(file)) return [];
  const result = [];
  const family = ecosystem(file);
  const db = feeds[family];
  const versions = family === 'PyPI' ? pep440 : semver;
  const seen = new Set();
  const denied = new Set(denyPackages);
  const lines = new Map();
  if (family === 'npm' || file.endsWith('Pipfile.lock')) for (const [index, line] of source.split('\n').entries()) {
    for (const match of line.matchAll(/"([^"\\]+)"\s*:/g)) {
      if (!lines.has(match[1])) lines.set(match[1], index + 1);
    }
  }
  function inspect(name, version, key) {
    if (typeof version !== 'string' || !name) return;
    const alias = version.match(/^npm:(.+)@([^@]+)$/);
    if (typeof name !== 'string') return;
    const actual = family === 'PyPI' ? name.toLowerCase().replace(/[-_.]+/g, '-') : alias?.[1] || name;
    const pin = versions.valid(alias?.[2] || version);
    const line = typeof key === 'number' ? key : lines.get(key) || 1;
    function report(id, message, suggestion) {
      const identity = JSON.stringify([actual, pin, id]);
      if (seen.has(identity)) return;
      seen.add(identity);
      result.push([line, 'high', message, suggestion]);
    }
    if (denied.has(name) || denied.has(actual)) {
      report('policy', 'Team policy disallows ' + actual, 'Choose an approved dependency.');
    }
    if (!pin || !Object.hasOwn(db.packages, actual)) return;
    for (const advisory of db.packages[actual]) {
      if (affected(pin, advisory, versions)) {
        report(advisory.id, actual + '@' + pin + ' matches ' + advisory.id,
          'Review https://osv.dev/vulnerability/' + advisory.id + ' and update the resolved version.');
      }
    }
  }
  if (family !== 'npm' || /(?:yarn\.lock|pnpm-lock\.yaml)$/i.test(file)) {
    if (!pinnedVersions(file, source, inspect)) return [[1,'medium','Invalid lockfile','Repair dependency metadata.']];
    if (!db.count) result.push([1,'medium',family + ' advisory index unavailable','Refresh the advisory cache and restart.']);
    return result;
  }
  let data;
  try {
    data = JSON.parse(source);
    if (!data || typeof data !== 'object' || Array.isArray(data)) throw Error();
  } catch {
    return [[1, 'medium', 'Cannot read npm dependency metadata', 'Repair the JSON before reviewing dependencies.']];
  }
  if (/(?:^|\/)package\.json$/.test(file)) {
    for (const group of ['dependencies','optionalDependencies','devDependencies','peerDependencies']) {
      for (const [name, version] of Object.entries(data[group] || {})) inspect(name, version, name);
    }
  } else if (data.packages) {
    for (const [location, item] of Object.entries(data.packages)) {
      if (!location.includes('node_modules/') || !item || item.link) continue;
      inspect(item.name || location.split('node_modules/').pop(), item.version, location);
    }
  } else {
    const stack = [data.dependencies];
    while (stack.length) {
      for (const [name, item] of Object.entries(stack.pop() || {})) {
        inspect(name, item?.version, name);
        if (item?.dependencies) stack.push(item.dependencies);
      }
    }
  }
  return result;
}
