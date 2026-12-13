// Explicit maintenance only. The updater reads no repository manifests.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pipeline } from 'node:stream/promises';
import { json } from 'node:stream/consumers';
import { openPromise } from 'yauzl';
import { randomUUID } from 'node:crypto';

const output = new URL('../../.guardian-data/', import.meta.url);
const feeds = {
  npm: { prefix: 'GHSA-', range: 'SEMVER' },
  PyPI: { prefix: 'GHSA-', range: 'ECOSYSTEM' },
  Go: { prefix: 'GO-', range: 'SEMVER' }
};
async function update(ecosystem, input) {
  const feed = feeds[ecosystem];
  const source = 'https://storage.googleapis.com/osv-vulnerabilities/' + ecosystem + '/all.zip';
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-osv-'));
  try {
    const archive = input || path.join(temp, 'feed.zip');
    if (!input) {
      const res = await fetch(source, { redirect: 'error', signal: AbortSignal.timeout(300000) });
      if (!res.ok) throw Error('OSV download failed, HTTP ' + res.status);
      await pipeline(res.body, fs.createWriteStream(archive, { flag: 'wx' }));
    }
    const zip = await openPromise(archive);
    const index = new Map();
    const ids = new Set();
    for await (const entry of zip.eachEntry()) {
      if (!entry.fileName.startsWith(feed.prefix) || !/^[a-zA-Z0-9-]+\.json$/.test(entry.fileName)) continue;
      if (entry.uncompressedSize > 16 * 1024 * 1024) throw Error('Oversized advisory');
      const record = await json(await zip.openReadStreamPromise(entry));
      if (record.withdrawn || record.id + '.json' !== entry.fileName) continue;
      for (const item of record.affected || []) {
        if (item.package?.ecosystem !== ecosystem) continue;
        let name = item.package.name;
        if (ecosystem === 'PyPI') name = name.toLowerCase().replace(/[-_.]+/g, '-');
        const ranges = (item.ranges || []).filter(r => r.type === feed.range).map(r => r.events);
        if (!ranges.length && !item.versions?.length) continue;
        if (!index.has(name)) index.set(name, []);
        index.get(name).push({ id: record.id, ranges, versions: item.versions });
        ids.add(record.id);
      }
    }
    if ((ecosystem === 'npm' && !ids.has('GHSA-35jh-r3h4-6jhm')) || ids.size < 1000) {
      throw Error('Incomplete ' + ecosystem + ' archive');
    }
    const data = { source, imported: new Date().toISOString(), count: ids.size, packages: Object.fromEntries(index) };
    fs.mkdirSync(output, { recursive: true });
    const staged = new URL(randomUUID(), output);
    fs.writeFileSync(staged, JSON.stringify(data), { flag: 'wx' });
    fs.renameSync(staged, new URL(ecosystem + '.json', output));
    console.log(ecosystem, ids.size, 'advisories across', index.size, 'packages. Restart active watchers to reload.');
  } finally {
    fs.rmSync(temp, { recursive: true, force: true });
  }
}
const [option, archive] = process.argv.slice(2);
if (!option) {
  for (const ecosystem of Object.keys(feeds)) await update(ecosystem);
} else if (Object.hasOwn(feeds, option)) await update(option, archive);
else await update('npm', option);
