import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { performance } from 'node:perf_hooks';

function parseArgs(argv) {
  let files = 10000;
  let iterations;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--files') files = Math.max(100, Number(argv[++i]) || 10000);
    else if (argv[i] === '--iterations') iterations = Math.max(1, Number(argv[++i]) || 1);
  }
  return { files, iterations: iterations ?? (files >= 50000 ? 1 : 7) };
}

function median(values) {
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.floor(sorted.length / 2)];
}

const { files: fileCount, iterations } = parseArgs(process.argv.slice(2));
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-bench-'));

try {
  const setupStart = performance.now();
  execFileSync('git', ['init', '-q'], { cwd: dir });
  const shards = fileCount >= 10000 ? 100 : 10;
  for (let s = 0; s < shards; s++) {
    fs.mkdirSync(path.join(dir, `pkg-${String(s).padStart(3, '0')}`), { recursive: true });
  }
  for (let i = 0; i < fileCount; i++) {
    const shard = `pkg-${String(i % shards).padStart(3, '0')}`;
    const rel = path.join(shard, `mod-${i}.js`);
    fs.writeFileSync(path.join(dir, rel), `export const mod${i} = (x) => x + ${i};\n`);
  }
  const trackedSample = path.join('pkg-000', 'mod-0.js');
  execFileSync('git', ['add', trackedSample], { cwd: dir });
  const setupMs = performance.now() - setupStart;

  process.env.GUARDIAN_REPO = dir;
  const { takeSnapshot } = await import('../src/mcp/snapshot.mjs');

  const t0 = performance.now();
  const base = takeSnapshot(new Map(), true);
  const originalMs = performance.now() - t0;

  const measure = (label, fn) => {
    const runs = [];
    let last;
    for (let i = 0; i < iterations; i++) {
      const start = performance.now();
      last = fn(i);
      runs.push(performance.now() - start);
    }
    return { label, medianMs: Number(median(runs).toFixed(2)), reads: last.reads, files: last.entries.size };
  };

  const full = measure('full', () => takeSnapshot(base.entries, true));
  const idle = measure('idle', () => takeSnapshot(base.entries, false));
  const oneEdit = measure('one-edit', (i) => {
    fs.writeFileSync(path.join(dir, trackedSample), `export const mod0 = (x) => x + ${i + 1};\n`);
    return takeSnapshot(base.entries, false);
  });

  console.log(JSON.stringify({
    fileCount,
    indexedFiles: base.entries.size,
    errors: base.errors.size,
    iterations,
    setupMs: Number(setupMs.toFixed(2)),
    originalMs: Number(originalMs.toFixed(2)),
    passes: { full, idle, oneEdit }
  }, null, 2));
} finally {
  fs.rmSync(dir, { recursive: true, force: true });
}
