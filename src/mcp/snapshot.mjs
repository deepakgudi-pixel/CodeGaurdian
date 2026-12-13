import fs from 'node:fs';
import path from 'node:path';
import { root, files, readForReview, digest } from './repo.mjs';

const excluded = new Set(['Binary file', 'Unsupported size or file type', 'Outside review scope']);

// Metadata is only a hint for reusing hashes. Reads still use the repository boundary.
// Keep stamps for excluded files too, so images and binaries do not cause repeated I/O.
export function takeSnapshot(previous = new Map(), full = false) {
  const entries = new Map();
  const errors = new Map();
  let reads = 0;
  for (const file of files()) {
    let stamp;
    try {
      const stats = fs.lstatSync(path.join(root, file), { bigint: true, throwIfNoEntry: false });
      if (!stats?.isFile()) continue;
      stamp = [stats.dev, stats.ino, stats.size, stats.ctimeNs, stats.mtimeNs].join('/');
      const cached = previous.get(file);
      if (!full && cached?.stamp === stamp) {
        entries.set(file, cached);
      } else {
        reads++;
        entries.set(file, { stamp, large: stats.size > 524288n, hash: digest(readForReview(file)) });
      }
    } catch (err) {
      if (excluded.has(err.message) || err.code === 'ERR_ENCODING_INVALID_ENCODED_DATA') {
        entries.set(file, { stamp });
      } else {
        errors.set(file, err.message);
      }
    }
  }
  return { entries, reads, errors };
}
