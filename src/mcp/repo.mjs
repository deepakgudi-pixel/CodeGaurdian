import { webFile } from '../analysis/web-scope.mjs';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';

const MAX_FILE_BYTES = 512 * 1024;

/**
 * Execute a Git command inside GUARDIAN_REPO with external hooks, fsmonitor,
 * and external diff drivers disabled so untrusted repositories cannot execute code.
 */
export const git = (...args) =>
  execFileSync(
    'git',
    [
      '-c', 'core.fsmonitor=false',
      '-c', 'core.hooksPath=/dev/null',
      '-c', 'diff.external=',
      '--no-pager',
      '--literal-pathspecs',
      ...args
    ],
    {
      cwd: process.env.GUARDIAN_REPO,
      encoding: 'utf8',
      maxBuffer: 32 << 20,
      stdio: ['ignore', 'pipe', 'pipe']
    }
  );

export const root = fs.realpathSync(git('rev-parse', '--show-toplevel').trim());

export const digest = (source) =>
  crypto.createHash('sha256').update(source).digest('hex');

/**
 * Safely read a tracked or unignored UTF-8 text file inside the repository root.
 * Rejects path traversal, `.git` internals, symlinks, binary files, and oversized files.
 */
export const lockFile = file => /(?:^|\/)(?:package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml)$/.test(file);
export const read = file => boundedRead(file, MAX_FILE_BYTES);
// Large lockfiles are for hashing and dependency matching only. MCP excerpts and edits stay bounded.
export const readForReview = file => boundedRead(file, lockFile(file) ? 8 * 1024 * 1024 : MAX_FILE_BYTES);

function boundedRead(file, limit) {
  const resolved = path.resolve(root, file);
  const segments = file.split(/[\\/]/);

  if (
    !webFile(file) ||
    segments.some((part) => part === '.git' || part === '..') ||
    !resolved.startsWith(root + path.sep) ||
    fs.realpathSync(resolved) !== resolved
  ) {
    throw Error('Outside review scope');
  }

  const stats = fs.lstatSync(resolved);
  if (!stats.isFile() || stats.size > limit) {
    throw Error('Unsupported size or file type');
  }

  const bytes = fs.readFileSync(resolved);
  if (bytes.length > limit) throw Error('Unsupported size or file type');
  if (bytes.includes(0)) {
    throw Error('Binary file');
  }

  return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
}

/** List all tracked and non-ignored untracked repository files. */
export function files() {
  return git('ls-files', '--cached', '--others', '--exclude-standard', '-z')
    .split('\0')
    .filter(webFile);
}

/** Return the current HEAD SHA, or an empty string for an unborn repository. */
export function head() {
  try {
    return git('rev-parse', 'HEAD').trim();
  } catch {
    return '';
  }
}
