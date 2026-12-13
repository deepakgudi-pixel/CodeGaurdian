#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

/**
 * Install the Code Guardian Git pre-commit hook.
 *
 * Writes `.git/hooks/pre-commit` that delegates to scripts/pre-commit.mjs. An existing hook is
 * preserved as `pre-commit.pre-guardian` and still runs first, so other tooling is not broken.
 */

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, '..');
const MARKER = '# managed-by: code-guardian';

function git(args, options = {}) {
  return execFileSync('git', args, {
    cwd: repoRoot,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    ...options
  });
}

function main() {
  let hooksDir;
  try {
    hooksDir = path.resolve(repoRoot, git(['rev-parse', '--git-path', 'hooks']).trim());
  } catch {
    console.error('Code Guardian: not a Git repository.');
    return 1;
  }

  const hookPath = path.join(hooksDir, 'pre-commit');
  const backupPath = path.join(hooksDir, 'pre-commit.pre-guardian');
  const relScript = path.relative(repoRoot, path.join(here, 'pre-commit.mjs')).replace(/\\/g, '/');

  let previous = '';
  if (fs.existsSync(hookPath)) {
    const current = fs.readFileSync(hookPath, 'utf8');
    if (current.includes(MARKER)) {
      previous = fs.existsSync(backupPath) ? fs.readFileSync(backupPath, 'utf8') : '';
    } else {
      fs.writeFileSync(backupPath, current, { mode: 0o755 });
      previous = current;
      console.log(`Code Guardian: existing hook preserved at ${path.relative(repoRoot, backupPath)}`);
    }
  }

  const lines = [
    '#!/bin/sh',
    MARKER,
    '# Runs the Code Guardian gate on staged files. Bypass a single commit with: git commit --no-verify',
    'root=$(git rev-parse --show-toplevel 2>/dev/null) || exit 0',
    '[ -n "$root" ] || exit 0'
  ];

  if (previous.trim()) {
    // Preserve whatever hook was already installed, and respect its exit status.
    lines.push(
      'if [ -x "$root/.git/hooks/pre-commit.pre-guardian" ]; then',
      '  "$root/.git/hooks/pre-commit.pre-guardian" "$@" || exit $?',
      'fi'
    );
  }

  lines.push(
    'if command -v node >/dev/null 2>&1; then',
    `  node "$root/${relScript}" "$@" || exit $?`,
    'fi',
    'exit 0',
    ''
  );

  fs.mkdirSync(hooksDir, { recursive: true });
  fs.writeFileSync(hookPath, lines.join('\n'), { mode: 0o755 });
  fs.chmodSync(hookPath, 0o755);

  console.log(`Code Guardian: pre-commit hook installed at ${path.relative(repoRoot, hookPath)}`);
  console.log('Code Guardian: disable per commit with `git commit --no-verify`.');
  return 0;
}

process.exitCode = main();
