#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

/**
 * Git pre-commit gate.
 *
 * Scans only the files staged in the current commit, prints a readable report, and blocks the
 * commit when the change introduces a new high-severity finding relative to a local baseline.
 * Existing debt is grandfathered so the hook stays usable on a repository that already has
 * findings; use `npm run gate:precommit -- --all` for a full strict scan.
 *
 * Escape hatches: `git commit --no-verify`, or `GUARDIAN_PRECOMMIT=off`.
 */

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, '..');
const ciScript = path.join(repoRoot, 'src', 'entry', 'ci.mjs');
const localBaselinePath = path.join(repoRoot, '.guardian-data', 'precommit-baseline.json');
const committedBaselinePath = path.join(repoRoot, 'config', 'gate-baseline.json');

const MAX_FILES = 300;
const SKIP = /(^|\/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|go\.sum|.*\.min\.(?:js|css))$/i;
const SCANNABLE = /\.(?:mjs|cjs|js|jsx|ts|tsx|py|go|html?|css|scss|vue|svelte|json|ya?ml)$/i;

/** Run git and return NUL-delimited output without throwing on a missing ref. */
function git(args, { allowFailure = false } = {}) {
  try {
    return execFileSync('git', args, {
      cwd: repoRoot,
      encoding: 'utf8',
      maxBuffer: 32 << 20,
      stdio: ['ignore', 'pipe', 'ignore']
    });
  } catch (err) {
    if (allowFailure) return '';
    throw err;
  }
}

/** Run the CI gate and return its parsed JSON payload, including when the gate exits non-zero. */
function runGate(args) {
  const command = ['node', [ciScript, '.', '--json', '--quiet', ...args]];
  const options = {
    cwd: repoRoot,
    encoding: 'utf8',
    maxBuffer: 64 << 20,
    stdio: ['ignore', 'pipe', 'pipe']
  };
  try {
    return JSON.parse(execFileSync(command[0], command[1], options));
  } catch (err) {
    // A blocked gate is a normal outcome (exit code 1) that still prints JSON to stdout.
    const stdout = err?.stdout ? String(err.stdout) : '';
    if (stdout.trim().startsWith('{')) return JSON.parse(stdout);
    throw err;
  }
}

function stagedFiles() {
  const raw = git(['diff', '--cached', '--name-only', '--diff-filter=ACMR', '-z']);
  return raw
    .split('\0')
    .filter(Boolean)
    .filter((file) => SCANNABLE.test(file) && !SKIP.test(file))
    .filter((file) => fs.existsSync(path.join(repoRoot, file)));
}

function report(gate) {
  const findings = Array.isArray(gate.findings) ? gate.findings : [];
  const counts = gate.counts || { high: 0, medium: 0, low: 0, total: 0 };
  const fresh = findings.filter((finding) => finding.isNew);
  const known = findings.filter((finding) => !finding.isNew);
  const icon = gate.passed ? '✓' : '✗';

  process.stderr.write(
    `\n${icon} Code Guardian · ${gate.score}/100 · ${gate.verdict}\n` +
      `   ${fresh.length ? `${fresh.length} new` : 'nothing new'} · ${counts.high || 0} high, ` +
      `${counts.medium || 0} medium, ${counts.low || 0} low across staged files\n`
  );

  // Show what this commit introduced. When nothing is new, show at most three known findings so
  // the output stays readable; the full report lives in `npm run ci:gate`.
  const order = { high: 0, medium: 1, low: 2 };
  const shown = (fresh.length ? fresh : known.slice(0, 3))
    .slice()
    .sort((a, b) => (order[a.severity] ?? 3) - (order[b.severity] ?? 3))
    .slice(0, 12);

  for (const finding of shown) {
    process.stderr.write(
      `  ${finding.isNew ? 'NEW' : '   '} ${String(finding.severity).toUpperCase().padEnd(6)} ` +
        `${String(finding.check).padEnd(14)} ${finding.file}:${finding.line ?? 0}\n`
    );
    process.stderr.write(`         ${finding.message}\n`);
    if (finding.suggestion) process.stderr.write(`         ↳ ${finding.suggestion}\n`);
  }

  if (!fresh.length && known.length > shown.length) {
    process.stderr.write(`  … ${known.length - shown.length} other known finding(s), grandfathered by the baseline.\n`);
  }

  for (const reason of gate.reasons || []) process.stderr.write(`  ! ${reason}\n`);
  process.stderr.write(
    gate.passed
      ? '\n'
      : '\n  Fix the issue, or bypass this one commit with: git commit --no-verify\n\n'
  );
}

function main() {
  if (process.env.GUARDIAN_PRECOMMIT === 'off') return 0;
  if (!fs.existsSync(ciScript)) return 0;
  if (!git(['rev-parse', '--git-dir'], { allowFailure: true })) return 0;

  const fullScan = process.argv.includes('--all');
  const files = fullScan ? [] : stagedFiles();
  if (!files.length && !fullScan) return 0;
  if (files.length > MAX_FILES) {
    process.stderr.write(
      `Code Guardian: ${files.length} staged files exceeds the ${MAX_FILES} file limit; ` +
        'run `npm run gate:precommit -- --all` manually.\n'
    );
    return 0;
  }

  const policy = [process.env.GUARDIAN_POLICY, path.join(repoRoot, 'config', 'gate-policy.json')]
    .filter(Boolean)
    .find((candidate) => fs.existsSync(candidate));

  const shared = [
    ...(policy ? ['--policy', policy] : []),
    // Ratchet: allow existing debt, block findings this commit introduces.
    '--fail-on', 'none',
    '--block-new-high'
  ];

  // A committed baseline keeps a fresh clone consistent with CI; a local one lets a developer
  // ratchet their own debt. Seed only when neither exists.
  const hasLocal = fs.existsSync(localBaselinePath);
  const hasCommitted = fs.existsSync(committedBaselinePath);
  const baselinePath = hasLocal ? localBaselinePath : hasCommitted ? committedBaselinePath : localBaselinePath;

  if (!hasLocal && !hasCommitted) {
    fs.mkdirSync(path.dirname(localBaselinePath), { recursive: true });
    const seed = `${localBaselinePath}.seed`;
    try {
      runGate([...shared, '--write-baseline', seed]);
      const staged = fullScan ? null : runGate([...shared, ...files.flatMap((f) => ['--file', f])]);
      const stagedUids = new Set((staged?.gate?.findings || []).map((finding) => finding.uid));
      const raw = JSON.parse(fs.readFileSync(seed, 'utf8'));
      fs.writeFileSync(
        localBaselinePath,
        JSON.stringify({ ...raw, uids: (raw.uids || []).filter((uid) => !stagedUids.has(uid)) }, null, 2)
      );
      fs.rmSync(seed, { force: true });
      process.stderr.write('Code Guardian: local baseline created. Future commits are gated against it.\n');
    } catch {
      fs.rmSync(seed, { force: true });
      process.stderr.write('Code Guardian: could not create a baseline; skipping this commit.\n');
      return 0;
    }
  }

  const args = [...shared, '--baseline', baselinePath];
  if (fullScan) args.push('--changed-only', 'HEAD');
  else for (const file of files) args.push('--file', file);

  let result;
  try {
    result = runGate(args);
  } catch (err) {
    process.stderr.write(`Code Guardian: scan failed (${err.message.split('\n')[0]}). Commit allowed.\n`);
    return 0;
  }

  report(result.gate);
  return result.gate?.passed === false ? 1 : 0;
}

try {
  process.exitCode = main();
} catch (err) {
  process.stderr.write(`Code Guardian: unexpected pre-commit error (${err.message}). Commit allowed.\n`);
  process.exitCode = 0;
}
