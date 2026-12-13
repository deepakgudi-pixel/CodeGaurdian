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

/** Run the CI gate and return its parsed JSON payload, including when the gate exits non-zero. */
function runGate(args) {
  const command = [process.execPath, [ciScript, '.', '--json', '--quiet', ...args]];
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

function report(gate, fullScan) {
  const findings = Array.isArray(gate.findings) ? gate.findings : [];
  const counts = gate.counts || { high: 0, medium: 0, low: 0, total: 0 };
  const fresh = findings.filter((finding) => finding.isNew);
  const known = findings.filter((finding) => !finding.isNew);
  const icon = gate.passed ? '✓' : '✗';

  process.stderr.write(
    `\n${icon} Code Guardian · ${gate.score}/100 · ${gate.verdict}\n` +
      `   ${fresh.length ? `${fresh.length} new` : 'nothing new'} · ${counts.high || 0} high, ` +
      `${counts.medium || 0} medium, ${counts.low || 0} low across ${fullScan ? 'the repository' : 'staged files and affected importers'}\n`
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
  const fullScan = process.argv.includes('--all');
  const policy = process.env.GUARDIAN_POLICY || path.join(repoRoot, 'config', 'gate-policy.json');
  const baseline = fs.existsSync(localBaselinePath) ? localBaselinePath : committedBaselinePath;
  const args = ['--policy',policy];
  if (!fullScan) args.push('--staged');
  if (!fullScan && fs.existsSync(baseline)) {
    args.push('--baseline',baseline,'--block-new-high');
  } else {
    args.push('--max-high','0');
  }
  const {gate} = runGate(args);
  if (typeof gate?.passed !== 'boolean') throw Error('Missing gate result');
  if (gate.verdict === 'skipped') process.stderr.write('Code Guardian · No supported web files in scope.\n');
  else report(gate,fullScan);
  return gate.passed ? 0 : 1;
}

try {
  process.exitCode = main();
} catch (err) {
  process.stderr.write('Code Guardian could not complete review. Commit blocked. '+err.message.split('\n')[0]+'\n');
  process.exitCode = 2;
}
