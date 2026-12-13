import path from 'node:path';

export const SUPPRESSED_STATUSES = new Set([
  'resolved',
  'false-positive',
  'false_positive',
  'accepted',
  'accepted_risk'
]);

/** Normalize POSIX separators for policy pattern matching and SARIF output. */
function toPosix(file = '') {
  return String(file).replace(/\\/g, '/').replace(/^\.\//, '');
}

function matchesPattern(file, pattern) {
  const normFile = toPosix(file);
  const normPat = toPosix(pattern);
  if (!normPat) return false;
  if (typeof path.posix.matchesGlob === 'function') {
    if (path.posix.matchesGlob(normFile, normPat)) return true;
  }
  return normFile === normPat || normFile.startsWith(normPat.endsWith('/') ? normPat : `${normPat}/`);
}

function computeScore(counts) {
  return Math.max(0, 100 - counts.high * 12 - counts.medium * 4 - counts.low * 1);
}

/**
 * Evaluate findings or a measured health summary against configurable CI merge-gate thresholds.
 */
export function evaluateGate(input, gatePolicy = {}, options = {}) {
  const rawFindings = Array.isArray(input) ? input : (input?.findings || []);
  const policy = gatePolicy || {};
  const excluded = new Set(policy.ignoreChecks || []);
  const excludePaths = policy.excludePaths || [];
  const baselineUids = options.baselineUids instanceof Set ? options.baselineUids : null;
  const hasBaseline = Boolean(options.hasBaseline ?? input?.baseline ?? input?.hasBaseline ?? baselineUids?.size);

  const active = [];
  let suppressed = 0;

  for (const item of rawFindings) {
    const status = item.status || 'open';
    const file = toPosix(item.file || '');
    if (SUPPRESSED_STATUSES.has(status) || excluded.has(item.check) || excludePaths.some((p) => matchesPattern(file, p))) {
      suppressed++;
      continue;
    }
    const isNew = baselineUids
      ? !baselineUids.has(item.uid)
      : (typeof item.fresh === 'boolean'
        ? item.fresh
        : (typeof item.baseline === 'boolean' ? !item.baseline : !hasBaseline));
    active.push({ ...item, file, isNew });
  }

  const counts = {
    high: active.filter((f) => f.severity === 'high').length,
    medium: active.filter((f) => f.severity === 'medium').length,
    low: active.filter((f) => f.severity === 'low').length,
    total: active.length,
    newHigh: active.filter((f) => f.severity === 'high' && f.isNew).length,
    newMedium: active.filter((f) => f.severity === 'medium' && f.isNew).length,
    newTotal: active.filter((f) => f.isNew).length,
    suppressed
  };

  // Recompute score from active gated findings when exclusions filtered any findings, otherwise reuse measured score.
  const canReuseScore = typeof input?.score === 'number' && !excluded.size && !excludePaths.length && active.length === rawFindings.filter((f) => !SUPPRESSED_STATUSES.has(f.status || 'open')).length;
  const score = canReuseScore ? input.score : computeScore(counts);

  const hasExplicitCaps =
    policy.maxHigh !== undefined ||
    policy.maxCritical !== undefined ||
    policy.maxMedium !== undefined ||
    policy.maxTotal !== undefined ||
    policy.minScore !== undefined;

  const thresholds = {
    minScore: policy.minScore ?? 0,
    maxHigh: policy.maxHigh ?? policy.maxCritical ?? (hasExplicitCaps || policy.failOn === 'none' ? null : 0),
    maxMedium: policy.maxMedium ?? null,
    maxTotal: policy.maxTotal ?? null,
    blockNewHigh: policy.blockNewHigh ?? false,
    failOn: policy.failOn ?? (hasExplicitCaps ? 'none' : 'high')
  };

  const reasons = [];
  if (thresholds.minScore > 0 && score < thresholds.minScore) {
    reasons.push(`Security score ${score}/100 is below minimum ${thresholds.minScore}/100`);
  }
  if (thresholds.maxHigh !== null && counts.high > thresholds.maxHigh) {
    reasons.push(`Active high-severity findings (${counts.high}) exceed allowed maximum (${thresholds.maxHigh})`);
  }
  if (thresholds.maxMedium !== null && counts.medium > thresholds.maxMedium) {
    reasons.push(`Active medium-severity findings (${counts.medium}) exceed allowed maximum (${thresholds.maxMedium})`);
  }
  if (thresholds.maxTotal !== null && counts.total > thresholds.maxTotal) {
    reasons.push(`Total active findings (${counts.total}) exceed allowed maximum (${thresholds.maxTotal})`);
  }
  if (thresholds.blockNewHigh && hasBaseline && counts.newHigh > 0) {
    reasons.push(`New high-severity findings (${counts.newHigh}) introduced relative to baseline`);
  }
  if (thresholds.failOn === 'medium' && (counts.high > 0 || counts.medium > 0)) {
    reasons.push(`Blocking medium or higher findings detected (high=${counts.high}, medium=${counts.medium})`);
  } else if (thresholds.failOn === 'low' && counts.total > 0) {
    reasons.push(`Blocking findings detected (total=${counts.total}) under failOn=low`);
  } else if (thresholds.failOn === 'high' && counts.high > 0 && thresholds.maxHigh === null) {
    reasons.push(`Blocking high-severity findings detected (high=${counts.high})`);
  }

  return {
    passed: reasons.length === 0,
    verdict: reasons.length === 0 ? 'passed' : 'blocked',
    exitCode: reasons.length === 0 ? 0 : 1,
    score,
    hasBaseline,
    counts,
    thresholds,
    reasons,
    findings: active
  };
}

/** Map Code Guardian severity to SARIF 2.1.0 level. */
function sarifLevel(severity) {
  if (severity === 'high') return 'error';
  if (severity === 'medium') return 'warning';
  return 'note';
}

/**
 * Serialize active CI findings into an OASIS SARIF 2.1.0 report for GitHub Code Scanning / IDEs.
 */
export function toSarif(gateResult, meta = {}) {
  const findings = gateResult?.findings || [];
  const ruleMap = new Map();

  for (const item of findings) {
    const id = `guardian/${item.check || 'unknown'}`;
    if (!ruleMap.has(id)) {
      ruleMap.set(id, {
        id,
        name: String(item.check || 'check'),
        shortDescription: { text: `Code Guardian ${item.check || 'security'} check` },
        fullDescription: { text: item.suggestion || item.message || 'Automated security and static analysis rule.' },
        defaultConfiguration: { level: sarifLevel(item.severity) },
        properties: { tags: ['security', 'code-guardian'] }
      });
    }
  }

  const results = findings.map((item) => {
    const startLine = Math.max(1, Number(item.line) || 1);
    const endLine = Math.max(startLine, Number(item.endLine) || startLine);
    return {
      ruleId: `guardian/${item.check || 'unknown'}`,
      level: sarifLevel(item.severity),
      message: { text: item.suggestion ? `${item.message} (${item.suggestion})` : item.message },
      locations: [{
        physicalLocation: {
          artifactLocation: { uri: toPosix(item.file || 'unknown') },
          region: { startLine, endLine }
        }
      }],
      partialFingerprints: item.uid ? { primaryLocationLineHash: String(item.uid) } : undefined
    };
  });

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: {
        driver: {
          name: 'Code Guardian',
          version: meta.version || '1.0.0',
          informationUri: 'https://github.com/deepakgudi-pixel/code-guardian',
          rules: [...ruleMap.values()]
        }
      },
      results,
      invocations: [{
        executionSuccessful: true,
        properties: {
          verdict: gateResult.verdict,
          score: gateResult.score,
          passed: gateResult.passed
        }
      }]
    }]
  };
}

function escapeCell(text) {
  return String(text ?? '').replace(/[|`\r\n]+/g, ' ').trim();
}

/**
 * Render a concise GitHub Pull Request / Step Summary Markdown report for the CI gate.
 */
export function toMarkdownSummary(gateResult, meta = {}) {
  const { verdict, score, counts, reasons, findings } = gateResult;
  const icon = verdict === 'passed' ? 'PASS' : 'BLOCKED';
  const lines = [
    `## Code Guardian CI Gate: **${icon}** (${score}/100)`,
    '',
    ...(meta.repo ? [`Repository: \`${escapeCell(meta.repo)}\``, ''] : []),
    `| Metric | Value |`,
    `| --- | ---: |`,
    `| Security Score | **${score}/100** |`,
    `| High Severity | ${counts.high} (new: ${counts.newHigh}) |`,
    `| Medium Severity | ${counts.medium} (new: ${counts.newMedium}) |`,
    `| Low Severity | ${counts.low} |`,
    `| Suppressed / Resolved | ${counts.suppressed} |`,
    ''
  ];

  if (reasons.length) {
    lines.push('### Merge Gate Violations', ...reasons.map((r) => `- ${escapeCell(r)}`), '');
  } else {
    lines.push('All configured merge gate policy checks passed.', '');
  }

  if (findings.length) {
    lines.push(
      '### Top Active Findings',
      '| Severity | Rule | Location | Summary |',
      '| --- | --- | --- | --- |',
      ...findings.slice(0, 20).map((f) =>
        `| ${escapeCell(f.severity)} | \`${escapeCell(f.check)}\` | \`${escapeCell(f.file)}:${f.line || 1}\` | ${escapeCell(f.message)} |`
      ),
      findings.length > 20 ? `\n_...and ${findings.length - 20} more findings._` : ''
    );
  }
  return lines.join('\n').trim() + '\n';
}
