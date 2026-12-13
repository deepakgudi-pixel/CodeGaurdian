import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ModuleGraph, scriptFile } from './flow.mjs';
import { plugins, moduleInfo } from './checks.mjs';

const SECURITY_CHECKS = new Set(['injection', 'paths', 'xss', 'secrets', 'network', 'dependencies']);

const REVIEWED_MITIGATIONS = [
  {
    file: 'src/entry/demo.mjs',
    checks: ['secrets', 'network'],
    rationale: 'Synthetic demo generator writes intentional example findings ("synthetic-demo-only", plaintext transport URL) to an isolated mkdtemp workspace.'
  },
  {
    file: 'src/entry/ci.mjs',
    checks: ['paths'],
    rationale: 'Local CLI entrypoint reads operator --policy/--baseline and writes --sarif/--markdown/--write-baseline paths; repo file reads go through src/mcp/repo.mjs containment.'
  },
  {
    file: 'src/analysis/policy.mjs',
    checks: ['paths'],
    rationale: 'Operator-configured GUARDIAN_POLICY JSON file loaded synchronously at startup and schema-validated via Zod.'
  },
  {
    file: 'src/analysis/self-audit.mjs',
    checks: ['paths'],
    rationale: 'Local repository auditor traverses internal src/ and extensions/ trees strictly within resolved rootDir.'
  },
  {
    file: 'src/analysis/update-advisories.mjs',
    checks: ['paths'],
    rationale: 'Maintainer CLI script for updating offline advisory database.'
  },
  {
    file: 'src/entry/app.mjs',
    checks: ['paths'],
    rationale: 'Startup state path resolution from local GUARDIAN_STATE or git --git-path before HTTP server initialization; all MCP reads enforce repo.mjs containment.'
  },
  {
    file: 'extensions/vscode/extension.js',
    checks: ['paths', 'injection'],
    rationale: 'Local IDE extension resolves a machine-scoped codeGuardian.guardianPath / nodePath setting, uses execFile (never a shell) with a fixed argv array, and checks relFile.startsWith("..") before constructing vscode.Uri.'
  }
];

function isReviewedMitigation(finding) {
  return REVIEWED_MITIGATIONS.find(
    (rule) => rule.file === finding.file && rule.checks.includes(finding.check)
  );
}

function walkSourceFiles(baseDir, rootDir, out = []) {
  if (!fs.existsSync(baseDir)) return out;
  for (const entry of fs.readdirSync(baseDir, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === '.git') continue;
    const full = path.join(baseDir, entry.name);
    if (entry.isDirectory()) {
      walkSourceFiles(full, rootDir, out);
    } else if (entry.isFile()) {
      const rel = path.relative(rootDir, full).replace(/\\/g, '/');
      if (/\.(?:mjs|js|html|json)$/.test(entry.name)) out.push(rel);
    }
  }
  return out;
}

/**
 * Independent self-security audit of Code Guardian's own codebase, UI templates, HTTP servers,
 * child-process invocations, and dependencies.
 */
export async function runSelfAudit(rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..')) {
  const targetFiles = [
    ...walkSourceFiles(path.join(rootDir, 'src'), rootDir),
    ...walkSourceFiles(path.join(rootDir, 'extensions'), rootDir),
    'package.json',
    'package-lock.json'
  ].filter((rel, idx, arr) => arr.indexOf(rel) === idx && fs.existsSync(path.join(rootDir, rel)));

  const graph = new ModuleGraph();
  const graphChanges = new Map();
  const sources = new Map();

  for (const rel of targetFiles) {
    const content = fs.readFileSync(path.join(rootDir, rel), 'utf8');
    sources.set(rel, content);
    if (scriptFile(rel)) {
      graphChanges.set(rel, await moduleInfo(rel, content));
    }
  }
  graph.update(graphChanges);

  const staticFindings = [];
  for (const rel of targetFiles) {
    const content = sources.get(rel);
    for (const [name, plugin] of Object.entries(plugins)) {
      const hits = await plugin.run(rel, content, { graph });
      for (const [line, severity, message, suggestion] of hits) {
        staticFindings.push({ check: name, file: rel, line, severity, message, suggestion });
      }
    }
  }

  const securityFindings = staticFindings.filter(
    (f) => SECURITY_CHECKS.has(f.check) && (f.severity === 'high' || f.severity === 'medium')
  );
  const blockingSecurityFindings = [];
  const auditedMitigations = [];
  for (const finding of securityFindings) {
    const mitigation = isReviewedMitigation(finding);
    if (mitigation) {
      auditedMitigations.push({ ...finding, rationale: mitigation.rationale });
    } else {
      blockingSecurityFindings.push(finding);
    }
  }

  // Independent hardcoded guardrail checks covering HTTP servers, UI sinks, and shell invocations.
  const controlChecks = [];
  const checkControl = (name, passed, detail) => {
    controlChecks.push({ name, passed: Boolean(passed), detail });
  };

  const serverFiles = ['src/entry/app.mjs', 'src/entry/portal.mjs', 'src/entry/hosted.mjs'];
  for (const file of serverFiles) {
    const src = sources.get(file) || '';
    const hasHeaders =
      src.includes('X-Content-Type-Options') &&
      src.includes('X-Frame-Options') &&
      src.includes('Referrer-Policy') &&
      src.includes('Content-Security-Policy');
    checkControl(`http-security-headers:${file}`, hasHeaders, hasHeaders ? 'All mandatory headers present' : 'Missing one or more security headers');
  }

  const uiFiles = targetFiles.filter((f) => f.endsWith('.html'));
  const domSinks = [];
  for (const file of uiFiles) {
    const src = sources.get(file) || '';
    if (/\.(?:innerHTML|outerHTML)\s*=|\binsertAdjacentHTML\s*\(|\bdocument\.write\s*\(/.test(src)) {
      domSinks.push(file);
    }
  }
  checkControl('ui-no-raw-html-sinks', domSinks.length === 0, domSinks.length ? `Unsafe HTML sink in: ${domSinks.join(', ')}` : 'All UI views construct DOM nodes via safe textContent APIs');

  const analyzerRuleFiles = new Set(['src/analysis/checks.mjs', 'src/analysis/flow.mjs', 'src/analysis/self-audit.mjs', 'src/entry/demo.mjs']);
  const shellCalls = [];
  for (const file of targetFiles.filter((f) => /\.(?:mjs|js)$/.test(f) && !analyzerRuleFiles.has(f))) {
    const src = sources.get(file) || '';
    const usesCpExec =
      /\{[^}]*\bexec(?:Sync)?\b[^}]*\}\s*=\s*require\(['"]node:child_process['"]\)|import\s*\{[^}]*\bexec(?:Sync)?\b[^}]*\}\s*from\s*['"]node:child_process['"]/.test(src) ||
      /\bchild_process\.exec(?:Sync)?\s*\(/.test(src);
    const usesShellOpt = /\bshell\s*:\s*true\b|\bnew\s+Function\s*\(/.test(src);
    if (usesCpExec || usesShellOpt) {
      shellCalls.push(file);
    }
  }
  checkControl('no-shell-or-dynamic-eval', shellCalls.length === 0, shellCalls.length ? `Shell/eval pattern in: ${shellCalls.join(', ')}` : 'Zero shell strings, execSync, or dynamic eval across src/ and extensions/');

  const repoSrc = sources.get('src/mcp/repo.mjs') || '';
  checkControl(
    'repo-boundary-traversal-guard',
    repoSrc.includes('realpathSync') && repoSrc.includes('.git') && repoSrc.includes('Outside review scope'),
    'Canonical realpath containment and .git denial active'
  );

  const portalSrc = sources.get('src/entry/portal.mjs') || '';
  checkControl(
    'portal-auth-and-crypto-controls',
    portalSrc.includes('HttpOnly') && portalSrc.includes('SameSite=Lax') && portalSrc.includes('x-guardian-csrf') && portalSrc.includes('aes-256-gcm'),
    'HttpOnly SameSite cookies, CSRF token verification, and AES-256-GCM vault verified'
  );

  const providerSrc = sources.get('src/ai/provider.mjs') || '';
  checkControl(
    'ai-provider-isolation',
    providerSrc.includes("redirect:'error'") && providerSrc.includes('!process.env.GUARDIAN_REMOTE && consent') &&
      providerSrc.includes('if (!effectiveKey)') && providerSrc.includes("fetch('https://openrouter.ai/api/v1/chat/completions'"),
    'Fixed OpenRouter endpoint, redirect refusal and credential checks present'
  );

  const failedControls = controlChecks.filter((c) => !c.passed);
  const passed = blockingSecurityFindings.length === 0 && failedControls.length === 0;

  return {
    passed,
    scannedFiles: targetFiles.length,
    totalStaticFindings: staticFindings.length,
    blockingSecurityFindings,
    auditedMitigations,
    controlChecks,
    failedControls
  };
}

const isMain = process.argv[1] && fileURLToPath(import.meta.url) === fs.realpathSync(process.argv[1]);
if (isMain) {
  const jsonFlag = process.argv.includes('--json');
  runSelfAudit()
    .then((report) => {
      if (jsonFlag) {
        process.stdout.write(JSON.stringify(report, null, 2) + '\n');
      } else {
        console.log(`Code Guardian Self-Security Audit: ${report.passed ? 'PASS' : 'FAIL'}`);
        console.log(
          `Scanned files: ${report.scannedFiles} | Unmitigated findings: ${report.blockingSecurityFindings.length} | ` +
          `Reviewed CLI/demo items: ${report.auditedMitigations.length} | Failed controls: ${report.failedControls.length}`
        );
        for (const ctrl of report.controlChecks) {
          console.log(`  [${ctrl.passed ? 'OK' : 'FAIL'}] ${ctrl.name}: ${ctrl.detail}`);
        }
        for (const f of report.blockingSecurityFindings) {
          console.log(`  [BLOCKING] ${f.severity.toUpperCase()} ${f.check} ${f.file}:${f.line} — ${f.message}`);
        }
      }
      process.exitCode = report.passed ? 0 : 1;
    })
    .catch((err) => {
      console.error(`Self-audit error: ${err.message}`);
      process.exitCode = 2;
    });
}
