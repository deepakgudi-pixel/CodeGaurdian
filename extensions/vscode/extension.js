'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { execFile } = require('node:child_process');

/**
 * Map Code Guardian finding severity to VS Code DiagnosticSeverity integers
 * (0 = Error, 1 = Warning, 2 = Information).
 */
function severityToDiagnosticLevel(severity) {
  if (severity === 'high') return 0;
  if (severity === 'medium') return 1;
  return 2;
}

/**
 * Group normalized Code Guardian findings by repository-relative file path.
 */
function groupDiagnosticsByFile(findings = []) {
  const byFile = new Map();
  for (const item of findings) {
    if (!item || !item.file || item.status === 'false-positive' || item.status === 'resolved') continue;
    const rel = String(item.file).replace(/\\/g, '/').replace(/^\.\//, '');
    const list = byFile.get(rel) || [];
    const lineIdx = Math.max(0, (Number(item.line) || 1) - 1);
    const endLineIdx = Math.max(lineIdx, (Number(item.endLine) || Number(item.line) || 1) - 1);
    list.push({
      lineIdx,
      endLineIdx,
      severityLevel: severityToDiagnosticLevel(item.severity),
      check: String(item.check || 'guardian'),
      message: item.suggestion ? `${item.message} (${item.suggestion})` : String(item.message || 'Security finding'),
      source: 'Code Guardian'
    });
    byFile.set(rel, list);
  }
  return byFile;
}

/**
 * Resolve the path to src/entry/ci.mjs from explicit installation or extension bundle.
 */
function resolveCiScript(configuredPath, workspaceRoot) {
  const candidates = [
    configuredPath ? path.resolve(configuredPath, 'src', 'entry', 'ci.mjs') : '',
    path.resolve(__dirname, '..', '..', 'src', 'entry', 'ci.mjs')
  ].filter(Boolean);
  return candidates.find((candidate) => fs.existsSync(candidate)) || '';
}

/**
 * Construct safe non-shell argv array for executing Code Guardian headless CI analysis.
 */
function buildCiArgs({ ciScript, repoRoot, file = '', policyPath = '' }) {
  const args = [ciScript, repoRoot, '--json', '--quiet'];
  if (file) args.push('--file', String(file).replace(/\\/g, '/'));
  if (policyPath) args.push('--policy', policyPath);
  return args;
}

function runGuardianCli({ nodePath, ciScript, repoRoot, file, policyPath }) {
  return new Promise((resolve, reject) => {
    const args = buildCiArgs({ ciScript, repoRoot, file, policyPath });
    const env = { ...process.env };
    if (nodePath && nodePath !== 'node' && path.isAbsolute(nodePath)) {
      env.PATH = `${path.dirname(nodePath)}${path.delimiter}${env.PATH || ''}`;
    }
    execFile('node', args, { cwd: repoRoot, env, maxBuffer: 16 * 1024 * 1024, timeout: 60000 }, (err, stdout, stderr) => {
      if (stdout && stdout.trim().startsWith('{')) {
        try {
          return resolve(JSON.parse(stdout));
        } catch (parseErr) {
          return reject(parseErr);
        }
      }
      reject(new Error((stderr || err?.message || 'Code Guardian execution failed').trim()));
    });
  });
}

function activate(context) {
  const vscode = require('vscode');
  const diagnostics = vscode.languages.createDiagnosticCollection('code-guardian');
  const output = vscode.window.createOutputChannel('Code Guardian');
  const statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 100);
  statusBar.command = 'codeGuardian.scanWorkspace';
  statusBar.text = '$(shield) Guardian';
  statusBar.tooltip = 'Click to run Code Guardian workspace scan & merge gate check';
  statusBar.show();

  const applyDiagnostics = (repoRoot, findings, singleRelFile = '') => {
    const grouped = groupDiagnosticsByFile(findings);
    if (singleRelFile) {
      const targetUri = vscode.Uri.file(path.join(repoRoot, singleRelFile));
      const records = grouped.get(singleRelFile.replace(/\\/g, '/')) || [];
      diagnostics.set(targetUri, records.map((rec) => {
        const range = new vscode.Range(rec.lineIdx, 0, rec.endLineIdx, 240);
        const diag = new vscode.Diagnostic(range, rec.message, rec.severityLevel);
        diag.source = rec.source;
        diag.code = rec.check;
        return diag;
      }));
      return;
    }

    diagnostics.clear();
    for (const [rel, records] of grouped) {
      const uri = vscode.Uri.file(path.join(repoRoot, rel));
      diagnostics.set(uri, records.map((rec) => {
        const range = new vscode.Range(rec.lineIdx, 0, rec.endLineIdx, 240);
        const diag = new vscode.Diagnostic(range, rec.message, rec.severityLevel);
        diag.source = rec.source;
        diag.code = rec.check;
        return diag;
      }));
    }
  };

  const scanTarget = async (targetDoc = null) => {
    if (!vscode.workspace.isTrusted) return;
    const folder = targetDoc
      ? vscode.workspace.getWorkspaceFolder(targetDoc.uri)
      : vscode.workspace.workspaceFolders?.[0];
    if (!folder) {
      vscode.window.showWarningMessage('Open a folder or Git repository to run Code Guardian.');
      return;
    }

    const cfg = vscode.workspace.getConfiguration('codeGuardian');
    const repoRoot = folder.uri.fsPath;
    const ciScript = resolveCiScript(cfg.get('guardianPath'), repoRoot);
    if (!ciScript) {
      vscode.window.showErrorMessage('Set codeGuardian.guardianPath to your Code Guardian folder.');
      return;
    }

    const relFile = targetDoc ? path.relative(repoRoot, targetDoc.uri.fsPath).replace(/\\/g, '/') : '';
    if (relFile.startsWith('..')) return;

    statusBar.text = '$(sync~spin) Guardian scanning…';
    try {
      const result = await runGuardianCli({
        nodePath: cfg.get('nodePath'),
        ciScript,
        repoRoot,
        file: relFile,
        policyPath: cfg.get('policyPath') || ''
      });
      const gate = result.gate || { verdict: 'passed', score: 100, counts: { high: 0, medium: 0, low: 0 }, reasons: [], findings: [] };
      applyDiagnostics(repoRoot, gate.findings, relFile);
      statusBar.text = `$(shield) Guardian ${gate.score}/100 · ${gate.verdict}`;
      output.appendLine(`[${new Date().toISOString()}] ${relFile || 'workspace'}: score=${gate.score} verdict=${gate.verdict} findings=${gate.counts.total}`);
      if (!relFile && !gate.passed) {
        vscode.window.showWarningMessage(`Code Guardian CI gate blocked (${gate.score}/100): ${gate.reasons.join('; ')}`);
      } else if (!relFile) {
        vscode.window.showInformationMessage(`Code Guardian passed (${gate.score}/100, ${gate.counts.total} findings).`);
      }
    } catch (err) {
      statusBar.text = '$(shield) Guardian error';
      output.appendLine(`Error: ${err.message}`);
      vscode.window.showErrorMessage(`Code Guardian failed: ${err.message}`);
    }
  };

  const timers = new Map();
  context.subscriptions.push({dispose(){for(const timer of timers.values())clearTimeout(timer);}});
  context.subscriptions.push(
    diagnostics,
    output,
    statusBar,
    vscode.commands.registerCommand('codeGuardian.scanFile', () => {
      const editor = vscode.window.activeTextEditor;
      if (editor?.document) return scanTarget(editor.document);
      return scanTarget(null);
    }),
    vscode.commands.registerCommand('codeGuardian.scanWorkspace', () => scanTarget(null)),
    vscode.commands.registerCommand('codeGuardian.clearDiagnostics', () => {
      diagnostics.clear();
      statusBar.text = '$(shield) Guardian';
    }),
    vscode.commands.registerCommand('codeGuardian.openDashboard', () => {
      const url = vscode.workspace.getConfiguration('codeGuardian').get('dashboardUrl') || 'http://127.0.0.1:4317';
      vscode.env.openExternal(vscode.Uri.parse(url));
    }),
    vscode.workspace.onDidSaveTextDocument((doc) => {
      if (!vscode.workspace.getConfiguration('codeGuardian').get('scanOnSave')) return;
      const key=doc.uri.toString();
      clearTimeout(timers.get(key));
      timers.set(key,setTimeout(()=>{timers.delete(key);scanTarget(doc)},350));
    })
  );
}

function deactivate() {}

module.exports = {
  activate,
  deactivate,
  severityToDiagnosticLevel,
  groupDiagnosticsByFile,
  resolveCiScript,
  buildCiArgs
};
