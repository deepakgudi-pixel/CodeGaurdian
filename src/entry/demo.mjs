import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-demo-'));
const git = (...args) => execFileSync('git', args, { cwd: repo });

git('init', '-q');
git('config', 'user.name', 'Demo Developer');
git('config', 'user.email', 'demo@example.invalid');

const samples = {
  'billing.py': 'def total(items):\n    return sum(items)\n',
  'view.ts': 'export const title = "Billing overview";\n',
  'panel.html': '<main>Account overview</main>\n',
  'theme.css': '.panel { padding: 1rem; }\n',
  'fetch.go': 'package service\n\nfunc enabled() bool { return true }\n',
  'policy.orbit': 'mode = "review"\n',
  'package.json': '{"dependencies":{"lodash":"4.17.21"}}\n',
  'ui.js': 'export const mount = (el, text) => { el.textContent = text };\n'
};

function writeSamples() {
  for (const [file, source] of Object.entries(samples)) {
    fs.writeFileSync(path.join(repo, file), source);
  }
}

writeSamples();
git('add', '.');
git('commit', '-qm', 'Establish billing service and account view');

samples['policy.orbit'] += 'api_key = "synthetic-demo-only"\n';
samples['billing.py'] = samples['billing.py'].replace('sum(items)', 'sum(items)   ');
samples['ui.js'] = samples['ui.js'].replace('textContent', 'innerHTML');
samples['theme.css'] += '.panel { color: navy; }\n';
samples['fetch.go'] += '// transport uses http://service.invalid\n';
samples['package.json'] = samples['package.json'].replace('4.17.21', '4.17.20');
writeSamples();

console.log('Synthetic repository:', repo);

const app = spawn(
  process.execPath,
  [fileURLToPath(new URL('app.mjs', import.meta.url)), repo],
  { stdio: 'inherit' }
);

for (const signal of ['SIGTERM', 'SIGINT']) {
  process.on(signal, () => app.kill(signal));
}
app.on('exit', (code) => process.exit(code || 0));
