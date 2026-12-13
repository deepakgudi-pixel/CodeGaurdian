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
  'billing.ts': 'export function total(items: number[]) {\n  return items.reduce((a,b) => a+b, 0);\n}\n',
  'view.ts': 'export const title = "Billing overview";\n',
  'panel.html': '<main>Account overview</main>\n',
  'theme.css': '.panel { padding: 1rem; }\n',
  'fetch.js': 'export const enabled = true;\n',
  '.env.example': 'mode = "review"\n',
  'package.json': '{"dependencies":{"lodash":"4.17.21"}}\n',
  "ui.js": "import { title } from './view';\nexport const mount = el => { el.textContent = title };\n"
};

function writeSamples() {
  for (const [file, source] of Object.entries(samples)) {
    fs.writeFileSync(path.join(repo, file), source);
  }
}

writeSamples();
git('add', '.');
git('commit', '-qm', 'Establish billing service and account view');

samples['.env.example'] += 'api_key = "synthetic-demo-only"\n';
samples['billing.ts'] = samples['billing.ts'].replace('0);', '0);   ');
samples['view.ts'] = 'export const title = location.search;\n';
samples['ui.js'] = samples['ui.js'].replace('textContent', 'innerHTML');
samples['theme.css'] += '.panel { color: navy; }\n';
samples['fetch.js'] += '// transport uses http://service.invalid\n';
samples['package.json'] = samples['package.json'].replace('4.17.21', '4.17.20');
writeSamples();

console.log('Synthetic repository:', repo);

const app = spawn(
  process.execPath,
  [fileURLToPath(new URL('app.mjs', import.meta.url)), repo],
  { stdio: 'inherit', env:{PATH:process.env.PATH,HOME:process.env.HOME,PORT:process.env.PORT||'4317',
      GUARDIAN_NO_DOTENV:'1',GUARDIAN_AUTO_AI_SCAN:'0',GUARDIAN_SHARE_CODE:'0'} }
);

for (const signal of ['SIGTERM', 'SIGINT']) {
  process.on(signal, () => app.kill(signal));
}
app.on('exit', (code) => process.exit(code || 0));
