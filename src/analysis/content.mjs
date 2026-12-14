import { webFile } from './web-scope.mjs';
import { plugins } from './checks.mjs';

export const maxContentBytes = 512 * 1024;

// Analyze one proposed file in isolation. Never return source, paths or model text.
export async function checkContent({ file, content }, policy = {}) {
  if (typeof file !== 'string' || !file.trim() || file.includes('\0')) throw Error('Invalid file name');
  const name = file.replaceAll('\\', '/');
  if (!webFile(name)) return { verdict: 'skipped', findings: [] };
  if (typeof content !== 'string' || content.includes('\0') || Buffer.byteLength(content) > maxContentBytes) {
    throw Error('Expected up to 512 KiB of text');
  }
  const findings = [];
  for (const check of ['secrets', 'xss', 'injection']) {
    const rows = await plugins[check].run(name, content, { htmlPolicy: policy.htmlPolicy });
    for (const [line, severity] of rows) {
      if ((policy.severity?.[check] ?? severity) === 'high') findings.push({ check, line });
      if (findings.length === 50) break;
    }
    if (findings.length === 50) break;
  }
  return { verdict: findings.length ? 'blocked' : 'clear', findings };
}
