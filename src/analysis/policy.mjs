import fs from 'node:fs';
import { z } from 'zod';

export function loadPolicy(filename, checks) {
  if (!filename) return {};
  const names = z.array(z.string().max(120).regex(/^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*$/)).max(40);
  const schema = z.object({
    htmlPolicy: z.object({ functions: names.optional(), tags: names.optional() }).strict().optional(),
    severity: z.record(z.string(), z.enum(['low', 'medium', 'high'])).optional(),
    denyPackages: z.array(z.string().min(1).max(214)).max(500).optional(),
    gate: z.object({
      minScore: z.number().int().min(0).max(100).optional(),
      maxCritical: z.number().int().min(0).optional(),
      maxHigh: z.number().int().min(0).optional(),
      maxMedium: z.number().int().min(0).optional(),
      maxTotal: z.number().int().min(0).optional(),
      blockNewHigh: z.boolean().optional(),
      failOn: z.enum(['high', 'medium', 'low', 'none']).optional(),
      excludePaths: z.array(z.string().min(1).max(200)).max(100).optional(),
      ignoreChecks: z.array(z.string().min(1).max(80)).max(50).optional()
    }).strict().optional()
  }).strict();
  const policy = schema.parse(JSON.parse(fs.readFileSync(filename, 'utf8')));
  for (const key of Object.keys(policy.severity || {})) {
    if (!Object.hasOwn(checks, key) && key !== 'model') throw Error('Unknown policy check ' + key);
  }
  for (const key of policy.gate?.ignoreChecks || []) {
    if (!Object.hasOwn(checks, key) && key !== 'model') throw Error('Unknown policy check ' + key);
  }
  return policy;
}
