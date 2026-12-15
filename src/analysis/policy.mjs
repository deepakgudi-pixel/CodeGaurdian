import fs from 'node:fs';
import { z } from 'zod';

/**
 * Severity override map keyed by check name.
 * @typedef {Record<string, 'low' | 'medium' | 'high'>} SeverityMap
 */

/**
 * Gate policy thresholds for CI / pre-commit enforcement.
 * @typedef {Object} GatePolicy
 * @property {number} [minScore] - Minimum repository score (0-100)
 * @property {number} [maxCritical] - Max allowed critical findings
 * @property {number} [maxHigh] - Max allowed high findings
 * @property {number} [maxMedium] - Max allowed medium findings
 * @property {number} [maxTotal] - Max allowed total findings
 * @property {boolean} [blockNewHigh] - Block on any new high severity finding
 * @property {'high' | 'medium' | 'low' | 'none'} [failOn] - Fail gate at this severity or above
 * @property {string[]} [excludePaths] - Path patterns excluded from scanning
 * @property {string[]} [ignoreChecks] - Check names to ignore
 */

/**
 * Loaded policy configuration.
 * @typedef {Object} Policy
 * @property {{ functions?: string[], tags?: string[] }} [htmlPolicy] - Allowed HTML sanitizer functions / tags
 * @property {SeverityMap} [severity] - Per-check severity overrides
 * @property {string[]} [denyPackages] - Denied dependency package names
 * @property {GatePolicy} [gate] - CI gate thresholds
 */

/**
 * Load and validate a Guardian policy JSON file.
 * @param {string | undefined} filename - Path to policy JSON file
 * @param {Record<string, { run: Function }>} checks - Available check plugins keyed by name
 * @returns {Policy} Parsed and validated policy object (empty object when no filename)
 */
export function loadPolicy(filename, checks) {
  if (!filename) return {};
  /** @type {z.ZodArray<z.ZodString>} */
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
