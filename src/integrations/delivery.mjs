import crypto from 'node:crypto';
import { plugins } from '../analysis/checks.mjs';

export const allowed = new Set([...Object.keys(plugins), 'model']);

/**
 * Strip paths, source code, author names, diffs, and secrets before sending
 * run telemetry to the optional hosted viewer.
 */
export function compact(run) {
  const alias = (file) => `File ${1 + run.files.indexOf(file)}`;
  return {
    version: 1,
    uid: crypto.randomUUID(),
    time: run.time,
    reason: run.reason,
    verdict: run.verdict,
    repositoryVerdict: run.repositoryVerdict,
    fileCount: run.files.length,
    incomplete: Boolean(run.notes.length),
    findings: run.findings.slice(0, 500).map((f) => ({
      file: alias(f.file),
      line: f.line,
      check: f.check,
      severity: f.severity
    }))
  };
}

/** Publish minimized run telemetry when GUARDIAN_REPORT_URL is configured. */
export async function publish(run) {
  if (!process.env.GUARDIAN_REPORT_URL) return;

  const endpoint = new URL(process.env.GUARDIAN_REPORT_URL);
  const isLoopbackHttp =
    endpoint.protocol === 'http:' &&
    ['127.0.0.1', 'localhost'].includes(endpoint.hostname);

  if (endpoint.protocol !== 'https:' && !isLoopbackHttp) {
    throw Error('Report endpoint requires HTTPS');
  }

  const key = process.env.GUARDIAN_PUBLISH_TOKEN;
  if (!key) throw Error('Missing publish credential');

  const response = await fetch(endpoint, {
    method: 'POST',
    redirect: 'error',
    signal: AbortSignal.timeout(8000),
    headers: {
      authorization: `Bearer ${key}`,
      'content-type': 'application/json'
    },
    body: JSON.stringify(compact(run))
  });

  if (!response.ok) {
    throw Error(`Report delivery status ${response.status}`);
  }
}
