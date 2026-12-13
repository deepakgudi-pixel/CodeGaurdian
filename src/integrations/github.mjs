import fs from 'node:fs';

/** Resolve changed file scope and trigger reason from a GitHub Actions event payload. */
export function eventScope(git) {
  const event = JSON.parse(fs.readFileSync(process.env.GITHUB_EVENT_PATH));
  const name = process.env.GITHUB_EVENT_NAME;

  if (!['pull_request', 'push'].includes(name)) {
    throw Error('Expected push or pull_request');
  }

  const validSha = (hash) => {
    if (!/^[0-9a-f]{40}$/.test(hash)) throw Error('Invalid event SHA');
    return hash;
  };

  const end = validSha(name === 'push' ? event.after : event.pull_request.head.sha);
  const start = validSha(name === 'push' ? event.before : event.pull_request.base.sha);

  if (git('rev-parse', 'HEAD').trim() !== end) {
    throw Error('Checkout does not match event head');
  }

  const base = name === 'pull_request' ? git('merge-base', start, end).trim() : start;
  const paths = /^0+$/.test(base)
    ? git('ls-tree', '-r', '--name-only', '-z', end)
    : git('diff', '--name-only', '-z', base, end);

  return {
    reason: `GitHub ${name === 'push' ? 'push' : 'pull request'}`,
    paths: paths.split('\0').filter(Boolean)
  };
}

/** Render a Markdown job summary suitable for GITHUB_STEP_SUMMARY. */
export function summary(run) {
  const escape = (value) =>
    String(value).replace(/[^\p{L}\p{N} ._/-]/gu, (c) => `&#${c.codePointAt(0)};`);

  return [
    `## Code Guardian · ${run.reason}`,
    '',
    `Change review · **${run.verdict}** · ${run.files.length} reviewed paths · ${run.findings.length} findings`,
    '',
    ...run.findings.slice(0, 100).map(
      (f) => `- **${f.severity}** ${escape(f.file)} (line ${f.line}) — ${escape(f.message)}`
    ),
    ...run.notes.map((note) => `- ${escape(note)}`),
    ''
  ].join('\n');
}
