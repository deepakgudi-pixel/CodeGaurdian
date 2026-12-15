import { checkContent } from '../analysis/content.mjs';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { git, root, read, readForReview, digest, head } from './repo.mjs';
import { ModuleGraph, scriptFile } from '../analysis/flow.mjs';
import { loadPolicy } from '../analysis/policy.mjs';
import { plugins, secret, moduleInfo } from '../analysis/checks.mjs';

const server = new McpServer({ name: 'code-guardian', version: '1.0.0' });

const fileSchema = z.string().min(1);
const lineSchema = z.number().int().positive();
const commitSchema = z.string().regex(/^[a-f\d]{7,40}$/i);

/**
 * Result returned by every MCP tool: a single text content block.
 * @typedef {Object} McpContentBlock
 * @property {'text'} type
 * @property {string} text - JSON-serialized tool result
 */

/**
 * @typedef {Object} McpToolResult
 * @property {McpContentBlock[]} content
 */

/**
 * Schema for mutation tools (apply_patch / revert_patch).
 * @typedef {Object} MutateSchema
 * @property {string} file - File path relative to repo root
 * @property {number} line - 1-based line number
 * @property {string} before - SHA-256 digest of original file
 * @property {string} after - SHA-256 digest of expected patched file
 * @property {string} approval - HMAC-SHA256 authorization token
 * @property {string} [suffix] - Whitespace-only suffix for apply_patch
 * @property {string} [original] - Original line text (apply/revert)
 * @property {string} [replacement] - Replacement line text (apply)
 */

/**
 * A static check finding row produced by a plugin.
 * @typedef {number[]} FindingRow - [line, severity, message, suggestion]
 */

/**
 * Registered check plugin shape.
 * @typedef {Object} CheckPlugin
 * @property {(file: string, source: string, opts?: Object) => Promise<FindingRow[]>} run
 */

/**
 * Policy configuration loaded from disk.
 * @typedef {Object} PolicyConfig
 * @property {{ functions?: string[], tags?: string[] }} [htmlPolicy]
 * @property {Record<string, 'low' | 'medium' | 'high'>} [severity]
 * @property {string[]} [denyPackages]
 */

/**
 * Register an MCP tool with a JSON-serializing handler wrapper.
 * @param {string} name - Tool name
 * @param {string} description - Human-readable description
 * @param {z.ZodTypeAny} schema - Zod argument schema
 * @param {(args: any) => Promise<any>} handler - Tool implementation
 * @returns {void}
 */
function registerTool(name, description, schema, handler) {
  server.tool(name, description, schema, async (args) => ({
    content: [{ type: 'text', text: JSON.stringify(await handler(args)) }]
  }));
}

const graph = new ModuleGraph();
const policy = loadPolicy(process.env.GUARDIAN_POLICY, plugins);

registerTool('check_content', 'Review proposed web file content without writing it', {
  file: fileSchema, content: z.string()
}, async args => {
  try { return await checkContent(args, policy); }
  catch (err) {
    throw Error(`check_content failed: ${err instanceof Error ? err.message : String(err)}`);
  }
});

// Only static summaries cross file boundaries. The model cannot request this tool.
registerTool('prepare_review', 'Refresh JavaScript and TypeScript import summaries', {
  updated: z.array(fileSchema), removed: z.array(fileSchema), seeds: z.array(fileSchema).optional()
}, async ({ updated, removed, seeds }) => {
  const changes = new Map(removed.map(file => [file, null]));
  for (const file of updated) {
    if (!scriptFile(file)) continue;
    try {
      const source = read(file);
      changes.set(file, /\b(?:import|export|require)\b/.test(source)
        ? await moduleInfo(file, source, policy.htmlPolicy) : { bindings: new Map(), exports: new Set() });
    } catch {
      // Never carry a previous safe classification across an unreadable revision.
      changes.set(file, null);
    }
  }
  return graph.update(changes, seeds ? new Set(seeds) : undefined);
});

registerTool('repository_graph', 'Current module imports from the prepared review', {}, () => graph.diagram());

// Expose every check plugin dynamically as `check_<name>`.
for (const [name, plugin] of Object.entries(plugins)) {
  registerTool(
    `check_${name}`,
    `Check a repository text file for ${name}`,
    { file: fileSchema },
    async ({ file }) =>
      (await plugin.run(file, name === 'dependencies' ? readForReview(file) : read(file), { graph, denyPackages: policy.denyPackages, htmlPolicy: policy.htmlPolicy }))
        .slice(0, 50)
        .map(([line, severity, message, suggestion]) => ({
          check: name,
          file,
          line,
          endLine: line,
          severity: policy.severity?.[name] ?? severity,
          message,
          suggestion
        }))
  );
}

registerTool(
  'get_diff',
  'Working diff against HEAD or commit diff',
  { file: fileSchema, commit: commitSchema.optional() },
  ({ file, commit }) => {
    read(file);
    if (commit) {
      return git('show', '--format=', '--no-ext-diff', '--no-textconv', commit, '--', file);
    }
    if (!head() || !git('ls-files', '--', file).trim()) {
      return read(file)
        .split('\n')
        .map((l) => `+${l}`)
        .join('\n');
    }
    return git('diff', '--no-ext-diff', '--no-textconv', 'HEAD', '--', file);
  }
);

registerTool(
  'get_file_history',
  'Recent commits affecting file',
  { file: fileSchema },
  ({ file }) => (head() ? git('log', '-6', '--format=%h %as %an | %s', '--', file) : '')
);

registerTool(
  'blame_lines',
  'Line attribution including working edits',
  { file: fileSchema, line: lineSchema },
  ({ file, line }) => {
    try {
      return `${git('blame', '-L', `${line},${line}`, '--', file).split(')').shift()})`;
    } catch {
      return 'Uncommitted or untracked line';
    }
  }
);

registerTool(
  'find_co_changed_files',
  'Frequent companions in last 20 relevant commits',
  { file: fileSchema },
  ({ file }) => {
    if (!head()) return [];
    const counts = {};
    const commits = git('log', '-20', '--format=%H', '--', file)
      .trim()
      .split('\n')
      .filter(Boolean);

    for (const hash of commits) {
      const companions = git('diff-tree', '--root', '--no-commit-id', '--name-only', '-r', '-z', hash)
        .split('\0')
        .filter((f) => f && f !== file);
      for (const companion of companions) {
        counts[companion] = (counts[companion] || 0) + 1;
      }
    }

    return Object.entries(counts)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 5);
  }
);

registerTool(
  'get_commit_details',
  'Commit author, date, subject and files',
  { commit: commitSchema },
  ({ commit }) => git('show', '--format=%h %as %an | %s', '--name-only', commit)
);

registerTool(
  'read_excerpt',
  'Read a bounded, line-numbered source excerpt',
  { file: fileSchema, line: lineSchema },
  ({ file, line }) => {
    const lines = read(file).split('\n');
    if (line > lines.length) throw Error('Line outside file');
    const start = Math.max(0, line - 5);
    return {
      head: head(),
      lines: lines.slice(start, line + 4).map((text, offset) => [start + offset + 1, text])
    };
  }
);

registerTool(
  'review_code',
  'Read a numbered source excerpt for judgment',
  { file: fileSchema },
  ({ file }) =>
    read(file)
      .split('\n')
      .slice(0, 200)
      .map((text, index) => [index + 1, text])
);

registerTool(
  'production_readiness',
  'Rank confirmed severities',
  { severities: z.array(z.enum(['high', 'medium', 'low'])) },
  ({ severities }) =>
    severities.includes('high')
      ? 'blocked'
      : severities.includes('medium')
        ? 'needs work'
        : 'ready'
);

const mutateSchema = {
  file: fileSchema,
  line: lineSchema,
  before: z.string(),
  after: z.string(),
  approval: z.string(),
  suffix: z.string().regex(/^[ \t]+$/).optional(),
  original: z.string().optional(),
  replacement: z.string().optional()
};

function buildWhitespaceFix(file, line) {
  const src = read(file);
  const lines = src.split('\n');
  const oldLine = lines[line - 1];

  if (oldLine === undefined || secret.test(oldLine) || !/[^\S\r\n]+\r?$/.test(oldLine)) {
    throw Error('No eligible edit');
  }

  lines[line - 1] = oldLine.replace(/[ \t]+(\r?)$/, '$1');
  return {
    src,
    next: lines.join('\n'),
    diff: `--- a/${file}\n+++ b/${file}\n@@ -${line} +${line} @@\n-${oldLine}\n+${lines[line - 1]}`
  };
}

registerTool(
  'propose_patch',
  'Preview a whitespace-only edit',
  { file: fileSchema, line: lineSchema },
  ({ file, line }) => {
    const { src, next, diff } = buildWhitespaceFix(file, line);
    const lineText = src.split('\n')[line - 1];
    const suffixMatch = lineText.match(/[ \t]+(?=\r?$)/);
    const suffix = suffixMatch ? suffixMatch[0] : '';
    return {
      file,
      line,
      before: digest(src),
      after: digest(next),
      suffix,
      diff
    };
  }
);

function buildLineReplacement(file, line, replacement) {
  const src = read(file);
  const lines = src.split('\n');
  const original = lines[line - 1];

  if (
    original === undefined ||
    /[\r\n\0]/.test(replacement) ||
    replacement.length > 2000 ||
    secret.test(original) ||
    secret.test(replacement) ||
    original === replacement
  ) {
    throw Error('Ineligible replacement');
  }

  if (original.endsWith('\r')) replacement += '\r';
  lines[line - 1] = replacement;
  return {
    src,
    next: lines.join('\n'),
    original,
    diff: `--- a/${file}\n+++ b/${file}\n@@ -${line} +${line} @@\n-${original}\n+${replacement}`
  };
}

registerTool(
  'propose_replacement',
  'Preview a single line fix',
  { file: fileSchema, line: lineSchema, replacement: z.string() },
  ({ file, line, replacement }) => {
    const { src, next, original, diff } = buildLineReplacement(file, line, replacement);
    return {
      file,
      line,
      replacement,
      original,
      diff,
      before: digest(src),
      after: digest(next)
    };
  }
);

// File mutations require a valid per-process HMAC approval bound to mode, path, line, and whole-file hashes.
for (const mode of ['apply', 'revert']) {
  registerTool(
    `${mode}_patch`,
    'Perform an explicitly approved, hash-bound edit',
    mutateSchema,
    ({ file, line, before, after, approval, suffix, original: oldLine, replacement }) => {
      const approvalKey = process.env.GUARDIAN_APPROVAL;
      if (!approvalKey) {
        throw Error('GUARDIAN_APPROVAL environment variable is required for patch operations');
      }
      const expectedHmac = crypto
        .createHmac('sha256', approvalKey)
        .update(JSON.stringify([mode, file, line, before, after]))
        .digest('hex');

      if (approval !== expectedHmac) {
        throw Error('Approval required');
      }

      const src = read(file);
      if (digest(src) !== (mode === 'apply' ? before : after)) {
        throw Error('Stale patch: file changed');
      }

      const lines = src.split('\n');
      lines[line - 1] = oldLine ?? lines[line - 1].replace(/(\r?)$/, `${suffix}$1`);
      const original = lines.join('\n');

      const next =
        mode === 'apply'
          ? replacement === undefined
            ? buildWhitespaceFix(file, line).next
            : buildLineReplacement(file, line, replacement).next
          : original;

      if (typeof next !== 'string' || digest(next) !== (mode === 'apply' ? after : before)) {
        throw Error('Original unavailable or patch mismatch');
      }

      const dest = path.join(root, file);
      const tmp = `${dest}.guardian-${crypto.randomUUID()}`;
      try {
        fs.writeFileSync(tmp, next, { flag: 'wx', mode: fs.statSync(dest).mode });
        if (read(file) !== src) throw Error('Stale patch');
        fs.renameSync(tmp, dest);
      } finally {
        fs.rmSync(tmp, { force: true });
      }

      return mode === 'apply' ? 'applied' : 'reverted';
    }
  );
}

await server.connect(new StdioServerTransport());
