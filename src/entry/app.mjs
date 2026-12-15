import { webFile } from '../analysis/web-scope.mjs';
import { page } from '../ui/shell.mjs';
import { setTimeout as delay } from 'node:timers/promises';
import { identify, Insights, architecture } from '../analysis/insights.mjs';
import { draftPlan, decidePatch } from '../ai/remediation.mjs';
import {
  modelLabel,
  withProvider,
  activeProviderKey,
  setProviderPreference
} from '../ai/provider.mjs';
import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { scriptFile } from '../analysis/flow.mjs';
import { advisoryStatus, manifest, ecosystem } from '../analysis/dependencies.mjs';
import { plugins } from '../analysis/checks.mjs';
import { loadPolicy } from '../analysis/policy.mjs';
import { publish } from '../integrations/delivery.mjs';
import { modelReview, modelFix, isAiEnabled } from '../ai/model.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
if (process.env.GUARDIAN_NO_DOTENV !== '1' && process.env.NODE_ENV !== 'test') {
  const envFile = path.resolve(here, '..', '..', '.env');
  if (fs.existsSync(envFile)) {
    for (const rawLine of fs.readFileSync(envFile, 'utf8').split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith('#')) continue;
      const eq = line.indexOf('=');
      if (eq <= 0) continue;
      const k = line.slice(0, eq).trim();
      if (!k || /^[0-9]/.test(k)) continue;
      let v = line.slice(eq + 1).trim();
      if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) {
        v = v.slice(1, -1);
      }
      if (!(k in process.env)) process.env[k] = v;
    }
  }
}
process.env.GUARDIAN_REPO = path.resolve(process.argv[2] || '.');

const { eventScope, summary } = await import('../integrations/github.mjs');
const { root, git, files, read, readForReview, head, digest } = await import('../mcp/repo.mjs');
process.env.GUARDIAN_REPO = root;

const storage =
  process.env.GUARDIAN_STATE ||
  path.resolve(root, git('rev-parse', '--git-path', 'code-guardian').trim());
fs.mkdirSync(storage, { recursive: true, mode: 0o700 });

// Note: node:sqlite (DatabaseSync) is experimental in Node.js 22 and API may change.
const db = new DatabaseSync(path.join(storage, 'history.sqlite'));
db.exec(
  'PRAGMA journal_mode=WAL; CREATE TABLE IF NOT EXISTS runs(id INTEGER PRIMARY KEY, data TEXT NOT NULL);'
);

let port = Number(process.env.PORT || 4317);

/**
 * Find an available TCP port starting from startPort.
 * @param {number} startPort
 * @returns {Promise<number>}
 */
async function findAvailablePort(startPort) {
  return new Promise((resolve, reject) => {
    const srv = http.createServer();
    srv.once('error', (err) => {
      if (err.code === 'EADDRINUSE') {
        resolve(findAvailablePort(startPort + 1));
      } else {
        reject(err);
      }
    });
    srv.once('listening', () => {
      srv.close();
      resolve(startPort);
    });
    srv.listen(startPort);
  });
}
const policy = loadPolicy(process.env.GUARDIAN_POLICY, plugins);
const approvalKey = crypto.randomBytes(32).toString('hex');
const approvalToken = crypto.randomUUID();

const client = new Client({ name: 'guardian-reviewer', version: '1.0.0' });
await client.connect(
  new StdioClientTransport({
    command: process.execPath,
    args: [path.resolve(here, '..', 'mcp', 'server.mjs')],
    env: {
      PATH: process.env.PATH,
      GUARDIAN_REPO: root,
      GUARDIAN_POLICY: process.env.GUARDIAN_POLICY || '',
      GUARDIAN_APPROVAL: approvalKey
    }
  })
);

const toolset = (await client.listTools()).tools;
const streams = new Set();

function emitEvent(kind, detail) {
  const frame = `data: ${JSON.stringify({ kind, detail, time: Date.now() })}\n\n`;
  for (const stream of streams) {
    stream.write(frame);
  }
}

async function callMcp(name, args) {
  emitEvent('tool started', name);
  try {
    const result = await client.callTool({ name, arguments: args });
    if (result.isError) throw Error(result.content[0].text);
    return JSON.parse(result.content[0].text);
  } finally {
    emitEvent('tool finished', name);
  }
}

const saveRun = (run) =>
  db.prepare('UPDATE runs SET data=? WHERE id=?').run(JSON.stringify(run), run.id);

for (const row of db.prepare('SELECT id,data FROM runs').all()) {
  const run = JSON.parse(row.data);
  if (run.aiPending) {
    run.aiPending=0;
    run.notes.push('AI review interrupted by restart');
    run.status='finished with notes';
    saveRun(run);
  } else if (run.status === 'reviewing') {
    run.status = 'interrupted';
    saveRun(run);
  }
}

const ciScope = process.argv[3] === '--github' ? eventScope(git) : null;
const { takeSnapshot } = await import('../mcp/snapshot.mjs');
let snapshot = new Map();
let lastFull = 0;
let active = new Map();
let incomplete = new Set();
let health = null;

const insights = new Insights(db);
db.exec('CREATE TABLE IF NOT EXISTS plans(id TEXT PRIMARY KEY, data TEXT NOT NULL)');
let graph = { nodes: [], edges: [] };
let overview;
let workspaceBusy = false;
let drafting = false;
let lastHead;
let isFirstScan = true;

async function scan(scope) {
  const currentHead = head();
  const full = isFirstScan || scope || currentHead !== lastHead || Date.now() - lastFull >= 60000;
  const { entries, errors } = takeSnapshot(snapshot, full);
  if (full) lastFull = Date.now();
  const now = new Map();
  const changed = new Set();
  for (const [file, entry] of entries) {
    if (entry.hash) now.set(file, entry.hash);
    if (entry.hash !== snapshot.get(file)?.hash ||
        (!entry.hash && manifest.test(file) && entry.stamp !== snapshot.get(file)?.stamp)) changed.add(file);
  }
  for (const [file, entry] of snapshot) {
    if (entry.hash && !entries.has(file)) changed.add(file);
  }
  // Retry persistent failures on full passes without generating a run every poll.
  for (const file of errors.keys()) {
    if (full || !incomplete.has(file)) changed.add(file);
  }
  for (const file of incomplete) {
    if (full || (!errors.has(file) && !entries.has(file))) changed.add(file);
  }

  // Capture saved content before expanding the review to commit paths and importers.
  const saved = !isFirstScan && !scope && !ciScope && !process.env.GUARDIAN_REMOTE
    ? new Set([...changed].filter(file => now.has(file))) : new Set();
  if (!isFirstScan && currentHead && currentHead !== lastHead) {
    try {
      const diffOut = lastHead
        ? git('diff', '--name-only', '-z', lastHead, currentHead)
        : git('diff-tree', '--root', '-r', '--no-commit-id', '--name-only', '-z', currentHead);
      for (const file of diffOut.split('\0').filter(Boolean)) {
        changed.add(file);
      }
    } catch {
      // Fall back to working tree snapshot diff if history is shallow.
    }
  }

  if (scope) for (const file of scope.paths) changed.add(file);
  for (const file of changed) if (!webFile(file)) changed.delete(file);
  const scripts = [...changed].filter(scriptFile);
  let impacted = [];
  if (scripts.length) {
    impacted = await callMcp('prepare_review', {
      ...(ciScope ? { seeds: ciScope.paths } : {}),
      updated: scripts.filter(file => now.has(file)),
      removed: scripts.filter(file => !now.has(file))
    });
  }
  if (ciScope) {
    changed.clear();
    for (const file of ciScope.paths) if (webFile(file)) changed.add(file);
  }
  for (const file of impacted) changed.add(file);

  const nextGraph = scripts.length && !ciScope ? await callMcp('repository_graph', {}) : graph;
  const reason = scope
    ? scope.reason
    : ciScope
      ? ciScope.reason
      : isFirstScan
        ? 'initial scan'
        : currentHead !== lastHead
          ? 'commit'
          : 'save';
  const shouldTrigger = scope || isFirstScan || currentHead !== lastHead || changed.size > 0;

  if (!shouldTrigger) {
    snapshot = entries;
    return;
  }

  const run = {
    time: Date.now(),
    reason,
    head: currentHead,
    files: [...changed],
    impacted,
    hashes: Object.fromEntries([...changed].map((f) => [f, now.get(f)])),
    status: 'reviewing',
    findings: [],
    notes: []
  };
  run.id = Number(db.prepare('INSERT INTO runs(data) VALUES(?)').run('{}').lastInsertRowid);
  saveRun(run);
  emitEvent('run started', reason);

  for (const name of new Set([...changed].filter(f => now.has(f)).map(ecosystem).filter(Boolean))) {
    const { imported } = advisoryStatus[name];
    if (!imported || Date.now() - Date.parse(imported) > 7 * 86400000) {
      run.notes.push(name + ' advisory coverage limited or stale. Run npm run advisories:update and restart.');
    }
  }
  const checkTools = toolset.filter((tool) => (tool.name.startsWith('check_') && tool.name !== 'check_content'));

  const reviewFiles = [];
  const nextActive = new Map(active);
  const pending = new Set(incomplete);
  for (const file of changed) {
    revisions.get(file)?.abort();
    pending.delete(file);
    if (errors.has(file)) {
      pending.add(file);
      run.notes.push(file + ': ' + errors.get(file));
      continue;
    }
    if (!now.has(file)) {
      if (manifest.test(file) && entries.has(file)) {
        pending.add(file);
        run.notes.push(file + ' outside supported text scope. Dependency review incomplete.');
        continue;
      }
      nextActive.delete(file);
      run.notes.push(`${file} removed or outside text scope`);
      continue;
    }

    try {
      const findings = [];
      const large = entries.get(file)?.large;
      if (large) run.notes.push(file + ' reviewed for dependencies only due to size');
      for (const check of checkTools) {
        if (large && check.name !== 'check_dependencies') continue;
        findings.push(...(await callMcp(check.name, { file })));
      }

      for (const finding of findings) {
        finding.severity = policy.severity?.[finding.check] ?? finding.severity;
      }
      if (findings.length) {
        const history = await callMcp('get_file_history', { file });
        const companions = await callMcp('find_co_changed_files', { file });
        for (const finding of findings) {
          finding.history = history;
          finding.companions = companions;
          finding.blame = await callMcp('blame_lines', { file, line: finding.line });
          if (finding.check === 'hygiene' && !process.env.GUARDIAN_REMOTE) {
            try {
              finding.patch = {
                ...(await callMcp('propose_patch', { file, line: finding.line })),
                status: 'proposed'
              };
              emitEvent('fix proposed', file);
            } catch {
              // Skip if line became ineligible for whitespace patch.
            }
          }
        }
      }

      const source = readForReview(file);
      if (digest(source) !== now.get(file)) {
        pending.add(file);
        run.notes.push(`${file} changed during review`);
        continue;
      }

      if (!large && autoReviewEnabled() && (process.env.GUARDIAN_AUTO_AI_SCAN==='1' || saved.has(file))) {
        reviewFiles.push(file);
      }
      if (findings.length) {
        identify(findings, source);
        nextActive.set(file, findings.map(({uid, file, line, severity, message, check, suggestion}) =>
          ({uid, file, line, severity, message, check, suggestion, reviewOnly: large})));
      } else nextActive.delete(file);
      for (const finding of findings) {
        run.findings.push(finding);
        emitEvent('finding created', finding.check);
      }
    } catch (err) {
      pending.add(file);
      run.notes.push(`${file}: ${err.message}`);
    }
  }

  const severityRank = { high: 0, medium: 1, low: 2 };
  run.findings.sort((a, b) => severityRank[a.severity] - severityRank[b.severity]);
  run.verdict = await callMcp('production_readiness', {
    severities: run.findings.map((f) => f.severity)
  });
  if ([...changed].some(file => pending.has(file)) && run.verdict === 'ready') run.verdict = 'needs work';
  if (!now.size || !changed.size) {
    run.verdict = 'incomplete';
    run.notes.push('No supported web files in this scan.');
  }
  if (!ciScope) {
    active = nextActive;
    incomplete = pending;
    graph = nextGraph;
    overview = architecture(graph, [...now.keys()]);
    health = insights.measure(run.id, [...active.values()].flat(), pending.size || Number(!now.size), reason);
    run.repositoryVerdict = health.verdict;
    insights.logAudit({
      actor: 'guardian',
      role: 'scanner',
      action: 'scan.completed',
      target: reason,
      detail: { run: run.id, verdict: health.verdict, score: health.score, total: health.total }
    });
  }
  isFirstScan = false;
  lastHead = currentHead;
  snapshot = entries;
  run.status = run.notes.length ? 'finished with notes' : 'finished';

  if (reviewFiles.length) {
    run.aiPending=reviewFiles.length;
    saveRun(run);
    emitEvent('run finished',run.verdict);
    for (const file of reviewFiles) enqueueReview(run,file);
    return run;
  }
  try {
    await publish(run);
  } catch (err) {
    run.notes.push(err.message);
    if (ciScope) process.exitCode = 1;
  }

  saveRun(run);
  emitEvent('run finished', run.verdict);
  return run;
}

// Serialize automatic requests without holding the watcher lock. Each job owns
// one revision. Superseded jobs must never append to the current health state.
let reviews = Promise.resolve();
const revisions = new Map();

function enqueueReview(run, file) {
  const controller = new AbortController();
  revisions.set(file, controller);
  const job = {file, id:run.id, hash:run.hashes[file], revision:run.head, signal:controller.signal};
  reviews = reviews.then(()=>reviewSavedFile(job))
    .catch(error=>emitEvent('review error',error.message))
    .finally(()=>{ if (revisions.get(file)===controller) revisions.delete(file); });
}

async function reviewSavedFile({file,id,hash,revision,signal}) {
  function readVersion() {
    signal.throwIfAborted();
    const source = read(file);
    if (head()!==revision || digest(source)!==hash) throw Error('File changed');
    return source;
  }
  async function checkedTool(name,args) {
    readVersion();
    const result = await callMcp(name,args);
    readVersion();
    return result;
  }
  let findings, failure;
  try {
    readVersion();
    emitEvent('AI review started',file);
    findings = await modelReview(file,toolset,checkedTool,activeProviderKey(),signal);
    if (findings.length) {
      const history = await checkedTool('get_file_history',{file});
      const companions = await checkedTool('find_co_changed_files',{file});
      for (const f of findings) {
        f.history=history;
        f.companions=companions;
        f.severity=policy.severity?.model ?? f.severity;
        f.blame=await checkedTool('blame_lines',{file,line:f.line});
      }
    }
  } catch (error) { failure=error; }

  // A scan or approval may be holding a snapshot of the run. Reload it after
  // that operation finishes and append without changing existing patch indices.
  while (scanning || workspaceBusy || pendingDecisions.has(id)) await delay(30);
  const record=db.prepare('SELECT data FROM runs WHERE id=?').get(id);
  if (!record) return;
  const run=JSON.parse(record.data);
  run.aiPending--;
  let source;
  try { source=readVersion(); } catch { source=null; }
  if (source===null || snapshot.get(file)?.hash!==hash || incomplete.has(file)) {
    run.notes.push(file+' · AI review superseded by a newer revision');
  } else if (failure) {
    run.notes.push(file+' · Model review incomplete: '+failure.message);
  } else {
    run.aiReviewed=(run.aiReviewed||0)+1;
    if (findings.length) {
      identify(findings,source);
      run.findings.push(...findings);
      if (findings.some(f=>f.severity==='high')) run.verdict='blocked';
      else if (run.verdict==='ready' && findings.some(f=>f.severity==='medium')) run.verdict='needs work';
      const rows=findings.map(({history,companions,blame,...finding})=>finding);
      active.set(file,[...(active.get(file)||[]),...rows]);
      health=insights.measure(health.run,[...active.values()].flat(),incomplete.size,'AI review');
      if (health.run===id) run.repositoryVerdict=health.verdict;
      else if (run.verdict==='blocked') run.repositoryVerdict='blocked';
      else if (run.verdict==='needs work' && run.repositoryVerdict==='ready') run.repositoryVerdict='needs work';
    }
  }
  run.status=run.notes.length?'finished with notes':'finished';
  saveRun(run);
  emitEvent('run updated','AI review · '+file);
  if (!run.aiPending) {
    insights.logAudit({actor:'guardian',role:'scanner',action:'ai.completed',target:run.reason,
      detail:{run:id,reviewed:run.aiReviewed||0,verdict:run.verdict}});
    try { await publish(run); } catch(error) { emitEvent('review error',error.message); }
  }
}

let scanning = false;
async function tick() {
  if (scanning || workspaceBusy) return;
  scanning = true;
  try {
    await withProvider(()=>scan());
  } catch (err) {
    console.error(err.message);
    emitEvent('review error', err.message);
  } finally {
    scanning = false;
  }
}

const autoReviewEnabled = () => !process.env.GUARDIAN_REMOTE && !ciScope && isAiEnabled() &&
  ['1','saves'].includes(process.env.GUARDIAN_AUTO_AI_SCAN);
const pendingDecisions = new Set();


const hasChatAuth = (req) =>
  Boolean(process.env.GUARDIAN_BRIDGE) ||
  (!process.env.GUARDIAN_REMOTE && req.headers['x-guardian-token'] === approvalToken);

function setSecurityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
  );
}

// Keep the selected provider and its credentials together throughout every tool turn.
const api = http.createServer((req,res) => ['/model','/provider'].includes(req.url)
  ? handle(req,res) : withProvider(()=>handle(req,res)));
async function handle(req,res) {
  setSecurityHeaders(res);
  const reply = (status, body) => {
    res.writeHead(status, {
      'Content-Type': 'application/json',
      'Cache-Control': 'no-store'
    });
    res.end(JSON.stringify(body));
  };

  try {
    if (
      process.env.GUARDIAN_BRIDGE &&
      req.headers['x-guardian-bridge'] !== process.env.GUARDIAN_BRIDGE
    ) {
      return reply(403, 'Private worker');
    }

    if (req.headers.host !== `127.0.0.1:${port}` && req.headers.host !== `localhost:${port}`) {
      return reply(403, 'Local access required');
    }

    if (req.method === 'GET' && req.url === '/') {
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.setHeader('Cache-Control', 'no-store');
      let html = page('dashboard.html')
        .replace('<!--WORKSPACE-->', () => fs.readFileSync(path.resolve(here, '..', 'ui', 'workspace.html'), 'utf8'));
      if (!process.env.GUARDIAN_BRIDGE && !process.env.GUARDIAN_REMOTE) {
        html = html
          .replace('</main>', () => `${fs.readFileSync(path.resolve(here, '..', 'ui', 'chat-panel.html'), 'utf8')}</main>`)
          .replaceAll('__PORTAL_CSRF__', approvalToken);
      }
      res.end(html.replace('__TOKEN__', approvalToken));
      return;
    }

    if (req.method === 'GET' && req.url === '/state' && !process.env.GUARDIAN_BRIDGE) {
      const hasEnvKey = !process.env.GUARDIAN_REMOTE &&
        Boolean(process.env.OPENROUTER_API_KEY);
      return reply(200, {
        chatKey: Boolean(isAiEnabled()),
        ownerKey: Boolean(hasEnvKey && process.env.GUARDIAN_SHARE_CODE === '1')
      });
    }

    if (req.method === 'GET' && req.url === '/api') {
      const runs = db
        .prepare('SELECT data FROM runs ORDER BY id DESC LIMIT 40')
        .all()
        .map((row) => JSON.parse(row.data));
      const aiReady = isAiEnabled();
      return reply(200, {
        repo: path.basename(root),
        health, graph, overview,
        local: !process.env.GUARDIAN_REMOTE,
        plans: db.prepare('SELECT data FROM plans ORDER BY rowid DESC LIMIT 12').all().map(row => JSON.parse(row.data)),
        audit: insights.auditTrail(80),
        auditVerification: insights.verifyAuditChain(),
        provider: aiReady ? modelLabel() : '',
        hostAi: !process.env.GUARDIAN_REMOTE && Boolean(process.env.OPENROUTER_API_KEY),
        autoReview: autoReviewEnabled(),
        advisoryStatus,
        policyEnabled: Boolean(process.env.GUARDIAN_POLICY),
        aiEnabled: aiReady,
        mode: aiReady ? modelLabel() : 'Offline · AI disabled',
        tools: toolset.length,
        runs
      });
    }

    if (req.method === 'GET' && req.url === '/audit') {
      return reply(200, {
        repo: path.basename(root),
        verification: insights.verifyAuditChain(),
        entries: insights.auditTrail(200)
      });
    }

    if (req.method === 'GET' && req.url === '/events') {
      res.writeHead(200, {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache'
      });
      res.write(': connected\n\n');
      streams.add(res);
      req.on('close', () => streams.delete(res));
      return;
    }

    if (req.method==='POST' && ['/model','/provider'].includes(req.url)) {
      if (!hasChatAuth(req) || (process.env.GUARDIAN_BRIDGE && req.url!=='/provider')) return reply(403,'Local approval required');
      let buf='';
      for await (const chunk of req) {
        buf+=chunk;
        if (buf.length>2000) return reply(413,'Too large');
      }
      const payload=JSON.parse(buf);
      if (payload.consent!==true) return reply(400,'Confirm external sharing');
      const updated=setProviderPreference(payload);
      insights.logAudit({actor:'reviewer',role:'developer',action:'ai.provider',target:updated.label,detail:{provider:updated.provider}});
      return reply(200,{...updated,connected:isAiEnabled(),aiEnabled:isAiEnabled(),autoReview:autoReviewEnabled()});
    }

    if (req.method === 'POST' && req.url === '/model-review' && hasChatAuth(req)) {
      let buf = '';
      for await (const chunk of req) {
        buf += chunk;
        if (buf.length > 3000) return reply(413, 'Too large');
      }
      const { file, key } = JSON.parse(buf);
      const effective = activeProviderKey();
      if ((!effective && !isAiEnabled()) || !files().includes(file)) {
        return reply(403, 'Select a reviewed file and configure an AI provider');
      }
      const findings = await modelReview(file, toolset, callMcp, effective);
      for (const finding of findings) {
        finding.severity = policy.severity?.[finding.check] ?? finding.severity;
      }
      return reply(200, { file, head: head(), findings });
    }

    if (req.method === 'POST' && req.url === '/chat' && hasChatAuth(req)) {
      let buf = '';
      for await (const chunk of req) {
        buf += chunk;
        if (buf.length > 36000) return reply(413, 'Too large');
      }
      const args = JSON.parse(buf);
      const allFiles = files();
      if (args.file && !allFiles.includes(args.file)) {
        return reply(403, 'File outside selected repository');
      }
      const latestRow = db.prepare('SELECT data FROM runs ORDER BY id DESC LIMIT 1').get();
      const latestFindings = latestRow ? JSON.parse(latestRow.data).findings || [] : [];
      const chatModule = await import('../ai/chat.mjs');
      const resolvedKey = activeProviderKey();

      if (args.stream) {
        res.writeHead(200, {
          'Content-Type': 'text/event-stream',
          'Cache-Control': 'no-cache'
        });
        const sendEvent = (event, data) => {
          if (!res.writableEnded) {
            res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
          }
        };
        try {
          await chatModule.streamAnswer(
            { ...args, key: resolvedKey, allFiles, architecture: overview, findings: health?.findings ?? latestFindings },
            callMcp,
            sendEvent
          );
        } catch (err) {
          sendEvent('error', { message: err.message || 'Chat request failed' });
        } finally {
          if (!res.writableEnded) res.end();
        }
        return;
      }

      return reply(
        200,
        await chatModule.answer({ ...args, key: resolvedKey, allFiles, architecture: overview, findings: health?.findings ?? latestFindings }, callMcp)
      );
    }

    if (req.method === 'POST' && req.url === '/workspace') {
      if (process.env.GUARDIAN_REMOTE || req.headers['x-guardian-token'] !== approvalToken) {
        return reply(403, 'Local approval required');
      }
      let raw = '';
      for await (const chunk of req) {
        raw += chunk;
        if (raw.length > 5000) return reply(413, 'Too large');
      }
      const { action, uid, status, ids, team, level, id, index, run, key, assignee, comment, actor, role } = JSON.parse(raw);
      if (!health || scanning || workspaceBusy) return reply(409, 'Review in progress. Retry shortly.');
      if (run !== health.run) return reply(409, 'Scan changed. Refresh and try again.');
      const generating = action === 'plan' || action === 'explain';
      if (drafting) return reply(409, 'Model request in progress');
      drafting = generating;
      workspaceBusy = !generating;
      const actorMeta = { actor: actor || 'reviewer', role: role || 'developer' };
      try {
        if (action === 'explain') {
          const sessionKey = activeProviderKey();
          if (!isAiEnabled() && !sessionKey) return reply(403, 'Configure a model first');
          const { answer } = await import('../ai/chat.mjs');
          const explanation = await answer({
            question: 'Explain the architecture, responsibilities, entry points and data flow. Cite specific imports and identify uncertainty.',
            level, architecture: overview, allFiles: files(), findings: health.findings,
            key: activeProviderKey(sessionKey)
          }, callMcp);
          if (health.run !== run) throw Error('Review changed. Request a fresh explanation.');
          insights.logAudit({ ...actorMeta, action: 'ai.explain', target: path.basename(root), detail: { level: level || 'beginner' } });
          return reply(200, { answer: explanation.answer });
        }
        if (action === 'assign' || action === 'comment') {
          const updatedCollab = action === 'assign'
            ? insights.assign(uid, assignee, health.findings, actorMeta)
            : insights.comment(uid, comment, health.findings, actorMeta);
          health = {
            ...health,
            findings: health.findings.map((f) => (f.uid === uid ? { ...f, ...updatedCollab } : f))
          };
        } else if (action === 'baseline' || action === 'mark') {
          if (action === 'baseline') {
            if (health.incomplete) throw Error('Wait for complete coverage');
            insights.capture(run, health.findings, actorMeta);
          } else {
            insights.mark(uid, status, health.findings, actorMeta);
          }
          health = insights.measure(run, [...active.values()].flat(), incomplete.size, action);
        } else if (action === 'plan') {
          const sessionKey = activeProviderKey();
          if (!isAiEnabled() && !sessionKey) return reply(403, 'Connect OpenRouter first');
          if (!Array.isArray(ids) || !ids.length || ids.length > 6) throw Error('Choose one to six files');
          const targets = ids.map(uid => health.findings.find(f => f.uid === uid && f.status === 'open'));
          if (targets.some(f => !f || f.reviewOnly || f.check === 'secrets' || incomplete.has(f.file)) ||
              new Set(targets.map(f => f.file)).size !== targets.length) throw Error('Choose one eligible finding per file');
          const verify = () => {
            if (scanning || health.run !== run || head() !== lastHead || targets.some(f => digest(read(f.file)) !== snapshot.get(f.file)?.hash)) {
              throw Error('Source changed. Review the new scan before generating a plan.');
            }
          };
          verify();
          const plan = await draftPlan({ targets: targets.map(f => ({ ...f, hash: snapshot.get(f.file).hash })),
            key: activeProviderKey(sessionKey), level, head: lastHead, call: callMcp, team: team===true, verify });
          verify();
          db.prepare('INSERT INTO plans VALUES(?,?)').run(plan.id, JSON.stringify(plan));
          insights.logAudit({ ...actorMeta, action: 'plan.created', target: plan.id, detail: { agentTurns: plan.trace?.length, files: targets.map((t) => t.file) } });
        } else if (['apply','reject','revert'].includes(action)) {
          const row = db.prepare('SELECT data FROM plans WHERE id=?').get(id);
          if (!row || !Number.isSafeInteger(index)) throw Error('Unknown plan step');
          const plan = JSON.parse(row.data);
          const step = plan.steps[index];
          if (!step?.patch || (action !== 'reject' && head() !== plan.head)) throw Error('Stale or missing proposal');
          step.patch.status = await decidePatch(step.patch, action, approvalKey, callMcp);
          db.prepare('UPDATE plans SET data=? WHERE id=?').run(JSON.stringify(plan), id);
          insights.logAudit({ ...actorMeta, action: `patch.${action}`, target: step.file, detail: { planId: id, index, status: step.patch.status } });
        } else return reply(400, 'Unknown action');
        emitEvent('run updated', action);
        return reply(200, { ok: true });
      } finally {
        workspaceBusy = false;
        drafting = false;
        if (['apply','revert','plan'].includes(action)) setImmediate(tick);
      }
    }

    if (req.method === 'POST' && req.url === '/decision') {
      if (process.env.GUARDIAN_REMOTE) return reply(403, 'Local approval only');
      if (req.headers['x-guardian-token'] !== approvalToken) {
        return reply(403, 'Approval required');
      }

      let body = '';
      for await (const chunk of req) {
        body += chunk;
        if (body.length > 2048) return reply(413, 'Too large');
      }

      const { id, index, mode, key } = JSON.parse(body);
      const sessionKey = activeProviderKey();
      if (workspaceBusy || drafting) return reply(409, 'Another review action is in progress');
      const row = db.prepare('SELECT data FROM runs WHERE id=?').get(id);
      if (!row || pendingDecisions.has(id)) return reply(409, 'Unavailable');

      const run = JSON.parse(row.data);
      const patch = run.findings[index]?.patch;

      if (mode === 'suggest' && (isAiEnabled() || sessionKey) && !patch && run.findings[index]) {
        pendingDecisions.add(id);
        try {
          const finding = run.findings[index];
          if (run.hashes?.[finding.file] !== digest(read(finding.file)) || run.head !== head()) {
            throw Error('Source changed since review');
          }
          const replacement = await modelFix(finding, callMcp, activeProviderKey(sessionKey));
          finding.patch = {
            ...(await callMcp('propose_replacement', {
              file: finding.file,
              line: finding.line,
              replacement
            })),
            status: 'proposed'
          };
          if (finding.patch.before !== run.hashes[finding.file] || run.head !== head()) throw Error('Source changed');
          saveRun(run);
          insights.logAudit({ actor: 'reviewer', role: 'developer', action: 'fix.suggest', target: finding.file, detail: { runId: id, line: finding.line } });
          emitEvent('fix proposed', finding.file);
          return reply(200, 'proposed');
        } finally {
          pendingDecisions.delete(id);
        }
      }

      pendingDecisions.add(id);
      try {
        if (mode !== 'reject' && run.head !== head()) throw Error('Stale patch: HEAD changed');
        const result = await decidePatch(patch, mode, approvalKey, callMcp);
        patch.status = result;
        saveRun(run);
        insights.logAudit({ actor: 'reviewer', role: 'developer', action: `fix.${patch.status}`, target: patch.file, detail: { runId: id, line: patch.line } });
        emitEvent(`fix ${patch.status}`, patch.file);
        return reply(200, patch.status);
      } finally {
        pendingDecisions.delete(id);
      }
    }

    reply(404, 'Unknown endpoint');
  } catch (err) {
    reply(409, err.message);
  }
}

if (ciScope) {
  try {
    const run = await withProvider(()=>scan());
    const report = summary(run);
    console.log(report);
    if (process.env.GITHUB_STEP_SUMMARY) {
      fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, report);
    }
  } finally {
    await client.close();
    db.close();
  }
} else {
  port = await findAvailablePort(port);
  api.listen(port, '127.0.0.1', () => {
    process.send?.({ port });
    console.log(`Code Guardian  http://127.0.0.1:${port}`);

    if (process.env.GUARDIAN_REMOTE) {
      let chain = scan();
      process.on('message', (msg) => {
        if (msg.scope) {
          chain = chain
            .then(() => scan(msg.scope))
            .then(() => process.send({ done: msg.id }))
            .catch(() => process.send({ failed: msg.id }));
        }
      });
    } else {
      tick();
      setInterval(tick, 1200);
    }
  });
}

if (process.send) {
  process.on('disconnect', () => process.exit());
}
