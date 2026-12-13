import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { spawn, execFileSync } from 'node:child_process';
import { setTimeout as delay } from 'node:timers/promises';
import { once } from 'node:events';
import { createRequire } from 'node:module';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import { syntax } from '../src/analysis/checks.mjs';

const fromRoot = (rel) => fileURLToPath(new URL(`../${rel}`, import.meta.url));

test('Tree-sitter loads every launch grammar', async () => {
  for (const ext of ['py', 'js', 'tsx', 'ts', 'html', 'css', 'go', 'java', 'rs', 'cs', 'c', 'cpp', 'kt', 'php', 'bash']) {
    await syntax(`a.${ext}`, '');
  }
  assert.ok((await syntax('a.py', 'def f(:')).length > 0);
});

test('repository read boundary rejects traversal, .git, symlinks, and binary files', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-scope-'));
  const repo = path.join(dir, 'repo');
  const outside = path.join(dir, 'secret.txt');
  fs.mkdirSync(repo);
  fs.writeFileSync(outside, 'top-secret');
  execFileSync('git', ['init', '-q'], { cwd: repo });
  fs.writeFileSync(path.join(repo, 'ok.txt'), 'hello\n');
  fs.writeFileSync(path.join(repo, 'bin.dat'), Buffer.from([0x61, 0x00, 0x62]));
  fs.symlinkSync(outside, path.join(repo, 'link.txt'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));

  process.env.GUARDIAN_REPO = repo;
  const { read } = await import(`../src/mcp/repo.mjs?scope=${Date.now()}`);
  assert.equal(read('ok.txt'), 'hello\n');
  assert.throws(() => read('../secret.txt'), /Outside review scope/);
  assert.throws(() => read('.git/HEAD'), /Outside review scope/);
  assert.throws(() => read('link.txt'), /Outside review scope/);
  assert.throws(() => read('bin.dat'), /Binary file/);
});

test('free reviewer and fixer roles, with scrubbed context', async () => {
  process.env.GUARDIAN_SHARE_CODE = '1';
  process.env.OPENROUTER_API_KEY = 'mock';
  const { modelReview, modelFix } = await import('../src/ai/model.mjs?test');
  const originalFetch = global.fetch;
  const requests = [];

  global.fetch = async (url, opts) => {
    assert.equal(url,'https://openrouter.ai/api/v1/chat/completions');
    assert.equal(opts.headers.Authorization,'Bearer mock');
    const body = JSON.parse(opts.body);
    requests.push(body);
    return {
      ok: true,
      json: async () => ({
        choices: [
          {
            message:
              requests.length === 1
                ? {
                    role: 'assistant',
                    tool_calls: [{ id: 'r', type: 'function', function: { name: 'review_code', arguments: '{}' } }]
                  }
                : {
                    content: requests.length === 2 ? '[]' : '{"replacement":"return true"}'
                  }
          }
        ]
      })
    };
  };

  try {
    const call = async () => [[1, 'token = "private-fixture"']];
    await modelReview('a', [{ name: 'review_code', inputSchema: { type: 'object' } }], call);
    assert.equal(await modelFix({ line: 1, file: 'a', message: 'fix' }, call), 'return true');
    assert.ok(requests.every((r) => r.model === 'openrouter/free'));
    assert.ok(!JSON.stringify(requests).includes('private-fixture'));
    assert.match(requests[2].messages[0].content, /fixer/);
  } finally {
    global.fetch = originalFetch;
    delete process.env.GUARDIAN_SHARE_CODE;
    delete process.env.OPENROUTER_API_KEY;
  }
});

test('local watcher, approval, staleness, revert, commit, push, PR and hosted delivery', { timeout: 60000 }, async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-test-'));
  const repo = path.join(dir, 'repo');
  fs.mkdirSync(repo);

  const git = (...args) =>
    execFileSync('git', args, { cwd: repo, encoding: 'utf8' }).trim();
  const f = path.join(repo, 'sample.unknown');
  const initial = 'api_key = "synthetic-private"\nvalue = 1   \n';

  git('init', '-q');
  git('config', 'user.name', 'Tester');
  git('config', 'user.email', 'test@example.invalid');
  fs.writeFileSync(f, initial);
  git('add', '.');
  git('commit', '-qm', 'initial');
  const base = git('rev-parse', 'HEAD');

  const local = 'http://127.0.0.1:19437';
  const host = 'http://127.0.0.1:19438';
  const pub = 'test-publish-credential-123';
  const pass = 'test-view-credential-456';
  const auth = { authorization: `Basic ${Buffer.from(`viewer:${pass}`).toString('base64')}` };

  const children = [];
  t.after(async () => {
    for (const c of children) if (c.exitCode === null) c.kill();
    await delay(200);
    fs.rmSync(dir, { recursive: true, force: true });
  });

  function start(args, env) {
    const child = spawn(process.execPath, args, {
      env: { ...process.env, GUARDIAN_NO_DOTENV: '1', OPENROUTER_API_KEY: '', GUARDIAN_SHARE_CODE: '', ...env },
      stdio: ['ignore', 'pipe', 'pipe']
    });
    let logs = '';
    child.stdout.on('data', (d) => (logs += d));
    child.stderr.on('data', (d) => (logs += d));
    child.logs = () => logs;
    children.push(child);
    return child;
  }

  async function until(fn) {
    for (let i = 0; i < 100; i++) {
      try {
        const value = await fn();
        if (value) return value;
      } catch {
        // Retry until ready.
      }
      await delay(100);
    }
    throw Error(`Timed out: ${children.map((c) => c.logs()).join('\n')}`);
  }

  start([fromRoot('src/entry/hosted.mjs')], {
    PORT: '19438',
    GUARDIAN_STATE: path.join(dir, 'hosted'),
    GUARDIAN_PUBLISH_TOKEN: pub,
    GUARDIAN_VIEW_PASSWORD: pass
  });
  await until(async () => (await fetch(`${host}/api`)).status === 401);
  assert.equal((await fetch(`${host}/reports`, { method: 'POST', headers: auth })).status, 403);

  const env = {
    PORT: '19437',
    GUARDIAN_POLICY: fromRoot('config/policy.example.json'),
    GUARDIAN_STATE: path.join(dir, 'local'),
    GUARDIAN_REPORT_URL: `${host}/reports`,
    GUARDIAN_PUBLISH_TOKEN: pub
  };
  start([fromRoot('src/entry/app.mjs'), repo], env);

  const data = async () => (await fetch(`${local}/api`)).json();
  const getRun = async (reason, minId = 0) =>
    until(async () => (await data()).runs.find((r) => r.reason === reason && r.id > minId && r.verdict));

  const first = await getRun('initial scan');
  assert.equal(first.verdict, 'blocked');
  assert.deepEqual(first.notes, []);
  const idx = first.findings.findIndex((item) => item.patch);
  assert.ok(idx >= 0);

  const html = await (await fetch(local)).text();
  const token = html.match(/approvalToken='([^']+)'/)[1];
  for (const [cred,consent] of [['wrong',true],[token,false]]) {
    const result=await fetch(local+'/model',{method:'POST',headers:{'x-guardian-token':cred},
      body:JSON.stringify({consent})});
    assert.equal(result.status,consent?403:400);
  }
  const initialHealth = (await data()).health;
  const uid = initialHealth.findings.find(f => f.severity === 'high').uid;
  const workspace = (action, status, cred = token, run = initialHealth.run) =>
    fetch(local + '/workspace', { method: 'POST', headers: { 'x-guardian-token': cred },
      body: JSON.stringify({ action, status, run, uid }) });
  assert.equal((await workspace('mark', 'accepted', 'wrong')).status, 403);
  assert.equal((await workspace('mark', 'accepted', token, -1)).status, 409);
  assert.equal((await workspace('mark', 'accepted')).status, 200);
  assert.equal((await data()).health.score, initialHealth.score);
  assert.equal((await workspace('mark', 'false-positive')).status, 200);
  assert.equal((await data()).health.score, initialHealth.score + 12);
  assert.equal((await workspace('mark', 'open')).status, 200);
  assert.equal((await workspace('baseline')).status, 200);
  assert.equal((await data()).health.score, initialHealth.score);
  const decide = (run, index, mode, cred = token) =>
    fetch(`${local}/decision`, {
      method: 'POST',
      headers: { 'x-guardian-token': cred },
      body: JSON.stringify({ id: run.id, index, mode })
    });

  assert.equal((await decide(first, idx, 'apply', 'bad')).status, 403);
  assert.equal((await decide(first, idx, 'apply')).status, 200);
  assert.equal(fs.readFileSync(f, 'utf8'), initial.replace('1   ', '1'));
  assert.equal((await decide(first, idx, 'revert')).status, 200);
  assert.equal(fs.readFileSync(f, 'utf8'), initial);

  fs.appendFileSync(f, 'changed = true\n');
  const save = await getRun('save');
  const sidx = save.findings.findIndex((item) => item.patch);
  fs.appendFileSync(f, 'another = true\n');
  assert.equal((await decide(save, sidx, 'apply')).status, 409);
  assert.equal((await decide(save, sidx, 'reject')).status, 200);

  git('add', '.');
  git('commit', '-qm', 'update');
  const end = git('rev-parse', 'HEAD');
  await getRun('commit');

  for (const name of ['push', 'pull_request']) {
    const event = path.join(dir, `${name}.json`);
    const sum = path.join(dir, `${name}.md`);
    fs.writeFileSync(
      event,
      JSON.stringify(
        name === 'push'
          ? { before: base, after: end }
          : { pull_request: { base: { sha: base }, head: { sha: end } } }
      )
    );
    const child = start([fromRoot('src/entry/app.mjs'), repo, '--github'], {
      ...env,
      GITHUB_EVENT_NAME: name,
      GITHUB_EVENT_PATH: event,
      GITHUB_STEP_SUMMARY: sum
    });
    assert.equal((await once(child, 'exit'))[0], 0, child.logs());
    assert.match(fs.readFileSync(sum, 'utf8'), /blocked/);
  }

  const unrelated = path.join(repo, 'readme.md');
  fs.writeFileSync(unrelated, 'Welcome');
  const clean = await getRun('save', save.id);
  assert.equal(clean.verdict, 'ready');
  assert.deepEqual(clean.files, ['readme.md']);
  assert.equal(clean.repositoryVerdict, 'blocked');
  const { health } = await data();
  assert.equal(health.verdict, 'blocked');
  assert.equal(health.high, 1);
  assert.equal(health.findings[0].file, 'sample.unknown');
  fs.writeFileSync(f, 'value = 1\n');
  const fixed = await getRun('save', clean.id);
  assert.equal(fixed.repositoryVerdict, 'ready');
  assert.equal((await data()).health.total, 0);
  fs.writeFileSync(f, initial);
  const restored = await getRun('save', fixed.id);
  assert.equal(restored.repositoryVerdict, 'blocked');
  fs.unlinkSync(f);
  const removed = await getRun('save', restored.id);
  assert.equal(removed.repositoryVerdict, 'ready');
  assert.equal((await data()).health.total, 0);

  const producer = path.join(repo, 'title.ts');
  const view = path.join(repo, 'view.js');
  fs.writeFileSync(producer, "export const title = 'Welcome';");
  fs.writeFileSync(view, "import { title } from './title'; el.innerHTML = title;");
  const safe = await getRun('save', removed.id);
  assert.equal(safe.repositoryVerdict, 'ready');
  fs.writeFileSync(producer, 'export const title = location.search;');
  const dirty = await getRun('save', safe.id);
  assert.deepEqual(dirty.impacted, ['view.js']);
  assert.equal(dirty.repositoryVerdict, 'blocked');
  assert.match(dirty.findings[0].message, /title\.ts:1/);
  fs.writeFileSync(producer, "import clean from 'dompurify'; export const title = clean.sanitize(location.search);");
  const sanitized = await getRun('save', dirty.id);
  assert.equal(sanitized.repositoryVerdict, 'ready');
  fs.unlinkSync(producer);
  const missing = await getRun('save', sanitized.id);
  assert.equal(missing.repositoryVerdict, 'blocked');
  assert.deepEqual(missing.impacted, ['view.js']);
  fs.writeFileSync(view, "fetch('http://service.invalid');");
  const policyRun = await getRun('save', missing.id);
  assert.equal(policyRun.findings[0].check, 'network');
  assert.equal(policyRun.findings[0].severity, 'high');
  assert.equal(policyRun.repositoryVerdict, 'blocked');

  const hosted = await (await fetch(`${host}/api`, { headers: auth })).json();
  for (const mode of ['save', 'commit', 'GitHub push', 'GitHub pull request']) {
    assert.ok(hosted.runs.some((r) => r.reason === mode));
  }
  assert.ok(hosted.runs.some(r => r.verdict === 'ready' && r.repositoryVerdict === 'blocked'));
  assert.ok(hosted.runs.filter(r => r.reason.startsWith('GitHub')).every(r => !r.repositoryVerdict));
  assert.doesNotMatch(JSON.stringify(hosted), /synthetic-private|sample\.unknown|Tester|api_key|title\.ts|view\.js/);
});

test('portal local manifest works without GUARDIAN_WEBHOOK_URL and supports Client ID Device Flow', { timeout: 20000 }, async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-portal-'));
  const children = [];
  t.after(async () => {
    for (const c of children) if (c.exitCode === null) c.kill();
    await delay(150);
    fs.rmSync(dir, { recursive: true, force: true });
  });

  const startPortal = (port, extra = {}) => {
    const child = spawn(process.execPath, [fromRoot('src/entry/portal.mjs')], {
      env: {
        ...process.env,
        GUARDIAN_NO_DOTENV: '1',
        OPENROUTER_API_KEY: '',
        GUARDIAN_SHARE_CODE: '',
        PORT: String(port),
        GUARDIAN_STATE: path.join(dir, `s${port}`),
        ...extra
      },
      stdio: ['ignore', 'pipe', 'pipe']
    });
    children.push(child);
    return child;
  };

  const waitUp = async (url) => {
    for (let i = 0; i < 60; i++) {
      try {
        const res = await fetch(url);
        if (res.ok) return res;
      } catch {
        // Retry until ready.
      }
      await delay(100);
    }
    throw Error('Portal timed out');
  };

  startPortal(19439);
  const res = await waitUp('http://127.0.0.1:19439/');
  const cookie = res.headers.get('set-cookie').split(';')[0];
  const html = await res.text();
  const csrf = html.match(/csrfToken='([^']+)'/)[1];

  const manifestRes = await fetch('http://127.0.0.1:19439/manifest', {
    method: 'POST',
    headers: {
      cookie,
      origin: 'http://127.0.0.1:19439',
      'x-guardian-csrf': csrf,
      'content-type': 'application/json'
    },
    body: '{}'
  });
  assert.equal(manifestRes.status, 200);
  const manifestPayload = await manifestRes.json();
  assert.equal(manifestPayload.manifest.hook_attributes.active, false);
  assert.equal(manifestPayload.manifest.public, false);

  startPortal(19440, { GUARDIAN_GITHUB_CLIENT_ID: 'Iv1.1234567890abcdef' });
  await waitUp('http://127.0.0.1:19440/');
  const res2 = await fetch('http://127.0.0.1:19440/');
  const cookie2 = res2.headers.get('set-cookie').split(';')[0];
  const state = await (await fetch('http://127.0.0.1:19440/state', { headers: { cookie: cookie2 } })).json();
  assert.equal(state.app, true);
  assert.equal(state.deviceFlow, true);
  assert.equal(state.oauthRedirect, false);
  assert.ok(Array.isArray(state.localCandidates));
  assert.ok(Array.isArray(state.recentLocal));
  assert.ok(Array.isArray(state.recentRepos));

  // Sign-out is CSRF-protected, expires the cookie, and retires the session.
  const logoutUrl = 'http://127.0.0.1:19440/logout';
  const spoofed = await fetch(logoutUrl, {
    method: 'POST',
    headers: { cookie: cookie2, origin: 'http://127.0.0.1:19440', 'x-guardian-csrf': 'wrong', 'content-type': 'application/json' },
    body: '{}'
  });
  assert.equal(spoofed.status, 403);

  const signedOut = await fetch(logoutUrl, {
    method: 'POST',
    headers: { cookie: cookie2, origin: 'http://127.0.0.1:19440', 'x-guardian-csrf': state.csrf, 'content-type': 'application/json' },
    body: '{}'
  });
  assert.equal(signedOut.status, 200);
  assert.match(signedOut.headers.get('set-cookie'), /Max-Age=0/);
  const stale = await fetch('http://127.0.0.1:19440/state', { headers: { cookie: cookie2 } });
  assert.equal(stale.status, 401);
});

test('multi-turn repo-wide and file-scoped chat scrubs secrets and supplies MCP evidence', async () => {
  const { answer } = await import(`../src/ai/chat.mjs?test=${Date.now()}`);
  const originalFetch = global.fetch;
  const captured = [];

  global.fetch = async (_url, opts) => {
    const body = JSON.parse(opts.body);
    captured.push(body);
    return {
      ok: true,
      json: async () => ({
        model: 'openrouter/free',
        choices: [{ message: { content: 'Use secret storage at `policy.orbit:2`.' } }]
      })
    };
  };

  try {
    const call = async (name, args) => {
      if (name === 'review_code') {
        return args.file === 'README.md'
          ? [[1, '# Demo Repo'], [2, 'Handles billing.']]
          : [[1, 'mode = "review"'], [2, 'api_key = "secret-value-123"']];
      }
      if (name === 'get_file_history') return 'abc123 2026-12-12 Dev | init';
      return [];
    };

    const repoReply = await answer(
      {
        question: 'What does this repo do?',
        messages: [
          { role: 'user', content: 'Hi' },
          { role: 'assistant', content: 'Hello!' },
          { role: 'user', content: 'What does this repo do?' }
        ],
        allFiles: ['README.md', 'policy.orbit'],
        findings: [{ file: 'policy.orbit', line: 2, severity: 'high', check: 'secrets', message: 'Hardcoded key', suggestion: 'Use env' }],
        key: 'mock-key'
      },
      call
    );
    assert.match(repoReply.answer, /policy\.orbit:2/);
    assert.ok(captured[0].messages.some((m) => m.content.includes('Whole repository')));

    const fileReply = await answer(
      {
        file: 'policy.orbit',
        line: 2,
        question: 'Explain line 2',
        key: 'mock-key'
      },
      call
    );
    assert.ok(!JSON.stringify(captured[1]).includes('secret-value-123'));
    assert.equal(fileReply.sources[0].lines[1].text, '[REDACTED LINE]');
  } finally {
    global.fetch = originalFetch;
  }
});

test('DOM checks distinguish active sinks from inert markup and report exact lines', async () => {
  const { plugins } = await import('../src/analysis/checks.mjs');
  const { default: cases } = await import('../eval/detection.mjs');
  for (const [extension, source, line] of cases) {
    const findings = await plugins.xss.run('sample.' + extension, source);
    assert.deepEqual(findings.map(f => [f[0], f[1]]), line ? [[line, 'high']] : [], source);
  }
});

test('metadata cache handles same-size edits, forced verification and removal', async t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-cache-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  execFileSync('git', ['init', '-q'], { cwd: dir });
  process.env.GUARDIAN_REPO = dir;
  const { takeSnapshot } = await import('../src/mcp/snapshot.mjs');
  const file = path.join(dir, 'example.js');
  fs.writeFileSync(file, 'let a=1');
  const first = takeSnapshot();
  assert.equal(first.reads, 1);
  assert.equal(takeSnapshot(first.entries).reads, 0);
  assert.equal(takeSnapshot(first.entries, true).reads, 1);
  await delay(10);
  fs.writeFileSync(file, 'let a=2');
  const next = takeSnapshot(first.entries);
  assert.notEqual(next.entries.get('example.js').hash, first.entries.get('example.js').hash);
  fs.unlinkSync(file);
  assert.equal(takeSnapshot(next.entries).entries.size, 0);
  const { read, readForReview } = await import('../src/mcp/repo.mjs');
  const lock = 'package-lock.json';
  fs.writeFileSync(path.join(dir, lock), ' '.repeat(524289));
  assert.throws(() => read(lock), /Unsupported size/);
  assert.equal(readForReview(lock).length, 524289);
  assert.equal(takeSnapshot().entries.get(lock).large, true);
  fs.truncateSync(path.join(dir, lock), 8388609);
  assert.throws(() => readForReview(lock), /Unsupported size/);
});

test('additional examples for credentials, transport, file paths and query construction', async () => {
  const { plugins } = await import('../src/analysis/checks.mjs');
  const { scrub } = await import('../src/ai/model.mjs');
  const json = '{"api_key":"synthetic-test-value"}';
  assert.equal(scrub(json), '[REDACTED LINE]');
  const examples = [
    ['secrets', json, true],
    ['secrets', 'const apiKey = process.env.API_KEY', false],
    ['network', 'fetch("http://localhost:3000/data")', false],
    ['network', 'fetch("http://[::1]/")', false],
    ['network', '<svg xmlns="http://www.w3.org/2000/svg">', false],
    ['network', 'fetch("http://localhost.example.com")', true],
    ['network', 'fetch("http://127.0.0.10.example.com")', true],
    ['network', 'rejectUnauthorized: false', true],
    ['paths', 'fs.promises.readFile(req.query.path)', true],
    ['paths', 'reopen(request.name)', false],
    ['injection', 'const selected = "item " + id', false],
    ['injection', 'db.query("SELECT name FROM t WHERE id = ?", [id])', false],
    ['injection', 'db.query("SELECT name FROM t WHERE id = " + id)', true],
    ['injection', 'db.query(`INSERT INTO t VALUES (${name})`)', true]
  ];
  for (const [name, source, expected] of examples) {
    assert.equal((await plugins[name].run('file.js', source)).length > 0, expected, source);
  }
});

test('module summaries handle named imports, aliases, wrapper calls, cycles and shadowing', async () => {
  const { moduleInfo, plugins } = await import('../src/analysis/checks.mjs');
  const { ModuleGraph } = await import('../src/analysis/flow.mjs');
  const graph = new ModuleGraph();
  const update = async samples => graph.update(new Map(await Promise.all(Object.entries(samples)
    .map(async ([file, source]) => [file, await moduleInfo(file, source)]))));
  const view = "import { display as value } from './display'; el.innerHTML = value;";
  await update({
    'data.ts': 'export const data = request.query.name;',
    'format.ts': 'export function format(x: string) { return x; }',
    'display.ts': "import { data } from './data'; import { format } from './format'; export const display = format(data);",
    'view.ts': view
  });
  const check = source => plugins.xss.run('view.ts', source, { graph });
  assert.match((await check(view))[0][2], /data\.ts:1/);
  assert.deepEqual(await update({
    'format.ts': "import purify from 'dompurify'; export const format = (x: string) => purify.sanitize(x);"
  }), ['display.ts', 'view.ts']);
  assert.deepEqual(await check(view), []);
  assert.equal((await check("import D from 'dompurify'; function show(D){ el.innerHTML = D.sanitize(x); }")).length, 1);
  assert.equal((await check("el.innerHTML = DOMPurify.sanitize(x);")).length, 1);
  assert.equal((await check("el.innerHTML = typeof n === 'number' ? n : 0;")).length, 0);
  assert.equal((await check("el.innerHTML = typeof n === 'number' ? n : input;")).length, 1);
  assert.equal((await check("el.innerHTML = '<scr' + 'ipt>';")).length, 1);
  assert.equal((await check("el.setHTMLUnsafe(x);")).length, 1);
  await update({ 'display.ts': "import {display as self} from './display'; export const display = self;" });
  assert.equal((await check(view)).length, 1);
});

test('npm advisories use exact resolved versions, nested lock entries and bounded OSV ranges', async () => {
  const { affected, dependencyFindings } = await import('../src/analysis/dependencies.mjs');
  const adv = { ranges: [[{ introduced: '0' }, { fixed: '1.1.0' }, { introduced: '2.0.0' }, { last_affected: '2.0.5' }]] };
  for (const [version, expected] of [['1.0.9',true],['1.1.0',false],['1.9.9',false],['2.0.5',true],['2.0.6',false]]) {
    assert.equal(affected(version, adv), expected);
  }
  const scan = obj => dependencyFindings('package-lock.json', JSON.stringify(obj, null, 2));
  const match = rows => rows.some(row => row[2].includes('GHSA-35jh-r3h4-6jhm'));
  assert.ok(match(scan({ packages: { 'node_modules/a/node_modules/lodash': { version:'4.17.20' } } })));
  assert.ok(match(scan({ dependencies: { a: { dependencies: { lodash: {version:'4.17.20'} } } } })));
  assert.equal(match(scan({ packages: { 'node_modules/lodash': { version:'4.17.21' } } })), false);
  assert.deepEqual(dependencyFindings('package.json', '{"dependencies":{"lodash":"^4.17.20"}}'), []);
  assert.equal(dependencyFindings('package.json', '{bad')[0][1], 'medium');
  assert.equal(dependencyFindings('package.json', '{"dependencies":{"alias":"npm:blocked@^1"}}',
    { denyPackages: ['blocked'] })[0][1], 'high');
});

test('invalid trusted policy is rejected before scanning', async t => {
  const { loadPolicy } = await import('../src/analysis/policy.mjs');
  const { plugins } = await import('../src/analysis/checks.mjs');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-policy-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = path.join(dir, 'policy.json');
  for (const document of [{ severity: { typo: 'high' } }, { severity: { xss: 'ignore' } }, { extra: true }]) {
    fs.writeFileSync(file, JSON.stringify(document));
    assert.throws(() => loadPolicy(file, plugins));
  }
});

test('repository scoring, status changes and baseline comparisons survive a restart', async () => {
  const { DatabaseSync } = await import('node:sqlite');
  const { Insights, identify } = await import('../src/analysis/insights.mjs');
  const db = new DatabaseSync(':memory:');
  const rows = [{file:'sample.ts', check:'xss', line:1, message:'review', severity:'high'}];
  identify(rows,'first');
  const initial = new Insights(db);
  assert.equal(initial.measure(1,rows,1,'initial').score,null);
  assert.equal(initial.measure(2,rows,0,'save').score,88);
  initial.mark(rows[0].uid,'accepted',rows);
  const reopened = new Insights(db);
  assert.equal(reopened.measure(3,rows,0,'save').verdict,'blocked');
  reopened.mark(rows[0].uid,'false-positive',rows);
  assert.equal(reopened.measure(4,rows,0,'save').score,100);
  const moved = [{ ...rows[0], line:2 }];
  identify(moved,'\nfirst');
  assert.equal(moved[0].uid,rows[0].uid);
  identify(moved,'\nsecond');
  const updated = reopened.measure(5,moved,0,'save');
  assert.equal(updated.newCount,1);
  assert.equal(updated.baseline.cleared.length,1);
  assert.equal(updated.history.length,5);
  reopened.mark(moved[0].uid,'resolved',moved);
  assert.equal(reopened.measure(6,moved,0,'mark').score,88);
  reopened.measure(7,[],0,'save');
  assert.equal(reopened.measure(8,moved,0,'save').findings[0].status,'open');
  db.close();
});

test('OpenRouter plans scrub excerpts and constrain targets', async t => {
  const { draftPlan } = await import('../src/ai/remediation.mjs');
  const { answer } = await import('../src/ai/chat.mjs');
  const calls = [];
  t.mock.method(global,'fetch',async (url, opts) => {
    assert.equal(url,'https://openrouter.ai/api/v1/chat/completions');
    assert.equal(opts.headers.Authorization,'Bearer mock-cloud-key');
    const payload=JSON.parse(opts.body);
    assert.doesNotMatch(opts.body,/secret-fixture|mock-cloud-key/);
    calls.push(payload);
    const content=calls.length===1 ? JSON.stringify({ summary:'Review',steps:[
      {index:0,file:'unexpected',line:45,replacement:'return ok'},
      {index:1,replacement:'return result'},
      {index:2,replacement:'not selected'}
    ]}) : 'Review the entry module.';
    return Response.json({choices:[{message:{content}}]});
  });
  const call = async (name,args) => {
    if (name==='read_excerpt')return {lines:[[1,'token = "secret-fixture"'],[2,'return value']]};
    assert.equal(name,'propose_replacement');
    return {...args,before:'original',after:'new',diff:'preview'};
  };
  const targets=['a.ts','b.ts'].map(file=>({file,line:2,uid:file,hash:'original',message:'Review'}));
  const p=await draftPlan({targets,key:'mock-cloud-key',call,level:'beginner',head:'abc'});
  assert.deepEqual(p.steps.map(s=>s.patch.file),['a.ts','b.ts']);
  assert.match(calls[0].messages[0].content,/beginner/);
  await answer({key:'mock-cloud-key',question:'Architecture?',level:'advanced',architecture:{entryCandidates:['start.ts']}},call);
  assert.match(calls[1].messages[0].content,/experienced/);
  assert.match(calls[1].messages[1].content,/start.ts/);
  assert.equal(calls.length,2);
});

test('cross-file JS and Python origins, importer refresh and trusted globals', async () => {
  const { moduleInfo, plugins } = await import('../src/analysis/checks.mjs');
  const { ModuleGraph } = await import('../src/analysis/flow.mjs');
  const graph = new ModuleGraph();
  const sources = {
    'source.ts': 'export default request.query.name;',
    'bridge.ts': "export { default as label } from './source';",
    'view.ts': "import { label } from './bridge'; el.innerHTML = label;",
    'data.py': "def filename():\n    return request.args['name']",
    'reader.py': 'from data import filename as get_name\nopen(get_name())'
  };
  const updates = new Map();
  for (const [file, source] of Object.entries(sources)) updates.set(file, await moduleInfo(file, source));
  graph.update(updates);
  assert.match((await plugins.xss.run('view.ts', sources['view.ts'], { graph }))[0][2], /source\.ts:1/);
  const paths = () => plugins.paths.run('reader.py', sources['reader.py'], { graph });
  assert.match((await paths())[0][2], /data\.py:2/);
  assert.deepEqual(graph.update(new Map([['data.py', await moduleInfo('data.py', 'def filename():\n    return "example"')]])), ['reader.py']);
  assert.deepEqual(await paths(), []);
  const check = source => plugins.xss.run('view.ts', source, { htmlPolicy: { functions: ['clean'], tags: ['safe'] } });
  assert.deepEqual(await check('el.innerHTML = clean(input); el.innerHTML = safe`<p>${input}</p>`;'), []);
  assert.equal((await check('function render(clean) { el.innerHTML = clean(input); }')).length, 1);
});

test('Go and Python dependency pins and prerelease intervals', async () => {
  const { pinnedVersions, affected } = await import('../src/analysis/dependencies.mjs');
  const versions = await import('@renovatebot/pep440');
  const pins = (file, text) => {
    const rows = [];
    pinnedVersions(file, text, (name, version) => rows.push([name, version]));
    return rows;
  };
  assert.deepEqual(pins('go.mod', 'require site/a v1.0.0\nrequire (\n site/b v2.0.0 // indirect\n)'),
    [['site/a','1.0.0'],['site/b','2.0.0']]);
  assert.deepEqual(pins('requirements.txt','a[b]==1.2rc1\nb>=3'), [['a','1.2rc1']]);
  for (const file of ['uv.lock','poetry.lock']) {
    assert.deepEqual(pins(file,'[[package]]\nname = "a"\nversion = "1.2"'), [['a','1.2']]);
  }
  assert.deepEqual(pins('Pipfile.lock','{"default":{"a":{"version":"==1.2"}}}'), [['a','1.2']]);
  const advisory = { ranges: [[{ introduced: '1.2b1' }, { fixed: '1.2' }]] };
  assert.equal(affected('1.2rc1', advisory, versions), true);
  assert.equal(affected('1.2', advisory, versions), false);
});

test('Phase 1 control-flow guards, class methods, closures, and cross-domain sanitizers', async () => {
  const { plugins, moduleInfo } = await import('../src/analysis/checks.mjs');
  const { ModuleGraph } = await import('../src/analysis/flow.mjs');

  // Local uninitialized let, numeric reassignment, ternaries, spreads, and class methods
  assert.deepEqual(await plugins.xss.run('app.ts', `
    class Widget {
      render(ready: boolean) {
        let count;
        count = 42;
        const msg = ready ? '<b>Yes</b>' : '<b>No</b>';
        const args = ['afterend', msg] as const;
        el.innerHTML = \`<span>\${count}</span>\`;
        el.insertAdjacentHTML(...args);
      }
    }
  `), []);

  // Soundness: closure mutations and escaped mutable containers still flag
  assert.equal((await plugins.xss.run('closure.js', `
    let html = '<b>ok</b>';
    (() => { html = userValue; })();
    el.innerHTML = html;
  `)).length, 1);
  assert.equal((await plugins.xss.run('mutate.js', `
    const box = { html: '<b>ok</b>' };
    mutate(box);
    el.innerHTML = box.html;
  `)).length, 1);
  assert.equal((await plugins.xss.run('topvar.js', `
    var text = '<b>ok</b>';
    el.innerHTML = text;
  `)).length, 1);

  // Sanitizer option checks + cross-domain boundary (path.basename does not sanitize HTML)
  assert.deepEqual(await plugins.xss.run('safe-purify.ts', `
    import DOMPurify from 'dompurify';
    export function clean(raw: string) {
      const s = DOMPurify.sanitize(raw, { ALLOWED_TAGS: ['b'] });
      return s;
    }
    el.innerHTML = clean(req.query.html);
  `), []);
  assert.equal((await plugins.xss.run('unsafe-purify.ts', `
    import DOMPurify from 'dompurify';
    el.innerHTML = DOMPurify.sanitize(raw, { ADD_TAGS: ['script'] });
  `)).length, 1);
  assert.equal((await plugins.xss.run('cross-domain.ts', `
    import path from 'node:path';
    el.innerHTML = path.basename(req.query.name);
  `)).length, 1);

  // Path traversal recognition: containment guard and basename vs unguarded resolve
  assert.deepEqual(await plugins.paths.run('safe-path.ts', `
    import path from 'node:path';
    import fs from 'node:fs';
    function load(req: Request) {
      const target = path.resolve('/srv/data', req.query.file);
      if (!target.startsWith('/srv/data' + path.sep)) return;
      fs.readFile(target, () => {});
    }
  `), []);
  assert.deepEqual(await plugins.paths.run('safe-base.ts', `
    import path from 'node:path';
    import fs from 'node:fs';
    fs.readFile(path.basename(req.query.file), () => {});
  `), []);
  assert.equal((await plugins.paths.run('unsafe-resolve.ts', `
    import path from 'node:path';
    import fs from 'node:fs';
    const target = path.resolve('/srv/data', req.query.file);
    fs.readFile(target, () => {});
  `)).length, 1);

  // Python & Go multi-language intelligence (paths, injection, XSS, cross-file Go)
  const pySafe = `
import os
from pathlib import Path
def read_doc(request):
    safe = os.path.basename(request.args["file"])
    return Path("/srv", safe).read_text()
  `;
  assert.deepEqual(await plugins.paths.run('views.py', pySafe), []);
  assert.equal((await plugins.paths.run('bad.py', `
from pathlib import Path
def read_doc(request):
    p = Path(request.args["file"])
    return p.read_text()
  `)).length, 1);
  assert.equal((await plugins.injection.run('sql.py', `
def find(request, cur):
    q = f"SELECT * FROM users WHERE name = {request.args['name']}"
    cur.execute(q)
  `)).length, 1);
  assert.deepEqual(await plugins.injection.run('safe_cmd.py', `
import subprocess, yaml
def run(data):
    subprocess.run(["echo", "ok"], shell=False)
    return yaml.load(data, Loader=yaml.SafeLoader)
  `), []);

  const goGraph = new ModuleGraph();
  const goFiles = {
    'helper/files.go': `package helper
import "path/filepath"
func SafeJoin(name string) string {
  return filepath.Base(name)
}
func UnsafeName(r *http.Request) string {
  return r.URL.Query().Get("f")
}`,
    'main.go': `package main
import (
  "os"
  "app/helper"
)
func handler(r *http.Request) {
  clean := helper.SafeJoin(r.URL.Query().Get("f"))
  os.ReadFile(clean)
  bad := helper.UnsafeName(r)
  os.Open(bad)
}`
  };
  const goSummaries = new Map();
  for (const [f, s] of Object.entries(goFiles)) goSummaries.set(f, await moduleInfo(f, s));
  goGraph.update(goSummaries);
  const goFindings = await plugins.paths.run('main.go', goFiles['main.go'], { graph: goGraph });
  assert.equal(goFindings.length, 1);
  assert.equal(goFindings[0][0], 10);
  assert.match(goFindings[0][2], /helper\/files\.go/);

  // Network AST comment/regex/XMLNS filtering & new lockfiles (yarn.lock, pnpm-lock.yaml, go.sum)
  assert.deepEqual(await plugins.network.run('net.ts', `
    // docs: http://example.com
    const isHttp = /^http:\\/\\//.test(url) || url.startsWith("http://");
    const ns = '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">';
  `), []);
  assert.equal((await plugins.network.run('bad-net.ts', `fetch("ws://api.example.com/stream");`)).length, 1);

  const { dependencyFindings, pinnedVersions } = await import('../src/analysis/dependencies.mjs');
  const { lockFile } = await import('../src/mcp/repo.mjs');
  assert.ok(lockFile('yarn.lock') && lockFile('pnpm-lock.yaml') && lockFile('go.sum'));
  assert.ok(dependencyFindings('yarn.lock', 'lodash@^4.17.15:\n  version "4.17.20"').some(f => f[2].includes('GHSA-35jh-r3h4-6jhm')));
  assert.ok(dependencyFindings('pnpm-lock.yaml', 'lockfileVersion: 9.0\npackages:\n  lodash@4.17.20:\n    resolution: {}').some(f => f[2].includes('GHSA-35jh-r3h4-6jhm')));
  const goSumPins = [];
  pinnedVersions('go.sum', 'golang.org/x/text v0.3.7/go.mod h1:x', (n, v) => goSumPins.push([n, v]));
  assert.deepEqual(goSumPins, [['golang.org/x/text', '0.3.7']]);
});

test('Phase 1 handles TS type assertions, aliased/destructured imports, DDL/template SQL, script XSS, and safe guards', async () => {
  const { plugins } = await import('../src/analysis/checks.mjs');
  const tsPaths = `
    import { join } from 'path';
    import { createReadStream } from 'fs';
    var path2 = require('path');
    function bad(req: any, res: any) {
      const f = <string>req.query.f;
      join('/base', f!);
      createReadStream(req.query.cs as string);
      const { query: { nested } } = req;
      res.sendFile(nested);
    }
    function safe(req: any, res: any) {
      const p = path2.join('/base', req.query.g) as string;
      if (!p.startsWith('/base/')) return;
      res.sendFile(p);
    }
  `;
  const pathHits = await plugins.paths.run('routes.ts', tsPaths);
  assert.deepEqual(pathHits.map(f => f[0]).sort((a, b) => a - b), [7, 8, 10]);

  const pyInj = `
    from subprocess import Popen, capture_output
    import yaml
    class View:
        def get(self, request):
            cmd = request.GET.get('cmd')
            Popen(cmd, shell=True)
            capture_output(cmd)
            capture_output(['ping', cmd])
            yaml.load(request.body, yaml.SafeLoader)
            tmpl = "SELECT * FROM t WHERE id = %s"
            self.cur.execute(tmpl % request.GET['id'])
            safe_q = 'SELECT * FROM t' % ()
            self.cur.execute(safe_q)
  `;
  const pyHits = await plugins.injection.run('view.py', pyInj);
  assert.deepEqual(pyHits.map(f => f[0]).sort((a, b) => a - b), [7, 8, 12]);

  const goInj = `
    package main
    import (
      "net/http"
      osexec "os/exec"
      "os/exec"
    )
    func h(r *http.Request) {
      u := r.URL.Query().Get("u")
      osexec.Command("sh", "-c", u)
      c := &exec.Cmd{}
      c.Args = []string{"sh", "-c", u}
    }
  `;
  const goHits = await plugins.injection.run('cmd.go', goInj);
  assert.deepEqual(goHits.map(f => f[0]).sort((a, b) => a - b), [10, 12]);

  const jsXss = `
    import DOMPurify from 'dompurify';
    export function badScript(x) { return '<script>' + x + '</script>'; }
    export function okScript(x) { return DOMPurify.sanitize('<script>' + x + '</script>'); }
    export function okStaticScript() { return '<script>' + 'console.log(1)</script>'; }
    export function badSend(req, res) { res.send('<h1>' + req.query.name + '</h1>'); }
    export function okJson(req, res) { res.json({ name: req.query.name }); }
  `;
  const xssHits = await plugins.xss.run('app.js', jsXss);
  assert.deepEqual(xssHits.map(f => f[0]).sort((a, b) => a - b), [3, 6]);

  const secJs = `
    session({ secret: 'foo', resave: false });
    jwt.sign(user, 'hardcoded-jwt-key');
    const safeCfg = { secret: process.env.SECRET, empty: '' };
    type SafeType = { secret: 'doc' };
  `;
  assert.deepEqual((await plugins.secrets.run('auth.ts', secJs)).map(f => f[0]), [2, 3]);
  assert.deepEqual((await plugins.secrets.run('auth.py', 'def login(password="hardcoded"):\n    return password')).map(f => f[0]), [1]);
  assert.deepEqual((await plugins.secrets.run('.env', 'API_KEY="synthetic-private-value"')).map(f => f[0]), [1]);

  assert.deepEqual((await plugins.network.run('srv.go', 'package main\nimport "net/http"\nfunc m() { http.ListenAndServe(":80", nil) }')).map(f => f[0]), [3]);
  assert.deepEqual((await plugins.network.run('cli.py', 'from urllib.request import urlopen\nu = "http://example.com/a"\nurlopen(u)')).map(f => f[0]), [2, 3]);
  assert.deepEqual((await plugins.paths.run('reader.ts', 'function readUser(file: string) { return fs.readFileSync(file); }\nfunction safeRead(cfg: any) { const s = clean(cfg); return fs.readFileSync(s); }')).map(f => f[0]), [1]);
});

test('configurable CI merge gate, policy validation, SARIF output, and CLI runner', async (t) => {
  const { loadPolicy } = await import('../src/analysis/policy.mjs');
  const { evaluateGate, toSarif, toMarkdownSummary } = await import('../src/analysis/gate.mjs');
  const { runCiGate } = await import('../src/entry/ci.mjs');
  const { plugins } = await import('../src/analysis/checks.mjs');

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-ci-'));
  t.after(() => {
    delete process.env.GUARDIAN_REPO;
    fs.rmSync(dir, { recursive: true, force: true });
  });

  const policyPath = path.join(dir, 'policy.json');
  fs.writeFileSync(policyPath, JSON.stringify({
    gate: { minScore: 85, maxHigh: 0, blockNewHigh: true, excludePaths: ['vendor/**'], ignoreChecks: ['hygiene'] }
  }));
  const parsed = loadPolicy(policyPath, plugins);
  assert.equal(parsed.gate.minScore, 85);

  const badPolicyPath = path.join(dir, 'bad-policy.json');
  fs.writeFileSync(badPolicyPath, JSON.stringify({ gate: { ignoreChecks: ['not_a_real_check'] } }));
  assert.throws(() => loadPolicy(badPolicyPath, plugins), /Unknown policy check/);

  const findings = [
    { uid: 'u1', check: 'xss', file: 'src/app.js', line: 5, severity: 'high', message: 'HTML sink', status: 'open', fresh: true },
    { uid: 'u2', check: 'hygiene', file: 'src/app.js', line: 8, severity: 'low', message: 'Whitespace', status: 'open', fresh: false },
    { uid: 'u3', check: 'xss', file: 'vendor/lib.js', line: 2, severity: 'high', message: 'Ignored vendor', status: 'open', fresh: true }
  ];
  const blocked = evaluateGate(findings, parsed.gate, { hasBaseline: true });
  assert.equal(blocked.passed, false);
  assert.equal(blocked.exitCode, 1);
  assert.equal(blocked.counts.high, 1);
  assert.equal(blocked.counts.suppressed, 2);

  const sarif = toSarif(blocked);
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].tool.driver.name, 'Code Guardian');
  assert.equal(sarif.runs[0].results.length, 1);
  assert.match(toMarkdownSummary(blocked, { repo: 'demo' }), /BLOCKED/);

  const repo = path.join(dir, 'repo');
  fs.mkdirSync(repo);
  execFileSync('git', ['init', '-q'], { cwd: repo });
  fs.writeFileSync(path.join(repo, 'server.js'), "export function route(req, res) { res.send('<b>' + req.query.q + '</b>'); }\n");

  const sarifOut = path.join(dir, 'out.sarif');
  const mdOut = path.join(dir, 'summary.md');
  const baseOut = path.join(dir, 'baseline.json');

  const firstGate = await runCiGate([repo, '--policy', policyPath, '--sarif', sarifOut, '--markdown', mdOut, '--write-baseline', baseOut, '--quiet']);
  assert.equal(firstGate.passed, false);
  assert.equal(firstGate.exitCode, 1);
  assert.ok(fs.existsSync(sarifOut));
  assert.equal(JSON.parse(fs.readFileSync(sarifOut, 'utf8')).version, '2.1.0');
  assert.match(fs.readFileSync(mdOut, 'utf8'), /Code Guardian CI Gate/);

  fs.writeFileSync(path.join(repo, 'server.js'), "export function route(req, res) { res.json({ q: req.query.q }); }\n");
  const cleanGate = await runCiGate([repo, '--policy', policyPath, '--baseline', baseOut, '--quiet']);
  assert.equal(cleanGate.passed, true);
  assert.equal(cleanGate.exitCode, 0);
  assert.equal(cleanGate.counts.high, 0);
});

test('--changed-only HEAD scans the working tree instead of an empty HEAD...HEAD diff', async (t) => {
  const { runCiGate } = await import('../src/entry/ci.mjs');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-changed-'));
  const repo = path.join(dir, 'repo');
  fs.mkdirSync(repo);
  t.after(() => {
    delete process.env.GUARDIAN_REPO;
    fs.rmSync(dir, { recursive: true, force: true });
  });

  const runGit = (args) =>
    execFileSync('git', ['-c', 'user.email=t@example.com', '-c', 'user.name=Test', ...args], { cwd: repo });
  runGit(['init', '-q']);
  fs.writeFileSync(path.join(repo, 'clean.js'), 'export const add = (a, b) => a + b;\n');
  runGit(['add', '.']);
  runGit(['commit', '-q', '-m', 'initial']);

  // A brand-new uncommitted file must be visible to a `--changed-only HEAD` scan.
  fs.writeFileSync(path.join(repo, 'leak.mjs'), 'export const apiKey = "sk-live-9f8e7d6c5b4a3210ffee";\n');
  const gate = await runCiGate([repo, '--changed-only', 'HEAD', '--quiet']);
  assert.ok(
    gate.findings.some((finding) => finding.file === 'leak.mjs' && finding.check === 'secrets'),
    'changed-only HEAD should include the new untracked file'
  );
  assert.equal(gate.passed, false);
});

test('team collaboration (assign/comment) and SHA-256 tamper-evident audit log', async () => {
  const { Insights } = await import('../src/analysis/insights.mjs');
  const db = new DatabaseSync(':memory:');
  try {
    const insights = new Insights(db);
    const findings = [{ uid: 'f1', file: 'src/a.js', check: 'xss', line: 10, severity: 'high', message: 'HTML sink', suggestion: 'Escape' }];
    const h1 = insights.measure(1, findings, false, 'initial scan');
    assert.equal(h1.findings[0].assignee, '');

    insights.assign('f1', 'alice', h1.findings, { actor: 'lead', role: 'security' });
    insights.comment('f1', 'Verified DOMPurify wrapper missing on error path.', h1.findings, { actor: 'alice', role: 'engineer' });
    insights.mark('f1', 'accepted', h1.findings, { actor: 'lead', role: 'security' });

    const h2 = insights.measure(2, findings, false, 'triage');
    assert.equal(h2.findings[0].assignee, 'alice');
    assert.equal(h2.findings[0].comments.length, 1);
    assert.equal(h2.findings[0].comments[0].author, 'alice');

    const chain = insights.verifyAuditChain();
    assert.equal(chain.valid, true);
    assert.ok(chain.count >= 4);
    assert.ok(insights.auditTrail(10).some((e) => e.action === 'finding.comment'));

    // Tamper directly with SQLite row 2 to confirm integrity verification catches edits.
    db.prepare('UPDATE audit_logs SET detail=? WHERE id=2').run('{"tampered":true}');
    const broken = insights.verifyAuditChain();
    assert.equal(broken.valid, false);
    assert.equal(broken.brokenAt, 2);
  } finally {
    db.close();
  }
});

test('VS Code extension diagnostic mapping and safe non-shell CLI argument builder', () => {
  const req = createRequire(import.meta.url);
  const ext = req('../extensions/vscode/extension.js');

  assert.equal(ext.severityToDiagnosticLevel('high'), 0);
  assert.equal(ext.severityToDiagnosticLevel('medium'), 1);
  assert.equal(ext.severityToDiagnosticLevel('low'), 2);

  const grouped = ext.groupDiagnosticsByFile([
    { file: './src/a.js', line: 4, severity: 'high', check: 'injection', message: 'Dynamic cmd', suggestion: 'Use array' },
    { file: 'src/a.js', line: 9, severity: 'low', check: 'hygiene', message: 'Noise', status: 'false-positive' }
  ]);
  assert.equal(grouped.get('src/a.js').length, 1);
  assert.equal(grouped.get('src/a.js')[0].lineIdx, 3);
  assert.equal(grouped.get('src/a.js')[0].severityLevel, 0);

  // Editor diagnostics stay on security checks and skip fixture paths on workspace scans.
  const filtered = ext.filterEditorFindings([
    { file: 'src/a.js', check: 'injection', severity: 'high' },
    { file: 'src/a.js', check: 'duplication', severity: 'low' },
    { file: 'test/x.test.mjs', check: 'secrets', severity: 'high' },
    { file: 'eval/y.mjs', check: 'secrets', severity: 'high' },
    { file: 'src/b.test.mjs', check: 'secrets', severity: 'high' }
  ]);
  assert.deepEqual(filtered.map((f) => `${f.file}:${f.check}`), ['src/a.js:injection']);
  assert.equal(
    ext.filterEditorFindings([{ file: 'test/x.test.mjs', check: 'secrets' }], { ignorePaths: false }).length,
    1
  );
  assert.equal(ext.resolveNodeBinary('/definitely/not/a/node'), 'node');

  const ciScript = ext.resolveCiScript('', fromRoot(''));
  assert.ok(ciScript.endsWith(path.join('src', 'entry', 'ci.mjs')));
  const args = ext.buildCiArgs({ ciScript, repoRoot: '/tmp/r', file: 'src/a.js', policyPath: '/tmp/p.json' });
  assert.deepEqual(args, [ciScript, '/tmp/r', '--json', '--quiet', '--file', 'src/a.js', '--policy', '/tmp/p.json']);
});

test('independent self-security audit of Code Guardian codebase passes cleanly', async () => {
  const { runSelfAudit } = await import('../src/analysis/self-audit.mjs');
  const report = await runSelfAudit(fromRoot(''));
  assert.equal(report.passed, true);
  assert.equal(report.blockingSecurityFindings.length, 0);
  assert.equal(report.failedControls.length, 0);
  assert.ok(report.scannedFiles >= 25);
});

test('evaluation separates language and rule metrics and detects newly failing IDs', async () => {
  const { summarize, regressions } = await import('../eval/evaluation.mjs');
  const rows = [
    ['a','Go','network',false,true], ['b','Python','network',false,false],
    ['c','Python','paths',true,true], ['d','Python','paths',true,false],
    ['e','Python','network',false,false]
  ].map(([id,language,check,expected,warning])=>({id,language,check,expected,warning}));
  const report = { digest:'fixed', ...summarize(rows) };
  assert.equal(report.overall.precision, 1/2);
  assert.equal(report.overall.recall, 1/2);
  assert.equal(report.overall.falsePositiveRate, 1/3);
  assert.equal(report.byLanguage.Go.recall, null);
  assert.equal(report.byRule.network.fp, 1);
  assert.equal(report.byLanguageAndRule['Python/paths'].fn, 1);
  assert.deepEqual(regressions(report, { digest:'fixed', failures:['a','b'] }), ['d']);
  assert.throws(() => regressions(report, { digest:'changed', failures:[] }), /Corpus or policy changed/);
});

test('OpenRouter chat streams and keeps the original key during in-flight requests',async t=>{
  const provider=await import('../src/ai/provider.mjs');
  const {streamAnswer}=await import('../src/ai/chat.mjs');
  const events=[],calls=[];

  t.mock.method(global,'fetch',async(url,opts)=>{
    calls.push([url,opts.headers.Authorization,JSON.parse(opts.body).model]);
    return new Response('data: {"choices":[{"delta":{"content":"hello"}}]}\n\ndata: [DONE]\n\n');
  });
  provider.setProviderPreference({provider:'openrouter',model:'openrouter/free',key:'router-fixture',consent:true});
  assert.throws(()=>provider.setProviderPreference({provider:'invalid',consent:true}),/Unsupported/);
  const pending=provider.withProvider(async()=>{
    await delay(10);
    await streamAnswer({question:'Explain the workspace'},async()=>[],(name,payload)=>events.push([name,payload]));
  });
  provider.setProviderPreference({key:'next-fixture',consent:true});
  await provider.completion({messages:[]});
  await pending;
  assert.deepEqual(calls,[
    ['https://openrouter.ai/api/v1/chat/completions','Bearer next-fixture','openrouter/free'],
    ['https://openrouter.ai/api/v1/chat/completions','Bearer router-fixture','openrouter/free']
  ]);
  assert.ok(events.some(([name,payload])=>name==='token'&&payload.text==='hello'));
});

test('automatic OpenRouter review runs on changed local files and skips the initial snapshot', {timeout:20000}, async t=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'guardian-autosave-'));
  const repo=path.join(dir,'sample');
  fs.mkdirSync(repo);
  execFileSync('git',['init','-q',repo]);
  const file=path.join(repo,'example.js');
  fs.writeFileSync(file,'const x = 1;');
  fs.writeFileSync(path.join(repo,'other.js'),'const y = 2;');
  const mock=path.join(dir,'mock.mjs');
  fs.writeFileSync(mock,`
    global.fetch=async (url,opts)=>{
      if(url!=='https://openrouter.ai/api/v1/chat/completions'||opts.headers.Authorization!=='Bearer fixture')throw Error('Incorrect route');
      const body=JSON.parse(opts.body);
      if(body.model!=='openrouter/free')throw Error('Incorrect model');
      return Response.json({choices:[{message:{content:JSON.stringify([{line:1,severity:'low',message:'Fixture review',suggestion:'Check the example'}])}}]});
    };`);
  const child=spawn(process.execPath,['--import',mock,fromRoot('src/entry/app.mjs'),repo],{
    env:{...process.env,PORT:'19458',GUARDIAN_NO_DOTENV:'1',GUARDIAN_STATE:path.join(dir,'state'),
      GUARDIAN_SHARE_CODE:'1',GUARDIAN_AUTO_AI_SCAN:'saves',OPENROUTER_API_KEY:'fixture'},stdio:'ignore'
  });
  t.after(async()=>{if(child.exitCode===null){child.kill();await once(child,'exit');}fs.rmSync(dir,{recursive:true,force:true})});
  const waitRun=async reason=>{
    for(let i=0;i<75;i++){
      const data=await fetch('http://127.0.0.1:19458/api').then(r=>r.json()).catch(()=>null);
      const run=data?.runs?.find(r=>r.reason===reason && r.verdict);
      if(run){assert.equal(data.autoReview,true);return run}
      await delay(100);
    }
    throw Error('Missing '+reason);
  };
  const initial=await waitRun('initial scan');
  assert.equal(initial.aiReviewed,undefined);
  assert.deepEqual(initial.notes,[]);
  fs.writeFileSync(file,'const x = 3;');
  const save=await waitRun('save');
  assert.equal(save.aiReviewed,1);
  assert.deepEqual(save.findings.filter(f=>f.check==='model').map(f=>f.file),['example.js']);
});
