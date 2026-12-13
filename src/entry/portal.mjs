import { page } from '../ui/shell.mjs';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { execFile, fork } from 'node:child_process';
import { promisify } from 'node:util';
import { DatabaseSync } from 'node:sqlite';
import {
  random,
  verified,
  choices,
  oauthChoices,
  deviceCode,
  deviceToken,
  cliChoices,
  cliToken,
  checkout,
  ghApi
} from '../integrations/github-app.mjs';

const exec = promisify(execFile);
const here = path.dirname(fileURLToPath(import.meta.url));
if (process.env.GUARDIAN_NO_DOTENV !== '1' && process.env.NODE_ENV !== 'test') {
  const envFile = path.resolve(here, '..', '..', '.env');
  if (fs.existsSync(envFile)) {
    for (const rawLine of fs.readFileSync(envFile, 'utf8').split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith('#')) continue;
      const eq = line.indexOf('=');
      if (eq > 0) {
        const k = line.slice(0, eq).trim();
        const v = line.slice(eq + 1).trim().replace(/^['"]|['"]$/g, '');
        if (!(k in process.env)) process.env[k] = v;
      }
    }
  }
}
const port = Number(process.env.PORT || 4318);
const hosted = process.env.GUARDIAN_SERVICE === 'hosted';
const origin = new URL(process.env.GUARDIAN_ORIGIN || `http://127.0.0.1:${port}`);

if (hosted && (origin.protocol !== 'https:' || !process.env.GUARDIAN_OWNER_KEY)) {
  throw Error('Hosted service requires HTTPS origin and GUARDIAN_OWNER_KEY');
}
if (!hosted && origin.origin !== `http://127.0.0.1:${port}`) {
  throw Error('Local companion requires its literal loopback origin');
}

const stateDir =
  process.env.GUARDIAN_STATE ||
  path.join(os.homedir(), 'Library', 'Application Support', 'Code Guardian');
fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });

const db = new DatabaseSync(path.join(stateDir, 'portal.sqlite'));
db.exec(
  'PRAGMA journal_mode=WAL; CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY,v TEXT); CREATE TABLE IF NOT EXISTS deliveries(id TEXT PRIMARY KEY,received INTEGER)'
);

const keyFile = path.join(stateDir, 'vault.key');
if (!fs.existsSync(keyFile)) {
  fs.writeFileSync(keyFile, crypto.randomBytes(32), { flag: 'wx', mode: 0o600 });
}
const vaultKey = fs.readFileSync(keyFile);

/** Encrypt settings (such as GitHub App secrets) with AES-256-GCM bound to key name via AAD. */
function storeSetting(k, value) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', vaultKey, iv);
  cipher.setAAD(Buffer.from(k));
  const encrypted = Buffer.concat([cipher.update(JSON.stringify(value)), cipher.final()]);
  db.prepare('INSERT OR REPLACE INTO settings VALUES(?,?)').run(
    k,
    Buffer.concat([iv, cipher.getAuthTag(), encrypted]).toString('base64')
  );
}

function loadSetting(k) {
  const row = db.prepare('SELECT v FROM settings WHERE k=?').get(k);
  if (!row) return;
  const buf = Buffer.from(row.v, 'base64');
  const decipher = crypto.createDecipheriv('aes-256-gcm', vaultKey, buf.subarray(0, 12));
  decipher.setAAD(Buffer.from(k));
  decipher.setAuthTag(buf.subarray(12, 28));
  return JSON.parse(Buffer.concat([decipher.update(buf.subarray(28)), decipher.final()]));
}

const envApp = process.env.GUARDIAN_GITHUB_CLIENT_ID
  ? {
      client_id: process.env.GUARDIAN_GITHUB_CLIENT_ID.trim(),
      client_secret: process.env.GUARDIAN_GITHUB_CLIENT_SECRET?.trim() || '',
      slug: process.env.GUARDIAN_GITHUB_APP_SLUG?.trim() || ''
    }
  : null;

const sessions = new Map();
const workers = new Set();
let app = loadSetting('github-app') || envApp;

const RECENT_LIMIT = 8;
const MAX_CANDIDATES = 60;

/** Recently opened GitHub repositories and local folders, persisted in the encrypted vault. */
function readRecent(kind) {
  const value = loadSetting(`recent-${kind}`);
  return Array.isArray(value)
    ? value.filter((item) => typeof item === 'string' && item).slice(0, RECENT_LIMIT)
    : [];
}

function pushRecent(kind, value) {
  if (!value) return;
  const next = [value, ...readRecent(kind).filter((item) => item !== value)].slice(0, RECENT_LIMIT);
  storeSetting(`recent-${kind}`, next);
}

function forgetRecent(kind, value) {
  storeSetting(`recent-${kind}`, readRecent(kind).filter((item) => item !== value));
}

/** Directories that commonly hold checkouts, scanned one level deep for `.git` folders. */
function localRoots() {
  const home = os.homedir();
  return [
    path.join(home, 'Documents'),
    path.join(home, 'Projects'),
    path.join(home, 'projects'),
    path.join(home, 'code'),
    path.join(home, 'dev'),
    path.join(home, 'Developer'),
    path.join(home, 'Desktop'),
    home
  ];
}

/** Discover local Git working trees so the folder picker does not require typing a path. */
let candidateCache = { at: 0, value: [] };

function discoverLocalRepos() {
  if (Date.now() - candidateCache.at < 5000) return candidateCache.value;
  const seen = new Set();
  const found = [];
  const scan = () => {
    for (const root of localRoots()) {
      let entries;
      try {
        // Projects and projects may name the same directory on macOS.
        const { dev, ino } = fs.statSync(root);
        const identity = [dev, ino].join(':');
        if (seen.has(identity)) continue;
        seen.add(identity);
        entries = fs.readdirSync(root, { withFileTypes: true });
      } catch {
        continue;
      }
      for (const entry of entries) {
        if (found.length >= MAX_CANDIDATES) return;
        if (!entry.isDirectory() || entry.name.startsWith('.')) continue;
        const full = path.join(root, entry.name);
        try {
          if (fs.existsSync(path.join(full, '.git'))) found.push({ path: full, name: entry.name });
        } catch {
          // Unreadable directory: skip.
        }
      }
    }
  };
  scan();
  candidateCache = { at: Date.now(), value: found };
  return found;
}

const defaultModelKey = () =>
  !hosted && process.env.GUARDIAN_SHARE_CODE === '1'
    ? (process.env.OPENROUTER_API_KEY || null)
    : null;

function repositoryBrowser() {
  return fs.readFileSync(path.resolve(here, '..', 'ui', 'repositories.html'), 'utf8');
}

function stopWorker(session) {
  session.worker?.child.kill();
  session.worker = null;
  session.active = null;
  session.chatEnabled = false;
}

function retireSession(id, session) {
  stopWorker(session);
  sessions.delete(id);
}

setInterval(() => {
  for (const [id, session] of sessions) {
    if (session.expires < Date.now()) retireSession(id, session);
  }
}, 60000).unref();

function setSessionCookie(res, id) {
  res.setHeader(
    'Set-Cookie',
    `guardian=${id}; Path=/; HttpOnly; SameSite=Lax; Max-Age=28800${hosted ? '; Secure' : ''}`
  );
}

/** Expire the session cookie so the browser drops it immediately on sign-out. */
function clearSessionCookie(res) {
  res.setHeader(
    'Set-Cookie',
    `guardian=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT${hosted ? '; Secure' : ''}`
  );
}

function redirect(res, url) {
  res.writeHead(303, { Location: url });
  res.end();
}

const fail = (message, status = 400) => Object.assign(Error(message), { status });

async function readBody(req, maxBytes) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > maxBytes) throw fail('Request too large', 413);
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

function createChallenge(session, purpose) {
  session.flow = { purpose, state: random(), expires: Date.now() + 600000 };
  return session.flow.state;
}

function consumeChallenge(session, url, purpose) {
  const flow = session.flow;
  delete session.flow;
  if (!flow || flow.purpose !== purpose || url.searchParams.get('state') !== flow.state || Date.now() > flow.expires) {
    throw fail('Expired or invalid GitHub callback', 403);
  }
  return flow;
}

async function ensureAuthorized(session, force = false) {
  if (!session.active || session.active.local || session.active.cli) return;
  if (!force && Date.now() - session.checked < 30000) return;

  if (session.active.oauth) {
    try {
      await ghApi(`/repos/${session.active.name}`, session.userToken);
    } catch {
      stopWorker(session);
      throw fail('Repository permission changed', 403);
    }
    session.checked = Date.now();
    return;
  }

  const available = await choices(session.userToken);
  if (!available.some((r) => r.id === session.active.id && r.installation === session.active.installation)) {
    stopWorker(session);
    throw fail('Repository permission changed', 403);
  }
  session.checked = Date.now();
}

async function startWorker(session, repo) {
  if (session.opening) throw fail('Opening repository', 409);
  session.opening = true;
  let child;

  try {
    let folder;
    const scope = repo.local
      ? `local-${crypto.createHash('sha256').update(repo.folder).digest('hex')}`
      : String(repo.id);
    const reviewStorage = path.join(stateDir, 'reviews', `${scope}-${session.uid || 'companion'}`);
    fs.mkdirSync(reviewStorage, { recursive: true, mode: 0o700 });

    if (repo.local) {
      const { stdout } = await exec('git', ['-C', repo.folder, 'rev-parse', '--show-toplevel'], {
        timeout: 5000
      });
      folder = fs.realpathSync(stdout.trim());
      if (folder !== fs.realpathSync(repo.folder)) {
        throw fail('Choose the root folder of a Git working tree');
      }
    } else {
      folder = fs.mkdtempSync(path.join(stateDir, 'checkout-'));
      await checkout(folder, repo.name, repo.cli ? await cliToken() : session.userToken);
    }

    const bridge = random();
    const workerEnv = {
      PATH: process.env.PATH,
      PORT: '0',
      GUARDIAN_STATE: reviewStorage,
      GUARDIAN_POLICY: process.env.GUARDIAN_POLICY || '',
      GUARDIAN_BRIDGE: bridge
    };
    if (repo.local) {
      if (process.env.GUARDIAN_AUTO_AI_SCAN) workerEnv.GUARDIAN_AUTO_AI_SCAN=process.env.GUARDIAN_AUTO_AI_SCAN;
      if (process.env.OPENROUTER_API_KEY) workerEnv.OPENROUTER_API_KEY=process.env.OPENROUTER_API_KEY;
      if (process.env.GUARDIAN_SHARE_CODE) workerEnv.GUARDIAN_SHARE_CODE = process.env.GUARDIAN_SHARE_CODE;
    } else {
      workerEnv.GUARDIAN_REMOTE = '1';
      workerEnv.GUARDIAN_NO_DOTENV = '1';
    }
    child = fork(path.join(here, 'app.mjs'), [folder], {
      env: workerEnv,
      stdio: ['ignore', 'ignore', 'ignore', 'ipc']
    });

    workers.add(child);
    const ownedCheckout = !repo.local;
    child.on('exit', () => {
      workers.delete(child);
      if (ownedCheckout) fs.rmSync(folder, { recursive: true, force: true });
      if (session.worker?.child === child) stopWorker(session);
    });

    const workerPort = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(fail('Review engine startup timed out')), 15000);
      child.once('message', (msg) => {
        clearTimeout(timer);
        resolve(msg.port);
      });
      child.once('exit', () => {
        clearTimeout(timer);
        reject(fail('Review engine stopped'));
      });
    });

    // Retain the active console until its replacement is listening.
    if (!Array.from(sessions.values()).includes(session)) throw fail('Session expired', 401);
    stopWorker(session);
    session.worker = { child, port: workerPort, bridge, folder, queue: Promise.resolve() };
    session.active = repo;
    session.checked = Date.now();
  } catch (err) {
    child?.kill();
    throw err;
  } finally {
    session.opening = false;
  }
}

async function selectRepository(session, id) {
  const repo = session.options?.find(r => r.id === id);
  if (!repo) throw fail('Repository unavailable. Refresh the GitHub list.', 403);
  if (repo.cli || repo.oauth) {
    const token = repo.cli ? await cliToken() : session.userToken;
    const current = await ghApi('/repos/' + repo.name, token);
    if (current.id !== repo.id) throw fail('Repository changed. Refresh the GitHub list.', 403);
  } else {
    const allowed = await choices(session.userToken);
    if (!allowed.some(r => r.id === id && r.installation === repo.installation)) {
      throw fail('Repository permission changed', 403);
    }
  }
  await startWorker(session, repo);
}

async function routeAfterAuth(session, res) {
  session.options = session.oauth
    ? await oauthChoices(session.userToken)
    : await choices(session.userToken);

  if (session.options.length === 1) {
    await startWorker(session, session.options[0]);
  }
  if (!session.oauth && session.options.length === 0 && app?.slug) {
    const state = createChallenge(session, 'install');
    return redirect(res, `https://github.com/apps/${app.slug}/installations/new?state=${state}`);
  }
  redirect(res, session.active ? '/review' : '/');
}

function workerRequest(session, route, method = 'GET', body, headers = {}) {
  return fetch(`http://127.0.0.1:${session.worker.port}${route}`, {
    method,
    headers: { ...headers, 'x-guardian-bridge': session.worker.bridge },
    body,
    signal: AbortSignal.timeout(
      method === 'POST' ? 155000 : 35000
    )
  });
}

async function processWebhookEvent(session, repo, event, name) {
  await ensureAuthorized(session, true);
  if (session.active !== repo) return;

  const worker = session.worker;
  const sha = name === 'push' ? event.after : event.pull_request.head.sha;
  await checkout(
    worker.folder,
    repo.name,
    session.userToken,
    sha,
    name === 'pull_request' ? `refs/pull/${event.number}/head` : undefined
  );

  const base = name === 'push' ? event.before : event.pull_request.base.sha;
  let paths;
  try {
    if (!/^[0-9a-f]{40}$/.test(base)) throw Error();
    const diffRange = name === 'push' ? `${base}..${sha}` : `${base}...${sha}`;
    paths = (
      await exec('git', ['diff', '--name-only', '-z', diffRange], {
        cwd: worker.folder,
        maxBuffer: 4 << 20
      })
    ).stdout
      .split('\0')
      .filter(Boolean);
  } catch {
    paths = (
      await exec('git', ['ls-files', '-z'], {
        cwd: worker.folder,
        maxBuffer: 4 << 20
      })
    ).stdout
      .split('\0')
      .filter(Boolean);
  }

  const jobId = random();
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => finish(Error('Review timed out')), 180000);
    function finish(err) {
      clearTimeout(timer);
      worker.child.off('message', onMessage);
      err ? reject(err) : resolve();
    }
    function onMessage(msg) {
      if (msg.done === jobId) finish();
      else if (msg.failed === jobId) finish(Error('Review failed'));
    }
    worker.child.on('message', onMessage);
    worker.child.send({
      id: jobId,
      scope: {
        reason: name === 'push' ? 'GitHub push' : 'GitHub pull request',
        paths
      }
    });
  });
}

async function handleWebhook(req, res) {
  if (!app?.webhook_secret) throw fail('App setup required', 503);

  const body = await readBody(req, 8 << 20);
  if (!verified(app.webhook_secret, body, req.headers['x-hub-signature-256'])) {
    throw fail('Invalid signature', 403);
  }

  const deliveryId = req.headers['x-github-delivery'];
  const eventName = req.headers['x-github-event'];
  if (typeof deliveryId !== 'string' || deliveryId.length > 100) {
    throw fail('Invalid delivery');
  }

  const event = JSON.parse(body);
  if (db.prepare('INSERT OR IGNORE INTO deliveries VALUES(?,?)').run(deliveryId, Date.now()).changes) {
    for (const session of sessions.values()) {
      if (eventName === 'github_app_authorization' && event.sender?.id === session.uid) {
        stopWorker(session);
        session.userToken = null;
        session.options = [];
        session.uid = null;
        continue;
      }

      if (!session.active?.installation || session.active.installation !== event.installation?.id) {
        continue;
      }

      const removed =
        (eventName === 'installation' && ['deleted', 'suspend'].includes(event.action)) ||
        (eventName === 'installation_repositories' &&
          event.repositories_removed?.some((r) => r.id === session.active.id));
      if (removed) {
        stopWorker(session);
        session.options = [];
        continue;
      }

      const relevantPush = eventName === 'push' && !event.deleted;
      const relevantPr =
        eventName === 'pull_request' && ['opened', 'synchronize', 'reopened'].includes(event.action);
      if (session.active.id !== event.repository?.id || (!relevantPush && !relevantPr)) {
        continue;
      }

      const repo = session.active;
      session.worker.queue = session.worker.queue
        .then(() => processWebhookEvent(session, repo, event, eventName))
        .catch(() => {
          session.eventError = 'Event review failed. Reopen the repository to refresh.';
        });
    }
  }

  res.writeHead(202).end();
}

const server = http.createServer(async (req, res) => {
  const json = (value, status = 200) => {
    res.writeHead(status, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(value));
  };

  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
  );

  try {
    const url = new URL(req.url, origin);
    if (url.pathname === '/webhook' && req.method === 'POST') {
      return await handleWebhook(req, res);
    }

    if (req.headers.host !== origin.host) {
      throw fail('Incorrect application host', 403);
    }

    let sessionId = (req.headers.cookie || '').match(/(?:^|; )guardian=([A-Za-z0-9_-]+)/)?.[1];
    let session = sessions.get(sessionId);
    if (!session || session.expires < Date.now()) {
      if (session) retireSession(sessionId, session);
      if (req.method !== 'GET' || url.pathname !== '/') {
        throw fail('Open the workspace to start a session', 401);
      }
      sessionId = random();
      session = { csrf: random(), expires: Date.now() + 8 * 3600000, chatEnabled: false };
      sessions.set(sessionId, session);
      setSessionCookie(res, sessionId);
    }

    const isPost = req.method === 'POST';
    let body;
    if (isPost) {
      if (req.headers.origin !== origin.origin || req.headers['x-guardian-csrf'] !== session.csrf) {
        throw fail('Invalid request origin or session', 403);
      }
      body = JSON.parse((await readBody(req, 40000)).toString() || '{}');
    }

    if (!isPost && url.pathname === '/') {
      const html = page('landing.html')
        .replace('<!--REPOSITORIES-->', repositoryBrowser)
        .replace('__CSRF__', session.csrf);
      return res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }).end(html);
    }

    if (!isPost && url.pathname === '/state') {
      const options = (session.options || []).map((repo) => ({
        id: repo.id,
        name: repo.name,
        private: Boolean(repo.private),
        description: repo.description || '',
        language: repo.language || '',
        updatedAt: repo.updatedAt || '',
        archived: Boolean(repo.archived)
      }));
      const accessible = new Set(options.map((repo) => repo.name));
      const recentLocal = hosted ? [] : readRecent('local').filter((folder) => fs.existsSync(folder));
      return json({
        ownerKey: Boolean(defaultModelKey()),
        local: !hosted,
        cliList: Boolean(session.options?.[0]?.cli || session.cli),
        app: Boolean(app),
        oauthRedirect: Boolean(app?.client_id && app?.client_secret),
        deviceFlow: Boolean(app?.client_id),
        appSlug: app?.slug || '',
        login: session.login,
        platform: process.platform,
        options,
        recentRepos: options.length ? readRecent('repos').filter((name) => accessible.has(name)) : [],
        recentLocal,
        localCandidates: hosted ? [] : discoverLocalRepos(),
        active: session.active?.name,
        activeLocal: session.active?.local ? session.active.folder : '',
        csrf: session.csrf,
        chatKey: Boolean(session.chatEnabled),
        eventError: session.eventError
      });
    }

    if (isPost && url.pathname === '/manifest') {
      if (app || (hosted && body.owner !== process.env.GUARDIAN_OWNER_KEY)) {
        throw fail('Owner setup unavailable', 403);
      }
      const rawHook = process.env.GUARDIAN_WEBHOOK_URL?.trim();
      if (hosted) {
        const hostedHook = rawHook || `${origin.origin}/webhook`;
        if (!hostedHook.startsWith('https://')) {
          throw fail('Set GUARDIAN_WEBHOOK_URL to a public HTTPS endpoint forwarding only /webhook, then restart.');
        }
      } else if (rawHook && !rawHook.startsWith('https://')) {
        throw fail('GUARDIAN_WEBHOOK_URL must start with https://');
      }

      const hookUrl = rawHook || (hosted ? `${origin.origin}/webhook` : 'https://example.invalid/webhook');
      const active = hosted || Boolean(rawHook);
      return json({
        action: `https://github.com/settings/apps/new?state=${createChallenge(session, 'manifest')}`,
        manifest: {
          name: `Code Guardian ${random().slice(0, 6)}`,
          url: origin.origin,
          hook_attributes: { url: hookUrl, active },
          redirect_url: `${origin.origin}/manifest/callback`,
          callback_urls: [`${origin.origin}/oauth/callback`],
          setup_url: `${origin.origin}/installed`,
          default_events: ['push', 'pull_request'],
          default_permissions: { contents: 'read', pull_requests: 'read' },
          public: hosted
        }
      });
    }

    if (!isPost && url.pathname === '/manifest/callback') {
      consumeChallenge(session, url, 'manifest');
      if (app) throw fail('Already configured');
      const code = url.searchParams.get('code');
      if (!/^[\w-]{8,200}$/.test(code || '')) throw fail('Invalid manifest code');

      const converted = await ghApi(`/app-manifests/${code}/conversions`, null, { method: 'POST' });
      app = {
        slug: converted.slug,
        client_id: converted.client_id,
        client_secret: converted.client_secret,
        webhook_secret: converted.webhook_secret
      };
      storeSetting('github-app', app);
      return redirect(res, '/signin');
    }

    if (!isPost && url.pathname === '/signin') {
      if (!app?.client_id || !app?.client_secret) {
        throw fail('Register a GitHub App or use Device Flow sign-in');
      }
      const state = createChallenge(session, 'oauth');
      session.flow.verifier = random();
      const args = new URLSearchParams({
        client_id: app.client_id,
        redirect_uri: `${origin.origin}/oauth/callback`,
        state,
        code_challenge: crypto.createHash('sha256').update(session.flow.verifier).digest('base64url'),
        code_challenge_method: 'S256'
      });
      return redirect(res, `https://github.com/login/oauth/authorize?${args}`);
    }

    if (!isPost && url.pathname === '/oauth/callback') {
      const flow = consumeChallenge(session, url, 'oauth');
      const tokenRes = await fetch('https://github.com/login/oauth/access_token', {
        method: 'POST',
        redirect: 'error',
        signal: AbortSignal.timeout(15000),
        headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
        body: JSON.stringify({
          client_id: app.client_id,
          client_secret: app.client_secret,
          code: url.searchParams.get('code'),
          redirect_uri: `${origin.origin}/oauth/callback`,
          code_verifier: flow.verifier
        })
      });
      const tokenData = await tokenRes.json();
      if (!tokenData.access_token) throw fail('GitHub authorization failed', 403);

      const user = await ghApi('/user', tokenData.access_token);
      retireSession(sessionId, session);
      sessionId = random();
      session = {
        csrf: random(),
        expires: Date.now() + Math.min(tokenData.expires_in || 28800, 28800) * 1000,
        userToken: tokenData.access_token,
        uid: user.id,
        login: user.login,
        chatEnabled: false
      };
      sessions.set(sessionId, session);
      setSessionCookie(res, sessionId);
      return await routeAfterAuth(session, res);
    }

    if (isPost && url.pathname === '/device/start') {
      const customId = !hosted && body.clientId ? String(body.clientId).trim() : '';
      const clientId = customId || app?.client_id || '';
      if (!/^[A-Za-z0-9_.-]{10,100}$/.test(clientId)) {
        throw fail('Enter a valid GitHub App or OAuth App Client ID');
      }

      if (!hosted && customId && body.save) {
        app = {
          client_id: clientId,
          client_secret: '',
          slug: String(body.slug || '').replace(/[^A-Za-z0-9-]/g, '')
        };
        storeSetting('github-app', app);
      }

      const useScope =
        body.kind === 'oauth_app' ||
        (body.kind !== 'github_app' && !app?.slug && !/^Iv/i.test(clientId));
      const d = await deviceCode(clientId, useScope ? 'repo read:user' : '');
      const interval = Math.max(5, Number(d.interval) || 5);
      session.deviceFlow = {
        clientId,
        deviceCode: d.device_code,
        interval,
        nextPoll: Date.now() + interval * 1000,
        expires: Date.now() + (Number(d.expires_in) || 900) * 1000
      };
      return json({
        userCode: d.user_code,
        verificationUri: d.verification_uri,
        interval,
        expiresIn: Number(d.expires_in) || 900
      });
    }

    if (isPost && url.pathname === '/device/poll') {
      const df = session.deviceFlow;
      if (!df || Date.now() > df.expires) {
        delete session.deviceFlow;
        throw fail('Device authorization expired. Start again.');
      }
      if (Date.now() < df.nextPoll) {
        return json({ status: 'pending', interval: df.interval });
      }
      df.nextPoll = Date.now() + df.interval * 1000;

      const t = await deviceToken(df.clientId, df.deviceCode);
      if (t.error === 'authorization_pending') {
        return json({ status: 'pending', interval: df.interval });
      }
      if (t.error === 'slow_down') {
        df.interval = Math.max(df.interval + 5, Number(t.interval) || df.interval + 5);
        df.nextPoll = Date.now() + df.interval * 1000;
        return json({ status: 'pending', interval: df.interval });
      }
      if (t.error || !t.access_token) {
        delete session.deviceFlow;
        throw fail(t.error_description || t.error || 'GitHub authorization cancelled', 403);
      }

      delete session.deviceFlow;
      const user = await ghApi('/user', t.access_token);
      const isOAuth = Boolean(t.scope);

      retireSession(sessionId, session);
      sessionId = random();
      session = {
        csrf: random(),
        expires: Date.now() + Math.min(t.expires_in || 28800, 28800) * 1000,
        userToken: t.access_token,
        uid: user.id,
        login: user.login,
        oauth: isOAuth,
        chatEnabled: false
      };
      sessions.set(sessionId, session);
      setSessionCookie(res, sessionId);

      session.options = isOAuth
        ? await oauthChoices(t.access_token)
        : await choices(t.access_token);
      if (session.options.length === 1) {
        await startWorker(session, session.options[0]);
      }
      if (!isOAuth && session.options.length === 0 && app?.slug) {
        return json({
          status: 'install',
          csrf: session.csrf,
          installUrl: `https://github.com/apps/${app.slug}/installations/new?state=${createChallenge(session, 'install')}`
        });
      }
      return json({
        status: 'ok',
        csrf: session.csrf,
        opened: Boolean(session.active),
        count: session.options.length
      });
    }

    if (!isPost && url.pathname === '/installed') {
      consumeChallenge(session, url, 'install');
      if (!session.userToken) throw fail('Sign in again', 401);
      session.options = await choices(session.userToken);
      if (!session.options.some((r) => r.installation === Number(url.searchParams.get('installation_id')))) {
        throw fail('Installation unavailable for this identity', 403);
      }
      if (session.options.length === 1) {
        await startWorker(session, session.options[0]);
      }
      return redirect(res, session.active ? '/review' : '/');
    }

    if (isPost && url.pathname === '/install') {
      if (!session.userToken || !app?.slug) throw fail('Sign in with a GitHub App first', 403);
      return json({
        url: `https://github.com/apps/${app.slug}/installations/new?state=${createChallenge(session, 'install')}`
      });
    }

    if (isPost && url.pathname === '/repositories') {
      if (session.userToken && (hosted || !body.useCli)) {
        session.options = session.oauth ? await oauthChoices(session.userToken) : await choices(session.userToken);
      } else {
        if (hosted) throw fail('Sign in with GitHub in the workspace first.', 401);
        try {
          session.options = await cliChoices();
        } catch {
          throw fail('Could not list repositories. Sign in with GitHub in the workspace or run gh auth login and retry.');
        }
        if (!session.userToken) {
          session.cli = true;
          session.login = 'Local GitHub CLI';
        }
      }
      return json({ count: session.options.length });
    }

    if (isPost && url.pathname === '/cli') {
      if (hosted) throw fail('Companion required', 403);
      const options = await cliChoices();
      stopWorker(session);
      session.cli = true;
      session.oauth = false;
      session.userToken = null;
      session.uid = null;
      session.options = options;
      session.login = 'Local GitHub CLI';
      if (session.options.length === 1) {
        await startWorker(session, session.options[0]);
      }
      return json({ opened: Boolean(session.active) });
    }

    if (isPost && url.pathname === '/select') {
      await selectRepository(session, body.id);
      pushRecent('repos', session.active?.name);
      return json({ opened: true, active: session.active?.name || '' });
    }

    if (isPost && url.pathname === '/local') {
      if (hosted) throw fail('Companion required', 403);
      let folder = body.path;
      if (!folder) {
        if (process.platform !== 'darwin') throw fail('Enter the full local Git folder path');
        folder = (
          await exec(
            'osascript',
            ['-e', 'POSIX path of (choose folder with prompt "Select a Git repository for Code Guardian")'],
            { timeout: 120000 }
          )
        ).stdout.trim();
      }
      if (typeof folder !== 'string' || !path.isAbsolute(folder)) {
        throw fail('Enter an absolute Git folder path');
      }
      folder = fs.realpathSync(folder);
      if (session.active?.folder !== folder) {
        await startWorker(session, { local: true, folder, name: path.basename(folder) });
      }
      pushRecent('local', session.active?.folder || folder);
      candidateCache = { at: 0, value: [] };
      return json({ opened: true, active: session.active?.name || '' });
    }

    if (isPost && url.pathname === '/recent/forget') {
      const kind = body.kind === 'local' ? 'local' : 'repos';
      const value = String(body.value || '');
      if (!value) throw fail('Nothing to forget');
      forgetRecent(kind, value);
      return json({});
    }

    if (isPost && url.pathname === '/logout') {
      const hadSession = Boolean(session.login || session.active || session.worker);
      retireSession(sessionId, session);
      clearSessionCookie(res);
      return json({ ok: true, hadSession });
    }

    if (isPost && url.pathname === '/model') {
      if (!session.active) throw fail('Choose a repository');
      await ensureAuthorized(session);
      if (body.consent!==true) throw fail('Confirm external sharing');
      if (body.owner && hosted) throw fail('Local owner only',403);
      const response=await workerRequest(session,'/provider','POST',JSON.stringify({
        provider:body.provider || 'openrouter',model:body.model,consent:true,key:body.key
      }));
      const result=await response.json();
      if (response.ok) session.chatEnabled=result.connected;
      return json(result,response.status);
    }

    if (!session.worker) throw fail('Select a repository first', 409);
    await ensureAuthorized(session);

    if (!isPost && url.pathname === '/review') {
      const workerRes = await workerRequest(session, '/');
      const html = (await workerRes.text())
        .replace('</main>', () => {
          const chatPanel = fs.readFileSync(path.resolve(here, '..', 'ui', 'chat-panel.html'), 'utf8');
          const portalBar = fs.readFileSync(path.resolve(here, '..', 'ui', 'portal-bar.html'), 'utf8');
          return `${chatPanel}${portalBar}</main>`;
        })
        .replace('<!--REPOSITORIES-->', repositoryBrowser)
        .replaceAll('__PORTAL_CSRF__', session.csrf)
        .replaceAll("'x-guardian-token':approvalToken", `'x-guardian-csrf':'${session.csrf}','x-guardian-token':approvalToken`);
      return res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }).end(html);
    }

    if (!isPost && url.pathname === '/events') {
      const proxy = http.get(
        {
          host: '127.0.0.1',
          port: session.worker.port,
          path: '/events',
          headers: { 'x-guardian-bridge': session.worker.bridge }
        },
        (upstreamRes) => {
          res.writeHead(200, { 'Content-Type': 'text/event-stream' });
          upstreamRes.pipe(res);
        }
      );
      proxy.on('error', () => res.end());
      res.on('close', () => proxy.destroy());
      const limit = setTimeout(() => res.end(), 30000);
      res.on('close', () => clearTimeout(limit));
      return;
    }

    if (!isPost && url.pathname === '/api') {
      const workerRes = await workerRequest(session, '/api');
      const data = await workerRes.json();
      data.repo = session.active.name;
      data.aiEnabled = Boolean(data.local && (data.aiEnabled || data.provider));
      data.mode = session.active.local
        ? 'Local companion'
        : session.active.cli
          ? 'GitHub CLI · read only'
          : session.active.oauth
            ? 'GitHub OAuth · read only'
            : 'GitHub App · read only';
      return json(data);
    }

    if (isPost && ['/decision','/workspace'].includes(url.pathname)) {
      if (!session.active.local || hosted) throw fail('Local approval required', 403);
      const workerRes = await workerRequest(session, url.pathname, 'POST', JSON.stringify(body), {
        'x-guardian-token': req.headers['x-guardian-token'] || ''
      });
      return json(await workerRes.json(), workerRes.status);
    }

    if (isPost && url.pathname === '/model-review') {
      const workerRes = await workerRequest(
        session,
        '/model-review',
        'POST',
        JSON.stringify({ file: body.file })
      );
      return json(await workerRes.json(), workerRes.status);
    }

    if (isPost && url.pathname === '/chat') {
      const stream = Boolean(body.stream);
      const workerRes = await workerRequest(
        session,
        '/chat',
        'POST',
        JSON.stringify({
          file: body.file || '',
          line: body.line,
          question: body.question,
          level: body.level,
          messages: body.messages,
          stream
        })
      );
      if (stream && workerRes.ok && workerRes.body) {
        res.writeHead(200, {
          'Content-Type': 'text/event-stream',
          'Cache-Control': 'no-cache'
        });
        const reader = workerRes.body.getReader();
        req.on('close', () => reader.cancel().catch(() => {}));
        try {
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            res.write(value);
          }
        } finally {
          if (!res.writableEnded) res.end();
        }
        return;
      }
      return json(await workerRes.json(), workerRes.status);
    }

    throw fail('Unknown route', 404);
  } catch (err) {
    const safeMessage = err.message?.startsWith('Command failed')
      ? 'Companion command failed. Check Git or GitHub CLI access.'
      : err.message;
    json({ error: safeMessage || 'Request failed' }, err.status || 400);
  }
});

server.listen(port, hosted ? process.env.HOST || '127.0.0.1' : '127.0.0.1', () => {
  console.log(`Code Guardian workspace ${origin.origin}`);
});

for (const signal of ['SIGTERM', 'SIGINT']) {
  process.on(signal, () => {
    for (const child of workers) child.kill();
    process.exit();
  });
}
