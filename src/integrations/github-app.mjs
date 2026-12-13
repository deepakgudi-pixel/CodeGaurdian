import crypto from 'node:crypto';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const exec = promisify(execFile);

export const random = () => crypto.randomBytes(32).toString('base64url');

/** Constant-time verification of GitHub X-Hub-Signature-256 webhook HMACs. */
export function verified(secret, body, signature) {
  const expected = `sha256=${crypto.createHmac('sha256', secret).update(body).digest('hex')}`;
  return (
    typeof signature === 'string' &&
    signature.length === expected.length &&
    crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expected))
  );
}

export async function ghApi(apiPath, token, opts = {}) {
  const response = await fetch(`https://api.github.com${apiPath}`, {
    ...opts,
    redirect: 'error',
    signal: AbortSignal.timeout(20000),
    headers: {
      Accept: 'application/vnd.github+json',
      'Content-Type': 'application/json',
      ...(token ? { Authorization: `Bearer ${token}` } : {})
    }
  });
  if (!response.ok) throw Error(`GitHub API returned ${response.status}`);
  return response.json();
}

/** Normalize a GitHub repository payload into the compact shape the onboarding UI renders. */
const clip = (value, max) => String(value || '').replace(/\s+/g, ' ').trim().slice(0, max);

function describeRepo(repo, extra = {}) {
  return {
    id: repo.id,
    name: repo.full_name,
    private: Boolean(repo.private),
    description: clip(repo.description, 160),
    language: clip(repo.language, 40),
    updatedAt: repo.updated_at || repo.pushed_at || '',
    branch: clip(repo.default_branch, 80),
    archived: Boolean(repo.archived),
    ...extra
  };
}

/** List repositories accessible through the signed-in user's GitHub App installations. */
export async function choices(token) {
  const out = [];
  for (let p = 1; ; p++) {
    const { installations } = await ghApi(`/user/installations?per_page=100&page=${p}`, token);
    for (const inst of installations) {
      for (let q = 1; ; q++) {
        const { repositories } = await ghApi(
          `/user/installations/${inst.id}/repositories?per_page=100&page=${q}`,
          token
        );
        out.push(...repositories.map((r) => describeRepo(r, { installation: inst.id })));
        if (repositories.length < 100) break;
      }
    }
    if (installations.length < 100) break;
  }
  return out;
}

/** List repositories accessible via an OAuth user token. */
export async function oauthChoices(token) {
  const out = [];
  for (let p = 1; ; p++) {
    const repos = await ghApi(
      `/user/repos?per_page=100&sort=updated&affiliation=owner,collaborator,organization_member&page=${p}`,
      token
    );
    out.push(...repos.map((r) => describeRepo(r, { oauth: true })));
    if (repos.length < 100) break;
  }
  return out;
}

/** Initiate GitHub OAuth 2.0 Device Flow authorization (no client secret required). */
export async function deviceCode(clientId, scope = '') {
  const response = await fetch('https://github.com/login/device/code', {
    method: 'POST',
    redirect: 'error',
    signal: AbortSignal.timeout(15000),
    headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
    body: JSON.stringify({ client_id: clientId, ...(scope ? { scope } : {}) })
  });
  const data = await response.json();
  if (!response.ok || !data.device_code) {
    throw Error(data.error_description || data.error || 'Could not start GitHub Device Flow');
  }
  return data;
}

/** Poll GitHub's token endpoint during Device Flow. */
export async function deviceToken(clientId, code) {
  const response = await fetch('https://github.com/login/oauth/access_token', {
    method: 'POST',
    redirect: 'error',
    signal: AbortSignal.timeout(15000),
    headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
    body: JSON.stringify({
      client_id: clientId,
      device_code: code,
      grant_type: 'urn:ietf:params:oauth:grant-type:device_code'
    })
  });
  const data = await response.json();
  if (!response.ok) {
    throw Error(data.error_description || data.error || 'GitHub token exchange failed');
  }
  return data;
}

export async function cliChoices() {
  const { stdout } = await exec(
    'gh',
    [
      'api',
      '--paginate',
      'user/repos?per_page=100&affiliation=owner,collaborator,organization_member',
      '--jq',
      '.[]|{id,full_name,private,description,language,updated_at,default_branch,archived}|@json'
    ],
    { maxBuffer: 8 << 20, timeout: 30000 }
  );
  return stdout
    .trim()
    .split('\n')
    .filter(Boolean)
    .map((line) => {
      const repo = JSON.parse(line);
      return describeRepo({ ...repo, full_name: repo.full_name }, { cli: true });
    });
}

export async function cliToken() {
  return (await exec('gh', ['auth', 'token'], { timeout: 8000 })).stdout.trim();
}

export function safeRepo(name) {
  if (
    !/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(name) ||
    name.split('/').some((part) => part === '.' || part === '..')
  ) {
    throw Error('Invalid repository');
  }
  return name;
}

/**
 * Shallow-clone a GitHub repository into an isolated scratch folder with
 * hooks disabled, non-HTTPS protocols blocked, and optional exact-SHA verification.
 */
export async function checkout(folder, name, token, sha, ref) {
  safeRepo(name);
  if (sha && !/^[0-9a-f]{40}$/.test(sha)) throw Error('Invalid commit');
  if (ref && !/^refs\/pull\/\d+\/head$/.test(ref)) throw Error('Invalid ref');

  const env = {
    PATH: process.env.PATH,
    HOME: folder,
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_TERMINAL_PROMPT: '0',
    GIT_LFS_SKIP_SMUDGE: '1',
    GIT_CONFIG_COUNT: '1',
    GIT_CONFIG_KEY_0: 'http.https://github.com/.extraheader',
    GIT_CONFIG_VALUE_0: `Authorization: Basic ${Buffer.from(`x-access-token:${token}`).toString('base64')}`
  };

  const runGit = async (args) => {
    try {
      const { stdout } = await exec(
        'git',
        [
          '-c', 'core.hooksPath=/dev/null',
          '-c', 'protocol.allow=never',
          '-c', 'protocol.https.allow=always',
          '-c', 'http.followRedirects=false',
          ...args
        ],
        { cwd: folder, env, timeout: 90000, maxBuffer: 2 << 20 }
      );
      return stdout.trim();
    } catch {
      throw Error('GitHub checkout failed. Verify repository access and event revision.');
    }
  };

  await runGit(['init', '-q']);
  await runGit(['fetch', '--no-tags', '--depth=25', `https://github.com/${name}.git`, ref || sha || 'HEAD']);
  if (sha && (await runGit(['rev-parse', 'FETCH_HEAD'])) !== sha) {
    throw Error('Event revision no longer matches fetched ref');
  }
  await runGit(['checkout', '--detach', '--force', 'FETCH_HEAD']);
}
