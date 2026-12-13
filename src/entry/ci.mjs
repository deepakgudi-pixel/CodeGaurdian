import { webFile } from '../analysis/web-scope.mjs';
import { stagedWorkspace } from '../mcp/staged.mjs';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import { ModuleGraph, scriptFile } from '../analysis/flow.mjs';
import { plugins, moduleInfo } from '../analysis/checks.mjs';
import { loadPolicy } from '../analysis/policy.mjs';
import { identify, Insights } from '../analysis/insights.mjs';
import { evaluateGate, toSarif, toMarkdownSummary } from '../analysis/gate.mjs';

function parseArgs(argv) {
  const args = {
    repo: '.',
    files: [],
    changedOnly: false,
    json: false,
    quiet: false
  };

  let i = 0;
  while (i < argv.length) {
    const token = argv[i];
    if (token === '--policy') args.policy = argv[++i];
    else if (token === '--baseline') args.baseline = argv[++i];
    else if (token === '--write-baseline') args.writeBaseline = argv[++i];
    else if (token === '--state') args.state = argv[++i];
    else if (token === '--sarif') args.sarif = argv[++i];
    else if (token === '--markdown') args.markdown = argv[++i];
    else if (token === '--file') args.files.push(argv[++i]);
    else if (token === '--staged') args.staged = true;
    else if (token === '--changed-only') {
      args.changedOnly = true;
      const next = argv[i + 1];
      if (next && !next.startsWith('-')) args.baseRef = argv[++i];
    }
    else if (token === '--min-score') args.minScore = Number(argv[++i]);
    else if (token === '--max-high') args.maxHigh = Number(argv[++i]);
    else if (token === '--max-medium') args.maxMedium = Number(argv[++i]);
    else if (token === '--max-total') args.maxTotal = Number(argv[++i]);
    else if (token === '--fail-on') args.failOn = argv[++i];
    else if (token === '--block-new-high') args.blockNewHigh = true;
    else if (token === '--no-block-new-high') args.blockNewHigh = false;
    else if (token === '--json') args.json = true;
    else if (token === '--quiet') args.quiet = true;
    else if (!token.startsWith('-') && args.repo === '.') args.repo = token;
    else throw Error(`Unknown argument: ${token}`);
    i++;
  }
  return args;
}

function loadBaselineFile(filePath) {
  if (!filePath) return { uids: null, hasBaseline: false };
  const raw = JSON.parse(fs.readFileSync(path.resolve(filePath), 'utf8'));
  const items = Array.isArray(raw) ? raw : (raw.uids || raw.items || raw.findings || []);
  const uids = new Set(items.map((item) => (typeof item === 'string' ? item : item.uid)).filter(Boolean));
  return { uids, hasBaseline: true };
}

function resolveChangedFiles(git, filesList, headSha, baseRef) {
  const changed = new Set();
  const collect = (out) => {
    for (const f of String(out).split('\0').filter(Boolean)) changed.add(f);
  };
  const revParse = (ref) => {
    try {
      return git('rev-parse', '--verify', `${ref}^{commit}`).trim();
    } catch {
      return '';
    }
  };

  if (baseRef) {
    const baseSha = revParse(baseRef);
    // `git diff <ref>...HEAD` is always empty when <ref> resolves to HEAD, which would make
    // `--changed-only HEAD` (the natural pre-commit invocation) silently scan nothing.
    // Compare the index and working tree against HEAD instead.
    if (baseSha && headSha && baseSha === headSha) {
      collect(git('diff', '--name-only', '-z', baseSha));
      collect(git('ls-files', '--others', '--exclude-standard', '-z'));
    } else {
      try {
        collect(git('diff', '--name-only', '-z', `${baseRef}...HEAD`));
      } catch {
        collect(git('diff', '--name-only', '-z', baseRef));
      }
      // Untracked files have no merge base; a pre-commit style diff should still see them.
      try {
        collect(git('ls-files', '--others', '--exclude-standard', '-z'));
      } catch {
        // Not all workspaces expose untracked listing.
      }
    }
  } else if (headSha) {
    collect(git('diff', '--name-only', '-z', 'HEAD'));
    collect(git('ls-files', '--others', '--exclude-standard', '-z'));
    if (!changed.size) {
      try {
        collect(git('diff', '--name-only', '-z', 'HEAD~1', 'HEAD'));
      } catch {
        // Single-commit repository: leave changed empty so we fall back cleanly below.
      }
    }
  }
  if (!changed.size && !headSha && !baseRef) {
    for (const f of filesList) changed.add(f);
  }
  return changed;
}

function isGitRepo(dir) {
  try {
    execFileSync('git', ['rev-parse', '--show-toplevel'], { cwd: dir, stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

function loadGitignorePatterns(root) {
  const ignoreFile = path.join(root, '.gitignore');
  if (!fs.existsSync(ignoreFile)) return [];
  return fs
    .readFileSync(ignoreFile, 'utf8')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('#') && !l.startsWith('!'))
    .map((l) => l.replace(/^\//, '').replace(/\/$/, ''));
}

function isIgnoredByGitignore(rel, name, patterns) {
  for (const pat of patterns) {
    if (name === pat || rel === pat || rel.startsWith(`${pat}/`)) return true;
    if (typeof path.posix.matchesGlob === 'function' && (path.posix.matchesGlob(rel, pat) || path.posix.matchesGlob(name, pat))) {
      return true;
    }
  }
  return false;
}

function createFolderWorkspace(resolvedRepo) {
  const root = fs.realpathSync(resolvedRepo);
  const rootPrefix = root.endsWith(path.sep) ? root : `${root}${path.sep}`;
  const ignorePatterns = loadGitignorePatterns(root);

  const walk = (dir, out = []) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.name === '.git' || entry.name === 'node_modules') continue;
      const full = path.join(dir, entry.name);
      if (entry.isSymbolicLink()) continue;
      const rel = path.relative(root, full).replace(/\\/g, '/');
      if (isIgnoredByGitignore(rel, entry.name, ignorePatterns)) continue;
      if (entry.isDirectory()) walk(full, out);
      else if (entry.isFile()) out.push(rel);
    }
    return out;
  };

  const readBounded = (relFile, limit) => {
    const candidate = path.resolve(root, relFile);
    if (!candidate.startsWith(rootPrefix)) throw Error('Outside review scope');
    const stat = fs.lstatSync(candidate);
    if (stat.isSymbolicLink() || !stat.isFile()) throw Error('Outside review scope');
    const real = fs.realpathSync(candidate);
    if (!real.startsWith(rootPrefix)) throw Error('Outside review scope');
    const bytes = fs.readFileSync(real);
    if (bytes.length > limit) throw Error('Unsupported size or file type');
    if (bytes.includes(0)) throw Error('Binary file');
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  };

  return {
    root,
    git: () => '',
    files: () => walk(root),
    read: (f) => readBounded(f, 524288),
    readForReview: (f) => readBounded(f, 524288),
    head: () => ''
  };
}

export async function runCiGate(argv = process.argv.slice(2)) {
  const args = parseArgs(argv);
  const resolvedRepo = path.resolve(args.repo || '.');
  process.env.GUARDIAN_REPO = resolvedRepo;

  let workspace;
  if (isGitRepo(resolvedRepo)) {
    // Dynamic import with cache busting so programmatic invocations across different repos rebind repo.mjs cleanly.
    const bust = `?ci=${Date.now()}-${Math.random().toString(36).slice(2)}`;
    workspace = await import(`../mcp/repo.mjs${bust}`);
  } else {
    workspace = createFolderWorkspace(resolvedRepo);
  }
  if (args.staged) {
    if (!workspace.lockFile || args.changedOnly || args.files.length) throw Error('--staged requires a Git repository and no other scope');
    workspace = stagedWorkspace(workspace);
  }
  const { root, git, files, read, readForReview, head } = workspace;
  function checkReadError(error) {
    if (args.staged && !['Binary file','Unsupported size or file type'].includes(error.message) &&
        error.code !== 'ERR_ENCODING_INVALID_ENCODED_DATA') throw error;
  }
  const policy = loadPolicy(args.policy || process.env.GUARDIAN_POLICY, plugins);
  const repoFiles = files().filter(webFile);
  const graph = new ModuleGraph();
  const graphChanges = new Map();

  for (const file of repoFiles) {
    if (!scriptFile(file)) continue;
    try {
      const source = read(file);
      const info =
        /\b(?:import|export|require)\b/.test(source)
          ? await moduleInfo(file, source, policy.htmlPolicy)
          : { bindings: new Map(), exports: new Set() };
      graphChanges.set(file, info);
    } catch (error) {
      checkReadError(error);
      graphChanges.set(file, null);
    }
  }

  let targetSet;
  const headSha = head();
  if (args.staged) {
    const seeds = new Set(workspace.changes);
    targetSet = new Set([...seeds, ...graph.update(graphChanges, seeds)]);
  } else if (args.files.length) {
    const seeds = args.files.map((f) => f.replace(/\\/g, '/').replace(/^\.\//, ''));
    graph.update(graphChanges);
    targetSet = new Set(seeds);
  } else if (args.changedOnly) {
    const seeds = resolveChangedFiles(git, repoFiles, headSha, args.baseRef);
    const impacted = graph.update(graphChanges, seeds);
    targetSet = new Set([...seeds, ...impacted]);
  } else {
    graph.update(graphChanges);
    targetSet = new Set(repoFiles);
  }

  const reviewed = new Set();
  const allFindings = [];
  for (const file of targetSet) {
    if (!webFile(file)) continue;
    if (args.staged ? !workspace.has(file) : !fs.existsSync(path.join(root, file))) continue;
    const perFileFindings = [];
    let primarySource = null;

    for (const [name, plugin] of Object.entries(plugins)) {
      let content;
      try {
        content = name === 'dependencies' ? readForReview(file) : read(file);
        if (name !== 'dependencies' && primarySource === null) primarySource = content;
      } catch (error) {
        checkReadError(error);
        continue;
      }
      reviewed.add(file);
      const hits = await plugin.run(file, content, {
        graph,
        denyPackages: policy.denyPackages,
        htmlPolicy: policy.htmlPolicy
      });
      for (const [line, severity, message, suggestion] of hits.slice(0, 50)) {
        perFileFindings.push({
          check: name,
          file,
          line,
          endLine: line,
          severity: policy.severity?.[name] ?? severity,
          message,
          suggestion
        });
      }
    }

    if (perFileFindings.length) {
      let uidSource = primarySource;
      if (uidSource === null) {
        try {
          uidSource = readForReview(file);
        } catch {
          uidSource = '';
        }
      }
      identify(perFileFindings, uidSource);
      allFindings.push(...perFileFindings);
    }
  }

  const dbPath = args.state ? path.join(path.resolve(args.state), 'history.sqlite') : ':memory:';
  if (args.state) fs.mkdirSync(path.dirname(dbPath), { recursive: true, mode: 0o700 });
  const db = new DatabaseSync(dbPath);
  const insights = new Insights(db);
  const hadPriorBaseline = Boolean(insights.baseline);
  const baselineInfo = loadBaselineFile(args.baseline);
  const health = insights.measure(1, allFindings, !reviewed.size, 'ci gate');
  db.close();

  const mergedPolicy = { ...(policy.gate || {}) };
  if (Number.isFinite(args.minScore)) mergedPolicy.minScore = args.minScore;
  if (Number.isFinite(args.maxHigh)) mergedPolicy.maxHigh = args.maxHigh;
  if (Number.isFinite(args.maxMedium)) mergedPolicy.maxMedium = args.maxMedium;
  if (Number.isFinite(args.maxTotal)) mergedPolicy.maxTotal = args.maxTotal;
  if (args.failOn) mergedPolicy.failOn = args.failOn;
  if (typeof args.blockNewHigh === 'boolean') mergedPolicy.blockNewHigh = args.blockNewHigh;

  const gate = evaluateGate(health, mergedPolicy, {
    baselineUids: baselineInfo.uids,
    hasBaseline: baselineInfo.hasBaseline || Boolean(args.state && hadPriorBaseline)
  });

  if (!reviewed.size) {
    Object.assign(gate, { verdict: 'skipped', score: null, reasons: ['No supported web files in scope.'], passed: true, exitCode: 0 });
    if (args.writeBaseline) throw Error('Cannot create a baseline without web files');
  }
  if (args.writeBaseline) {
    fs.mkdirSync(path.dirname(path.resolve(args.writeBaseline)), { recursive: true });
    fs.writeFileSync(
      path.resolve(args.writeBaseline),
      JSON.stringify({
        generatedAt: new Date().toISOString(),
        head: headSha || null,
        uids: allFindings.map((f) => f.uid)
      }, null, 2)
    );
  }

  if (args.sarif) {
    fs.mkdirSync(path.dirname(path.resolve(args.sarif)), { recursive: true });
    fs.writeFileSync(path.resolve(args.sarif), JSON.stringify(toSarif(gate), null, 2));
  }

  const summary = toMarkdownSummary(gate, { repo: path.basename(root) });
  if (args.markdown) {
    fs.mkdirSync(path.dirname(path.resolve(args.markdown)), { recursive: true });
    fs.writeFileSync(path.resolve(args.markdown), summary);
  }

  if (args.json) {
    process.stdout.write(JSON.stringify({ repo: root, head: headSha || null, gate, health }, null, 2) + '\n');
  } else if (!args.quiet) {
    process.stdout.write(summary);
  }

  return gate;
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;
if (isMain) {
  runCiGate()
    .then((gate) => {
      process.exitCode = gate.exitCode;
    })
    .catch((err) => {
      console.error(`Code Guardian CI error: ${err.message}`);
      process.exitCode = 2;
    });
}
