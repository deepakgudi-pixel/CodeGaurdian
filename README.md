# Code Guardian

**A local-first security & code-review assistant that watches your code, explains risks in plain English, and never edits a file without your explicit approval.**

Built on **Node.js 22** with the MCP SDK, Tree-sitter WASM, Zod, semver and yauzl.

![Code Guardian Review Console](docs/review-console.png)

---

## Live review while you code

**Save a file in your editor and watch the review appear in your browser.** Guardian watches the local Git checkout you select. It works with manual saves, autosave and changes made by coding tools. No commit, push, editor extension or AI key is required.

1. Run `npm ci` once in the Guardian installation, then `npm start`.
2. Open the [local workspace](http://127.0.0.1:4318). Under **Local folder**, select **Choose folder** or **Enter folder path → Open folder**. Choose the same Git working tree you edit.
3. Wait for the initial scan. Keep the local companion running. The console shows **SSE live** when its event stream is connected.
4. Try adding a trailing space to a line in an eligible file and save. If your editor preserves trailing whitespace, a **save** scan should show a hygiene finding. Remove the space and save again to clear it.

The watcher checks metadata about every 1.2 seconds and compares content hashes. A busy review can delay the next check. Rapid saves can collapse into one scan, and saving identical content usually produces no new run. Unsaved editor buffers are invisible. Git-tracked and non-ignored untracked text files are eligible within the [file limits](#security--engineering-guarantees). A GitHub-only connection sees remote revisions. Connect the local folder to review edits before pushing.

**One clean save cannot clear an unrelated blocker.** For example, if a credential is still present in a configuration file, a clean README save can show **Ready** for the selected scan while **Repository health** stays **Blocked**. [Learn how the verdicts differ](#understanding-the-two-verdicts).

## What happens after a save

```mermaid
flowchart TD
  Edit["Editor saves to disk"] --> Watch["Watcher compares snapshots"]
  Watch --> App["Guardian application"]
  App -->|stdio| MCP["MCP server"]
  MCP --> Scan["Static checks, affected imports and Git history"]
  Scan --> Health["Findings and repository health"]
  Health --> UI["Live review console"]
  UI -. optional .-> AI["AI reviewer, chat, fixer and planner"]
  AI -. proposed changes .-> Preview["Diff preview"]
  Preview -->|You approve| Gate["Check HEAD, file hashes and signed approval"]
  Gate --> Write["Apply one change and rescan"]
  Write --> Watch
```

The [application engine](src/entry/app.mjs) schedules reviews, asks the MCP server for evidence, stores runs in SQLite and sends events to the dashboard. The [snapshot engine](src/mcp/snapshot.mjs) reuses unchanged hashes. An edit to an imported helper can trigger review of other files that depend on it.

Local checks, Git context, risk scoring, dependency graphs, triage, audit history and CI gates all work without a model. Dependency advice depends on the [local advisory cache](#offline-dependency-advisories). Automatic AI review is optional and requires separate configuration.

## Four AI roles

Guardian uses four workflows with a shared model selection. Each receives a different task and a limited set of inputs.

| Role | What it can do | Limits |
| --- | --- | --- |
| [Reviewer](src/ai/model.mjs) | Inspect the selected file and explain potential logic or security issues | Up to five findings. OpenRouter can request up to five rounds of read-only tools. |
| [Fixer](src/ai/model.mjs) | Read the flagged line and up to three lines on either side, then suggest a replacement | One line per proposal. You review the diff. |
| [Chat](src/ai/chat.mjs) | Explain a finding, Git context or repository architecture using selected evidence | File mode uses excerpts and history. Repository mode uses summaries, key documents and findings. Chat cannot apply edits. |
| [Remediation planner](src/ai/remediation.mjs) | Coordinate a plan across up to six files with reasons and verification steps | One selected finding per file. Every proposed edit is approved individually. A complex change can remain advice only. |

Try asking **“Which files depend on this module?”** or **“Why is the repository blocked after my last clean save?”** Pin a finding for a line-specific explanation. Choose beginner or experienced explanations in the drawer.

## How the MCP server works

MCP stands for **Model Context Protocol**. Guardian starts a [separate Node.js process](src/mcp/server.mjs) for its repository tools. The app communicates with it over standard input and output. This keeps model requests separate from the code that reads and changes files.

The main server exposes 26 tools. The app chooses which ones each workflow can use.

| Purpose | Tools |
| --- | --- |
| Static review | `check_secrets`, `check_injection`, `check_xss`, `check_paths`, `check_network`, `check_dependencies`, `check_error_handling`, `check_dead_code`, `check_complexity`, `check_duplication`, `check_css`, `check_hygiene` |
| Import relationships | `prepare_review`, `repository_graph` |
| Git context | `get_diff`, `get_file_history`, `blame_lines`, `find_co_changed_files`, `get_commit_details` |
| Source and scan verdict | `read_excerpt`, `review_code`, `production_readiness` |
| Editing | `propose_patch`, `propose_replacement`, `apply_patch`, `revert_patch` |

For example, the OpenRouter reviewer may request a diff, a source excerpt or a static check. Guardian pins the request to the selected file, limits the returned text and attempts to redact credentials. The reviewer never receives the approval key.

**What if you keep coding while reviewing a fix?** The app checks the Git revision. The patch server verifies a per-process HMAC signature over the action, file, line and before/after hashes, then checks the actual file contents. A stale change is refused. Review the latest scan for a fresh proposal. Approved edits use an atomic replacement and trigger a rescan. Reverting also checks the current contents.

## OpenRouter and automatic review

Guardian uses `openrouter/free` for the reviewer, fixer, chat and remediation planner. To enable AI review on local saves, set these values in the Guardian installation's ignored `.env` file and restart the companion.

```dotenv
OPENROUTER_API_KEY=your-key-here
GUARDIAN_SHARE_CODE=1
GUARDIAN_AUTO_AI_SCAN=saves
```

With `saves`, local changes trigger AI review after the initial snapshot. Static analysis still checks the full repository at startup and rechecks affected importers. Only files whose contents changed go to the AI reviewer. Rapid saves may be combined. The scan shows the number of completed OpenRouter reviews and reports provider failures in the run notes.

The setting `1` also requests AI review on initial and expanded local scans. Leave the setting unset for on-demand AI. You can also connect a session key through **Ask AI**. Redaction is best effort. Review excerpts, diffs and tool results may contain private information and consume provider quota. Approving a patch remains a separate action.

## Project Structure

```text
.
├── src/
│   ├── entry/           # Server & CLI entrypoints (portal, app, hosted, demo, webhook-proxy)
│   ├── mcp/             # Stdio MCP server (26 tools), read boundary, snapshot engine
│   ├── analysis/        # Static rules, cross-file data flow, risk scoring, dependency & policy checks
│   ├── ai/              # OpenRouter, secret scrubbing, chat & remediation
│   ├── integrations/    # GitHub App auth, API client, hosted report delivery
│   └── ui/              # Console, workspace, landing, and chat drawer HTML views
├── eval/                # Accuracy harnesses, synthetic cases, Mozilla baseline, 10k and 100k file benchmarks
├── test/                # Automated integration & detection test suite
├── scripts/             # Git pre-commit gate and hook installer
├── config/              # Example trusted policy and evaluation corpus schemas
├── docs/                # README showcase screenshots
└── workflow/            # GitHub Actions CI workflow
```

---

## Screenshots

<table>
  <tr>
    <td><strong>Hash-bound Diffs &amp; Secret Redaction</strong></td>
    <td><strong>Workspace &amp; GitHub Onboarding</strong></td>
  </tr>
  <tr>
    <td><img src="docs/ask-repository.png" alt="Patch diff approval and MCP source excerpt with secret redaction"></td>
    <td><img src="docs/workspace.png" alt="Code Guardian workspace landing page with GitHub OAuth, Device Flow, CLI, and Local folder"></td>
  </tr>
</table>

---

## Quick Start

### 1. 10-second offline demo (no API keys needed)

Creates a temporary demo repository with 8 synthetic multi-language files (`policy.orbit`, `billing.py`, `ui.js`, `fetch.go`, `theme.css`, `package.json`, `view.ts`, `panel.html`), runs all checks, and opens **`http://127.0.0.1:4317`**:

```sh
npm run demo
```

Try expanding the proposed whitespace fix on `billing.py` → **Approve and apply**, watching a new scan run appear automatically, and clicking **Revert** on the original run.

### 2. Full Workspace Console (GitHub + Local Repos + AI Chat)

```sh
npm start
```

Open **`http://127.0.0.1:4318`** to:
- **Open any local Git folder** — repositories on this computer are discovered automatically, recent folders are remembered, and the macOS folder picker or a pasted path still work (Guardian checks for changes about every 1.2 seconds).
- **Sign in with GitHub** — then filter the repository list by name, owner or language and open one with a single click; private/public badges, language and last-updated time are shown inline, and recent repositories are pinned to the top:
  - **1-click local GitHub App** (defaults to an inactive webhook locally — no `ngrok` or `GUARDIAN_WEBHOOK_URL` required).
  - **GitHub Device Flow** (`GUARDIAN_GITHUB_CLIENT_ID` or paste a Client ID in the UI — zero client secret or callback URL required).
  - **GitHub CLI (`gh`)** snapshot mode for instant read-only access using your existing `gh` login.
- **Sign out** from the workspace footer or the floating bar in the review console. Signing out stops the review worker, expires the session cookie, and returns you to a clean workspace.
- **Open Guardian AI** to [connect OpenRouter](#openrouter-and-automatic-review) or ask about a selected finding.

### 3. Direct single-repo watcher

```sh
npm run watch -- "/absolute/path/to/repository"
```

---

## Gate before you commit

Stop a regression before it reaches the remote, without blocking work you did not touch.

```sh
npm run hooks:install      # writes .git/hooks/pre-commit
npm run gate:precommit     # dry-run the same check manually
npm run gate:precommit -- --all  # full-repository strict scan
```

The hook scans the files staged in the current commit and prints findings with severity, check name, `file:line`, and a suggested fix. It is a **ratchet**: existing debt stays grandfathered through a local baseline at `.guardian-data/precommit-baseline.json`, so only **new** high-severity findings block the commit. A clean commit costs roughly half a second.

```text
✗ Code Guardian · 88/100 · blocked
   1 new · 1 high, 0 medium, 0 low across staged files
  NEW HIGH   secrets        src/config.mjs:1
         Possible hard-coded credential
         ↳ Remove the literal, rotate the credential and use secret storage.
  ! New high-severity findings (1) introduced relative to baseline

  Fix the issue, or bypass this one commit with: git commit --no-verify
```

Set `GUARDIAN_PRECOMMIT=off` to disable the hook, or `git commit --no-verify` for a single commit. Point the hook at a stricter policy with `GUARDIAN_POLICY=/path/to/gate-policy.json` (or `config/gate-policy.json`). An existing `pre-commit` hook is preserved and still runs first.

> **`--changed-only HEAD` is safe now.** It previously compared `HEAD...HEAD`, which is always empty, so a local hook built on it would report a perfect score while scanning nothing. Changed-file resolution now compares the index and working tree against `HEAD` and includes untracked files. The three-dot form is still used for pull requests (`origin/main...HEAD`).

---

## Security & Engineering Guarantees

| Area | How It Protects You | Implementation |
| --- | --- | --- |
| **Filesystem Isolation** | Locks reads inside the repo root (`realpathSync`), blocks `..` / `.git` / symlinks / binary files, enforces fatal UTF-8 & 512 KiB max for ordinary files and AI excerpts, 8 MiB for supported lockfile dependency checks | [`src/mcp/repo.mjs`](src/mcp/repo.mjs) |
| **Git Execution Hardening** | Disables `core.fsmonitor`, `core.hooksPath`, and `diff.external`; remote clones enforce `protocol.allow=never` + HTTPS-only + exact commit SHA check | [`src/mcp/repo.mjs`](src/mcp/repo.mjs), [`src/integrations/github-app.mjs`](src/integrations/github-app.mjs) |
| **Patch Integrity** | Proposals bind `HEAD` + pre/post SHA-256 hashes; `apply_patch` / `revert_patch` require per-process HMAC-SHA256 approval and atomic `wx` + rename | [`src/mcp/server.mjs`](src/mcp/server.mjs), [`src/entry/app.mjs`](src/entry/app.mjs) |
| **Credential Vault & Auth** | Encrypts GitHub App secrets at rest (AES-256-GCM + AAD in SQLite); uses `HttpOnly`/`SameSite=Lax` cookies, CSRF tokens, OAuth PKCE, and Device Flow session rotation | [`src/entry/portal.mjs`](src/entry/portal.mjs) |
| **Webhook Isolation** | Constant-time `X-Hub-Signature-256` verification, delivery deduplication, and `src/entry/webhook-proxy.mjs` forwarding strictly `POST /webhook` | [`src/entry/webhook-proxy.mjs`](src/entry/webhook-proxy.mjs), [`src/integrations/github-app.mjs`](src/integrations/github-app.mjs) |
| **Secret Scrubbing** | Redacts credential patterns (`[REDACTED LINE]`) before any excerpt, history, or tool result reaches the selected provider | [`src/ai/model.mjs`](src/ai/model.mjs), [`src/ai/chat.mjs`](src/ai/chat.mjs) |
| **Privacy-Preserving Telemetry** | Optional hosted reports strip paths, source code, authors, diffs, and secrets — sending only aliased `File N`, line, check, severity, and verdict | [`src/integrations/delivery.mjs`](src/integrations/delivery.mjs), [`src/entry/hosted.mjs`](src/entry/hosted.mjs) |

---

## Understanding the two verdicts

**Repository health** reflects all eligible files as of the latest completed watcher review. Expand the open findings to see issues carried forward from earlier scans. A clean save in an unrelated file leaves those issues open. A successful rescan replaces that file's findings. Deleting the file or moving it outside the eligible text scope removes them. A failed read or check retains prior findings and marks coverage incomplete. Known high-severity findings still block the repository.

**Selected scan** describes only the files in that run. The local dashboard keeps current repository health visible even when browsing history. Hosted reports show the repository verdict recorded for that run when available. Standalone GitHub Actions reviews report changed files and affected importers. They do not issue a whole-repository verdict.

The watcher lists files and checks metadata every 1.2 seconds. It reuses hashes when file identity, size and nanosecond modification and change timestamps match. Startup, HEAD changes and periodic checks about once a minute force fresh reads. Edits that preserve all metadata may take until a full pass to appear. Patch approval still checks the actual file contents.

## Local review workspace

The score starts at 100 and deducts 12 points per high finding, 4 per medium and 1 per low, down to zero. Incomplete coverage hides the score. The chart shows the latest 60 measurements, including triage changes. The first complete review sets the baseline. Reset it after reviewing current findings to compare future changes against that snapshot.

Accepted findings still count. Marking a finding resolved leaves it counted until verification. A false-positive label excludes it from the local score and verdict. Earlier run records and CI keep their original findings. Labels follow the file, rule, message, line contents and occurrence, so edits can reset triage.

Architecture shows local imports and the files that depend on each module. Use the beginner or experienced explanation setting for AI assistance. Fix plans accept one open finding per file across up to six files. Secret findings and oversized locks are excluded. Review each line diff separately. Applying or reverting requires current file hashes and triggers another scan. Changes spanning several files are individually approved and can be partially applied.

## What the Checks Cover

| Scope | Coverage |
| --- | --- |
| **All eligible text** | Hard-coded credentials (`secrets`), shell/SQL injection patterns (`injection`), request-driven file paths (`paths`), insecure TLS/HTTP (`network`), swallowed errors (`error_handling`), constant-false branches (`dead_code`), repeated long lines (`duplication`), trailing whitespace (`hygiene`) |
| **Python, JS/JSX/MJS, TS/TSX, HTML, CSS, Go, Java, Rust, C#, C, C++, Kotlin, PHP, Bash** | Tree-sitter WASM syntax & missing-node detection + >80-line function/control-block complexity alerts (`complexity`) |
| **HTML / JS / TS, CSS** | Tree-sitter checks for dynamic HTML writes (including JSX, inline scripts and handlers, `outerHTML` and `insertAdjacentHTML`) and duplicate CSS class selectors (`xss`, `css`) |
| **npm manifests and locks** | Exact pins in `package.json` and resolved versions in `package-lock.json` or `npm-shrinkwrap.json`, including transitive dependencies, matched against a local advisory index |

---

## Cross-file review and team settings

The watcher and CI build a JavaScript, TypeScript, Python and Go import graph in the MCP worker. A helper edit rechecks its importers transitively. The console lists rechecked importers under Run notes. Where a supported input reaches an HTML write, the finding includes the source file and line. Only the text available within the normal repository scope participates.

The graph follows local imports, aliases, JS default exports and re-exports, simple top-level bindings and single-return helpers. Python support covers straightforward imports and request-derived paths. Resolution is bounded by depth and work per expression. Dynamic imports, package aliases, CommonJS exports and complex control flow can require manual review.

The HTML check recognizes inert literals and selected uses of imported DOMPurify, isomorphic-dompurify and sanitize-html. This assumes genuine dependencies with safe configurations. A trusted policy can opt into global cleaners with `"htmlPolicy": {"functions":["cleanMarkup"],"tags":["safeHtml"]}`. Only add names after reviewing the implementations. Incorrect trust can hide findings.

### Offline dependency advisories

Run `npm run advisories:update` from the trusted engine directory, then restart workers. To refresh one ecosystem, append `-- npm`, `-- PyPI` or `-- Go`. Supply a local archive with e.g. `npm run advisories:update -- PyPI /path/to/PyPI.zip`. Downloads use public [OSV archives](https://google.github.io/osv.dev/data/) without uploading package names or code. The ignored `.guardian-data` directory stores reduced records from the [GitHub Advisory Database](https://github.com/github/advisory-database) ([CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)) and the [Go vulnerability database](https://vuln.go.dev/). A fresh checkout has one bundled npm check. Check run notes for missing or stale feeds.

Matching covers exact npm pins and resolved versions, pinned requirements files, Pipfile.lock, poetry.lock, uv.lock and go.mod require entries. Guardian treats matches as high priority. Unsupported version ranges, replacements and conditional dependencies may need manual review. Supported locks over 512 KiB and up to 8 MiB receive dependency checks only. Excluded manifests mark coverage incomplete.

### Trusted team policy

Use [config/policy.example.json](config/policy.example.json) as a starting point. With no configuration the default severities apply and no packages are denied.

```sh
GUARDIAN_POLICY="$PWD/config/policy.example.json" npm start
```

Set `severity` to a map of check names (including `model`) to `low`, `medium` or `high`. Set `denyPackages` to exact npm names. Policy findings use the `dependencies` severity. Unknown checks or invalid values fail startup. Keep the policy in a trusted location outside the reviewed checkout. Restart workers after edits. Guardian does not discover policy files from pull request contents.

## GitHub Actions & Hosted Read-Only Dashboard

- **GitHub Actions**: Copy the project source (excluding `node_modules`, `.env` and `.guardian-data`) to `.code-guardian/` on your default branch and [`workflow/code-guardian.yml`](workflow/code-guardian.yml) to `.github/workflows/code-guardian.yml`. Checks out engine and untrusted event source separately with `persist-credentials: false` and writes advisory Markdown summaries to `GITHUB_STEP_SUMMARY`. Set the Actions variable `GUARDIAN_UPDATE_ADVISORIES=1` for a fresh index, or `GUARDIAN_USE_POLICY=1` to load `.code-guardian/policy.json` from the trusted default branch. Both are optional.
- **Hosted Minimized Dashboard**: Build with [`Dockerfile`](Dockerfile) or run `npm run hosted` with `GUARDIAN_STATE`, `GUARDIAN_VIEW_PASSWORD`, and `GUARDIAN_PUBLISH_TOKEN` (distinct 20+ character secrets verified with constant-time SHA-256 comparison).
- **Hosted Multi-User Portal**: Run `src/entry/portal.mjs` with `GUARDIAN_SERVICE=hosted`, `GUARDIAN_ORIGIN=https://your-host`, and `GUARDIAN_OWNER_KEY`. Registered manifests automatically set `public: true` so any GitHub user can install and sign in.

---

## VS Code

The [extension](extensions/vscode/README.md) adds inline security findings on save, a status-bar gate, and a link to the review console. It does not bundle the scanner: install Code Guardian, then set `codeGuardian.guardianPath` to that folder (the one containing `src/entry/ci.mjs`) and optionally `codeGuardian.nodePath`. Package it with `cd extensions/vscode && npm run package`; `*.vsix` is a build artifact and is not committed. The browser watcher works independently.

## Verification

```sh
npm run check   # Syntax-checks all .mjs modules in src/, eval/, test/, extensions/ and scripts/
npm test        # Runs integration and detection regression tests
npm run gate:precommit  # Runs the pre-commit gate on staged files
npm run benchmark  # Times snapshot collection in a temporary 10,000-file Git repository
```

The test suite spawns real stdio MCP client/server processes, temporary Git repositories, SQLite databases, local and hosted HTTP servers, GitHub Actions event payloads, and mocked OpenRouter responses to verify:
1. Tree-sitter WASM loading across all 15 supported grammars.
2. Filesystem jail enforcement (path traversal, `.git` access, symlink escape, and binary file rejection).
3. Reviewer and fixer LLM roles with credential scrubbing verified on outbound payloads.
4. Full local watcher → patch approval → staleness (`409`) → revert → commit → GitHub push/PR → minimized hosted delivery pipeline.
5. Zero-tunnel local GitHub App manifest generation (`active: false`) and `GUARDIAN_GITHUB_CLIENT_ID` Device Flow state.
6. Multi-turn repository-wide and file-scoped chat with secret scrubbing and MCP source citations.
7. `--changed-only HEAD` resolving working-tree and untracked changes instead of an empty `HEAD...HEAD` diff.
8. VS Code editor filtering (security checks only, fixture paths skipped) and portal sign-out with CSRF enforcement, cookie expiry and session invalidation.

### Interpreting detection and performance tests

Run `npm run accuracy` for the 32 local [DOM regression cases](eval/detection.mjs). Use `npm run accuracy:mozilla` for all 190 examples in Mozilla's [property](https://github.com/mozilla/eslint-plugin-no-unsanitized/blob/daf18a84c96b3e7667faa403e43e5bea9fc0b3b4/tests/rules/property.js) and [method](https://github.com/mozilla/eslint-plugin-no-unsanitized/blob/daf18a84c96b3e7667faa403e43e5bea9fc0b3b4/tests/rules/method.js) suites. The runner checks pinned SHA-256 digests and extracts examples with Tree-sitter without executing downloaded code. For an offline copy, pass the directory containing the two pinned files to `npm run accuracy -- /path/to/fixtures`.

Each example is scored by whether the rule issued any finding. Mozilla's per-case custom configuration and synthetic parsers are not applied. The external suite was used during development and measures agreement with its labels. It cannot establish accuracy across production projects. Use `GUARDIAN_VERBOSE=1` to print mismatched case IDs.

For a separate evaluation, run `npm run accuracy -- --corpus config/corpus.example.json` with a reviewed, held-out dataset in the [example format](config/corpus.example.json). Use one target file and rule per case, plus any related source files in the files map. Label `expected` true when the selected check should warn. Precision, recall, F1 and accuracy are reported overall and per check. Keep private datasets outside the engine directory. This mode runs offline.

The benchmark reports medians of seven warm runs for each mode using 4 KiB text files. It compares the original read-and-hash loop, forced full reads, idle polls and one same-size edit. Timings include Git file enumeration and exclude MCP checks, history lookup, rendering and the polling interval.


### Additional evaluation and release criteria

Run `npm run accuracy:synthetic` with the default policy. The 1,140 generated cases use paired examples in JavaScript, TypeScript, Python and Go. A new failure against [the baseline](eval/evaluation-baseline.json) exits nonzero even if another case improved. The digest binds the inputs and policy. Review changes to the baseline separately from analyzer edits.

Set `GUARDIAN_REPORT_FILE` to a new file path to save counts, rates and case outcomes without source excerpts. Inspect each language, rule and language/rule combination. False-positive rate is the number of false alarms divided by all safe cases. Undefined ratios appear as N/A. Public suites are reported separately because upstream policies can differ.

Run `npm run accuracy:external` for 46 pinned [Microsoft SDL](https://github.com/microsoft/eslint-plugin-sdl) and [React](https://github.com/jsx-eslint/eslint-plugin-react/blob/master/docs/rules/no-danger.md) examples. The initial evaluation measured 9 true positives, 4 false positives, 20 true negatives and 13 misses. These labels measure agreement with upstream rules. For example, React's no-danger rule includes empty HTML on native elements, which Guardian allows. Keep the full counts when comparing changes.

Phase 1 requires precision and recall each above 90% on fresh, independently labeled cases. Freeze the analyzer and policy before evaluation. Record dataset provenance, upstream revision and label definitions. Keep related examples in the same split, remove duplicates against development data and have a second reviewer resolve ambiguous labels before seeing results. Once findings guide changes, move that suite to regression testing and use a fresh holdout for the next claim. The synthetic, Mozilla and Microsoft/React suites are development evidence.

The workspace now includes the CI gate, scale benchmark, VS Code extension, team review and audit log, and OpenRouter. A self-audit is an internal check. Independent assessment and live provider verification require separate evidence.
