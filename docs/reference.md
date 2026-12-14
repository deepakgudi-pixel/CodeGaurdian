# Code Guardian reference

[Back to the quick start](../README.md)

[Workspace](#pick-and-switch-repositories) · [OpenRouter](#openrouter-and-automatic-review) · [Git hooks](#gate-before-you-commit) · [Coverage](#what-the-checks-cover) · [VS Code](#vs-code) · [Evaluation](#verification)

## Pick and switch repositories

Run `npm start` and open [the workspace](http://127.0.0.1:4318). Search local folders and connected GitHub repositories together, or filter by **Recent**, **Local** or **GitHub**. Press **/** to search, use the arrow keys to move and press **Enter** to open a repository.

In the review console, select **Switch repo** or press **⌘ K** on macOS or **Ctrl K** on Windows and Linux. The current repository stays available until its replacement opens. **Esc** dismisses the picker. Choose **Workspace & connections** to add another folder or connect GitHub. The standalone demo and single-folder watcher each stay on their own repository.

| Workspace | Switch repository |
| --- | --- |
| ![Workspace with local checkout list](../docs/workspace.png) | ![Repository picker inside the review console](../docs/repository-switcher.png) |

## Live review while you code

**Save a file in your editor and watch the review appear in your browser.** Guardian watches the local Git checkout you select. It works with manual saves, autosave and changes made by coding tools. No commit, push, editor extension or AI key is required.

1. Run `npm ci` once in the Guardian installation, then `npm start`.
2. Open the [local workspace](http://127.0.0.1:4318). Under **Local folder**, select **Choose folder** or **Enter folder path → Open folder**. Choose the same Git working tree you edit.
3. Wait for the initial scan. Keep the local companion running. The console shows **SSE live** when its event stream is connected.
4. Try adding a trailing space to a line in an eligible file and save. If your editor preserves trailing whitespace, a **save** scan should show a hygiene finding. Remove the space and save again to clear it.

The watcher checks metadata about every 1.2 seconds and compares content hashes. A busy review can delay the next check. Rapid saves can collapse into one scan, and saving identical content usually produces no new run. Unsaved editor buffers are invisible. Git-tracked and non-ignored untracked web files are eligible within the [file limits](#security-controls). A GitHub-only connection sees remote revisions. Connect the local folder to review edits before pushing.

**One clean save cannot clear an unrelated blocker.** For example, if a credential is still present in a configuration file, a clean CSS save can show **Ready** for the selected scan while **Repository health** stays **Blocked**. [Learn how the verdicts differ](#understanding-the-two-verdicts).

## Four AI roles

Guardian uses four workflows with a shared model selection. Each receives a different task and a limited set of inputs.

| Role | What it can do | Limits |
| --- | --- | --- |
| [Reviewer](../src/ai/model.mjs) | Inspect the selected file and explain potential logic or security issues | Up to five findings. OpenRouter can request up to five rounds of read-only tools. |
| [Fixer](../src/ai/model.mjs) | Read the flagged line and up to three lines on either side, then suggest a replacement | One line per proposal. You review the diff. |
| [Chat](../src/ai/chat.mjs) | Explain a finding, Git context or repository architecture using selected evidence | File mode uses excerpts and history. Repository mode uses summaries, key documents and findings. Chat cannot apply edits. |
| [Remediation planner](../src/ai/remediation.mjs) | Coordinate a plan across up to six files with reasons and verification steps | One selected finding per file. Every proposed edit is approved individually. A complex change can remain advice only. |

Try asking **“Which files depend on this module?”** or **“Why is the repository blocked after my last clean save?”** Pin a finding for a line-specific explanation. Choose beginner or experienced explanations in the drawer.

## How the MCP server works

MCP stands for **Model Context Protocol**. Guardian starts a [separate Node.js process](../src/mcp/server.mjs) for its repository tools. The app communicates with it over standard input and output. This keeps model requests separate from the code that reads and changes files.

The main server exposes 27 tools. The app chooses which ones each workflow can use.

| Purpose | Tools |
| --- | --- |
| Proposed content | `check_content` |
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

With `saves`, the initial snapshot runs static checks. Later edits queue AI review of changed files after static results are available. A slow provider leaves the watcher free to process further saves. The console shows pending and completed reviews and records provider failures in the run notes.

The setting `1` also requests AI review on initial and expanded local scans. Leave the setting unset for on-demand AI. AI chat and remediation run automatically using the app's configured `.env` OpenRouter key without prompting users for API keys. Redaction is best effort. Review excerpts, diffs and tool results may contain private information and consume provider quota. Approving a patch remains a separate action.

## Other ways to connect

Run `npm start` and open [the workspace](http://127.0.0.1:4318) for local folders or GitHub. Choose a GitHub App, Device Flow with `GUARDIAN_GITHUB_CLIENT_ID`, or a read-only snapshot using an existing GitHub CLI login. Sign out from the workspace or the repository picker to stop the review worker and expire the session.

To watch a single checkout directly, run `npm run watch -- "/absolute/path/to/repository"`.

## Gate before you commit

```sh
npm run gate:precommit        # Review staged changes and affected importers
npm run gate:precommit -- --all   # Review the full working tree with zero high findings allowed
npm run hooks:install         # Optional Git hook for this checkout
```

```mermaid
sequenceDiagram
    participant Git
    participant Hook as Pre-commit hook
    participant Gate as Guardian CLI
    Git->>Hook: Start commit
    Hook->>Gate: Request staged review
    Gate->>Git: List index entries and read staged blobs
    Git-->>Gate: Commit candidate
    Gate->>Gate: Check changed files and affected importers
    Gate-->>Hook: Compare findings with policy and baseline
    Hook-->>Git: Allow or block
```

The [index reader](../src/mcp/staged.mjs) uses staged contents even if the working copy has since been edited or deleted. Normal file eligibility limits apply. A scanner failure blocks the commit.

The [hook](../scripts/pre-commit.mjs) uses [the gate policy](../config/gate-policy.json) and prefers an existing `.guardian-data/precommit-baseline.json`, falling back to [the tracked baseline](../config/gate-baseline.json). New high findings block the commit. Without a baseline, any high finding in scope blocks it. The hook never creates a baseline automatically. Run `npm run gate:baseline` only after reviewing the full working tree and inspect the resulting diff.

For a working-tree comparison including untracked files, run `npm run ci:gate -- . --changed-only HEAD`.

## Security controls

| Area | How It Protects You | Implementation |
| --- | --- | --- |
| **Filesystem Isolation** | Locks reads inside the repo root (`realpathSync`), blocks `..` / `.git` / symlinks / binary files, enforces fatal UTF-8 & 512 KiB max for ordinary files and AI excerpts, 8 MiB for supported lockfile dependency checks | [`src/mcp/repo.mjs`](../src/mcp/repo.mjs) |
| **Git Execution Hardening** | Disables `core.fsmonitor`, `core.hooksPath`, and `diff.external`. Remote clones enforce `protocol.allow=never` + HTTPS-only + exact commit SHA check | [`src/mcp/repo.mjs`](../src/mcp/repo.mjs), [`src/integrations/github-app.mjs`](../src/integrations/github-app.mjs) |
| **Patch Integrity** | Proposals bind `HEAD` + pre/post SHA-256 hashes. `apply_patch` / `revert_patch` require per-process HMAC-SHA256 approval and atomic `wx` + rename | [`src/mcp/server.mjs`](../src/mcp/server.mjs), [`src/entry/app.mjs`](../src/entry/app.mjs) |
| **Credential Vault & Auth** | Encrypts GitHub App secrets at rest (AES-256-GCM + AAD in SQLite). Uses `HttpOnly`/`SameSite=Lax` cookies, CSRF tokens, OAuth PKCE, and Device Flow session rotation | [`src/entry/portal.mjs`](../src/entry/portal.mjs) |
| **Webhook Isolation** | Constant-time `X-Hub-Signature-256` verification, delivery deduplication, and `src/entry/webhook-proxy.mjs` forwarding strictly `POST /webhook` | [`src/entry/webhook-proxy.mjs`](../src/entry/webhook-proxy.mjs), [`src/integrations/github-app.mjs`](../src/integrations/github-app.mjs) |
| **Secret Scrubbing** | Redacts credential patterns (`[REDACTED LINE]`) before any excerpt, history, or tool result reaches the selected provider | [`src/ai/model.mjs`](../src/ai/model.mjs), [`src/ai/chat.mjs`](../src/ai/chat.mjs) |
| **Privacy-Preserving Telemetry** | Optional hosted reports strip paths, source code, authors, diffs, and secrets — sending only aliased `File N`, line, check, severity, and verdict | [`src/integrations/delivery.mjs`](../src/integrations/delivery.mjs), [`src/entry/hosted.mjs`](../src/entry/hosted.mjs) |

---

## Understanding the two verdicts

**Repository health** reflects all eligible files as of the latest completed watcher review. Expand the open findings to see issues carried forward from earlier scans. A clean save in an unrelated file leaves those issues open. A successful rescan replaces that file's findings. Deleting the file or moving it outside the eligible text scope removes them. A failed read or check retains prior findings and marks coverage incomplete. Known high-severity findings still block the repository.

**Selected scan** describes only the files in that run. The local dashboard keeps current repository health visible even when browsing history. Hosted reports show the repository verdict recorded for that run when available. Standalone GitHub Actions reviews report changed files and affected importers. They do not issue a whole-repository verdict.

The watcher lists files and checks metadata every 1.2 seconds. It reuses hashes when file identity, size and nanosecond modification and change timestamps match. Startup, HEAD changes and periodic checks about once a minute force fresh reads. Edits that preserve all metadata may take until a full pass to appear. Patch approval still checks the actual file contents.

## Local review workspace

The score summarizes findings in the displayed scope. Each high adds 12 risk points, each medium adds 4 and each low adds 1. Up to 40 points, the score is 100 minus risk. Above 40 it follows `max(1, round(3600 / (risk + 20)))`, so large backlogs can still show improvement. Incomplete coverage hides the score. The chart shows the latest 60 measurements.

A baseline-aware CI gate can pass with a low score when existing issues remain and no new high finding appears. Check the open counts and the scope before interpreting a pass. The local workspace baseline tracks changes since the first complete review or your last reset.

Accepted findings still count. Marking a finding resolved leaves it counted until verification. A false-positive label excludes it from the local score and verdict. Earlier run records and CI keep their original findings. Labels follow the file, rule, message, line contents and occurrence, so edits can reset triage.

Architecture shows local imports and the files that depend on each module. Use the beginner or experienced explanation setting for AI assistance. Fix plans accept one open finding per file across up to six files. Secret findings and oversized locks are excluded. Review each line diff separately. Applying or reverting requires current file hashes and triggers another scan. Changes spanning several files are individually approved and can be partially applied.

## What the Checks Cover

Guardian reviews JavaScript and TypeScript (including JSX, TSX, CommonJS and ES modules), HTML, CSS, JSON/JSONC, environment files, `.npmrc`, and npm, Yarn and pnpm lockfiles. Other files are outside the review scope. In a mixed repository, the score reflects only these web files.

| Scope | Coverage |
| --- | --- |
| **Web project files** | Hard-coded credentials (`secrets`), shell/SQL injection patterns (`injection`), request-driven file paths (`paths`), insecure TLS/HTTP (`network`), swallowed errors (`error_handling`), constant-false branches (`dead_code`), repeated long lines (`duplication`), trailing whitespace (`hygiene`) |
| **JS, JSX, TS, TSX, HTML and CSS** | Tree-sitter WASM syntax & missing-node detection + >80-line function/control-block complexity alerts (`complexity`) |
| **HTML / JS / TS, CSS** | Tree-sitter checks for dynamic HTML writes (including JSX, inline scripts and handlers, `outerHTML` and `insertAdjacentHTML`) and duplicate CSS class selectors (`xss`, `css`) |
| **npm manifests and locks** | Exact pins in `package.json` and resolved versions in `package-lock.json` or `npm-shrinkwrap.json`, including transitive dependencies, matched against a local advisory index |

---

## Cross-file review and team settings

The watcher and CI build a JavaScript and TypeScript import graph in the MCP worker. A helper edit rechecks its importers transitively. The console lists rechecked importers under Run notes. Where a supported input reaches an HTML write, the finding includes the source file and line. Only the text available within the normal repository scope participates.

The graph follows local imports, aliases, JS default exports and re-exports, simple top-level bindings and single-return helpers. Resolution is bounded by depth and work per expression. Dynamic imports, package aliases, CommonJS exports and complex control flow can require manual review.

The HTML check recognizes inert literals and selected uses of imported DOMPurify, isomorphic-dompurify and sanitize-html. This assumes genuine dependencies with safe configurations. A trusted policy can opt into global cleaners with `"htmlPolicy": {"functions":["cleanMarkup"],"tags":["safeHtml"]}`. Only add names after reviewing the implementations. Incorrect trust can hide findings.

### Offline dependency advisories

Run `npm run advisories:update` and restart workers to refresh npm coverage from [OSV](https://google.github.io/osv.dev/data/). A fresh checkout has one bundled npm advisory. To import an offline archive, run `npm run advisories:update -- npm /path/to/npm.zip`.

Matching covers exact npm pins and versions resolved in npm, Yarn and pnpm lockfiles. Guardian treats matches as high priority. Unsupported version ranges, replacements and conditional dependencies may need manual review. Supported locks over 512 KiB and up to 8 MiB receive dependency checks only. Excluded manifests mark coverage incomplete.

### Trusted team policy

Use [config/policy.example.json](../config/policy.example.json) as a starting point. With no configuration the default severities apply and no packages are denied.

```sh
GUARDIAN_POLICY="$PWD/config/policy.example.json" npm start
```

Set `severity` to a map of check names (including `model`) to `low`, `medium` or `high`. Set `denyPackages` to exact npm names. Policy findings use the `dependencies` severity. Unknown checks or invalid values fail startup. Keep the policy in a trusted location outside the reviewed checkout. Restart workers after edits. Guardian does not discover policy files from pull request contents.

## GitHub Actions & Hosted Read-Only Dashboard

- **GitHub Actions** — Copy the project source (excluding `node_modules`, `.env` and `.guardian-data`) to `.code-guardian/` on your default branch and [`workflow/code-guardian.yml`](../workflow/code-guardian.yml) to `.github/workflows/code-guardian.yml`. Checks out engine and untrusted event source separately with `persist-credentials: false` and writes advisory Markdown summaries to `GITHUB_STEP_SUMMARY`. Set the Actions variable `GUARDIAN_UPDATE_ADVISORIES=1` for a fresh index, or `GUARDIAN_USE_POLICY=1` to load `.code-guardian/policy.json` from the trusted default branch. Both are optional.
- **Hosted Minimized Dashboard** — Build with [`Dockerfile`](../Dockerfile) or run `npm run hosted` with `GUARDIAN_STATE`, `GUARDIAN_VIEW_PASSWORD`, and `GUARDIAN_PUBLISH_TOKEN` (distinct 20+ character secrets verified with constant-time SHA-256 comparison).
- **Hosted Multi-User Portal** — Run `src/entry/portal.mjs` with `GUARDIAN_SERVICE=hosted`, `GUARDIAN_ORIGIN=https://your-host`, and `GUARDIAN_OWNER_KEY`. Registered manifests automatically set `public: true` so any GitHub user can install and sign in.

---

## VS Code

The [extension](../extensions/vscode/README.md) shows inline security findings on save and a status-bar verdict. Run `cd extensions/vscode && npm run package`, then choose **Extensions → Install from VSIX**. Set `codeGuardian.guardianPath` to your trusted Guardian installation containing `src/entry/ci.mjs`. Set `codeGuardian.nodePath` if the editor cannot find Node. The scanner runs from that installation. The browser watcher works independently.

## Verification

```sh
npm run check
npm test
npm run security:audit
npm run accuracy:synthetic
npm run benchmark
```

Integration tests use temporary Git repositories, real MCP subprocesses, SQLite and local HTTP servers. They exercise partial staging, delayed and superseded OpenRouter responses with a mock provider, patch approval and rollback, portal sessions and minimized hosted delivery.

| Development suite | Cases | Precision | Recall |
| --- | ---: | ---: | ---: |
| Generated JavaScript and TypeScript pairs | 776 | 100% | 100% |
| Mozilla DOM rules | 190 | 75.0% | 87.6% |
| Microsoft SDL and React | 46 | 69.2% | 40.9% |

The generated pairs check regressions. The public suites expose gaps, particularly missed cases in the Microsoft and React examples. All three informed development. Accuracy on unseen repositories remains unmeasured.

### Interpreting detection and performance tests

Run `npm run accuracy` for the 32 local [DOM regression cases](../eval/detection.mjs). Use `npm run accuracy:mozilla` for all 190 examples in Mozilla's [property](https://github.com/mozilla/eslint-plugin-no-unsanitized/blob/daf18a84c96b3e7667faa403e43e5bea9fc0b3b4/tests/rules/property.js) and [method](https://github.com/mozilla/eslint-plugin-no-unsanitized/blob/daf18a84c96b3e7667faa403e43e5bea9fc0b3b4/tests/rules/method.js) suites. The runner checks pinned SHA-256 digests and extracts examples with Tree-sitter without executing downloaded code. For an offline copy, pass the directory containing the two pinned files to `npm run accuracy -- /path/to/fixtures`.

Each example is scored by whether the rule issued any finding. Mozilla's per-case custom configuration and synthetic parsers are not applied. The external suite was used during development and measures agreement with its labels. It cannot establish accuracy across production projects. Use `GUARDIAN_VERBOSE=1` to print mismatched case IDs.

For a separate evaluation, run `npm run accuracy -- --corpus config/corpus.example.json` with a reviewed, held-out dataset in the [example format](../config/corpus.example.json). Use one target file and rule per case, plus any related source files in the files map. Label `expected` true when the selected check should warn. Precision, recall, F1 and accuracy are reported overall and per check. Keep private datasets outside the engine directory. This mode runs offline.

On a local macOS run with Node 22.16 and 10,000 files, the median of seven snapshot passes was **512.70 ms** for a full read, **63.02 ms** idle (zero content reads) and **63.12 ms** after one edit (one content read). These timings include Git file enumeration and exclude MCP checks, history lookup, rendering and the polling interval. Results depend on the filesystem and hardware.

### Additional evaluation and release criteria

Run `npm run accuracy:synthetic` with the default policy. The 776 generated cases use paired examples in JavaScript and TypeScript. A new failure against [the baseline](../eval/evaluation-baseline.json) exits nonzero even if another case improved. The digest binds the inputs and policy. Review changes to the baseline separately from analyzer edits.

Set `GUARDIAN_REPORT_FILE` to a new file path to save counts, rates and case outcomes without source excerpts. Inspect each language, rule and language/rule combination. False-positive rate is the number of false alarms divided by all safe cases. Undefined ratios appear as N/A. Public suites are reported separately because upstream policies can differ.

Run `npm run accuracy:external` for 46 pinned [Microsoft SDL](https://github.com/microsoft/eslint-plugin-sdl) and [React](https://github.com/jsx-eslint/eslint-plugin-react/blob/master/docs/rules/no-danger.md) examples. The initial evaluation measured 9 true positives, 4 false positives, 20 true negatives and 13 misses. These labels measure agreement with upstream rules. For example, React's no-danger rule includes empty HTML on native elements, which Guardian allows. Keep the full counts when comparing changes.

## Pre-write checks

The [pre-write CLI](../src/entry/prewrite.mjs) and MCP tool `check_content` take `{"file":"src/view.js","content":"..."}`. Supply the full proposed text. The file need not exist. The CLI reads one JSON object from stdin and prints one JSON result. It runs locally without an AI key. The MCP tool reports findings to its caller. It cannot independently prevent a write.

| CLI verdict | Exit | Meaning |
| --- | --- | --- |
| `clear` | 0 | No high-severity hit in the three checks |
| `skipped` | 0 | File outside Guardian's web scope |
| `blocked` | 1 | High-severity finding under the configured policy |
| `error` | 2 | Unable to check the proposal |

Results contain up to 50 rule names and line numbers. Guardian does not echo source or send it to OpenRouter. Text is limited to 512 KiB and the stdin envelope to 4 MiB. Existing high findings elsewhere in the same file can block an edit. Cross-file analysis still runs after a save.

### Claude Code

Merge this example into the project's `.claude/settings.json`. Replace the example path with the absolute path to your trusted Guardian installation. Keep the escaped quotes for paths with spaces.

```json
{
  "hooks": {
    "PreToolUse": [{
      "matcher": "^(Write|Edit)$",
      "hooks": [{
        "type": "command",
        "command": "node \"/absolute/path/to/Code Guardian/src/entry/prewrite.mjs\" --claude"
      }]
    }]
  }
}
```

The [Claude Code hook](https://code.claude.com/docs/en/hooks) returns a denial for blocked or invalid proposals. A clear or skipped result leaves normal host permissions in place.

### Cursor

The experimental Cursor adapter accepts `preToolUse` events. Merge this example into `.cursor/hooks.json` using the same absolute-path convention. Check your [Cursor version's hook support](https://cursor.com/docs/agent/hooks) and test in a disposable project before relying on enforcement.

```json
{
  "version": 1,
  "hooks": {
    "preToolUse": [{
      "matcher": "^(Write|Edit)$",
      "command": "node \"/absolute/path/to/Code Guardian/src/entry/prewrite.mjs\" --cursor"
    }]
  }
}
```

### Coverage and limits

- Write checks the supplied file content. Edit reads an existing regular file under the hook's working directory and simulates an exact string replacement in memory. Ambiguous edits require `replace_all`. Unsupported edit shapes, symlinks and unreadable targets are denied.
- Verify installation by asking the agent to write the README's synthetic example in a scratch checkout. Confirm the host denies it and the file remains absent. Then try the safe example.
- Shell commands, patch tools and other writes outside the configured matcher are outside this hook's coverage. Host startup failures and timeouts depend on the host's own policy.
- The JavaScript and TypeScript checks inspect folded literals and up to 4,096 Base64 characters passed explicitly to `atob` or `Buffer.from(value, 'base64')`. They look for known token formats and credential-bearing database URLs. They do not execute code or decode arbitrary strings.
