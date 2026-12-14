# Code Guardian

Code Guardian is a local-first code review platform for **web development** that combines **four specialized AI workflows with MCP tool calling and human-in-the-loop remediation**.

With the optional pre-write hook, Guardian checks proposed agent edits before they reach disk. It reviews files on save and tracks dependencies across files. OpenRouter powers the reviewer, fixer, chat and remediation planner. The reviewer can request read-only tools from a custom 27-tool MCP server. You inspect and approve each patch before Guardian changes a file.

**A clean save can still leave the repository blocked.** The console shows the result of the selected scan alongside the health of the whole repository.

[Watch the two-minute walkthrough](docs/walkthrough.mp4) · [Run the demo](#run-the-demo) · [See evaluation results](#evaluation) · [Read the reference](docs/reference.md)

![Review console showing repository health, scan findings and Git history](docs/review-console.png)

## Run the demo

You need Git and Node.js 22.16 or later. From the project root, run

```sh
npm ci
npm run demo
```

Open [the demo console](http://127.0.0.1:4317). Guardian prints the path to a temporary Git repository in your terminal. The demo runs locally without a GitHub account or an AI key.

1. **Save a clean file.** Create `reset.css` in the temporary repository and save `body { margin: 0; }`. The new scan shows **Ready**. Repository health stays **Blocked** because the synthetic credential in `.env.example` is still there.
2. **Trace a finding.** Open **Architecture** and select `view.ts`. The graph shows that `ui.js` imports its title. Change the title to a fixed string and save. Guardian rechecks both files.
3. **Apply a fix.** Select the initial scan, filter for `billing.ts`, and expand the proposed patch. Choose **Approve and apply** to remove the trailing whitespace. The next scan verifies the edit.

Stop the demo with Ctrl+C. Each launch creates a fresh sample.

## Review your own repository

Guardian reviews JavaScript and TypeScript (including JSX, TSX, CommonJS and ES modules), HTML, CSS, JSON/JSONC, YAML, environment files, `.npmrc`, and npm, Yarn and pnpm lockfiles. Other files are outside the review scope. In a mixed repository, the score reflects only these web files.

A fresh checkout includes one bundled npm advisory for offline tests; run `npm run advisories:update` (and restart active watchers) to load the full local OSV npm advisory index.

Run `npm start` and open [the workspace](http://127.0.0.1:4318). Choose a listed repository, browse for a folder, or connect GitHub for a read-only snapshot. **Choose the local Git folder you edit to get reviews on save.**

Use **Switch repo** in the console, or press **⌘ K** on macOS or **Ctrl K** on Windows and Linux. Search by name or path and press **Enter** to open the first match.

| Choose a repository | Switch during review |
| --- | --- |
| ![Repository browser](docs/workspace.png) | ![Searchable repository picker](docs/repository-switcher.png) |

## Check an AI edit before it lands

Run this from the Guardian checkout after `npm ci`. The example passes a proposed JavaScript file through stdin. It never creates `view.js`.

```sh
echo '{"file":"view.js","content":"el.innerHTML = input;"}' | npm run --silent prewrite
```

The expected result is `{"verdict":"blocked","findings":[{"check":"xss","line":1}]}` with exit code 1. Change the assignment to `el.textContent = input;` for a clear result.

[Configure the agent hook](docs/reference.md#pre-write-checks) for supported Write and Edit calls. It checks one proposed file locally for high-severity credentials, XSS and injection. The agent host enforces the decision.

## How a save becomes a review

The [watcher](src/entry/app.mjs) checks file metadata about every 1.2 seconds. It compares content hashes for changed files and rechecks affected importers. Unsaved editor changes are invisible, and rapid saves can be combined.

```mermaid
flowchart LR
    A[File saved] --> B[Changed files and importers]
    B --> C[Static checks]
    C --> D[(SQLite)]
    D --> E[Live console]
    C -->|Optional| F[OpenRouter review]
    F -->|Revision still matches| D
```

## MCP server and AI workflows

```mermaid
flowchart TD
    A[Developer saves a file] --> B[Code Guardian]
    B --> C[Custom MCP server]
    B -->|Optional| D[OpenRouter AI]
    D --> E[Reviewer]
    D --> F[Fixer]
    D --> G[AI chat]
    D --> H[Remediation planner]
    E -->|Permitted read-only requests| C
    C --> I[13 analysis tools]
    C --> J[2 repository tools]
    C --> K[5 Git tools]
    C --> L[3 review tools]
    C --> M[4 remediation tools]
    F --> N[Proposed fix]
    H -->|Agent review strategy| E
    E -->|Delegate or request one revision| F
    F -->|Return proposal for critique| E
    E -->|Accepted agent proposal| N
    N --> O{Human approval}
    O -->|Approved| M
    M -->|Edit applied or reverted| P[Automatic rescan]
```

The [MCP server](src/mcp/server.mjs) runs in a separate Node.js process. It gives the app tools to inspect code, read Git history and verify patches. When you approve an edit, Guardian checks the Git revision and file contents again. If the file has changed, the patch is rejected.

**OpenRouter is optional.** The reviewer flags issues, the fixer proposes line edits, chat answers questions using repository evidence, and the planner coordinates fixes across files. Static results appear while AI review runs in the background. Guardian discards stale responses.

Review [OpenRouter setup and privacy](docs/reference.md#openrouter-and-automatic-review) before enabling it. Excerpts and diffs can leave your machine, and redaction can miss sensitive text.

### Run a collaborative review

In a local checkout, open **Fix plans**, select up to six eligible findings in different files, and choose **Run agent review**. The planner proposes a strategy. The reviewer decides which findings to delegate to the fixer and which need manual attention. The fixer can decline. The reviewer can accept a proposal, request one revision or leave the change to you.

The saved plan shows each decision and its reason. Only accepted proposals that pass the local patch checks reach the approval screen. You decide whether to apply each edit.

This [collaboration loop](src/ai/collaboration.mjs) uses separate role prompts through the same OpenRouter provider, with up to six requests per run. Chat stays separate. **Draft plan** remains available for a single request.

<details>
<summary><strong>Explore all 27 MCP tools</strong></summary>

Guardian controls which tools each workflow can use. The reviewer can request read-only tools for the selected file. Only the app can authorize a file change.

### Security and code quality

| Tool | Purpose |
| --- | --- |
| `check_content` | Inspect a proposed web file in memory before writing. |
| `check_secrets` | Flag exposed credentials, including split tokens and explicit Base64 decoding. |
| `check_injection` | Detect SQL and command injection patterns. |
| `check_xss` | Flag potentially unsafe HTML rendering. |
| `check_paths` | Identify unsafe filesystem access patterns. |
| `check_network` | Flag insecure network usage. |
| `check_dependencies` | Match dependency versions against known advisories. |
| `check_error_handling` | Flag potential exception handling problems. |
| `check_dead_code` | Identify potentially unused code. |
| `check_complexity` | Flag complex control flow. |
| `check_duplication` | Find repeated code. |
| `check_css` | Identify repeated CSS class selectors. |
| `check_hygiene` | Find formatting issues such as trailing whitespace. |

### Repository intelligence

| Tool | Purpose |
| --- | --- |
| `prepare_review` | Refresh import relationships for JavaScript and TypeScript. |
| `repository_graph` | Return the dependency graph from the prepared review. |

### Git intelligence

| Tool | Purpose |
| --- | --- |
| `get_diff` | Show working changes against HEAD or a commit diff. |
| `get_file_history` | List recent commits affecting a file. |
| `blame_lines` | Show line attribution, including uncommitted edits. |
| `find_co_changed_files` | Find files changed together in the last 20 relevant commits. |
| `get_commit_details` | Return the author, date, subject and files for a commit. |

### Code review and readiness

| Tool | Purpose |
| --- | --- |
| `read_excerpt` | Read a bounded, line-numbered source excerpt. |
| `review_code` | Supply numbered source lines for review. |
| `production_readiness` | Map confirmed finding severities to Ready, Needs work or Blocked. |

### Human-approved remediation

| Tool | Purpose |
| --- | --- |
| `propose_patch` | Preview a whitespace correction. |
| `propose_replacement` | Preview a single-line replacement. |
| `apply_patch` | Apply an approved edit after verifying file contents. |
| `revert_patch` | Reverse an approved edit if the file still matches the patched version. |

</details>

## Evaluation

| Development suite | Cases | Precision | Recall |
| --- | ---: | ---: | ---: |
| Generated JavaScript and TypeScript pairs | 776 | 100% | 100% |
| Mozilla DOM rules | 190 | 75.0% | 87.6% |
| Microsoft SDL and React | 46 | 69.2% | 40.9% |

The generated cases test known patterns in JavaScript and TypeScript. On the Microsoft SDL and React suite, Guardian missed 13 of 22 positive examples. All three suites informed development, so these results cannot establish accuracy on unseen projects.

On a local 10,000-file benchmark, the median snapshot took **513 ms** for a full read and **63 ms** for an idle poll. The idle poll read zero file contents. These timings exclude analysis and the polling interval.

```sh
npm test                     # Integration and regression tests
npm run accuracy:synthetic   # Generated cases by language and rule
npm run accuracy:mozilla     # Pinned public DOM examples
npm run accuracy:external    # Microsoft SDL and React examples
npm run benchmark            # Watcher performance
```

[Evaluation methodology](docs/reference.md#interpreting-detection-and-performance-tests) · [Check coverage](docs/reference.md#what-the-checks-cover) · [Pre-commit gate](docs/reference.md#gate-before-you-commit) · [VS Code extension](extensions/vscode/README.md)
