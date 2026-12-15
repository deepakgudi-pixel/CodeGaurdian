# Code Guardian

**Local-first AI code review for web development — with human approval before any code changes.**

Code Guardian watches your files as you save them, catches secrets, XSS, injection, and dependency issues instantly, and can suggest AI-powered fixes — but **nothing touches your disk without your approval.**


---

## The problem

AI coding agents write code fast, but they can slip in bugs, exposed secrets, and broken patches. Traditional code review happens too late — after you push.

## The solution

Code Guardian is a local companion that reviews code **on save**, before issues reach your repository.

- **Instant:** Static checks run as you save (secrets, XSS, SQL injection, path traversal, bad whitespace, and more)
- **Optional AI:** Reviewer, Fixer, Chat, and Remediation Planner through a custom MCP server
- **You stay in control:** Every AI-proposed edit needs your explicit approval. AI never writes to your files behind your back
- **Private by default:** Runs locally. No GitHub account or AI key required. OpenRouter is opt-in

## See it in action

```sh
npm ci
npm run demo
# Open http://127.0.0.1:4317
```

The demo spins up a temporary Git repo. Save a file with a vulnerability (e.g. `el.innerHTML = input`), watch it get flagged, then approve or reject the suggested fix — all locally, no AI key needed.

## Tech stack

| Layer | Technology |
|-------|------------|
| Runtime | Node.js 22.16+ (ESM) |
| Parsing | Tree-sitter (WASM) — JS, TS, JSX, TSX, HTML, CSS |
| Protocol | Model Context Protocol (MCP) — custom 27-tool server |
| Database | SQLite (scan history) |
| AI | OpenRouter (optional, local-first by default) |
| Editor | VS Code extension (included) |

## Key features

**Static analysis (13 checks)**
- Credentials, tokens, and split/Base64 secrets
- XSS: unsafe HTML rendering (`innerHTML`, `dangerouslySetInnerHTML`, etc.)
- SQL and command injection
- Unsafe filesystem and network access
- Dependency advisories (npm, Yarn, pnpm lockfiles)
- Error handling, dead code, complexity, duplication, CSS, hygiene

**AI workflows (OpenRouter optional)**
- Reviewer — flags issues with line-level detail
- Fixer — proposes single-line replacements for your review
- Chat — explains findings using repository evidence
- Remediation planner — coordinates fixes across multiple files

**Human-in-the-loop safety**
- Every AI edit requires your approval via the console
- Patch verification: Git revision + HMAC signature + before/after file checks
- Stale patches are rejected automatically if the file changed
- Pre-write hook for agent edits (Claude/Cursor compatible)

**Developer experience**
- Watches your local Git checkout; reviews on save (~1.2s polling)
- Repository health dashboard: Ready / Needs work / Blocked
- Import graph: trace findings across dependent files
- CI gate + pre-commit ratchet (`npm run ci:gate`)

## Architecture

```mermaid
flowchart LR
    A[File saved] --> B[Changed files and importers]
    B --> C[Static checks]
    C --> D[(SQLite)]
    D --> E[Live console]
    C -->|Optional| F[OpenRouter review]
    F -->|Revision still matches| D
```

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

The MCP server runs in a separate Node.js process. It gives the app tools to inspect code, read Git history, and verify patches. When you approve an edit, Guardian checks the Git revision and file contents again. If the file has changed, the patch is rejected.

## Evaluation

| Suite | Cases | Precision | Recall |
|-------|-------:|----------:|-------:|
| Generated JS/TS pairs | 776 | 100% | 100% |
| Mozilla DOM rules | 190 | 75.0% | 87.6% |
| Microsoft SDL and React | 46 | 69.2% | 40.9% |

On a local 10,000-file benchmark: median full snapshot **513 ms**, idle poll **63 ms**.

*Note: These suites informed development, so results cannot establish accuracy on unseen projects. Code Guardian flags issues for review — it is a dev-time companion, not a replacement for human code review.*

## How to run

**Review your own repository**
```sh
npm ci
npm start
# Open http://127.0.0.1:4318
# Choose a local Git folder or connect GitHub for a read-only snapshot
```

**Pre-write hook (agent edits)**
```sh
echo '{"file":"view.js","content":"el.innerHTML = input;"}' | npm run --silent prewrite
# Expected: {"verdict":"blocked","findings":[{"check":"xss","line":1}]}, exit code 1
```

## Privacy

- Local-first: no AI key or GitHub account required
- OpenRouter is opt-in; code excerpts/diffs can leave your machine
- Credentials are redacted where possible, but redaction is not guaranteed

## License

ISC License. See [LICENSE](LICENSE).

