# RepoMap

An **agentic security code-intelligence platform** in three layers:

```
AGENTIC     planner · investigator · hypotheses · validator · tools   (optional LLM)
SECURITY    Source/Sink/Sanitizer catalog · taint engine · rule engine ·
            security knowledge graph · dependency & secret analysis     (deterministic)
CORE        discovery · language detection · IR · analyzers · import/call
            graph · SQLite knowledge store · incremental cache          (deterministic)
```

The lower two layers are **fully deterministic** and independently usable. The
agent consumes them only through a stable tool API (`repomap/query.py`) and always
has a deterministic fallback — the LLM reasons and orchestrates, it is never the
source of truth.

**Complete production reference, with architecture diagrams: [docs/REFERENCE.md](docs/REFERENCE.md).** Acceptance results:
[docs/acceptance.md](docs/acceptance.md). Rolling it out to an organization: [docs/rollout.md](docs/rollout.md).

## Use it in CI (any GitHub repository)

Copy [`docs/ci/consumer/repomap.yml`](docs/ci/consumer/repomap.yml) to `.github/workflows/repomap.yml` and pin the action to
a release commit SHA. It has two jobs:

- **review** (`mode: review`): runs on every non-draft pull request. It posts one comment, updated in place on every push,
  and stays within a hard token and time budget. AI discovery also audits the changed functions and their callers. It is
  advisory and never blocks a merge.
- **full-scan** (`mode: full-scan`): runs monthly and on manual dispatch. It covers the whole repository and its git history,
  with AI. If it stops at its time limit or at the usage share, the next run with the same `run-id` resumes it and does
  not pay again for finished findings.

```yaml
- uses: actions/checkout@<sha>
  with: { fetch-depth: 0, persist-credentials: false }
- uses: shansita24/RepoMap@<40-character commit sha>   # installs RepoMap from this commit, all versions pinned
  with: { mode: review, scope: slice, claude-code-oauth-token: "${{ secrets.CLAUDE_CODE_OAUTH_TOKEN }}" }
```

Inputs: `token-budget`, `time-limit`, `run-id`, `scanners`, `semgrep-config` (`registry`, `local` or a path), `max-usage`
(default 0.8: on a Claude subscription, stop starting model calls at 80% of the 5-hour or 7-day window), `discovery`.
Every report ends with a **run summary**: lines of code analysed, tokens by stage and model, and wall-clock time.

To run the review's AI on a **Claude subscription** instead of an API key, add a `CLAUDE_CODE_OAUTH_TOKEN` secret (from
`claude setup-token`) and pass it as `claude-code-oauth-token`; the Claude Code app then answers (sonnet investigates, opus
verifies). Locally, put it in `.env.local` (see `.env.example`). Details: `docs/triage.md`.

PRs are scanned by **impact slice** by default. Only the code a change can affect is analysed, at the head and at the
merge base, so a PR never costs a whole-repository scan. What the slice cannot follow is reported as *inconclusive*,
never as clean. Do not `pip install repomap`: that name on PyPI is not this project.

## What it does

| Command | Deterministic? | Output |
|---|---|---|
| `repomap serve <repo>` | yes | local web dashboard — browse the analysis and run scans from a browser (stdlib HTTP server, binds `127.0.0.1`, no extra deps) |
| `repomap plan <repo>` | yes | the up-front triage decision: which files will be read/parsed, which are skipped (vendored / generated / minified / lockfile / binary / too-large) and why — **reads no file contents** |
| `repomap analyze <repo>` | yes | repository intelligence: symbols, imports, call graph, cycles, endpoints, security-relevant locations (Markdown + JSON + Mermaid) |
| `repomap security <repo>` | yes | SAST: tainted source→sink data-flow paths, evidence-backed findings (SQLi, command/code injection, path traversal, SSRF, open redirect, XSS, template injection, insecure deserialization, weak crypto, hardcoded secrets, missing authorization/IDOR, **LLM-agent tools with no identity check — OWASP LLM08:2025-Excessive Agency**, **LLM-agent executors with no injected-content protection — OWASP LLM01:2025-Prompt Injection**), attack surface, dependencies, security knowledge graph. Each finding also carries an **impact** statement and, where a clean fit exists, **NIST SP 800-53** / **MITRE ATT&CK** mappings alongside CWE/OWASP (see `docs/security-rules.md`). `--external [semgrep,bandit,gitleaks,checkov]` folds in local-scanner findings, deduplicated and confidence-corroborated against the native ones. `--osv` checks declared dependencies against osv.dev for known CVE/GHSA/PYSEC advisories, off by default — one of three opt-in network calls in RepoMap, see the network-access note in `docs/limitations.md`. `--history` scans git history (not just the working tree) for credential-shaped files added in any past commit, even ones later deleted — local only, no network, see `docs/limitations.md` for scope. |
| `repomap pr-check <repo>` | yes (models optional) | **the AI pull-request review**: changed files only, hard `--token-budget` / `--max-seconds`, one comment with `file:line`, severity, confidence, CWE/OWASP and the fix for each finding; scanner-only fallback without models; always exit 0. See `docs/pr-check.md`. |
| `repomap dashboard` | no | **admin dashboard** for the PR check: every review from "PR raised" to result (live stage, tokens vs budget, findings with file:line, severity, confidence, CWE/OWASP, fix, full report). Loopback by default; tokens required to expose it. Demo: `python -m evaluation.dashboard_demo`. See `docs/dashboard.md`. |
| `repomap ci <repo> --base <ref>` | yes | **advisory PR security review, GitHub Actions ready**: runs `security --since <base>` (cache fast-path), filters findings to changed files, emits workflow annotations + a `$GITHUB_STEP_SUMMARY` — exit 0 by default (`--fail-on <severity>` to block). `--post-comment` optionally posts that summary to the PR directly via the GitHub API (needs `GITHUB_TOKEN`, off by default). See `docs/ci-integration.md`. |
| `repomap workspace init|link <dir>` | yes | **multi-repo**: analyse a monorepo's packages / several repositories together and link each outbound HTTP call to the endpoint it reaches in another repo (service graph, per-call evidence, unlinked calls by reason, optional cross-repo finding reachability). See `docs/multi-repo.md`. |
| `repomap security <repo> --agentic` | AI models | **agentic SAST**, finding-driven: Semgrep/Bandit/Gitleaks findings are normalized, pre-filtered by a local model, scored by Clef-flash, investigated by a tool-using hypothesis agent (`read_file`, `grep_repo`, `find_definition`, `find_callers`) and adversarially verified by a stronger model; inconclusive findings loop back to the investigator (max 3 rounds); only verified evidence is reported (HTML · Markdown · SARIF · JSON via Jinja2). State is persisted and resumable; secrets are redacted before any API call; the model that actually answered is recorded per finding. `--research` runs the older autonomous whole-repository engine (and `repomap benchmark sast --blind`) instead. See `docs/triage.md` and `docs/agentic-sast.md`. |
| `repomap findings / attack-surface / dependencies / trace` | yes | focused queries over the last security run |
| `repomap ask <repo> "<question>"` | yes (LLM optional) | repository-grounded answer with evidence; adds a semantic top-up when a memory index exists |
| `repomap recall <repo> "<query>"` | yes | semantic search over the memory index (symbols / endpoints / findings); needs a prior `analyze --memory` |
| `repomap investigate <repo> "<objective>"` | yes (LLM optional) | an auditable agentic investigation: plan → hypotheses → evidence → validation → confirmed findings. An objective like *"prompt injection attack chain"* correlates `llm-excessive-agency` + an injection finding into one end-to-end, evidence-verified hypothesis; *"business logic flaws"* assembles Auth → Endpoint → Function → DB/external flow leads (always `open`, never confirmed — no ground truth exists for a business-rule violation) — narrated by a real LLM when `--llm ollama:<model>` (local) or `--llm api:<model>` (any OpenAI-compatible API — Groq/Together/Fireworks/OpenRouter/a local server — for an open-source model) is given; fully deterministic without one. `--dynamic` (requires `--llm`) switches from the fixed plan-per-objective template to a ReAct loop where the LLM freely picks which tool to call next — still never "confirms" anything itself, see `docs/agent-architecture.md`. |
| `repomap investigation <id>` | yes | replay a stored investigation |

Plus `status`, `languages`, `symbols`, `graph`, `clean`.

## Analysis tiers (coverage vs precision)

| Tier | Mechanism | Adds | Cost | Enabled |
|---|---|---|---|---|
| **A** exact | Python `ast`; Tree-sitter (JS, TS, Java, Go, Rust, C, C++, C#, PHP) | symbols, imports, calls, endpoints, assigns | none | always |
| **B** breadth | **Universal Ctags** fallback for every other code language (Ruby, Kotlin, Swift, Scala, Dart, Lua, shell, Perl, Obj-C, Elixir, Haskell, …) | symbols only | none | auto, when a `ctags` binary is on `PATH` |
| **C** precise | external **SCIP** indexers (`scip-python`, `scip-typescript`, `rust-analyzer`, `scip-go`) | exact symbol defs, `resolved` call/import overlay in `model["scip"]` | runs a real indexer | opt-in: `analyze --scip` |
| **memory** | `sqlite-vec` `vec0` table in `repomap.db` + a local ONNX embedder (`fastembed`), or an offline `hash` embedder | semantic recall over symbols/endpoints/findings, hash-gated re-embed | one embed per changed item | opt-in: `analyze --memory` |
| **external** | local scanners (**Semgrep**, **Bandit**, **Gitleaks**, **Checkov**) via `repomap/external/` | pattern-level findings the proof-required native taint engine won't claim, plus infrastructure-as-code misconfigurations (Checkov); merged into the same `Finding` shape, engine-attributed, deduplicated | runs each installed engine, local-only (`--metrics=off` / `--no-git`, no registry, no network) | opt-in: `security --external` |
| **osv** | `repomap/osv.py` — [osv.dev](https://osv.dev) `querybatch` + capped detail lookups, stdlib `urllib` only | known CVE/GHSA/PYSEC advisories for declared, versioned dependencies (`osv:<id>` findings) | one network round-trip per opt-in run, and the dashboard's "maximum coverage" preset never turns it on | opt-in: `security --osv` |
| **git source** | `repomap/gitsource.py` — pass a git URL as `path` instead of a local directory | clones/updates a persistent local checkout automatically | standard `git clone`/`fetch` to the host you named, visible, only when `path` is itself a URL — see `docs/git-sources.md` | automatic, by argument shape |
| **PR comment** | `repomap/github.py` — GitHub REST API, stdlib `urllib` only | posts `ci`'s step summary directly to the PR instead of leaving that to the workflow YAML | one `POST` per run to the GitHub API, needs `GITHUB_TOKEN` (never stored/logged), advisory-skips if credentials don't resolve | opt-in: `ci --post-comment` |

Every tier degrades to nothing: a missing binary or optional package leaves the
lower tiers — and every existing query — untouched. A language with no analyzer
at all is still recorded as file metadata (`status=unsupported`) and never
crashes the scan.

## Install

```bash
cd repomap
pip install -e .                 # core (Tier A + B + SCIP reader)
pip install -e ".[memory]"       # + semantic memory (sqlite-vec, fastembed)
pip install -e ".[external]"     # + Semgrep, Bandit for `security --external`
pip install -c constraints.txt -e ".[triage,external]"   # CI: the pinned, tested versions
```

Python ≥ 3.10. Core deps: `tree-sitter` + `tree-sitter-language-pack` (grammars
cached on first use); SQLite is stdlib. **No LLM dependency in the core or
security layers.** Tier B needs the `ctags` binary from
[Universal Ctags](https://github.com/universal-ctags/ctags)
(`choco install universal-ctags` / `brew install universal-ctags` /
`apt install universal-ctags`). Tier C needs a SCIP indexer on `PATH`; the SCIP
reader itself (`repomap/_scip_proto.py`) is dependency-free. `security --external`
also recognises `gitleaks` (a Go binary, not pip-installable — see
[`docs/external-scanners.md`](docs/external-scanners.md)) if it's on `PATH`.

## Examples

```bash
repomap serve     ./myrepo                 # dashboard at http://127.0.0.1:8917
repomap analyze   ./myrepo
repomap security  ./myrepo                 # complete scan: AI pipeline + external scanners by default
                                           #   (degrades to the deterministic scan, with a warning, when no model is configured)
repomap security  ./myrepo --no-ai         # deterministic native scan + external scanners, no model needed
repomap security  ./myrepo --no-ai --no-external   # deterministic native scan only
repomap plan      ./myrepo                 # what will/won't be read, and why
repomap findings  ./myrepo --severity high
repomap attack-surface ./myrepo
repomap trace     ./myrepo "HTTP input" "SQL execution"
repomap ask       ./myrepo "Where are authentication checks implemented?"
repomap investigate ./myrepo "Find broken access control vulnerabilities"

repomap analyze   ./myrepo --scip            # + precise overlay (if an indexer is installed)
repomap analyze   ./myrepo --memory          # + build/update the semantic index
repomap recall    ./myrepo "user id lookup"  # semantic search over that index
repomap recall    ./myrepo "login" --kind endpoint
repomap security  ./myrepo --osv             # + dependency CVE/GHSA lookup (network, opt-in)
repomap security  ./myrepo --history         # + scan git history for deleted-but-committed secrets
repomap security  ./myrepo --llm ollama:llama3.1  # + narrated executive summary & attack chains in security.md
repomap investigate ./myrepo "prompt injection attack chain" --llm ollama:llama3.1
repomap investigate ./myrepo "..." --llm ollama:llama3.1 --token-budget 20000  # capped, usage reported
repomap investigate ./myrepo "business logic flaws"                # deterministic leads, never confirmed
repomap investigate ./myrepo "..." --llm ollama:llama3.1 --dynamic  # LLM picks tools freely (needs --llm)

repomap ci        ./myrepo --base origin/main            # advisory PR review, changed files only
repomap ci        ./myrepo --base origin/main --fail-on high  # opt-in: block on high/critical

repomap workspace init ./platform --experimental 'poc-*'   # draft repomap.workspace.json
repomap workspace link ./platform                          # link calls across the prod-tier members
```

`repomap serve` is a single-file, dependency-free dashboard (stdlib `http.server`)
and the **one place to drive every capability above without a separate terminal
command**: Overview · **Coverage** (a read-only environment checklist for every
optional tier — ctags / SCIP indexers / sqlite-vec+fastembed / Semgrep-Bandit-
Gitleaks — plus this repo's per-language gaps and a one-click "apply maximum-
coverage settings" preset) · Triage · Files · Symbols · interactive Call graph ·
Endpoints/attack surface · Findings (evidence chain + data-flow steps +
highlighted source, engine-attributed) · **External** (per-engine diagnostics +
cross-engine corroboration) · Data flow · Dependencies · Secrets ·
**Precise (SCIP)** · **Memory** (semantic search box) · **Ask** (grounded Q&A +
session history) · **Investigate** (agentic runs + replayable history). A single
`⚙ options` panel toggles Analyze/Security mode, which external scanners to run
(plus an optional path to your own local Semgrep rule pack), SCIP, and
memory-index building (remembered across visits) — one **Run** button kicks off
the whole pipeline and every view reloads in place. The dashboard never installs
anything itself — Coverage only ever *reports* what's on `PATH`.

Sample `security` run (a small vulnerable Flask app):

```
sectest: 5 findings (critical:1 high:2 medium:2) | 3 flows (3 unsanitised) |
         3 endpoints (3 unguarded) | 1 secrets

[critical 0.90] command-injection  CWE-78  app.py:16
[high     0.95] sqli               CWE-89  app.py:10
[high     0.62] hardcoded-secret   CWE-798 app.py:24
[medium   0.90] open-redirect      CWE-601 app.py:22
[medium   0.50] missing-authorization CWE-862 app.py:7
```

## How the security engine works

- **Taint** (`taint.py`): intra-procedural tainted-identifier propagation to a
  fixpoint, plus shallow (≤3-hop) inter-procedural chaining across **resolved**
  call edges only. Sanitised flows are recorded and marked, never dropped.
  Certainty is `likely` / `possible` — never `proven`.
- **Rules** (`rules.py`): deterministic predicates over data-flow paths +
  structural context. Each `Finding` has an evidence chain of real `file:line`
  locations and a **confidence computed from evidence** (source known, sink
  known, complete path, no sanitiser, no authz, static certainty, test present).
- **Not a vulnerability oracle**: a finding is a *lead with evidence*. Flows
  through a detected sanitiser are `suppressed`; `missing-authorization` requires
  a parameterised route + a detected resource lookup + zero authz points.

## Scan triage & incremental analysis

`repomap` decides **what to read before it reads anything** (`plan.py`). For every
discovered path it classifies from the path + one `stat()` — no content read:

- **skip** — inside `vendor/` `third_party/` `node_modules/` … ; a lockfile
  (`package-lock.json`, `go.sum`, `Cargo.lock`, …); generated / minified output
  (`*.min.js`, `*_pb2.py`, `*.pb.go`, `*.generated.*`, `*.map`); a binary
  extension (images, archives, fonts, compiled objects, model weights, …); or
  larger than `--max-file-kb` (default 1500).
- **stub** — data / markup / config with no analyzer (kept for the security
  layer's manifest + secret scan, never parsed).
- **analyze** — real source with an analyzer, within budget.

`repomap plan <repo>` prints this decision. `--include-vendored` overrides the
vendored-dir skip.

Then, per analysed file:

1. **stat fast path** — unchanged `(size, mtime)` ⇒ rehydrate the cached IR;
   the file is never opened or hashed.
2. **content-hash fast path** — one `read_bytes()`, hash in memory; matches the
   stored hash ⇒ rehydrate (and the mtime is refreshed so step 1 hits next time).
3. **parse** — only now. `--jobs N` parses across N processes (`0` = one per
   CPU); it engages only above ~200 files to parse and falls back to a
   deterministic serial pass on any pool error.

## SQLite knowledge store

One file (`.repomap/repomap.db`). Parse-layer tables (`files` cache + `symbols`,
`imports`, `calls`, `endpoints`, `security_locations`, `assigns`) plus
security-layer tables (`data_flow_paths`, `findings` — with `category`/`engines`
for cross-engine attribution — `finding_evidence`,
`dependencies`, `secret_locations`, `auth_points`, `db_operations`,
`external_services`, `tests`, `security_graph_*`), the precise-overlay tables
(`scip_runs`, `scip_symbols`, `scip_calls`, `scip_imports`), the optional
semantic-memory tables (`memory_items`, `memory_vec` (sqlite-vec `vec0`),
`memory_meta`), and agent tables (`investigations`, `hypotheses`,
`agent_actions`). Content-hash incremental cache; `analyzer_version` /
`PIPELINE_VERSION` / `TAINT_VERSION` / `RULES_VERSION` / `SCIP_VERSION`
invalidation; memory rows are hash-gated per item; multi-repo, multi-run.

## Docs

**[`docs/REFERENCE.md`](docs/REFERENCE.md)** (start here) · `docs/architecture-current.md` · `architecture-future.md` · `roadmap.md` ·
`ir.md` · `security-engine.md` · `taint-analysis.md` · `security-rules.md` ·
`external-scanners.md` · `agent-architecture.md` · `agent-tools.md` ·
`dependency-analysis` (in `security-engine.md`) · `evaluation.md` ·
`performance.md` · `ai-memory-tools-survey.md` · `memory.md` ·
`pr-check.md` · `dashboard.md` · `manager-demo.md` · `known-answer-benchmark.md` · `next-steps.md` · `ci-integration.md` · `multi-repo.md` · `triage.md` · `agentic-sast.md` · `limitations.md`.

## Layout

```
repomap/
  core.py            pipeline: discover → triage → analyze (cache|parse) → graph → [security] → store → model
  model.py           the Common IR (parse-layer + security-layer entities)
  plan.py            up-front scan triage (read/skip/ignore decision, no content read)
  discovery.py languages.py hashing.py
  analyzers/         base · registry · python_ast · treesitter · specs · ctags   (only place with per-language code)
  scip.py  _scip_proto.py   Tier-C precise overlay: run indexers, decode index.scip, ingest
  memory.py          semantic memory: sqlite-vec vec0 + local embedder, hash-gated
  external/          opt-in local-scanner ingestion: base · normalize · dedup · runner ·
                     semgrep · semgrep_packs (registry packs, cache) · bandit · gitleaks ·
                     rules/local.yml (bundled offline pack)
  graph.py           import graph · call resolution · cycles
  catalog.py         Source/Sink/Sanitizer patterns
  taint.py           data-flow / taint engine
  rules.py confidence.py   rule engine + evidence-based scoring
  secrets.py deps.py        secret + dependency-manifest analysis
  securityscan.py    security-layer orchestrator
  secgraph.py        security knowledge graph
  query.py           the stable read-only tool API
  server.py  web/    `repomap serve` — stdlib HTTP dashboard + single-file UI
  ask.py             deterministic grounded Q&A
  report_json.py report_md.py report_security.py
  agent/            llm · tools · planner · hypotheses · validator · investigator
  cli.py
tests/              1547 tests (a few skip without an optional binary; the CLI smoke test is opt-in) · fixtures/poly
                   (mixed-language) · fixtures/security/<lang>/{vulnerable,safe}
```
