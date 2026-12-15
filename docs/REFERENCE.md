# RepoMap 1.0 — Production reference

RepoMap is an **agentic SAST tool for CI pipelines**. Deterministic analysis (parsers, a call graph, a taint engine, rules, and
four external scanners) finds candidate vulnerabilities. A pipeline of AI models then triages, investigates and tries to
*disprove* each one, and only evidence that survives is reported. For pull requests it reports **only what the change
introduced or made worse**, without scanning the whole repository on every PR.

This page covers everything the tool provides: its architecture, every command, the PR-scope engine, CI deployment,
configuration, outputs, guarantees and limits. Detailed design notes live in the linked documents.

**Contents**
1. [Architecture](#1-architecture)
2. [Core layer: repository intelligence](#2-core-layer-repository-intelligence)
3. [Security layer: deterministic SAST](#3-security-layer-deterministic-sast)
4. [Agentic layer: AI triage and verification](#4-agentic-layer-ai-triage-and-verification)
5. [PR scope: report only what a pull request introduced](#5-pr-scope-report-only-what-a-pull-request-introduced)
6. [The pull-request comment](#6-the-pull-request-comment)
7. [CI deployment](#7-ci-deployment)
8. [Multi-repository workspaces](#8-multi-repository-workspaces)
9. [Dashboards](#9-dashboards)
10. [Command reference](#10-command-reference)
11. [Configuration reference](#11-configuration-reference)
12. [Outputs](#12-outputs)
13. [Security of the tool itself](#13-security-of-the-tool-itself)
14. [Validation evidence](#14-validation-evidence)
15. [Limitations](#15-limitations)
16. [Operations runbook](#16-operations-runbook)

---

## 1. Architecture

### 1.1 Layers

RepoMap has three layers. The lower two are fully deterministic and work without any model. The agentic layer reads them
only through a stable tool API, and every agentic feature has a deterministic fallback. **A model reasons and orchestrates,
but it is never the source of truth for a finding's location or evidence.**

```mermaid
flowchart TB
    subgraph AGENTIC["AGENTIC layer (optional models)"]
        direction LR
        PF["Pre-filter<br/>(local model)"] --> SC["Confidence scorer"] --> HY["Hypothesis agent<br/>read_file · grep_repo ·<br/>find_definition · find_callers"] --> VE["Verifier<br/>(tries to refute)"]
        VE -- "inconclusive (≤3 rounds)" --> HY
        INV["Investigator<br/>(plan / ReAct)"]
        ASK["ask · recall"]
    end
    subgraph SECURITY["SECURITY layer (deterministic)"]
        direction LR
        CAT["Source / sink / sanitizer catalog"] --> TA["Taint engine"] --> RU["Rule engine +<br/>evidence-based confidence"]
        SE["Secrets · dependencies · OSV"]
        HYG["Repo hygiene · IaC · authz rules"]
        EXT["External scanners<br/>Semgrep · Bandit · Gitleaks · Checkov"]
        SG["Security knowledge graph"]
    end
    subgraph CORE["CORE layer (deterministic)"]
        direction LR
        DI["Discovery + plan<br/>(read / skip / stub)"] --> AN["Analyzers<br/>Python ast · tree-sitter · ctags · SCIP"] --> IR["Common IR"] --> GR["Import + call graph"]
        ST[("SQLite store<br/>content-addressed cache")]
    end
    CORE --> SECURITY --> AGENTIC
    Q["query.py — stable read-only tool API"]
    SECURITY -.-> Q -.-> AGENTIC
```

### 1.2 System context: what goes in, what comes out

```mermaid
flowchart LR
    subgraph IN["Inputs"]
        R["Repository<br/>(path or git URL)"]
        D["Git diff vs. merge base<br/>(pull requests)"]
        M["Model providers (optional)<br/>Anthropic · OpenAI · Gemini ·<br/>Groq · Ollama · OpenAI-compatible"]
    end
    RM(["RepoMap"])
    subgraph OUT["Outputs"]
        PC["PR comment<br/>(one, updated in place)"]
        SA["SARIF → GitHub code scanning"]
        RP["HTML · Markdown · JSON reports"]
        AN2["Workflow annotations +<br/>step summary"]
        EX["Exit code<br/>(opt-in gate)"]
        DB["Admin dashboard events"]
    end
    R --> RM
    D --> RM
    M <--> RM
    RM --> PC & SA & RP & AN2 & EX & DB
```

### 1.3 Source layout

```
repomap/
  core.py              pipeline: discover → plan → analyze (cache | parse) → graph → [security] → store → model
  plan.py discovery.py languages.py hashing.py
  analyzers/           python_ast · treesitter · specs · ctags · registry (the only per-language code)
  scip.py              Tier-C precise overlay (external SCIP indexers)
  graph.py             import graph · call resolution (tail index, module aliases) · cycles
  catalog.py taint.py  source/sink/sanitizer catalog · taint engine
  rules.py confidence.py authz_rules.py web_rules.py iac_rules.py siblings.py correlate.py templates.py
  secrets.py deps.py osv.py history_secrets.py repo_hygiene.py
  securityscan.py secgraph.py
  external/            Semgrep · Bandit · Gitleaks · Checkov adapters, normalisation, cross-engine dedup, bundled rules
  prscope.py           merge-base comparison: matching, tiers, worsened, removed controls, coverage gaps
  prslice.py           impact slice: compute, materialise, scan head + base
  ci.py github.py      base resolution · SARIF · step summary · annotations · comment upsert
  pr_check.py          the advisory AI pull-request review
  triage/              agentic pipeline: scanners · prefilter · scoring · hypothesis · verification · baseline ·
                       pr_summary · report (Jinja2 → HTML/MD/SARIF/JSON) · schema (states) · config
  sast/providers.py    model provider chain: fallback, retry, rate limits, usage accounting, secret scrubbing
  agent/               investigator (fixed plan + ReAct), tools, hypotheses, validator, adversary
  workspace.py         multi-repository linking (HTTP call → endpoint)
  server.py web/       `repomap serve` analysis dashboard
  dashboard.py         `repomap dashboard` PR-review admin dashboard
  store.py query.py cli.py
action.yml             composite GitHub Action (any repository)
constraints.txt        pinned parser + scanner versions for CI
evaluation/            benchmarks, replay harnesses, CLI smoke test
```

---

## 2. Core layer: repository intelligence

```mermaid
flowchart LR
    A["Discover files"] --> B{"Plan<br/>(path + stat only)"}
    B -- "vendored · lockfile · generated ·<br/>minified · binary · too large" --> S["skip (recorded with reason)"]
    B -- "data / config / markup" --> T["stub<br/>(kept for secrets + manifests)"]
    B -- "source with an analyzer" --> C{"Cache"}
    C -- "same size + mtime" --> H["rehydrate IR"]
    C -- "same content hash<br/>(any path, any repo)" --> H
    C -- miss --> P["parse<br/>(parallel above ~200 files)"]
    H & P --> G["Graph: imports, calls,<br/>endpoints, assigns"] --> ST[("SQLite store")]
```

- **Languages.** Tier A (exact): Python `ast`, plus tree-sitter for JavaScript, TypeScript, Java, Go, Rust, C, C++, C# and PHP.
  Tier B (symbols only): Universal Ctags for the other code languages (Ruby, Kotlin, Swift, Scala, Dart, Lua, shell, Perl, Elixir, Haskell and more), used when `ctags` is installed. Tier C (precise): SCIP
  indexers, with `analyze --scip`. A language without an analyzer is recorded as `unsupported` and never crashes a scan.
- **Facts extracted:** symbols, imports, calls (with arguments), assignments, HTTP endpoints (Flask, FastAPI, Django,
  Express, Next.js, Spring, ASP.NET, and more), auth points (decorators, middleware, guards), DB operations, external
  services and tests.
- **Call resolution** (`graph.py`) resolves direct names, qualified names, a tail index of dotted names, and module
  aliases (`import x.y as z; z.f()`). Unresolved calls are kept as unresolved and are never guessed into an edge.
- **Incremental cache.** A file is parsed only when its content is new. The cache is content-addressed, so an identical
  file in another checkout (such as the merge-base tree) is not parsed again. Cache entries are invalidated by analyzer
  version, pipeline version, taint version, rules version and SCIP version.

---

## 3. Security layer: deterministic SAST

```mermaid
flowchart LR
    IR["IR + call graph"] --> TA["Taint engine<br/>intra-procedural fixpoint +<br/>≤3-hop inter-procedural over<br/>resolved edges"]
    CAT["Catalog<br/>sources · sinks · sanitizers<br/>(framework-gated)"] --> TA
    TA --> P["DataFlowPaths<br/>(sanitised ones kept, marked)"]
    P --> RU["Rules"]
    STR["Structural facts<br/>endpoints · auth points ·<br/>DB ops · templates"] --> RU
    SEC["Secrets (regex + entropy)<br/>git history (--history)"] --> RU
    DEP["Manifests → dependencies<br/>OSV advisories (--osv)"] --> RU
    RU --> F["Findings<br/>evidence chain of file:line ·<br/>confidence from evidence ·<br/>CWE · OWASP · NIST · MITRE · impact"]
    EXT["Semgrep · Bandit ·<br/>Gitleaks · Checkov"] --> N["normalise + dedup<br/>+ corroborate"] --> F
```

- **Native rules** cover SQL injection, command injection, code injection, path traversal, SSRF, open redirect, XSS,
  template injection, insecure deserialization, weak crypto, hardcoded secrets, missing authorization, IDOR/ownership,
  unguarded privileged routes, removed security controls, LLM excessive agency (OWASP LLM06:2025), LLM prompt-injection
  surfaces (OWASP LLM01), Flask debug or bind-all, unsafe Jinja output, secrets in git history, committed `.env`, key,
  credential, backup, log, database or bytecode files, vendored dependency trees, Node/JS and IaC rule packs,
  sibling-route guard inconsistencies, and cross-finding attack-chain correlation. The full table with CWE, OWASP, NIST
  and MITRE mappings is in [security-rules.md](security-rules.md).
- **Confidence is computed from evidence:** known source, known sink, a complete path, no sanitiser, no authz, static
  certainty and test presence. Certainty is `likely` or `possible`, never `proven`.
- **A flow through a detected sanitiser is `suppressed`, not deleted,** so a PR that removes the sanitiser shows up as
  *worsened* (§5).
- **External scanners** run locally with telemetry off. Semgrep's rules come from `semgrep-config`
  ([external-scanners.md](external-scanners.md#semgrep-rule-packs)): `registry` (default: registry packs for the repo's languages,
  downloaded by RepoMap into `~/.repomap/semgrep-cache`), `local` (the bundled pack, no network) or a rule file/dir. Their findings join the native ones
  in one schema, attributed per engine and deduplicated by rule family and CWE.

Details: [security-engine.md](security-engine.md), [taint-analysis.md](taint-analysis.md),
[external-scanners.md](external-scanners.md), [detection-coverage.md](detection-coverage.md).

---

## 4. Agentic layer: AI triage and verification

`repomap security --agentic` runs the full pipeline on a repository. `repomap pr-check` runs the same pipeline scoped to a
pull request.

### 4.1 Finding lifecycle

```mermaid
stateDiagram-v2
    [*] --> SCANNER_FOUND: native engine + scanners
    [*] --> VERIFICATION_PENDING: AI discovery (--discovery)<br/>cited proposal, no scanner
    SCANNER_FOUND --> DROPPED: pre-filter (test / vendored / generated,<br/>duplicate, framework mismatch,<br/>PRE_EXISTING in a PR)
    SCANNER_FOUND --> PREFILTERED
    PREFILTERED --> CLEF_SCORED: confidence scorer
    CLEF_SCORED --> LOW_PRIORITY: scored not exploitable (logged)
    CLEF_SCORED --> DIRECT_REPORT: high + simple + allowed category
    CLEF_SCORED --> HYPOTHESIS_PENDING
    HYPOTHESIS_PENDING --> HYPOTHESIS_CREATED: tool-using agent builds<br/>an exploit hypothesis
    HYPOTHESIS_CREATED --> VERIFICATION_PENDING
    VERIFICATION_PENDING --> CONFIRMED: refutation failed
    VERIFICATION_PENDING --> CONFIRMED_NO_ACTION: confirmed, but an accepted<br/>risk or compensating control (with the reason)
    VERIFICATION_PENDING --> REFUTED: evidence disproves it
    VERIFICATION_PENDING --> HYPOTHESIS_PENDING: inconclusive → specific question<br/>back to the agent (≤3 rounds)
    VERIFICATION_PENDING --> INCONCLUSIVE: still undecided after rounds
    VERIFICATION_PENDING --> NEEDS_REVIEW: refutation's evidence did not hold
    HYPOTHESIS_PENDING --> UNVERIFIED: no verdict obtained<br/>(no model · outage · quota · budget)
    CONFIRMED --> [*]
    REFUTED --> [*]
```

`UNVERIFIED` is never treated as clean. A finding with no verdict is reported as **unresolved**, together with the reason
(§6).

### 4.2 Properties

- **Budgets.** `--token-budget` sets a hard cap on hosted-model tokens and `--max-seconds` sets a wall-clock limit. When
  either is reached, no new investigation starts, and what was not investigated is reported as unresolved.
- **Provider chain** (`sast/providers.py`):
  - Ordered fallback across providers.
  - Transient errors (408/409/425/429/5xx, network) are retried with backoff of 2, 6, 18 and 54 s. A rate limit's
    `Retry-After` is honoured, capped at 60 s.
  - A spent **daily** quota, a bad key, or an unknown model removes that provider for the rest of the run, so the next
    provider takes over immediately.
  - The model that actually answered is recorded per finding.
- **Secret hygiene.** Secrets are redacted from code before any API call, and provider errors are scrubbed of keys.
- **AI discovery** (`--discovery`, off by default). The hypothesis model also audits the riskiest functions (entry points,
  agent tools, consumers, trust boundaries, paths to dangerous calls) against OWASP Top 10, OWASP LLM Top 10 and CWE Top 25.
  Each claim must quote the file verbatim, is merged with any finding at the same place, and goes to the verifier. Cached by
  code hash, resumable per unit. See [triage.md](triage.md#ai-discovery-off-by-default---discovery-discoveryenabled-or-repomap_discovery1).
- **Resumable.** State is persisted per run. Re-running with the same `--run-id` resumes at the last completed step.
- **Determinism where it matters.** The choice between equivalent taint paths is fixed (unsanitised first). PR
  classification uses no model at all.

Details: [triage.md](triage.md), [agentic-sast.md](agentic-sast.md), [agent-architecture.md](agent-architecture.md).

---

## 5. PR scope: report only what a pull request introduced

A pull request should be judged on what it changed. A full scan of the repository on every PR is too slow and too
expensive, and it buries the author in a backlog they did not write. RepoMap compares the PR head with its **merge base**
and classifies every finding. It does so **before any model call**, so pre-existing issues cost no tokens.

### 5.1 Flow

```mermaid
flowchart TB
    PR["Pull request<br/>head SHA"] --> MB["git merge-base<br/>head ↔ base branch"]
    MB --> DF["Diff: hunks · renames ·<br/>added files"]
    DF --> MODE{"--scope"}
    MODE -- "slice (CI default)" --> IX["Structural index of head<br/>(no security pass; cached)"]
    IX --> SL["Impact slice<br/>(§5.3)"]
    SL --> MAT["Write slice files at head<br/>and at merge base into two<br/>small git trees"]
    MAT --> SH["Security scan: head slice"] & SB["Security scan: base slice<br/>(unchanged files mirrored →<br/>cache hits)"]
    MODE -- "new (CLI default)" --> WR["Whole repository"]
    WR --> FH["Security scan: whole head"] & FB["Security scan: whole merge base<br/>(temporary worktree)"]
    SH & SB & FH & FB --> CL["prscope.classify<br/>(§5.2)"]
    CL --> T1["NEW"] & T2["WORSENED"] & T3["pre-existing in edited code (FYI)"] & T4["backlog (not shown in detail)"] & T5["FIXED"] & T6["superseded"] & T7["INCONCLUSIVE gaps"]
    T1 & T2 --> AG["Agentic pipeline<br/>(pr-check only)"]
    T3 & T4 --> DROP["Dropped as PRE_EXISTING<br/>before any model call"]
```

### 5.2 Classification

Matching **never uses line numbers**, because code moves. A head finding is matched to a base finding in three passes:

| Pass | Matches when |
|---|---|
| exact | same rule family and CWE, same file (following renames), same source and sink, same normalised text of the flagged line |
| loose | same rule and file, and the flagged line itself was edited by the PR |
| moved anchor | the base finding's anchor line appears in the head finding's evidence |

| Tier | Meaning | Reported as |
|---|---|---|
| **NEW** | no match at the base | a PR finding, investigated |
| **WORSENED** | matched, but suppressed at base and reported at head (sanitiser removed), **or** severity rose, **or** a remote source now reaches a sink that had none at base | a PR finding, investigated, with the reason |
| **security control removed** | an auth guard (decorator, middleware, check) on an endpoint at base is missing at head | a worsened finding `security-control-removed`, reported as a fact, with no model involved |
| pre-existing, edited code | matched, in code the PR edits (on the line, in the evidence, in a function the path passes through, or in the enclosing function) | FYI list, with the reason |
| backlog | matched, elsewhere | counted only; owned by the full scan |
| **FIXED** | at base, gone at head | listed as resolved |
| superseded | gone at head but replaced by a worse finding | listed as "not fixed, replaced by" |
| **INCONCLUSIVE** | the PR changed something the analysis could not follow | a coverage gap; the PR is **never** shown as clean |

Coverage gaps include:
- changed files that were not analysed (unsupported language, parse error);
- the taint budget being exhausted;
- remote data reaching an unresolved call (calls into regex methods, test paths and known pass-through helpers are filtered out);
- slice caps being reached;
- a changed config or data file whose readers the slice cannot trace.

One issue reported by two tools (for example Semgrep `formatted-sql-query` and RepoMap `sqli` on the same line) is
**one issue**. It is keyed by file, line and the derived CWE, in every list.

### 5.3 Impact slice (`--scope slice`)

```mermaid
flowchart LR
    CH["Changed functions<br/>(diff hunks ∩ symbol ranges)"] --> UP["Ancestors: callers,<br/>up to entry points<br/>+ functions a changed<br/>decorator wraps"]
    CH --> DOWN["Descendants: callees,<br/>down to sinks<br/>+ unresolved calls via module<br/>aliases or ≤3 same-name candidates"]
    CF["Every changed file<br/>(code or not)"] --> SLICE
    UP & DOWN --> SLICE["Slice files<br/>cap 200 files · depth 12"]
    SLICE --> CAP{"cap reached?"}
    CAP -- yes --> INC["INCONCLUSIVE<br/>(never 'clean')"]
```

- Each direction of the slice is searched separately (callers only go up, callees only go down), so a change to a utility
  does not pull in the whole repository.
- **Whole-repository rules** are excluded from slice runs and owned by the scheduled full scan, because a partial tree
  would make them wrong. These include service-wide authentication, rate limiting, security headers, repo hygiene,
  secrets in history, sibling-guard consistency, CI/IaC posture and similar rules (`prslice.WHOLE_REPO_RULES`).
- The slice reuses the content-addressed parse cache, and unchanged files are mirrored byte-for-byte into the base tree,
  so the base scan is mostly cache hits.

Validation: on 79 real PRs replayed from the history of two open-source repositories (49 and 30 commits), slice mode produced
the same new and worsened findings as the whole-repository comparison and ran **9.9× faster** on the larger one (§14).

---

## 6. The pull-request comment

`pr-check` writes `pr-comment.md`. The workflow posts it as **one comment** marked `<!-- repomap-review -->` and updates it
in place on every push. `repomap ci --post-comment` posts its own deterministic summary, marked `<!-- repomap-ci -->`.

All counts come from one population of findings, and **severity**, **attribution** (new or worsened) and
**verification** are kept separate:

| Verification label | Meaning |
|---|---|
| confirmed | a model investigated it and the verifier failed to refute it |
| unresolved | investigation started but no verdict was reached; the reason is printed (rate limit, budget, outage, inconclusive) |
| unverified | no model was configured (scanner-only mode) |

**Status rules** (exactly one line at the top):

| Status | When |
|---|---|
| **Action required** | at least one confirmed new or worsened finding, or a removed security control |
| **Action required · review incomplete** | as above, and something is also unresolved, unverified or not analysed |
| **Review incomplete** | nothing confirmed, but something is unresolved, unverified, a scanner did not run, or the change was not fully analysed |
| **No new issues detected** | everything this PR introduced was analysed and verified, and nothing was confirmed |

Sections, in order:
1. status and counts, with a reconciliation line;
2. highest priority;
3. removed security controls;
4. unresolved items and incomplete coverage, each with its reason;
5. AI usage (tokens and models);
6. the findings table (`# | Severity | Verification | PR | Finding | Location | CWE · OWASP`) with expandable details
   (evidence, impact, fix);
7. pre-existing issues in edited code (FYI) and the backlog count;
8. fixed and superseded findings.

Example: [pr_check_demo/pr-comment-pr-scope-demo.md](pr_check_demo/pr-comment-pr-scope-demo.md).

---

## 7. CI deployment

### 7.1 Any repository: the composite action

Copy [`docs/ci/consumer/repomap.yml`](ci/consumer/repomap.yml) to `.github/workflows/repomap.yml`. It uses
`shansita24/RepoMap@v1.0.0`. The action installs RepoMap **from that tag** with every version pinned by `constraints.txt`.
It never installs from a package index: RepoMap is not on PyPI, so `pip install repomap` would install an unrelated
package.

| `mode` | What it runs | Needs | Can fail the build? |
|---|---|---|---|
| `review` | `repomap pr-check --discovery`: the agentic PR review (scanner findings plus AI discovery on the changed functions and their callers), one comment | `contents: read`, `pull-requests: write`; `CLAUDE_CODE_OAUTH_TOKEN` secret for the AI stages | never (always exit 0) |
| `full-scan` | `repomap security --agentic --history --discovery --run-id … --retry-failed`: whole repository and git history, with AI; resumable | `contents: read`; `security-events: write` for the SARIF upload | no (the job is `continue-on-error`) |

Action inputs: `mode`, `scope` (`slice`/`new`), `base`, `token-budget` (default 150,000 for review and 2,000,000 for
full-scan), `time-limit` (900 s and 18,000 s), `run-id` (full-scan; default `monthly-<year>-<month>`), `scanners`,
`semgrep-config`, `max-usage` (default 0.8), `discovery`, `discovery-max-units`, `post-comment`,
`claude-code-oauth-token`, `python-version`, `github-token`. Outputs: `report-dir`, `sarif`, `run-id`.

There is no deterministic `ci` mode in the action and no step removes the token: both modes use the AI stages when the
secret is present. Without it, the review lists scanner leads marked as not verified, and the full scan does the same under
the run id `<run-id>-noai`.

**Caches.** The action restores and saves (with `if: always()`, so a run stopped early still saves) `~/.repomap` (the
Semgrep rule cache, the verdict cache, the AI discovery cache and the subscription usage state), `.repomap` (the parse
index) and `repomap-full/triage` (the full scan's run state). The key includes the run id, so a re-dispatch with the same
`run-id` finds the earlier state and resumes it.

**Usage guard.** On a Claude subscription, Claude Code reports a `rate_limit_event` with each answer: the window (`five_hour`,
`seven_day…`), its utilisation and when it resets. RepoMap records these in `~/.repomap/usage-window.json` and does not start
a new model call once either window reaches `max-usage` (default 0.8). The findings still open are reported as not verified,
with the reason `usage_limit`. After the window resets, run again with the same `--run-id` and `--retry-failed` to queue them
again. `REPOMAP_MAX_USAGE=0` turns the guard off.

**Run summary.** Every report (Markdown, HTML and the PR comment, the last one in a collapsed section) ends with:
- the code analysed: files, lines and code lines in the repository, and in the pull request's slice when there is one;
- tokens by stage (discovery, hypothesis, verification, …) and by model: input, cached input, output and retries;
- the wall-clock time and each stage's time.

The same data is in `triage-metrics.json` under `run_summary`.

```mermaid
sequenceDiagram
    autonumber
    participant Dev as Developer
    participant GH as GitHub
    participant Rev as job: review (mode review)
    participant Full as job: full-scan (monthly / dispatch)
    participant Cache as actions cache
    participant CS as Code scanning
    participant LLM as Claude (subscription)
    Dev->>GH: open / push a non-draft pull request
    GH->>Rev: pull_request
    Rev->>Cache: restore ~/.repomap, .repomap
    Rev->>Rev: install @sha + pinned constraints, gitleaks (checksum), scanner + grammar + Semgrep preflight
    Rev->>Rev: pr-check: slice → classify → drop pre-existing (no tokens)
    Rev->>LLM: discovery on changed units, investigate + verify (token, time and usage-share limits)
    Rev->>GH: upsert one comment (marker repomap-review), run summary included
    Rev->>Cache: save (always)
    Note over Full: cron monthly + workflow_dispatch(run-id)
    Full->>Cache: restore run state for run-id
    Full->>LLM: discovery + investigate + verify, resuming finished work
    Full->>CS: SARIF of verified findings
    Full->>Cache: save run state (always, also when stopped at a limit)
```

### 7.2 This repository

This repository runs its own workflows: `security.yml` (the review, the same steps without the action),
`full-scan.yml` (monthly), and `action-selftest.yml` (runs `uses: ./` in `review` and `full-scan` modes without secrets, plus the CLI smoke
test against a **non-editable** install, on every PR to `main`). Byte-identical copies are kept in `docs/ci/`, and a test
enforces that.

### 7.3 Other CI systems

Every behaviour is in the CLI, so any runner that has git history works:

```bash
pip install -c https://raw.githubusercontent.com/shansita24/RepoMap/v1.0.0/constraints.txt \
  "repomap[triage,external] @ git+https://github.com/shansita24/RepoMap@v1.0.0"
repomap preflight --grammars                                   # exit 1 if a scanner or grammar is broken
repomap ci . --base origin/main --scope slice --sarif repomap.sarif --fail-on high
repomap pr-check . --base origin/main --scope slice -o repomap-pr   # comment text in repomap-pr/pr-comment.md
```

Requirements: a full clone (`fetch-depth: 0`, or the merge base must be fetchable). With a shallow clone the base cannot be
found, and RepoMap says so and scans the whole repository instead of silently reviewing nothing.

### 7.4 Gating policy

- `pr-check` **always exits 0**, because models are advisory. Do not add it to required status checks.
- `ci --fail-on <severity>` is the deterministic gate. It counts only **new and worsened** findings, never the backlog.
- **Recommended rollout:**
  1. Run in advisory mode for two weeks.
  2. Review the false-positive rate in the comments.
  3. Set the `REPOMAP_FAIL_ON=high` variable to enable the gate.

### 7.5 Base resolution (`--base auto`)

- **Pull request:** `origin/<base branch>`.
- **Push to a feature branch:** the default branch (`origin/HEAD`, else main/master/develop), compared through the merge
  base, so only the branch's own changes count.
- **Push to the default branch, or no base found:** the whole repository, and the reason is stated.

---

## 8. Multi-repository workspaces

`repomap workspace init <dir>` drafts `repomap.workspace.json` for a monorepo's packages or several sibling repositories.
`repomap workspace link <dir>` analyses each member and links every outbound HTTP call to the endpoint it reaches in
another member. The result is a service graph with per-call evidence, unlinked calls grouped by reason, and optional
cross-repo finding reachability (an endpoint in service B is reachable from public input in service A). Members can be
marked experimental and excluded from production-tier linking. Details: [multi-repo.md](multi-repo.md).

```mermaid
flowchart LR
    subgraph A["repo: web (public)"]
        EA["POST /checkout"] --> CA["requests.post(ORDERS_URL + '/orders')"]
    end
    subgraph B["repo: orders"]
        EB["POST /orders"] --> SB["SQL sink"]
    end
    CA -- "linked: method + path template<br/>+ base URL from config" --> EB
```

---

## 9. Dashboards

- **`repomap serve <repo>`:** a local analysis dashboard (stdlib HTTP, `127.0.0.1`). Views: overview, coverage
  checklist, triage plan, files, symbols, interactive call graph, endpoints and attack surface, findings with evidence and
  data-flow steps, external engines, dependencies, secrets, SCIP, memory search, ask, investigate. One Run button drives
  every capability. It never installs anything.
- **`repomap dashboard`:** the PR-review admin dashboard. It shows every review from "PR raised" to result: live stage,
  tokens against budget, findings, and a link to the report. It is loopback by default, and any other bind requires
  both `REPOMAP_DASHBOARD_ADMIN_TOKEN` and `REPOMAP_DASHBOARD_INGEST_TOKEN`. CI posts events to it when
  `REPOMAP_DASHBOARD_URL` and `REPOMAP_DASHBOARD_TOKEN` are set. Details: [dashboard.md](dashboard.md).

---

## 10. Command reference

| Command | Purpose | Model? | Exit |
|---|---|---|---|
| `analyze <repo>` | repository intelligence: symbols, imports, call graph, cycles, endpoints, security locations (MD + JSON + Mermaid). `--scip`, `--memory` | no | 0 |
| `security <repo>` | deterministic SAST. `--external semgrep,bandit,gitleaks,checkov` · `--osv` (network) · `--history` · `--since REF` · `--agentic` (AI pipeline; `--discovery` adds AI discovery, `--discovery-max-units N`) · `--llm` (narrated summary) | optional | 0 |
| `ci <repo>` | CI mode: `--base`, `--scope new\|slice\|files`, `--sarif`, `--fail-on`, `--post-comment`, `--slice-max-files 200`, `--slice-max-depth 12`; step summary + annotations + `ci.json` | no | 0, or 1 on `--fail-on` |
| `pr-check <repo>` | agentic PR review: `--base`, `--scope new\|slice`, `--token-budget`, `--max-seconds`, `-o`, `--scanners`, `--semgrep-config`, `--discovery`, dashboard options | optional | always 0 |
| `preflight` | each scanner runs on a probe with a known finding; the Semgrep registry check (reachable, packs loaded, cache age; `--path` picks packs by language, `--semgrep-config`, `--no-registry`); `--grammars` loads every parser grammar; `--json` | the registry check downloads packs | 1 if a required scanner or a grammar fails (the registry check is informational) |
| `plan <repo>` | read/skip/stub decision per file, without reading contents | no | 0 |
| `findings <repo>` | query the last security run (`--severity`, ...) | no | 0 |
| `attack-surface <repo>` | endpoints, guards, unguarded routes | no | 0 |
| `dependencies <repo>` | declared dependencies by manifest | no | 0 |
| `trace <repo> SOURCE SINK` | data-flow paths between a source and a sink kind | no | 0 |
| `ask <repo> "question"` | grounded Q&A with evidence | optional | 0 |
| `recall <repo> "query"` | semantic search over the memory index (`analyze --memory`) | no | 0 |
| `investigate <repo> "objective"` | auditable investigation: plan → hypotheses → evidence → validation. `--llm`, `--dynamic` (ReAct), `--token-budget` | optional | 0 |
| `investigation <id>` | replay a stored investigation | no | 0 |
| `triage doctor\|scan\|…` | pipeline diagnostics; scanners-only JSON | no | 0 |
| `workspace init\|link <dir>` | multi-repository service graph | no | 0 |
| `eval …` | precision/recall on labelled fixtures | no | 0 |
| `benchmark …` | SAST benchmarks (blind mode for the research engine) | optional | 0 |
| `serve <repo>` | analysis dashboard | no | — |
| `dashboard` | PR-review admin dashboard | no | — |
| `status · languages · symbols · graph · clean` | store status, language coverage, symbol list, Mermaid graph, cache removal | no | 0 |

Every command is exercised by `python -m evaluation.smoke_cli` (add `--installed` to test the installed package), which is a
release gate (§16).

---

## 11. Configuration reference

**GitHub repository variables** (all optional):

| Variable | Default | Effect |
|---|---|---|
| `REPOMAP_PR_SCOPE` | `slice` | `slice` or `new` for pull requests |
| `REPOMAP_TOKEN_BUDGET` | `150000` | hard token cap per review |
| `REPOMAP_TIME_LIMIT` | `900` | seconds; no new investigation after |
| `REPOMAP_FAIL_ON` | *(empty: advisory)* | consumer workflow gate severity |
| `REPOMAP_HYPOTHESIS_PROVIDER` / `_MODEL` | from config | hypothesis agent model |
| `REPOMAP_VERIFICATION_PROVIDER` / `_MODEL` | from config | verifier model |
| `REPOMAP_DASHBOARD_URL` | — | post review events to an admin dashboard |

**Secrets** (all optional; without any, the review runs scanner-only and labels findings *unverified*):
`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`, `GROQ_API_KEY`, `REPOMAP_DASHBOARD_TOKEN`.

**Other environment variables:**
- Per-stage model overrides: `REPOMAP_PREFILTER_{PROVIDER,MODEL}`, `REPOMAP_CONFIDENCE_{…}`, `REPOMAP_HYPOTHESIS_{…}`,
  `REPOMAP_HYPOTHESIS_FALLBACK_{…}` and `REPOMAP_VERIFICATION_{…}`.
- Interactive agent: `REPOMAP_LLM_{BASE_URL,API_KEY,MODEL}`.
- Others: `REPOMAP_SEMGREP_CONFIG` (`registry` | `local` | rule paths), `REPOMAP_SEMGREP_CACHE`, `REPOMAP_SEMGREP_MAX_AGE_HOURS`,
  `REPOMAP_SEMGREP_OFFLINE`, `REPOMAP_SEMGREP_REGISTRY`, `REPOMAP_DEFAULT_BRANCH`, `REPOMAP_VERDICT_CACHE` / `_DIR`, `REPOMAP_DASHBOARD_DIR`.

**Triage config file:** `repomap.triage.yaml` (repository root), `~/.repomap/triage.yaml`, or `--triage-config`. It sets
models per stage, thresholds and limits; see [triage.md](triage.md).

---

## 12. Outputs

| File | Written by | Contents |
|---|---|---|
| `.repomap/ci.json` | `ci` | findings by tier (new, worsened, touched, fixed, superseded, inconclusive), base, timing, cache stats |
| `repomap.sarif` | `ci --sarif` | SARIF 2.1.0, new and worsened findings, `kind: review`, stable fingerprints |
| `$GITHUB_STEP_SUMMARY` + `::warning` annotations | `ci`, `pr-check` | human summary on the run page and inline in the diff |
| `repomap-pr/pr-comment.md` | `pr-check` | the comment (§6) |
| `repomap-pr/triage/<run>/triage-report.{html,json,sarif,md}` | `pr-check`, `security --agentic` | full report: every finding, its state, evidence, verdict, model, tokens, drop reasons |
| `<repo>/.repomap/security.{md,json}` | `security` | the deterministic report and model |
| `.repomap/repomap.db` | all | the SQLite knowledge store and cache (safe to delete; rebuilt on demand) |

---

## 13. Security of the tool itself

- **Supply chain:**
  - Installed from a pinned tag of this repository, never from a package index.
  - Parser, grammars and scanners are pinned in `constraints.txt`.
  - Gitleaks is a pinned release verified by SHA-256.
  - The pinned versions are part of the cache keys, so an upgrade starts a fresh cache.
- **Workflow injection:**
  - Pull-request text (title, branch, author) and action inputs reach shell scripts only through environment variables,
    never through `${{ }}` inside `run:`.
  - Tests enforce this for `security.yml` and `action.yml`.
- **Least privilege:** `contents: read` by default. `pull-requests: write` is granted only to the review job, and
  `security-events: write` only to SARIF upload.
- **Forks:** a fork's PR gets no secrets and a read-only token. The review runs scanner-only, and the comment step
  degrades to the job summary.
- **Secrets:**
  - Redacted from code before any model call.
  - Scrubbed from provider errors.
  - Never written to reports or the dashboard.
  - The `GITHUB_TOKEN` is never stored or logged.
- **Network:** the deterministic layers make no network calls. The only opt-in calls are OSV (`--osv`), cloning a git URL
  passed as `path`, posting the PR comment, and model providers when configured.
- **Fail closed on coverage:** a scanner that did not run, a grammar that did not load, a cap that was reached, or a
  verification that did not finish is **reported**, never silently treated as clean.

---

## 14. Validation evidence

| Check | Result | Source |
|---|---|---|
| Test suite | 1547 passed, 5 skipped (optional binaries, opt-in smoke) | `pytest` |
| CLI smoke test (every command, editable and installed package) | all pass | `evaluation/smoke_cli.py` |
| Slice vs whole-repository comparison | same new and worsened findings on 79 replayed PRs from two open-source repositories | `evaluation/replay/`, [ci-integration.md](ci-integration.md) |
| Slice speed-up | 9.9× faster on the larger repository (several thousand tracked files) | same |
| Known-answer PR benchmark | 0 planted weaknesses missed and 0 safe fixtures flagged on the synthetic fixtures (some held as unverified by rate limits) | [known-answer-benchmark.md](known-answer-benchmark.md) runs 12–16 |
| Live GitHub PRs | PR #2: *Action required · review incomplete* (6 open; provider 429s listed as unresolved). PR #3: *No new issues detected* (2 fixed, deduplicated) | this repository's PRs #2 and #3 |
| Mutation checks | breaking the cross-tool dedup key or dropping a MANIFEST rule makes its test fail | `tests/test_pr_summary.py`, `tests/test_release.py` |

---

## 15. Limitations

- **Static analysis bounds.** Inter-procedural taint follows resolved call edges, up to 3 hops. Dynamic dispatch,
  reflection, and calls through untyped containers may be missed. A missed edge in the PR path is reported as an
  *unresolved-call* coverage gap.
- **Slice mode** does not trace readers of changed config or data files; that is reported as INCONCLUSIVE.
  Whole-repository rules run only in the full scan. A PR that pushes the slice over 200 files or depth 12 is INCONCLUSIVE.
  Run `--scope new` for such PRs, or rely on the monthly scan.
- **Models are advisory.** A confirmed verdict means a stronger model failed to refute the evidence; it is not a proof. A
  refutation whose evidence does not hold up becomes NEEDS_REVIEW, never a silent drop.
- **Business-logic leads** (ownership, replay, workflow-step checks) are always `open` and never confirmed, because no
  ground truth exists.
- **Tier B languages** (ctags) get symbols only, with no taint.
- **The gitleaks auto-install** in the action supports Linux x64 runners. On other runners, secret scanning is reported
  as not run.

More: [limitations.md](limitations.md).

---

## 16. Operations runbook

**Release** (release gates):
1. `python -m pytest -q` passes.
2. `REPOMAP_SMOKE=1 python -m pytest tests/test_release.py` passes (the CLI smoke test).
3. `action-selftest.yml` is green on the release PR.
4. Bump `repomap/__init__.py` `__version__` (the single source of the version) and update `v…` in
   `docs/ci/consumer/repomap.yml` and §7.
5. Merge to `main`, then tag `vX.Y.Z` on the merge commit.

**Upgrading a scanner or parser:**
1. Edit `constraints.txt`.
2. Run the suite and the known-answer benchmark.
3. Release. The cache keys change automatically.

**Troubleshooting:**

| Symptom | Cause / fix |
|---|---|
| "scanning the whole repository" in a PR | shallow clone: set `fetch-depth: 0` |
| Review incomplete: unresolved (rate limit) | provider 429. Raise the provider's rate limit or add a second provider's key (fallback is automatic); a spent daily quota moves to the next provider at once |
| Review incomplete: scanner did not run | see the preflight output in the job summary; the scanner's install or version is broken |
| `preflight --grammars` fails | the grammar download is blocked: allow the runner to reach GitHub releases, or pre-populate the tree-sitter-language-pack cache |
| Comment not posted | a fork's PR (read-only token) or missing `pull-requests: write`; the review is still in the job summary and artifact |
| PR flagged INCONCLUSIVE "slice cap" | a large refactor: re-run with `scope: new`, or accept and rely on the monthly full scan |
| Old findings appear as new after a big move | the moved-anchor match failed: the anchor line was rewritten. Report it with `ci.json`; matching never uses line numbers |
