# The finding-driven SAST pipeline (`repomap security --agentic`)

Deterministic tools find candidates. Cheap models triage. A tool-using agent investigates. A stronger model tries to
disprove the investigation. Only verified evidence becomes a finding.

```
Repository
   │
   ▼
[1]  Semgrep · Bandit · Gitleaks            subprocess adapters, local
   │
   ▼
Normalized Finding (one schema for every stage)        triage/schema.py
   │
   ▼
[1b] Pre-filter (local Qwen via Ollama)     drop test/vendored/generated, cluster true duplicates, summarise the function
   │
   ▼
[2]  Clef-flash confidence                  P(exploitable), P(needs_context): a classifier, not a chat model
   │            │
   │            └─ low  → LOW_PRIORITY (logged)        high + simple + allowed category + sanity check → DIRECT_REPORT
   ▼
[3]  Hypothesis agent                       read_file · grep_repo · find_definition · find_callers  (+ RepoMap structure)
   │      Qwen for simple, high-confidence findings; otherwise GPT-5.6 Luna; weak local answers escalate
   ▼
[4]  Verification agent (GPT-5.6 Sol)       tries to REFUTE: confirmed | refuted | inconclusive
   │        inconclusive → its specific question goes back to [3]; at most 3 rounds; then INCONCLUSIVE is reportable
   ▼
Verified JSON → [5] Jinja2 → HTML · Markdown · SARIF · JSON
```

RepoMap is the intelligence and navigation layer throughout: parsing, symbols, the call graph and endpoint facts name the
function around a finding, supply the structural context the agents read, and back the four tools. RepoMap does not scan the
whole repository with an autonomous agent here; that older engine is kept for research (see *Two modes*).

## Run it

```bash
repomap triage doctor                                  # what is installed / configured / missing
repomap security ./repo --agentic                      # the pipeline; reports land in ./repo/.repomap/triage/<run-id>/
repomap security ./repo --agentic --run-id nightly --max-investigations 40
repomap security ./repo --agentic --run-id nightly     # after a crash: resumes at the last completed step
repomap triage scan ./repo                             # scanners only, normalized findings JSON (no AI)
repomap security ./repo --agentic --history            # also scan git history for secrets (Gitleaks git mode + native rule)
repomap eval coverage                                  # detection recall on the labelled fixtures (no AI)
```

The scanner stage runs Semgrep, Bandit, Gitleaks, Checkov and RepoMap's native engine (`--scanners` selects). Every engine's status,
raw count and normalized count are recorded in the run's `scanner_report`, and a scanner that failed or ran but saw nothing is named in the
run's notes. What each engine covers, what the pre-filter may drop (and the machine-readable reason), how duplicates are merged and how to
measure coverage are in [detection-coverage.md](detection-coverage.md).

`--agentic` refuses to start unless a hypothesis model and the verifier are available, and says which are not. It never
substitutes another model. Without Clef or Qwen it still runs (every finding is investigated; the pre-filter keeps weak-signal
paths), and says so.

## Configuration (`repomap.triage.yaml`, `~/.repomap/triage.yaml`, or `--triage-config`)

```yaml
models:
  prefilter:    {provider: ollama, model: qwen2.5:7b}
  confidence:   {provider: clef,   model: clef-flash-9b}
  hypothesis:
    primary:    {provider: openai, model: gpt-5.6-luna}
    fallback:   {provider: ollama, model: qwen2.5:7b}
  verification: {provider: openai, model: gpt-5.6-sol}
thresholds:
  clef_low:  null        # unset until calibrated: see below
  clef_high: null
  max_verification_rounds: 2
  max_investigations: null
  max_run_tokens: 2000000   # hosted-model tokens for the run; see Cost controls
```

Environment overrides: `REPOMAP_{PREFILTER,CONFIDENCE,HYPOTHESIS,HYPOTHESIS_FALLBACK,VERIFICATION}_{PROVIDER,MODEL}`,
`CLEF_LOW_THRESHOLD`, `CLEF_HIGH_THRESHOLD`, `REPOMAP_SEMGREP_CONFIG`. Providers: `ollama`, `openai` (also serves a Portkey key),
`anthropic`, `clef`, `claude-code` (see below) and `none` (the stage is off). Terra, Claude Opus and others are a config change, not a code change. A run is tied to its configuration:
resuming with a different model layout is refused rather than mixed.

Semgrep rules default to `registry`: `p/default`, `p/secrets`, `p/security-audit` and the packs for the repository's languages,
downloaded by RepoMap into `~/.repomap/semgrep-cache` and given to Semgrep as local files with metrics off. `local` uses the bundled
pack; a path uses your rules. Override with `--ruleset` / `--semgrep-config` or `semgrep_config`. See
[external-scanners.md](external-scanners.md#semgrep-rule-packs) for the cache and the offline fallback.

### On a Claude subscription (`provider: claude-code`)

`claude-code` runs each model call through the Claude Code app (`claude -p --output-format json`), so a run draws on a Claude
subscription instead of a pay-per-use API key. Example: [`docs/ci/repomap.triage.claude-code.yaml`](ci/repomap.triage.claude-code.yaml).

* **Setup:** install the app (`npm install -g @anthropic-ai/claude-code`; `REPOMAP_CLAUDE_BIN` names another binary) and set
  `CLAUDE_CODE_OAUTH_TOKEN`, created with `claude setup-token`. In CI it is a secret. When the token is set, `ANTHROPIC_API_KEY` is
  removed from the app's environment so the call is not billed to an API key instead.
* **Local env file:** instead of exporting the token, copy [`.env.example`](../.env.example) to `.env.local` in the RepoMap checkout
  (gitignored) or to `~/.repomap/.env`, fill it in and `chmod 600` it. `REPOMAP_ENV_FILE` names another file. A variable set in the
  shell wins, and a `.env` in the repository being scanned is never read.
* **Models:** `sonnet`, `opus` or a full model id, passed to `--model`.
* **Isolation:** every built-in tool, MCP server and slash command is off (the app only answers; RepoMap's own read-only tools do
  the investigating), and it runs in an empty temporary directory with only user settings loaded, so the repository under review
  cannot supply CLAUDE.md instructions, hooks or settings. Secrets are redacted before the prompt leaves, as for any hosted model.
* **Accounting:** token counts come from the app's own report, so `--token-budget` keeps working. The app adds its own system
  overhead (about 1,800 input tokens per call, mostly prompt-cached), which counts against the budget.
* **Limits:** a spent subscription limit stops that stage for the rest of the run (reported, never treated as clean); a refused or
  missing token stops it at preflight.
* `provider: none` turns a stage off (here the local pre-filter and the Clef score).

## Cost controls

An investigation is bounded on every axis; none of the limits changes *what* is analysed, only how much one analysis may spend. All are
`thresholds:` keys (see `Thresholds` in `repomap/triage/config.py`) and none ties a run to its budget, so a stopped run can be resumed with
a larger one.

| Control | Key (default) | Effect |
|---|---|---|
| Run budget | `max_run_tokens` (2,000,000; `--token-budget N`, 0 = unlimited) | hosted-model tokens for the whole run. Before each NEW investigation the pipeline checks the remaining budget against the measured average cost; when it cannot cover another it stops starting new ones, saves state, and marks the rest `INCONCLUSIVE` with `budget_exhausted: ...` (run note `BUDGET EXHAUSTED`). Raise it and re-run with the same `--run-id --retry-failed` to continue; finished work is not repeated. |
| Finding budget | `max_tokens_per_finding` (120,000), `max_model_calls_per_finding` (24) | one hard finding cannot drain the run: it ends `INCONCLUSIVE` (`budget_exhausted`) and the run goes on |
| Tool budgets | `tier_tool_calls` (tier 0: 2+2, 1: 5+3, 2: 8+4, 3: 10+6 hypothesis+verifier), ceilings `max_hypothesis_tool_calls` (8), `max_verifier_tool_calls` (6) | set by the finding's complexity tier |
| Turns, rounds, retries | `max_hypothesis_turns` (8), `max_verifier_turns` (8), `max_verification_rounds` (2), `max_verifier_attempts` (2) | the inconclusive loop is one targeted re-look; only transient provider errors, malformed replies and reasoning-budget exhaustion are retried, a budget stop never is |
| Context | `max_read_lines` (100), `max_tool_result_chars` (3,500), `max_verification_evidence` (8) | windows, never whole files; the verifier gets a compact evidence packet |

**Complexity tiers** (`tiers.py`, deterministic, no tokens): 0 = the finding is its own evidence (secret, committed file, exact insecure
setting); 1 = a local code issue (the flagged function is itself a handler); 2 = a flow across functions or files; 3 = access control,
business logic, multi-service behaviour. The tier sets the tool budgets and the first model: tier 0 is tried on the local model and
escalated when its answer is weak (`local_first_tiers`); an optional cheaper hosted model (`models.hypothesis.simple`) serves tier 0/1; tier 2/3
and `critical` findings (`escalate_severities`) go straight to the primary model.

**The hypothesis agent** must state a plan with its first tool calls, is told the stop conditions (strong evidence either way, control
present, source or sink unreachable, test/demo code, evidence unobtainable within budget) and its tool budget, and ends the investigation
when the budget is spent. **Repeated questions are not re-asked or re-sent**: a per-run cache (`ToolCache`) answers `read_file` windows,
definitions and callers once for every investigation, and a call repeated within one investigation gets a one-line note. A targeted re-look
after an inconclusive verdict is sent only the verifier's question and the earlier claim, not the function and structure again.

**The verifier** receives a compact packet (claim, attack path, at most 8 ranked evidence items, uncertainties, key locations) and never the
investigator's transcript. A verifier that spends its tool budget without deciding returns `inconclusive` naming what is missing.

Every model call, tool call, cache hit, retry and token is recorded per finding and stage (`FindingAnalysis.cost`) from the provider's
reported usage, so the end-of-run summary (`repomap security --agentic` prints it; it is also in `triage-report.md` and
`triage-metrics.json` under `usage`) is exact and survives a resume.

## Precision: fewer findings that are not real

A manual review of a deliberately vulnerable LLM training application found the first report's problems were mostly *context*, not code: rules for a framework the project does not use,
forms that do render their token, the same flag listed ten times, and exercises of an intentionally vulnerable project presented as defects.
What is done about each (`precision.py`, `report.py`):

| Problem | Remedy | Where it shows |
|---|---|---|
| A rule written for another framework (a Django CSRF rule on Flask templates) | decided from the rule's own namespace against the repository's imports and dependencies; removed before any model with `drop_reason: FRAMEWORK_MISMATCH` | `precision_drops`, the finding's `prefilter.reason` |
| The control the rule says is missing is right there (`hidden_tag()`, a CSRF token beside the form) | same file, within 25 lines: `GUARD_PRESENT` | same |
| A CSRF rule filed as a "secret" because its id contains "token" | the categoriser checks CSRF before secrets | category |
| The same defect found by several rules, or in ten files | rule-family dedup (see detection-coverage.md); repeatable defects (debug flag, bind-all, missing timeout, SRI, root container, unpinned action ...) are reported once with every location | report entry "(N locations)" |
| Exercises of an intentionally vulnerable project reported as bugs | `detect_repo_context` recognises such a project (its README says so **and** its name or layout agrees); both agents are told; the verifier may mark a confirmed flaw `by_design` only when the flaw is the exercise itself. Debug consoles, bind-all against the project's own instructions, real credentials in history and supply-chain gaps are not by design | separate "Intentional by design" section, excluded from the confirmed count and from SARIF |
| A finding with no verdict because the verifier failed | listed apart as "Not verified", never mixed with real findings; `--retry-failed` re-runs it | separate section |
| The most severe finding lives only in git history | git history is scanned by default in agentic mode (`--no-history` or `history: false` to skip) | scanner report |

`by_design` is the one judgement here made by a model; everything else is deterministic and carries its reason.

## Attack-surface hypotheses (additive, off by default)

Scanners report what their rules match. With `attack_surface.enabled: true` (or `REPOMAP_ATTACK_SURFACE=1`) RepoMap's own surface map
(`sast.surfaces.build_surfaces`) also nominates places for the hypothesis agent to examine, so a vulnerability no rule describes can still
be found. Nominations are ordinary findings with `scanner="attack_surface"` and `origins=["attack_surface"]`; they pass through the same
filtering, deduplication, Qwen pre-filter, Clef triage, hypothesis agent, verifier and report. Nothing is handed the repository:

1. only sinks and endpoints in the configured categories, at or above `min_risk`, outside tests and vendored code are considered;
2. a sink counts only if something external reaches it (a data-flow path ends there, or its function is a request handler or is called
   from one, or it reads attacker input);
3. candidates are ranked (taint evidence, reachability, absence of a guard, RepoMap's risk) and cut to `max_attack_surfaces`, with at most
   `max_per_file` from one file; at investigation time `max_hypotheses`, `max_per_category` and `token_budget` apply, and every nomination
   beyond them is reported with the reason, never dropped.

The agent is told no scanner reported the location and that "no vulnerability here" is a valid answer (`refuted_by_agent`, recorded as
`verification_status: no_hypothesis`, not reportable, no verifier call: there is no claim to refute). Any claim it does make goes to the
verifier. If a scanner also reported the same issue the two are one finding (same file, rule family, overlapping lines): the scanner's report is
the primary, the nomination is kept in provenance and the finding's `origins` is `["scanner", "attack_surface"]`. The run metrics
(`origins`) separate scanner-only, attack-surface-only and overlap, and what became of each. Nominations never take the direct-report path.

```yaml
attack_surface:
  enabled: true
  max_attack_surfaces: 40
  max_hypotheses: 12
  max_per_category: 4
  max_per_file: 3
  min_risk: 3
  token_budget: 300000
  categories: [sql, command_injection, ssrf, file_path, deserialization, xss, authorization, authentication]
```

## AI discovery (off by default; `--discovery`, `discovery.enabled`, or `REPOMAP_DISCOVERY=1`)

Scanners find what their rules describe. AI discovery (`repomap/triage/discovery.py`) also asks the hypothesis model to audit the code
directly, with no scanner pointing at it, and hands every claim to the verifier like any scanner finding.

- **Audit units** come from RepoMap's index. A function is a unit when it is an entry point (an HTTP endpoint, an agent or MCP tool, a
  queue consumer, a webhook, a GraphQL resolver or a background job), runs a dangerous call itself or one call away (SQL, a process, a
  file, the network, deserialization, eval, a template), is a trust boundary (an authorization or validation check), takes a tenant or
  owner id, builds SQL, or says it is read-only. Units are scored by those signals and audited riskiest first.
- **Checklist.** Each unit is checked against the items of OWASP Top 10 (2021), OWASP Top 10 for LLM applications (2025) and the CWE
  Top 25 that apply to what it does, plus six logic checks scanners miss: fail-open authorization, an optional tenant filter, a regex
  query allowlist, quoted identifiers compared, a "read-only" tool that writes, and a caller-controlled id used without an ownership check.
- **Cited proposals.** Each proposal must give a file, a line and a verbatim quote. A quote that is not in the file within three lines
  of the cited line rejects the proposal; the count is in `discovery_metrics.rejected_citation`.
- **Verification.** An accepted proposal becomes a finding (`scanner` and origin `ai_discovery`) in `VERIFICATION_PENDING`, with the
  proposal as its hypothesis. The verifier confirms, refutes or asks for more, as for any finding.
- **Merge.** A proposal at the same place (same file, within three lines) and of the same kind (CWE, category or rule family) as an
  existing finding is folded into it. The finding's `engines` and `origins` then list every engine that reported it.
- **Cost.** The stage spends at most `discovery.max_share` (default 0.5) of the run's token budget. A unit's answer is cached in
  `~/.repomap/discovery-cache` (or `REPOMAP_DISCOVERY_CACHE`), keyed by the hash of its code, its callees' code, the checklist version
  and the model. Progress is saved per unit in `<run>/discovery.json`, so a stopped run continues with the same `--run-id` and does not
  pay again for finished units.
- **Scope.** With `--changed-since`, or in `pr-check --discovery`, the stage audits the functions whose lines changed and the functions
  that call them. A full run audits every unit, up to `discovery.max_units` (default 60, or `--discovery-max-units`).

```yaml
discovery:
  enabled: true
  max_units: 60
  max_share: 0.5
  cache: true
```

### Confirmed, no action (`CONFIRMED_NO_ACTION`)

The verifier may confirm a gap and say it needs no change: the risk is accepted in a comment or document it opened, or a control it
opened elsewhere compensates. It then answers `"action_needed": false` with a `no_action_reason`. The finding is
`CONFIRMED_NO_ACTION`: reported in its own section with the reason, never in the main list, and it never fails a build. Every
other status is unchanged.

## Accuracy rules

- **Severity comes from the verified impact.** A confirming verifier states `severity` and `impact` from what it checked: who can
  reach the code, what they gain, and what limits it. That becomes the finding's severity. The scanner's (or proposal's) severity is
  kept as `scanner_severity`, and the report shows both when they differ.
- **Every undecided finding says why.** `INCONCLUSIVE`, `UNVERIFIED` and `NEEDS_REVIEW` findings carry `inconclusive_reason`. It is
  the infrastructure failure, the refutation that did not hold, or the verifier's open question after its last round.
- **Severe findings get more effort.** A critical or high finding gets `thresholds.high_extra_rounds` (default 1) more verification
  rounds. Its per-finding token and model-call caps are multiplied by `thresholds.high_budget_multiplier` (default 1.5).
- **Lower-trust sources.** Values read back from the database (`fetchone`, `.objects.get`, `find_one`, ...) are taint source
  `stored-data`. A flow from one is a second-order lead capped at medium. Configuration values (`ConfigParser`, `config.get`, a YAML
  or TOML file) are `config-value`, which is operator-set and reported low, as environment variables are.
- **Authentication above the handler is recognised** (`repomap/router_auth.py`, Python), so these routes are not reported as
  unauthenticated:
  - Flask `before_request` hooks that reject;
  - FastAPI and Starlette auth middleware;
  - `APIRouter(dependencies=[Depends(...)])`, `FastAPI(dependencies=...)` and `include_router(..., dependencies=...)`;
  - `Depends(...)` in a route's signature;
  - Django's `LoginRequiredMiddleware`.

  An app-wide guard covers the routes of its own service (the parent of its top Python package), never agent tools or consumers.
  Authorization (may this caller act on this resource) is still checked per handler.
- **Notices with no consequence on their own** (Bandit B101 `assert`, B110 `try/except/pass`, B112 `try/except/continue`) are
  logged as `LOW_PRIORITY` with the reason and are not investigated.
- **Redaction** also covers quoted keys (`"api_key": "..."`, `{'password': '...'}`) and quoted values with spaces. References to
  code (`os.environ["X"]`, `get_token()`) are left readable.

## Lifecycle and persistence

`SCANNER_FOUND → PREFILTERED → CLEF_SCORED → HYPOTHESIS_PENDING → HYPOTHESIS_CREATED → VERIFICATION_PENDING →
CONFIRMED | REFUTED | INCONCLUSIVE | UNVERIFIED | NEEDS_REVIEW`, plus `DIRECT_REPORT`, `LOW_PRIORITY` and `DROPPED`. Every transition is written to
`<run>/findings.json` and `<run>/analyses/<id>.json` (atomic writes) after each stage and after every hypothesis and verification
round, so a crash costs at most one step. `run.json` records the stages completed, the configuration fingerprint, the scanner
report and every stage's metrics; `clef_decisions.jsonl` logs every confidence decision for threshold calibration.

## The rules that are enforced in code, not left to the prompt

* **Secrets never leave the machine.** Gitleaks runs with `--redact=100`; the adapter measures the secret's *shape* (length,
  entropy, character classes) from the source line and stores only those numbers. Every prompt bound for a non-local model is
  redacted again by the client, whatever the caller did, and the rendered report gets a last pass.
* **A hypothesis needs evidence.** At least one valid tool call, and every cited file, line range and quote is checked against
  the file on disk; unverifiable evidence is dropped and disclosed; none left means the hypothesis is invalid.
* **The verifier has to attack.** It needs a tool call of its own before any verdict; `confirmed` needs evidence that verifies;
  `refuted` needs verified counter-evidence that is relevant to the finding and answers the established condition (see
  "Verification logic v2"), otherwise it is downgraded to `inconclusive` (`NEEDS_REVIEW` on the last round); `inconclusive` must name
  what is missing. If no verdict could be obtained at all the finding is `UNVERIFIED` with the reason, never `CONFIRMED`.
* **A weak local answer is never accepted silently.** Qwen serves only a finding that is simple and high-confidence under a
  *calibrated* threshold, and its answer is accepted only if schema-valid, evidenced, confident enough and not tool-call-sloppy;
  otherwise Luna redoes it and the record says `luna-after-qwen`. Qwen is never the verifier. A follow-up round never uses Qwen.
* **A direct report is not a model's say-so.** Only categories in `direct_categories` (default: secrets) can skip investigation,
  and only after a deterministic check (not a placeholder, long enough, enough entropy, a provider shape or mixed classes).
* **Uncalibrated means investigate.** While `clef_low`/`clef_high` are unset every finding is scored, logged and investigated.
  Clef failing never skips a finding.
* **The report decides nothing.** Templates render the verified JSON only (a test fails if one branches on severity or status).

Every finding records `prefilter_model`, `confidence_model`, `hypothesis_model`, `verification_model`, `fallback_used`,
`hypothesis_route` and `escalated`; the model recorded is the one that actually answered.

## Clef-flash

Clef-flash is a 9B classifier (Apache-2.0, post-trained from Qwen3.5-9B): given a state and typed questions it returns a
probability per option in one forward pass. Here it answers `exploitable` and `needs_context`.

* **Hosted:** Cloudflare Workers AI, `@cf/cloudflare/clef-flash`. Set `CLOUDFLARE_ACCOUNT_ID` and `CLOUDFLARE_API_TOKEN`.
  **This client has not been run against the live service** (no credentials were available when it was written): it is tested
  against mocked HTTP, its response parser is tolerant, and any shape it cannot read becomes an error that routes the finding
  to investigation. Verify it with `repomap triage eval-clef` before relying on it.
* **Local:** the open weights are 17.8 GB, were tested by their authors on an H200 with torch 2.11 and transformers 5.10.2, and
  need a GPU with roughly 20 GB. Set `CLEF_LOCAL_PATH` to a downloaded snapshot. The loader imports the snapshot's own
  `joint_schema_model.py`: read it first. (It imports only torch and the standard library.)
* Source code in the state is sent to the hosted endpoint (secrets redacted). Use the local backend if that is not acceptable.

## Validation before thresholds are chosen

Two experiments exist so that nothing in the routing is a guess. Both take a labelled corpus (format in
`triage/evaluation.py`; findings from a deliberately vulnerable application whose answers are known are the intended source, and you
build the corpus yourself):

```bash
repomap triage eval-clef  --corpus corpus.json --out clef.json     # precision, recall, FP/FN, calibration per threshold
repomap triage eval-tools --corpus corpus.json --candidate ollama:qwen2.5:7b --out qwen-tools.json
```

`eval-clef` prints a threshold table and AUROC/Brier/ECE, and *suggests* thresholds with the sample size beside them; it never
writes a setting. `eval-tools` runs the hypothesis agent over simple, cross-file and dataflow findings and reports tool-call
success rate, invalid arguments, schema failures, calls per finding and successful-investigation rate; a model is acceptable as
the Step-3 model only if every bucket meets the bar.

## What is and is not verified

* **Verified by tests (161 in `tests/test_triage_*.py`):** adapters against each scanner's real JSON and the real
  scanners, normalization, redaction, pre-filter behaviour, Clef routing and the secret sanity check, the four tools, the agent
  loops and their rules, escalation, the inconclusive loop and its round limit, persistence and crash-resume, Jinja rendering,
  the CLI, and eight end-to-end scenarios (secret, SQL injection, a false-positive pattern, cross-file injection, an
  authorization flaw, unreachable code, a sanitizer, an ambiguous finding) driven by scripted models.
* **Not verified by tests:** that a real model behaves like the scripted one. The scenario tests prove the pipeline's mechanics
  and its evidence checking, not model accuracy. That is what the live runs and the two experiments are for.
* **Not yet run:** the Clef experiment (needs credentials or a GPU and a labelled corpus), the tool-calling experiment, and a
  full benchmark. No Clef threshold has been chosen.

## Two modes, never mixed

`security --agentic` is this pipeline. `security --agentic --research` and `repomap benchmark sast` run the earlier autonomous
engine (an agent explores the whole repository; see `docs/agentic-sast.md`), including its `--blind` mode. Their scores answer a
different question (what can an AI find unaided) and must not be compared with the pipeline's.

## Verification logic v2 (`VERIFICATION_LOGIC_VERSION = "2"`)

A review of a saved run on a deliberately vulnerable application found four wrong verdicts: a credential in git history "refuted" because the file is not in the
working tree, a debug console accepted but waved through as "by design", a bind-all listener "refuted" because the project is a lab,
and a `curl | bash` in a Dockerfile "refuted" by generic reasoning. The fixes:

* **Deterministic facts (`triage/facts.py`).** For four families the program reads the repository itself: `debug-console-exposed`,
  `bind-all`, `remote-script-executed` (the Dockerfile line, with continuations joined, and whether a checksum/signature is in the same
  command) and `history-secret` (`git log --all --diff-filter=A/D -- <path>`, `git cat-file -e <commit>:<path>`). A fact states a
  condition and its risk, plus what it does *not* establish. It never produces a verdict. The agents are shown it; a refutation must answer it.
* **Credentials in history are asked of git, not of an agent.** The agents' tools read the working tree. If git confirms the path was
  committed the finding is a `DIRECT_REPORT` with the commits, and the report says liveness was **not** assessed. If git cannot confirm
  it, the finding is `NEEDS_REVIEW`: not confirmed, not dismissed.
* **A refutation must be inspectable.** It needs `counter_evidence` (file, lines, quote), `contradicts` (what in the hypothesis it
  contradicts) and `why_safe` (why the impact does not apply). Every reference is checked against the repository: nonexistent files, wrong
  lines, quotes that are not there, the vulnerable line itself, documentation (for exposure families), files nobody opened and the
  finding does not concern, and reasons that only describe the project's purpose ("lab", "intentionally vulnerable", "for training") are
  rejected. If nothing survives, or nothing addresses an established fact, the status becomes `inconclusive` and, if the last round ends
  that way, `NEEDS_REVIEW`. A refutation that fails is never turned into a confirmation.
* **`by_design` cannot rescue** a debug console, a bind-all listener, a history secret or a remote script: those families are not
  eligible, and the claim is recorded as rejected.
* **Distinct states.** `INCONCLUSIVE` = the verifier genuinely could not decide. `UNVERIFIED` = no verdict was obtained (no model, outage,
  quota, budget, cap). `NEEDS_REVIEW` = a refutation was attempted but its evidence did not hold up. All three are reportable and none is ever
  counted as clean.
* **Grouped locations** are not individually verified. The row carries a note saying which location was investigated and how many were not.

### Saved runs

A completed run is never rewritten. To re-investigate with corrected logic use a **new run id**, or resume the old one explicitly:

```bash
repomap security <repo> --agentic --run-id <old> --retry-failed          # redo UNVERIFIED work only; nothing else is repeated
repomap security <repo> --agentic --run-id <old> --rerun family:flask-debug-enabled,state:REFUTED
repomap security <repo> --agentic --run-id <new> --only family:secret-in-history,family:curl-pipe-shell
```

`--rerun` selectors: `id:`, `family:`, `state:`, `file:`, `rule:`, `scanner:`. The old verdict moves to the finding's `superseded` list
(with its logic version and cost), is never reused, and deterministic facts are kept. Verdicts made by older logic are flagged
`stale_verdict` in the report and listed in a `STALE VERDICTS` note, but are not re-run unless selected. `--only` records everything
else as `NOT_SELECTED` at no cost.

## Cost profiles, accounting and the verdict cache

### The lean profile (`--profile lean`, or `profile: lean` in the YAML)

The standard pipeline gives every candidate a tool-using hypothesis agent and an adversarial verifier. Measured on a finding-dense, intentionally vulnerable application, that is about 22,600 tokens per candidate,
and most of it is the same system prompt and code re-sent on every turn of a tool loop. `lean` changes how much work a candidate gets, in four ways, and says so in the report:

* **Batched single pass for findings that are their own evidence (tier 0).** A debug flag, a root container, an unpinned action, a committed database: the finding and
  the deterministic checks the program read are the whole story. Up to `lean.batch_size` (5) such findings go to ONE model call that sees each finding, its checks and the
  code around it, with no tool loop. Evidence quotes are verified against the files; a refutation passes the same acceptance rules as the adversarial verifier and is
  accepted only at `lean.refute_min_confidence` (0.8) or above; anything unsettled, malformed or unanswered is escalated to the full pipeline with the open question as its
  starting point. A finding settled this way is marked `single-pass: assessed in one batched model call without tools; not adversarially verified`.
* **Flows still get the full pipeline.** Tier 1+ findings (an injection, SSRF, XSS) need their callers traced, which a pass without tools cannot do. In a measured run the
  single pass confirmed an `os.execv` call that the tool-using verifier had refuted (no caller, fixed arguments), so `lean.tiers` defaults to `[0]`.
* **High-severity confirmations are still verified adversarially** (`lean.adversarial_min_severity`, default `high`): the single pass writes the hypothesis, the verifier
  attacks it.
* **A run budget that is the point.** `profile: lean` sets `max_run_tokens` to 300,000, a per-finding budget of 40,000 tokens / 12 model calls / 14 tool calls, one
  verification round, shorter system prompts (`compact_prompts`) and smaller tool budgets, wherever you have not set them yourself. The run spends the budget on the
  highest-value work first; what it cannot reach is reported `UNVERIFIED`, never clean. One investigation is also capped at its share of what the run has left, so a
  late investigation cannot overshoot the budget.

### Budgets (all optional; 0 / unset = off)

`thresholds.max_tokens_per_finding`, `max_model_calls_per_finding`, `max_tool_calls_per_finding`, `max_hypothesis_turns`, `max_verifier_turns` (steps),
`max_run_tokens`, `max_pr_tokens` (applies only to a scoped, pull-request run), `max_run_seconds` (no new investigation starts after it). A finding that hits a budget keeps
its evidence and is reported `UNVERIFIED` with the reason.

### Accounting

Every provider call is appended to `<run>/usage_calls.jsonl`: stage, finding (or batch), configured and served model, input / output / cached-input tokens, seconds, attempt
and outcome (`ok`, `invalid`, `empty-budget`, `provider-error`). Retries and failures are included. `metrics["accounting"]` summarises it per stage and per candidate (tokens,
calls, p50 / p95 seconds); local-model calls are marked `local` and never counted as hosted. `cached_in` is the provider's own figure, or `None` when the provider does not
report prompt-cache use: nothing is estimated. The final report is rendered from a template and uses no model. `metrics["funnel"]` gives the candidate count after each filtering
stage.

### The verdict cache (`cache.enabled`, on for `lean`; `cache.dir` to share it)

A finished model verdict (CONFIRMED, REFUTED, NEEDS_REVIEW, genuinely INCONCLUSIVE) is stored with the SHA-256 of every file it depended on (the flagged file, every file cited as
evidence, every file an investigation opened). A later run reuses it only if the finding, the code shown to the model, those file hashes, the models, a hash of the prompts, the
verification-logic version, the non-budget thresholds, the profile and the repository's detected purpose are all unchanged. UNVERIFIED is never cached, `--rerun` bypasses the
cache, and a reused verdict is marked in the report and counted separately from fresh spend.

### Pull requests: diff first, follow the flow

A scoped run (`--changed-since`) reports the findings in the changed files and also keeps a finding whose sink is in untouched code when its source-to-sink path crosses a changed file
(`scope_reason` on the finding). The agents can read any file, so unchanged callers and configuration are fetched on demand. A whole-repository scan remains the separate baseline.

### Recall check against a reviewed benchmark

```bash
python -m evaluation.reference_recall --run-dir <.../triage/run-id> [--run-dir ...] --truth <ground-truth.json> --benchmark <name>
```

`--truth` is a ground-truth file you supply with the reviewed findings of the repository the run scanned (format in `docs/evaluation.md`);
`<name>` is the benchmark inside it. Matches each reviewed reference finding by location and rule family (no model) and reports SETTLED / HELD / WRONGLY_DISMISSED / FILTERED / NOT_REPORTED, plus what a Clef cutoff
at each threshold would have lost. No confidence cutoff is applied by default: Clef thresholds stay uncalibrated until there is enough labelled data.

### Token efficiency (second round)

Measured on a full-repository run: input is about 93% of hosted tokens, and the first message of every investigation was re-sent on every turn. These controls act on that.

* **Compact first message** (`compact_prompts`, on in `lean`): a one-line-per-tool catalogue, a shorter repository-purpose paragraph that keeps the by-design rule, and only the scanner metadata an
  investigation uses (the advisory prose of native rules stays in the report). Measured on the investigated findings: the hypothesis first turn about 37% smaller, the verifier's about 33%.
* **Evidence ledger** (`evidence_ledger`, on in `lean`): every tool result is rewritten to carry only what the model has not been shown (lines already in the opening or an earlier read, search hits
  already returned, an answer equal to an earlier one), with line numbers preserved so cited evidence still verifies. A turn that taught nothing is "stale": after `stale_turns_limit` (2) the agent is told to
  answer, and if it asks for more it is stopped: the finding is `UNVERIFIED` (hypothesis) or `INCONCLUSIVE` (verifier) with its evidence kept. The exact amount withheld is recorded.
* **Reserved-token budget:** a hosted request first reserves its estimated tokens (the prompt at 3.5 characters per token plus the expected reply) against the run budget and is not sent if the reservation
  would cross the limit; when it returns, the reservation is released and the provider's own count is booked. In-flight requests count, so concurrent investigations cannot jointly cross the limit by more than the
  difference between estimate and actual usage, which is reported (`overshoot`, `actual_over_estimate_total`). Requests refused before sending are counted (`requests_denied`).
* **Hypothesis cache:** a stored hypothesis is reused when the finding, the code shown, the dependency file hashes, the investigating model, its prompts and the investigation settings are unchanged, even if
  only the verification model or logic changed: then only the verification is redone.
* **Tier-1 flows in `lean`:** the single pass proposes a verdict (with RepoMap's caller/callee facts in the prompt) but a confirmation always goes to the tool-using adversarial verifier and a refutation is never
  accepted without tracing (`lean.tool_verified_tiers`).
* **Accounting:** `usage_calls.jsonl` also records each request's reservation and the run's tokens used and in flight; `metrics["accounting"]` adds the budget block and the unresolved findings counted by reason.
* **Benchmark:** `python -m evaluation.token_benchmark --repo <checkout> --truth <ground-truth.json> --benchmark <name> --out <dir>` runs one clean benchmark (new run id, empty cache directory, one model layout) and writes `summary.json` and `summary.md`,
  including whether the run is COMPLETE (no finding left unverified by a quota or the budget) and the outcome for each reference finding in your ground-truth file.
