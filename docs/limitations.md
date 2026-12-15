# Limitations

A single, canonical list of what RepoMap does not do. Individual docs note
caveats specific to their layer (`docs/taint-analysis.md`, `docs/memory.md`);
this page pulls them into one place, plus the limitations that apply to the
platform as a whole. If a decision hinges on one of these, read the source
file/line the finding points at — every claim RepoMap makes is evidence-
backed, but evidence-backed is not the same as proven.

## Static analysis, in general

- No dynamic execution, no runtime instrumentation, no fuzzing. Nothing here
  observes the program actually run — everything is inferred from source.
- Reflection, dynamic dispatch, `eval`/code generation, macros, and metaprogramming
  are out of scope for the taint engine; a flow through one of these is invisible.
- A finding is a **lead with evidence**, not a proof of exploitability. Runtime-
  only conditions (feature flags, environment-specific config, request context)
  can make a reported flow unreachable in practice, or make an unreported one
  reachable — a human reviewer closes that gap, not the tool.

## Taint engine (`docs/taint-analysis.md`)

- Intra-procedural precision only; inter-procedural chaining is shallow (≤3
  hops) and positional — keyword/spread arguments, overloads, and higher-order
  functions all reduce precision.
- No type inference (`obj.method()` with an unknown `obj` type doesn't chain),
  no alias analysis, no container/field sensitivity beyond identifier text.
- Sanitiser recognition is pattern-based: a custom validator RepoMap doesn't
  recognise causes a false positive; code that merely *looks* like a sanitiser
  but isn't effective causes a false negative.

## Rule engine (`docs/security-rules.md`)

- `missing-authorization` requires a parameterised route + a detected resource
  lookup + zero detected authz points on the handler — a lead for review, not a
  proven IDOR. A custom/unrecognised auth framework can false-positive here.
- Framework auth/route detection covers common decorators/middleware; a bespoke
  scheme may go undetected, again surfacing as a false "missing authorization."
- CWE/OWASP/NIST/MITRE mappings are populated only where a clean, widely-agreed
  fit exists — several rules deliberately leave one or more blank (see
  `docs/security-rules.md`'s mapping table) rather than force a misleading one.
- `sqli-credential-exposure` (`repomap/schema.py`) only recognises a
  credential-shaped column declared in an inline `CREATE TABLE` string literal
  — an ORM model class (SQLAlchemy `Column(...)`, Django
  `models.CharField(...)`) or a schema defined only in a separate migration
  file is invisible to it, so a real "SQLi can reach a credentials table" risk
  can go unflagged in ORM-heavy codebases even though the underlying `sqli`
  finding itself still fires.
- A SQLi finding built from string interpolation whose interpolated value is
  itself a method call, not a request parameter (e.g. a config-derived table
  name), still fires — the taint engine sees "dynamic SQL construction," not
  whether that specific value is ever attacker-reachable (no inter-procedural
  resolution that deep). Confirmed live scanning a real public repo
  (a vector-store helper in a large Express application): a query built from
  `` `SELECT COUNT(id) FROM "${VectorStore.tableName()}"` `` fires as `sqli`,
  and `tableName()` is almost certainly an admin-configured value, not
  per-request user input. A real finding to review, not a proven exploit.

## Hardcoded-secret scanning (`repomap/secrets.py`)

- Regex + Shannon-entropy over raw file bytes, with two filename/path skips
  added after real false positives were found scanning a large open-source
  chat application: an `.env.example`-shaped filename,
  and a file under a `locales/`/`i18n/`/`lang/`/`translations/` directory
  (a translated UI field label containing "password" was matching the
  `password-assignment` pattern). **Both skips are filename/path-based, not
  content-aware** — a real secret genuinely committed under either shape
  (an actual leaked key sitting in `.env.example`, or hardcoded inside a
  file that happens to live in a `locales/` directory) is still missed.
  This is the same class of tradeoff as every other heuristic in this
  module, just newly named.
- No suppression for test directories, deliberately — a secret leaking into
  a test fixture is still a real leak, so unlike the two skips above,
  `secrets.py` does not special-case `__tests__`/`tests/` paths even though
  they're a common source of intentionally-fake-but-secret-shaped values
  (confirmed as real false-positive noise in the same scan —
  left unfixed on purpose, reviewed by a human instead).
- **The 600-char line cap only exempts the `private-key` pattern**, added
  after a real JWT service-account config (found comparing RepoMap against a
  manual review of a deliberately vulnerable LLM training application) that
  embeds a full PEM block as one JSON string
  value with escaped `\n` sequences — a genuine ~1900-character single
  "line". Every other pattern still skips a line over the cap, so an
  equally long line carrying, say, an AWS key instead of a PEM block is
  still missed; the cap exists to bound regex cost on minified/huge lines,
  and PEM was the one case worth exempting because `-----BEGIN...-----` is
  a fixed literal, not a variable-cost pattern.
- **`password-assignment` requires a `[:=]` right after the keyword, with at
  most one optional quote in between** — covers both `key = "value"` and
  JSON's `"key": "value"`, but not e.g. YAML's `key:\n  "value"` (value on
  its own line) or a key/value pair separated by more than whitespace and
  one quote.

## Jinja unsafe-output scanning (`repomap/templates.py`)

- **Templates never enter the IR.** `languages.py` recognizes `.html`, but
  there is no template analyzer — `templates.py` reads template files
  directly, as raw text, outside the parse pipeline entirely. It doesn't
  know about template inheritance (`{% extends %}`/`{% include %}`), so a
  `{{ x | safe }}` reached only through an included/extended template that
  itself doesn't literally contain that text is missed.
- **Filter-chain matching is shallow.** `{{ x | trim | safe }}` matches;
  a custom filter that itself performs escaping/unescaping (e.g. a project-
  defined `{{ x | my_custom_unsafe_filter }}` that isn't spelled `safe`) is
  invisible — the pattern is `\| safe\b` specifically, not "any filter that
  disables escaping."
- **The source-tracing hop limit is 3, same function only.** A value that's
  assigned in the caller's own function traces correctly (see the rule's own
  docs); a value built up across a chain that leaves the function (e.g.
  passed through a second helper before reaching `render_template(...)`) is
  reported as "correlated but unproven" (medium confidence) rather than
  missed outright — but the *specific* source is not named, only that one
  couldn't be confirmed.
- **The `render_template(...)` correlation is filename + app-root based**,
  not a proven call-graph edge — see the rule's own section in
  `docs/security-rules.md` for exactly what "app root" means and why
  filename alone isn't enough.

## Repository hygiene (`repomap/repo_hygiene.py`, always on)

- **Extension/filename-based only, never content-aware** — by design (that's
  `secrets.py`'s job), but it means a database file saved without a
  recognized extension, or a compiled artifact for a language other than
  Python/Java (`.pyc`/`.pyo`/`.class`), is invisible to it.
- **One finding per `__pycache__` directory, not per file** — deliberately,
  to avoid drowning a real repo in dozens of near-duplicate rows (a real
  repo in this session's testing had 35 tracked `.pyc` files across 11
  directories). The finding's `file` is the directory, not any one file in
  it, so `evidence`/`file:line` navigation lands on the directory, not a
  specific compiled file.
- **Needs a real `.git` directory** — same boundary as `history_secrets.py`;
  a plain local directory copy (no `.git`) produces no findings and no
  error, just `ran=False`.

## Precision heuristics added after a manual-review comparison on a large Express monorepo

Each trades a little recall for a lot of precision; all are stated so a
reviewer knows what they hide:

- **Environment and CLI-argument sources are treated as operator-controlled**
  (flows demoted to low, kept in Observations). A process that runs with
  elevated privilege on someone else's behalf and reads its config from an
  attacker-writable environment is a real case this under-weights.
- **`JSON.parse`/`json.loads` sources cap at medium.** The engine can't tell a
  local manifest from a network message, so it won't call either "high".
- **Test/fixture/example/docs paths and basenames (`*.test.*`, `*-test-*`,
  `demo.*`) are demoted to low**, not skipped — but a real vulnerability in a
  file that merely *looks* like a test (a production `example.js`) is demoted too.
- **A value made only of letters joined by `_ . : -` (`myclient_authToken`)
  is treated as a name, not a secret.** A diceware-style passphrase is missed.
  A dummy value that is a bare word (`apiKey: "myclient"`) is still flagged —
  nothing generic tells it from a weak real one.
- **Interpolations count as static only if they're a no-arg call, an UPPER_CASE
  constant or `this.<prop>`.** `${someLocalVar}` is still treated as dynamic.
- **`secret-default-in-env-template` can't judge the value** — it flags any
  uncommented secret-shaped variable with a literal, including ones an
  operator is expected to overwrite; medium severity, confidence 0.55.
- **Report grouping is presentation only**: `security.json` still has one
  finding per site; `security.md` merges same-(rule,file) findings and a file's
  Checkov checks.

## Git-history secret scanning (`repomap/history_secrets.py`, `--history`)

- **Targeted, not exhaustive.** Walks `git log --all --diff-filter=A` for
  paths that *look* credential-shaped (`.env*`, `*.pem`/`*.key`/keystore
  extensions, `*credential*`, `*secret*`, `*config*.json`, ...) and scans
  only those blobs with the same `secrets.py` scanner — not every blob ever
  committed. A real secret committed under a filename this pattern doesn't
  recognize (e.g. `data.json`, `notes.txt`) is invisible to it, same
  tradeoff as `secrets.py`'s own filename-based skips.
- **Bounded to 500 candidate (commit, path) pairs** per run, so an arbitrary
  repo's full history never makes `--history` unbounded. A repo with more
  than 500 historical additions of credential-shaped filenames will miss
  whatever falls past that cap (oldest-first, so the earliest-introduced
  ones are covered first).
- **Does not scan renames or content-modified-in-place secrets** — only "A"
  (added) events. A secret introduced via `git mv` from a non-matching
  filename, or one added to a file whose *filename* never matched the
  sensitive-path pattern in the first place, is missed.
- Skips a finding that's byte-identical to what's at HEAD today (that's
  already the live `secrets.py` scan's job) — but a secret that's still
  tracked with *different* content (rotated in place, old value still
  reachable from an earlier commit) is still reported, since the old value
  remains recoverable from history regardless of what HEAD shows now.
- No full-history mode (every blob, not just credential-shaped paths) yet —
  a real, larger follow-up, deliberately out of scope for the bounded,
  predictable-runtime version shipped here.

## External scanners (`--external`) and OSV (`--osv`)

- External scanners run only when explicitly requested, only against local
  files, with `--metrics=off --no-git` — never over the network. Their findings
  keep the engine's own rule id (`engine:rule`) and are merged with RepoMap's
  native findings only on file + category + nearby line; a confidence bump from
  corroboration is capped and never implies proof.
- `--osv` sends `{ecosystem, name, version}` per declared dependency to
  osv.dev, off by default. It answers "is this exact version affected by a
  known advisory," not "is this dependency used in a vulnerable way here."
- **Checkov's open-source ruleset reports no `severity` of its own**
  (confirmed live — every check comes back `"severity": null`), so
  `external/checkov.py` falls back to a small, coarse table (`secrets` →
  high, everything else → medium) rather than the engine's own judgment —
  less signal than Bandit/Semgrep's native severity, which they do report.
- **Checkov's vendor-directory exclusion is name-based, not gitignore-aware**
  (`--skip-path` per directory name, e.g. `node_modules`, `vendor` — see
  `docs/external-scanners.md` for why it isn't one `|`-joined regex) — a
  repo with an unusually-named build/vendor directory can still get scanned
  inside it, unlike RepoMap's own `discover_files`, which is genuinely
  `.gitignore`-aware.
- **`ScanDiagnostic.suspicious` catches "ran but confirmed touching zero
  resources," not every silent-failure shape.** It's computed from a
  tool-confirmed `resources_scanned` count (see `docs/external-scanners.md`)
  that's `None` — and so never trips `suspicious` — for Gitleaks, whose JSON
  output has no such field at all. It also would not catch an engine that
  scans one file out of a thousand and calls it done (a real but partial
  run, not a zero-resource one) — that failure mode still needs a human
  reading the actual finding count against expectations.

## Network access — the complete list

RepoMap performs exactly three kinds of network access, all visible in
their own console output, all opt-in by how you invoke the command — a
plain `repomap security`/`investigate`/`ci` against a local directory
triggers none of them, ever:

1. **`--osv`** (`security --osv`) — sends `{ecosystem, name, version}` per
   declared dependency to osv.dev.
2. **Git remote URLs as a repo source** (`docs/git-sources.md`) —
   cloning/fetching a `path` argument that is itself a git URL instead of
   a local directory. Standard `git` traffic to the host you named, nothing
   RepoMap-specific sent, RepoMap never touches credentials. Dedup on the
   local clone cache is by exact URL string — `https://` and `git@` forms
   of the same repo are cached (and re-fetched) as two separate checkouts,
   not recognised as "the same repo."
3. **`ci --post-comment`** (`docs/ci-integration.md`) — one `POST` per run
   to the GitHub REST API, needs `GITHUB_TOKEN` from the environment
   (never stored, never logged). Missing credentials degrade to an
   advisory skip message, never a failure of the rest of `ci`'s output.

## Semantic memory (`--memory`, `docs/memory.md`)

- The offline `hash` embedder's cosine scores can fall outside `[0, 1]` — it's
  a functional fallback for when `fastembed` isn't installed, not a quality
  baseline.
- Semantic search is a **retrieval aid**, never the source of truth: a fuzzy
  match is never the reason a sink is or isn't reported by the deterministic
  engine.

## Agentic layer (`docs/agent-architecture.md`)

- The LLM (`--llm ollama:<model>` / `--llm api:<model>`) may only re-rank
  candidates and narrate facts it is handed — it can neither add a fact nor
  overturn a validation result. Every "confirmed" hypothesis is re-verified
  deterministically against the underlying findings, with or without an LLM.
- Multi-finding attack-chain correlation (e.g. `llm-agent-attack-chain`) is
  **repo-level co-occurrence, not a proven call-graph path** — it links an
  excessive-agency finding to an injection finding in the same repo, not a
  traced data flow between them. The hypothesis's own `reasoning` states this.
- `investigate --token-budget` caps *cumulative reported token usage*; a
  provider that omits usage data from its response (some self-hosted
  OpenAI-compatible servers) is invisible to the cap until it reports usage on
  a later call.
- `CachingLLM` caches `summarise()` output keyed on (model, objective, evidence
  text) — a byte-for-byte change to the evidence (e.g. one changed line number)
  is a cache miss, not a stale hit; there is no fuzzy invalidation.

### AI-proposed leads (`kind="ai-lead"`)

- **The only place an LLM originates a claim rather than narrating one
  RepoMap already proved.** The guardrail is narrow and specific: a lead
  must cite a real `file:line` (checked on disk) or it's rejected outright,
  and even a validly-anchored one is capped at `open`, confidence `0.2` —
  never `confirmed`. That check proves the *location* is real; it proves
  nothing about whether the LLM's *statement* about that location is
  correct. Treat every `ai-lead` as exactly what its own text says it is: an
  unverified hint from a model, not a finding.
- No dedup against existing findings or other `ai-lead`s — a chatty model
  re-proposing the same file:line across several investigate runs produces
  several separate hypotheses, not one.
- Costs one extra LLM call per investigation whenever a real provider is
  configured (skipped only if the run gathered nothing at all) — factor this
  into `--token-budget` if you're running `investigate --llm ...` at volume,
  e.g. in a loop or from CI.
- Capped at 5 proposed leads per run; a model that proposes more than that
  has its later proposals silently dropped, not queued.

### Dynamic mode (`investigate --dynamic`, `agent/react.py`)

- **Trades coverage for flexibility.** The fixed-plan loop guarantees every
  step of its objective family's template runs; the dynamic loop only
  investigates what the LLM chooses to — a real finding the fixed-plan path
  would surface can be missed entirely if the LLM's chosen tool sequence
  never reaches it.
- **Small/local models struggle with structured tool calls** more than with
  plain narration — verified live against `qwen2.5:0.5b`: it frequently
  guessed wrong argument values (e.g. a category name that doesn't exist in
  the catalog) or drifted into inventing tool names like `get_callers()`
  (with parentheses, as if writing code) instead of the plain name the spec
  asked for. The loop never crashes on this — a bad call becomes an error
  Observation and the loop continues or the step/token budget simply runs
  out — but a small model may spend its whole budget without producing a
  single hypothesis. A larger model is recommended for this mode
  specifically, more so than for narration-only use.
- Cost and latency scale with steps taken (up to the 60-step hard ceiling),
  not a fixed template — a vague objective can burn the full budget before
  stopping.
- No sandboxing beyond the tool allowlist itself: the loop cannot write,
  execute code, or reach the network through a tool call, but a
  hallucinated-but-syntactically-valid call with nonsense arguments is still
  possible (handled: becomes an error Observation, not a crash).
- A location-anchored (business-logic-shaped) hypothesis reaching `open`
  means its cited `file:line`s exist on disk — it does **not** mean the LLM's
  reasoning about them is correct. `open` is "worth a human look," never a
  verified claim.
- **The system prompt got longer** each time this mode gained a capability
  (`hypothesize` with immediate feedback, then investigation-order hints,
  hypothesis updates, and next-evidence-reasoning guidance) — it now
  documents three turn shapes, an `update_id`/`missing_evidence` example,
  and cross-finding guidance instead of the original bare tool-call/stop
  loop. That's sent on **every** turn, so this raises the per-turn
  prompt-token cost of the whole mode, and a weak model's failure mode gets
  *more* room to occur in (more instructions to partially follow), not
  less. The trade is real: better instruction-following (verified live —
  the guidance visibly helped a 0.5B model use `hypothesize` correctly and
  react to its own "insufficient" feedback) at the cost of more tokens
  spent per step, on every step, whether or not the extra guidance was
  needed for that particular turn.
- **Investigation-state memory is exact-match only.** `_investigated`
  dedups on the literal `tool:canonicalized-arguments` string — a model
  that rephrases an equivalent call (different key order the JSON parser
  normalizes away is fine; different argument *values* that mean the same
  thing, e.g. `path_like="orders"` vs `path_like="/orders"`, are not) isn't
  recognised as a repeat and gets dispatched again.
- **`get_investigation_priorities` is a signal count, not a risk score.**
  It sums a handful of binary/half-point signals already used elsewhere
  (id-shaped path parameter, reaches a resource, missing authorization or
  ownership-check, an existing finding in the file) — it has no model of
  actual exploitability, doesn't weight signals by severity, and a
  low-scoring endpoint is "fewer of these particular signals fired," never
  "safe." Nothing enforces that the model actually starts from the top of
  this list; it's advisory, read from the system prompt's suggestion alone.
- **Hypothesis updates require the model to remember and cite the exact id**
  it was told earlier (`update_id`). A weak model that forgets or garbles
  the id just gets a new hypothesis recorded instead (handled gracefully,
  not an error) — the benefit of "one refined lead instead of two
  overlapping ones" only materialises when the model actually uses the
  field correctly, which is model-dependent like everything else in this
  mode. Verified live against `qwen2.5:0.5b`: it did not use `update_id`
  or `get_investigation_priorities` in a short session, consistent with the
  point above about small models and structured fields in general.

## Business-logic flow analysis (`investigate "business logic..."`, `agent/planner.py`)

- **Lead generation only — there is no ground truth.** RepoMap has no model
  of what your business rules should be, so this family (and the dynamic
  loop's location-anchored hypotheses) can never confirm or reject a
  violation — every hypothesis it produces is capped at `open`. It names the
  Auth → Endpoint → Function → DB/external flow shape and the concrete gap to
  check (missing authorization, or when authorization is present, state-
  ordering/idempotency/replay) and stops there.
- Only flags endpoints that reach a **direct or one-hop-transitive** DB
  operation or external-service call (`validator.check_reaches_resource` /
  `check_reaches_external`) — a deeper call chain, or an effect routed
  through a message queue/background job RepoMap doesn't trace, is invisible
  to this family.
- No actual state-machine modeling: RepoMap does not track an entity's
  possible states or valid transitions between them — the flow assembled
  here is a *lead* pointing at where a human (or an LLM in dynamic mode)
  should look for a race condition, replay, or step-skipping bug, not a
  detector for one.
- The three sharper checks (ownership-check, mutation-without-idempotency-
  guard, recovery-without-verification-guard — `docs/agent-architecture.md`)
  are **text-pattern matches against a single handler's own source, nothing
  more**:
  - No cross-endpoint sequencing is verified. Whether a password-reset step
    can actually only run after an email-verification step completed is
    never checked — only whether the reset handler's *own* body contains a
    verification-shaped term. A verified-looking handler that is reachable
    without the earlier step (a routing misconfiguration, a missing state
    check elsewhere) is invisible to this check.
  - No proof a matched "guard" term is load-bearing. A guard keyword sitting
    in a comment, a dead branch, or an unrelated `if` still counts as
    "present" — the same class of imprecision as every other regex-based
    scanner in this codebase (`secrets.py`, `schema.py`), applied here to
    business-logic hints instead of literal secrets.
  - `AuthPoint(kind="ownership-check")` only recognises a call whose own
    name looks ownership-shaped (`is_owner`, `ensure_owner`, ...); an
    ownership check expressed as inline comparison code
    (`if resource.owner_id != current_user.id:`) or as a keyword argument to
    an ORM call (`.filter(owner=request.user)`) is invisible to it —
    `callee_expr` is the call's target only, never its arguments, so a
    check that never appears as a *named call* isn't seen.
  - The keyword lists (mutation terms, idempotency terms, recovery-path
    shapes, verification terms) are deliberately short, English- and
    common-naming-convention-biased, and tuned for a small number of
    high-signal leads over recall — a differently-named codebase can go
    entirely unflagged by these three checks even when the underlying
    pattern is present.

## CI mode (`repomap ci`, `docs/ci-integration.md`)

- Findings are filtered to files the diff touched; a vulnerability introduced
  indirectly (a changed call site reaching an unchanged sink) is only caught if
  the taint engine's own path analysis reaches it — the changed-file filter
  itself does not walk the call graph.
- `repomap ci` is advisory by default (exit 0 regardless of findings) until a
  team opts into `--fail-on`. This is deliberate — see the project brief's own
  maturity model: blocking is earned after the tool proves low false positives,
  acceptable latency, and engineer trust on a given repo, not assumed upfront.
- `--post-comment` posts once per `repomap ci` run — no edit-in-place, no
  dedup against a comment from a previous run on the same PR. Re-running
  `ci` on an updated push adds a new comment rather than replacing the old
  one.

## Evaluation harness (`evaluation/`, `docs/evaluation.md`)

- Precision/recall/FP-rate/FN-rate are implemented; source/sink/call-
  resolution/endpoint-detection/taint-path accuracy and "agent success" are
  still just table rows in `docs/evaluation.md`, not measured.
- Measured against **8 small, hand-labelled fixtures this project wrote
  itself** — precision=1.0/recall=1.0 describes "still behaves the way it
  did when labelled," not "generalizes to arbitrary real-world code." No
  held-out set of real, independently-labelled CVEs exists yet.
- A finding that doesn't match a `labels.json` entry and isn't in
  `expect_absent_rules` counts against precision as an unlabelled false
  positive (the conservative reading of "confirmed-true / all reported") —
  so growing the fixture corpus without updating its labels will make
  precision look artificially worse, not better.
- The pytest gate (`tests/test_evaluation_gate.py`) checks a 0.9 floor, not
  the current 1.0 — intentionally loose, so the fixture corpus can grow
  without every new edge case needing to be perfectly labelled on day one.
  A real regression and "the corpus grew" look identical until someone
  reads the per-fixture breakdown the failing assertion prints.

## Text-rule packs (`web_rules.py`, `iac_rules.py`) and what they cannot see

- They are **pattern and absence leads, not proofs**. `missing-rate-limiting`,
  `missing-security-headers` and `k8s-no-networkpolicy` assert that something is
  *not in the repository*; a gateway, WAF, reverse proxy or platform-level policy
  makes them false positives, which is why they are medium/low with 0.35-0.5
  confidence and state what they searched.
- Regexes over source text are fooled by unusual formatting (a limiter wired up
  through a wrapper with an unrecognised name, a `where` object built in another
  file). Each rule has a positive and a near-miss test in
  `tests/test_web_iac_rules.py`, but they were tuned on one real Express repo.
- **Not achievable this way:** business-logic defects (a `||` fallback that keeps
  a public secret, an approval gate that binds only a tool name), cross-file
  "this sibling lacks the check its neighbours have", and ReDoS through a
  dynamically assembled `RegExp`. On the manual-review benchmark these rules
  were tuned on (see `docs/evaluation.md`) these were the 22 findings still
  missed; the honest deterministic ceiling for a rule engine on that review is
  roughly 40-50%.
- Node/Express/Prisma knowledge is hard-coded in the rules. There is no
  framework-knowledge layer (Nest, Fastify, Django, Rails, Spring) yet.

## Sibling-inconsistency analysis (`siblings.py`)

- **Same-file / same-directory-area only.** The real manual-review findings
  this targets sometimes span genuinely unrelated directories (a cleartext
  field in one model file vs. a bcrypt-hashed one in a sibling model file
  elsewhere) — v1's 2-segment directory scoping does not reach that; it
  catches the narrower "these calls in the same subsystem disagree" shape.
- **No taint model.** A call matching a sink pattern at module scope (a
  config constant built once from `env`/`__dirname`) can be flagged as
  unguarded even though no request data ever reaches it — the population
  comparison has no idea whether the call is even reachable from user input.
- **The guard-verb lexicon is a heuristic, not a catalog.** A repo convention
  that expresses its guard as, say, a call named `okToProceed` will not be
  recognised as a guard, silently reducing the "guarded" count and risking a
  false accusation against every sibling that uses that name. This costs
  recall in one direction and precision in the other, and there's no way to
  know from inside the analyzer which one happened for a given finding.
- **A guard applied one call-frame up is invisible.** `sink_guard_outliers`
  only looks in the same enclosing function; a guard the *caller* of that
  function applies before calling it is not seen.

## Containment-guard demotion is a line-window heuristic, not a proof

`_demote_flows_with_a_nearby_containment_guard` cannot confirm a nearby
`isWithin(...)`/`pathContains(...)` call actually validates the *specific*
value flowing to the sink it demotes — only that a call shaped like one
exists within 30 lines. A guard that validates an unrelated variable, or one
written in a genuinely broken way, demotes a real finding to low just as
readily as a correct one. This is the same class of trade-off as every other
absence/demotion heuristic in this project, stated plainly rather than
implied: it moves a finding out of the top tier faster than a human would
want in the rare case the guard is decorative.

## Adversarial verification is a heuristic pass, not a proof either

`agent/adversary.py`'s deterministic tier is the same window-based
guard-verb search already used elsewhere (`siblings.py`), with the same
trade-off: it cannot confirm a nearby guard actually applies to the specific
value flowing to the challenged location, only that a guard-shaped call
exists nearby. A hypothesis can be downgraded by a guard that protects an
unrelated variable. The LLM tier's downgrade is gated on a grounded
location, but "the location exists" is not "the claimed control is real" —
a model could cite a real file:line that doesn't actually contain what it
claims, and this project does not re-read the cited line's content against
the model's specific claim, only confirm the location resolves. Both tiers
are stated in the evidence trail either way, so a human reading an
investigation record sees exactly what was checked and can verify it
themselves — the goal is a better-triaged lead list, not an infallible one.

## `opt-in-security-check-fails-open` only matches the positive form

`if (!("FLAG" in process.env)) return ...` (negated) is not matched — checked
against a real repo, this shape has BOTH polarities: sometimes it is the same
bug (an early return skips a protective middleware when the flag is unset),
sometimes it is correct, safe code (deny by default, opt into a feature only
when the flag is set). Telling those apart needs understanding what the
branch's return value *means*, not just the shape of the condition, so this
rule deliberately only matches the unambiguous positive form (`"FLAG" in
process.env` directly gating a deny action) and accepts the recall loss on
the negated form rather than risk flagging safe code as vulnerable.

## What's not attempted at all

- Multi-repository correlation is limited to **HTTP/REST service-to-service links** (`repomap
  workspace`, `docs/multi-repo.md`). There is no cross-repo data-flow/taint, identity, or
  GraphQL/WebSocket/Supabase linking, and every single-repo scan (`analyze`, `security`) is
  still scoped to one repository.
- No production-only context (live traffic, feature-flag state, real
  credentials/secrets values, infrastructure topology beyond what's declared
  in-repo).
- No self-improvement from engineer feedback across runs — every run reasons
  from the current repo state and its own evidence, not from a memory of past
  human verdicts on similar findings.
