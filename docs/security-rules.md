# Security rule engine (`rules.py`)

Deterministic predicates over the security context. Each `Finding` carries an
**evidence chain of real `file:line` locations** and a **confidence computed from
evidence** (`confidence.py`), not asserted.

## Rules

Every native rule also carries a one-sentence `impact` (the concrete
consequence if exploited) and, where a clean fit exists, a NIST SP 800-53
control id and a MITRE ATT&CK Enterprise technique id — left blank rather
than forced when there is no widely-agreed mapping (same policy already
applied to `cwe` on `llm-prompt-injection-surface`; see the per-rule comments
in `rules.py` for the reasoning behind each blank).

| rule_id | CWE | OWASP | NIST | MITRE | base severity | trigger |
|---|---|---|---|---|---|---|
| `sqli` | CWE-89 | A03 | SI-10 | T1190 | high | `DataFlowPath` → `sql-execution` |
| `command-injection` | CWE-78 | A03 | SI-10 | T1190 | critical | → `command-execution` |
| `code-injection` | CWE-94 | A03 | SI-10 | T1190 | critical | → `code-eval` |
| `path-traversal` | CWE-22 | A01 | SI-10 | T1190 | high | → `path-traversal` / `file-write` |
| `ssrf` | CWE-918 | A10 | SI-10 | T1190 | high | → `ssrf` |
| `open-redirect` | CWE-601 | A01 | SI-10 | — | medium | → `open-redirect` |
| `xss` | CWE-79 | A03 | SI-10 | T1190 | high | → `xss` |
| `template-injection` | CWE-1336 | A03 | SI-10 | T1190 | high | → `template-injection` |
| `insecure-deserialization` | CWE-502 | A08 | SI-10 | T1190 | high | → `insecure-deserialization` |
| `weak-crypto` | CWE-327 | A02 | SC-13 | — | medium | `SecurityLocation` subcategory `weak-crypto` (no taint) |
| `hardcoded-secret` | CWE-798 | A07 | IA-5 | T1552 | high | `SecretLocation` (regex + entropy) |
| `missing-authorization` | CWE-862 | A01 | AC-3 | — | medium | parameterised route **and** resource lookup in/below the handler **and** zero `AuthPoint` on it |
| `llm-excessive-agency` | CWE-862 | [LLM06:2025-Excessive Agency](https://genai.owasp.org/llmrisk/llm062025-excessive-agency/) (OWASP GenAI/LLM Top 10) | AC-3 | — | high | `langchain-tool` endpoint (a LangChain/`@tool` agent tool — see below) whose handler has an identifier-shaped parameter (`userId`, `pk`, `uuid`, `slug`, ...) **and** zero `AuthPoint` on it |
| `llm-prompt-injection-surface` | *(none — see below)* | [LLM01:2025-Prompt Injection](https://genai.owasp.org/llmrisk/llm01-prompt-injection/) (OWASP GenAI/LLM Top 10) | SI-10 | — | high | a ReAct-style agent-executor construction (`AgentExecutor(.from_agent_and_tools)?`, `initialize_agent`, `create_react_agent`, `create_*_agent`) **and** at least one `langchain-tool` endpoint with backend/data-access reach |
| `sqli-credential-exposure` | CWE-200 | A02 | IA-5 | — | critical | structural — see below; not a taint/sink rule |
| `flask-debug-enabled` | CWE-489 | A05 | CM-7 | T1190 | high | structural — a `.run(...)` call whose source text carries `debug=True`; see below |
| `flask-bind-all-interfaces` | CWE-1327 | A05 | SC-7 | T1190 | high | structural — a `.run(...)` call whose source text carries `host="0.0.0.0"` (keyword or positional); see below |
| `secret-in-history` (`repomap/history_secrets.py`, opt-in `--history`) | CWE-798 | A07 | IA-5 | T1552 | critical | a credential-shaped file added in git history and not visible (or not identical) at HEAD — see `docs/limitations.md` |
| `jinja-unsafe-output` (`repomap/templates.py`) | CWE-79 | A03 | SI-10 | T1190 (when traced) | high when traced to a request source, else medium/low | `{{ x \| safe }}` in an HTML/Jinja template; see below |
| `compiled-bytecode-committed` (`repomap/repo_hygiene.py`, always on) | CWE-1104 | A08 | PS.1 | — | medium | a `.pyc`/`.pyo`/`.class` or `__pycache__/` directory tracked by `git ls-files` |
| `database-file-committed` (`repomap/repo_hygiene.py`, always on) | CWE-1188 | A05 | PS.1 | — | low | a `.db`/`.sqlite`/`.sqlite3` file tracked by `git ls-files` |
| `os-metadata-committed` (`repomap/repo_hygiene.py`, always on) | — | — | — | — | info | `.DS_Store`/`Thumbs.db` tracked by `git ls-files` |
| `env-file-committed` (`repo_hygiene.py`, RM-HYG-004) | CWE-538 | A05 | CM-6 | — | high if it assigns secret-looking variables, else medium | a tracked `.env`, `.env.<name>` or `<name>.env` that is not a template (`.example`, `.sample`, `.template`, `.dist`); under a test/fixture path: `info` |
| `private-key-file-committed` (`repo_hygiene.py`, RM-HYG-005) | CWE-321 | A05 | CM-6 | — | high | a tracked key store (`.p12`, `.pfx`, `.jks`, `.keystore`) or a `.pem`/`.key`/`id_*` file whose head holds a `PRIVATE KEY` block (certificates and public keys are not flagged) |
| `backup-file-committed` (`repo_hygiene.py`, RM-HYG-006) | CWE-530 | A05 | CM-6 | — | medium | a tracked `*.bak`/`.old`/`.orig`/`.swp`/`~` file, or a `.sql`/`.dump`/archive whose name says dump/backup/export/snapshot |
| `credential-file-committed` (`repo_hygiene.py`, RM-HYG-007) | CWE-522 | A05 | CM-6 | — | medium/high | a tracked `.htpasswd`, `.netrc`, `.pgpass`, `.git-credentials`, `credentials.json`, `secrets.{json,yml,yaml}`, service-account key or `terraform.tfstate` |
| `log-file-committed` (`repo_hygiene.py`, RM-HYG-008) | CWE-532 | A05 | CM-6 | — | low | a tracked `*.log` outside test/fixture paths |
| `vendored-dependencies-committed` (`repo_hygiene.py`, RM-HYG-009) | CWE-1104 | A05 | CM-6 | — | low | a tracked `node_modules/`, `bower_components/`, `venv/`, `.venv/` or `site-packages/` tree (one finding per tree) |
| `idor-missing-ownership-check` (`repomap/authz_rules.py`) | CWE-639 | A01 | AC-3 | — | medium (confidence 0.4) | an **authenticated** route with an identifier path parameter whose handler looks the record up by that parameter and never refers to current-user / owner / tenant / a permission check; see below |
| `privileged-route-unguarded` (`repomap/authz_rules.py`) | CWE-862 | A01 | AC-3 | — | medium (confidence 0.4) | a route whose path says it is privileged (`/admin`, `/internal`, `delete_*`, `purge_*`, ...) with no detected guard while other routes in the same file carry one |
| `osv:<id>` (`repomap/osv.py`, opt-in `--osv`) | — | — | — | — | from OSV severity, default medium | a declared dependency version matches a known advisory in [osv.dev](https://osv.dev) (CVE/GHSA/PYSEC) — the only rule here that is a database lookup, not a static-analysis predicate |

MITRE is left blank for `open-redirect` and `weak-crypto` (ATT&CK Enterprise
models an adversary's intrusion-stage behaviour; these are weaknesses that
support or precede an attack rather than an intrusion technique themselves),
and for `missing-authorization`, the two LLM rules, and `sqli-credential-
exposure` (ditto for the first; for the LLM rules, MITRE's ML-specific
framework — ATLAS — is the better fit than ATT&CK Enterprise; for
`sqli-credential-exposure`, the entry vector is already covered by the paired
`sqli` finding's own T1190, and no Enterprise technique cleanly names this
structural correlation without forcing a poor fit).

### `sqli-credential-exposure`: SQLi paired with a credential-bearing schema

A **structural correlation**, not a taint rule: it fires once for every
already-reported `sqli` finding whenever `repomap/schema.py` has detected a
credential-shaped column (`password`, `token`, `secret`, `api_key`, ...)
declared in a `CREATE TABLE` anywhere in the repo — even in a table the
vulnerable query never references. Most SQL engines permit a `UNION SELECT`
(or similar) from the same connection to read across tables with no
additional privilege check, so an unparameterised SQL sink anywhere in a
database that has *any* credential column is a lead worth naming explicitly,
not left implicit in the paired `sqli` finding's impact text. This is exactly
the "extract another user's password through a vulnerable query" attack that
deliberately vulnerable LLM-agent training applications demonstrate.

`repomap/schema.py` only recognises inline `CREATE TABLE` DDL (a string
literal in the source, as `sqlite3`/`psycopg2`/etc. callers commonly embed) —
a schema defined purely through an ORM model class (SQLAlchemy `Column(...)`,
Django `models.CharField(...)`) or a separate migration file isn't read. A
regex scan, same trust level as `secrets.py`: a lead, not a full SQL parser.

### `flask-debug-enabled` / `flask-bind-all-interfaces`: insecure dev-server config

Both **structural, source-text matches** on a `.run(...)` call
(`repomap/securityscan.py::_flask_insecure_run_configs`) — not a taint rule, and
deliberately not delegated to Bandit's B201/B104 even though it overlaps them.
Bandit's B201 needs the `.run()` receiver to resolve to a `Flask(...)`
instantiation *in that same file* to fire at all; an app that imports its
`app` object from another module (a common pattern once a project splits into
a package) silently never trips it, even with the exact same `debug=True`
sitting in the exact same call — confirmed live against a real multi-app repo
where 3 of 9 vulnerable apps had exactly this shape. `flask-bind-all-
interfaces` has no such requirement in Bandit (B104 doesn't need a proven
Flask instance either), but is included as its own native rule for the same
reason: consistent coverage independent of what Bandit's own heuristics
happen to resolve.

Both rules read a small window of source lines starting at the call site
(paren-balanced, so a nested call inside the arguments like
`os.getenv("HOST", "0.0.0.0")` doesn't truncate the window early) rather than
`Call.args`, because the IR's `args` list drops keyword names entirely — only
`_argtext(k.value)` is kept, so `debug=True` and an unrelated positional
`True` are indistinguishable there. This also means both rules match on the
call's *shape*, not a proven Flask instance: any `.run(...)` call in any
language/framework carrying a literal `debug=True` or `host="0.0.0.0"` fires,
same tradeoff Bandit itself accepts.

### `jinja-unsafe-output`: `{{ x | safe }}` correlated back to its Python source

The taint engine only ever sees Python source — a Jinja template is never
part of the IR at all, so a `{{ x | safe }}` that disables autoescaping for
`x` is structurally invisible to everything else in this document.
`repomap/templates.py` closes that gap with its own targeted, best-effort
scan, separate from the taint engine:

1. Find every `{{ x | safe }}` in an HTML/Jinja template (a plain regex scan,
   same trust level as `secrets.py`).
2. Find the `render_template(...)`/`render_template_string(...)` call(s)
   that render *that specific template* — matched by filename **and** by
   the calling file sharing the template's app root (the directory
   containing `templates/`), not filename alone. A repo with several
   independent apps commonly has more than one `templates/index.html`
   sharing the exact same name; matching on filename alone was confirmed
   live to misattribute one app's evidence to an unrelated app's own
   same-named template.
3. Read that call's keyword arguments from raw source — the IR's own
   `Call.args` drops keyword *names* entirely (`python_ast.py`'s
   `_argtext(k.value)` keeps only the value) — and check whether the
   argument matching `x` traces back to a known taint source through the
   same function's own assignments, bounded to a few hops (a generalisation
   of the single-hop "feeder" search `_dynamic_query_flows` already uses for
   dynamically-built SQL strings).

Every `{{ x | safe }}` is reported regardless of step 3's outcome — an
unescaped output sink is worth surfacing on its own, the same way
`hardcoded-secret`/`weak-crypto` need no taint proof — but severity/
confidence reflect what was actually established: **high** when `x` traces
to a request source, **medium** when a `render_template(...)` correlation
was found but the value couldn't be traced (may be static/trusted, or the
chain crosses a function boundary this bounded search doesn't follow), and
**low** when no correlating `render_template(...)` call was found in this
repo's Python source at all.

### Repo hygiene: `compiled-bytecode-committed` / `database-file-committed` / `os-metadata-committed`

`repomap/repo_hygiene.py` is the one module in this document that asks a
question none of the taint/rule/catalog machinery can: not "is this code
vulnerable," but "should this *file* be tracked at all." It runs
`git ls-files` and flags a `.pyc`/`.pyo`/`.class` file (one finding per
`__pycache__` directory, not per file, to avoid drowning a real repo in
near-duplicate rows), a `.db`/`.sqlite`/`.sqlite3` file, or `.DS_Store`/
`Thumbs.db`. The three rules in this subsection never read file content; the
six generic file-type rules added later (below) read a file's head only where
its name is ambiguous, and never copy content into a finding.

Motivated directly by a manual review of a real repo: committed compiled
bytecode is an unreviewable binary diff in a pull request — a real review-
evasion channel, worse in a repository whose subject is security review — and
a `.gitignore` entry alone does nothing about a file already tracked. A
committed `.db` file has the same unreviewable-diff problem, plus a schema-
drift trap most ORM setups don't guard against (they create *missing* tables,
never reconcile an existing tracked file against a changed schema). Unlike
every other rule in this file, this one runs **always, with no opt-in flag**
— a `git ls-files` call is cheap and local, with no false-positive risk from
running it (a file either is or isn't tracked).

### Generic hygiene catalog (RM-HYG-004 … RM-HYG-009) and the access-control leads

The six rules added to `repo_hygiene.py` match **file name / type only** — nothing names a repository, a path or a line — and each carries its catalog
id (`RM-HYG-nnn`) in its evidence. They report a *potential* exposure ("a private key file is tracked"), never "a live secret was leaked": the module
reads file content only where a name is ambiguous (is this `.pem` a private key or a certificate? does this `.env` assign secret-looking
variables?), only to classify it, and no content ever reaches a finding. Allowlists: conventional template names are skipped; a file under a
`test/`, `fixtures/`, `examples/` or `docs/` path is kept but demoted to `info` with a "probably sample data" note, so it stays visible. Content-aware
secret detection remains the job of `secrets.py`, Gitleaks and `history_secrets.py`.

`authz_rules.py` needs a handler's source, so it reads the handler's span (or, for an inline callback, the lines up to the next route). Both rules are
leads at confidence 0.4: ownership enforced in a model default scope, a middleware or a shared helper is invisible to them, and a guard under an
unrecognised name defeats the privileged-route check. The IDOR rule deliberately fires only on authenticated routes: when nothing authenticates
the caller, "whose record is this?" has no answer, and the existing `missing-authorization` / `service-without-authentication` rules speak to it.

Two catalog/taint precision changes made alongside: `san.sql-param` no longer counts as parameterisation when the query text is built by `%`
formatting, `.format()`, an f-string or concatenation (the placeholder text is present but the value is spliced into the SQL), and a new
`sink.xss.response-html` sink treats `res.send(...)`, `Markup(...)`, `mark_safe(...)` and `HttpResponse(...)` as an XSS sink only when the written
text itself contains literal markup, so JSON replies are not flagged.

### Node/JS and IaC rule packs (`web_rules.py`, `iac_rules.py`, `rulekit.py`)

A manual review reports, above all, **unsafe defaults and missing controls**:
a listener bound to `0.0.0.0`, no rate limiter, a secret literal in a k8s
manifest, CI that never tests the publishing branch. None of those is a
source->sink flow, and `.yaml`/`Dockerfile`/`.sh`/`.tf` files are not part of
the parsed IR, so these packs match **source text** (paren-balanced windows,
because `Call.args` drops keyword names). They run always, need no flag, skip
test/fixture/example paths, and every finding states what was searched and what
it cannot see (a gateway/WAF/CNI policy outside the repo is invisible).

| Rule | Severity | Matches |
|---|---|---|
| `node-bind-all-interfaces` | med | `.listen(port, "0.0.0.0")` |
| `cors-permissive` | med / low | `cors({ origin: true })` (med); `Allow-Origin: *` header (low — no cookies) |
| `express-text-body-csrf` | med | `bodyParser.text()` with no `type` (every POST becomes CORS-simple) |
| `port-forward-all-interfaces` | high | QEMU `hostfwd=tcp::PORT` (empty host address) |
| `key-file-written-world-readable` | med | `writeFileSync` of a key/env file with no `mode` |
| `multer-original-filename` | med | `diskStorage` naming files `file.originalname` with no unique part |
| `vite-define-process-env` | med | `define: { "process.env": process.env }` |
| `prisma-undefined-predicate` | med | `where: { col: user?.id }` — Prisma drops an `undefined` filter, so the predicate vanishes |
| `prisma-unscoped-mutation` | med / low | `updateMany` (med) / `deleteMany` (low) whose `where` is a parameter defaulting to `{}` |
| `html-parse-mode-unescaped` | med / low | `parse_mode: "HTML"` message interpolating a serialised payload (med) or bare identifier (low) with no escaper nearby |
| `write-only-security-counter` | med | a rate-limit/throttle-named dict is declared and incremented, but never read in a comparison/raise anywhere in the file (Python and JS both; not JS-only like the rest of this file) |
| `opt-in-security-check-fails-open` | high | `"FLAG" in process.env` as a positive condition gating a deny/abort — unset means no enforcement |
| `unsafe-url-scheme-href` | high | `.jsx`/`.tsx`: `new URL(...)` rendered into `href={...}` with no `.protocol` check anywhere in the file |
| `service-without-authentication` | med | a service with >=5 routes and none behind a detected guard |
| `missing-rate-limiting` | med | login/recovery-shaped routes and no limiter *library or call* in the service |
| `missing-security-headers` | med | Express service with no helmet/CSP/HSTS/X-Content-Type-Options |
| `docker-unlocked-install` | med | `yarn/npm install` without a frozen lockfile in a Dockerfile |
| `curl-pipe-shell` | med | `curl … \| sh` in a Dockerfile or script |
| `shell-insecure-auth-config` | med / high | `passwd -d`, `PermitEmptyPasswords`, `PermitRootLogin yes`, `NOPASSWD:ALL`, `pam_permit` |
| `unpinned-git-dependency` | med | `package.json` dependency on a git branch/tag-less ref |
| `iac-ingress-open-to-world` | high | CloudFormation (JSON/YAML) / Terraform ingress from `0.0.0.0/0` or `::/0` on a non-web port |
| `k8s-secret-literal-env` | high | a secret-named env var with a literal `value:` (the value is never echoed) |
| `k8s-no-networkpolicy` | low | workloads and no `NetworkPolicy` anywhere; one lead per artifact/chart |
| `iac-secrets-in-user-data` | med | Terraform `file(".env")` flowing into instance user-data |
| `gha-tests-not-on-publish-branch` | med | the test workflow does not trigger on the branch the publish workflow does |
| `gha-missing-permissions` / `gha-unpinned-action` / `gha-pull-request-target-checkout` | low / low / high | workflow without `permissions:`; action pinned to a tag not a SHA; `pull_request_target` checking out PR code |
| `unverified-update-procedure` | low | documented `git pull` of a branch tip |

Design decisions worth knowing: absence rules anchor where a fix would go (the
file that calls `express()` and mounts the most middleware), not at the first
`.listen(`; a rate limiter counts only as a library import or a factory call
(the words "rate limit" appear constantly in LLM-provider retry code);
severity is ranked by consequence, so the 22 `delete(clause = {})` model
helpers found in one repo are low while the one `updateMany` is medium.

### Sibling-inconsistency analysis (`siblings.py`)

Every rule above asks "is this call dangerous" or "is a control present
*anywhere*." This module asks a third question, closer to how a manual
reviewer actually works: **does this call site lack a control that its
siblings apply?** One connector skips the SSRF check its neighbours use; one
route in an otherwise-guarded router has no guard. Every finding is a
population comparison, stated as one ("N of M sibling calls have X; this one
doesn't") — falsifiable, and explicitly not a claim that X is required.

| Rule | Severity | Compares |
|---|---|---|
| `sibling-route-missing-guard` | low | routes registered in the same file: if >=70% carry a detected auth guard, the rest are flagged |
| `sibling-guard-inconsistency` | low/medium | calls matching the same taint-catalog sink category, in the same directory area (path truncated to 2 segments): if >=60% have an apparent guard call (validate/authorize/allow/check/within/contain/normalize/…-named) in the same enclosing function, the rest are flagged |

Both are pure IR — no file is re-read from disk — so they run for every
language `endpoints`/`calls` are extracted for, not just JS. Comparison is
**directory-scoped, not repository-wide**: pooling all ~600 `path.*` calls in
a 280k-line repo makes any real local convention statistically invisible (a
subsystem with 5 guarded connector calls and 1 outlier never clears 60% once
diluted into 600 unrelated calls) — confirmed by measurement, not assumed.
The trade-off is coarse: two unrelated subsystems sharing a 2-segment path
prefix get compared as siblings.

Known false-positive shape: a call matching a sink pattern at module scope
(computing a base directory once from `env`/`__dirname`, not handling a
request) has no taint model to exclude it, so it can be flagged as "no guard
nearby" even though it never touches untrusted input — the module states this
is a lead, not a proof, for exactly this reason.

### Cross-finding correlation (`correlate.py`)

A defect not visible from any single finding this scan produces — only from
combining two independently-true facts. First rule: `leaked-secret-
preferred-over-fresh`. `env_templates.py` already flags a secret-shaped env
var shipped with a literal default in `.env.example`; separately, that same
variable read as `VAR || generate()` looks safe in isolation — "generate a
fresh secret if unset." Both readings are individually correct and both miss
the defect: if the template's default was ever copied, `VAR` is set and the
generator never runs. Confirmed by a real test, not a hypothesis: an LLM
investigation asked about this exact line in isolation (in a large
open-source Express application) concluded it was safe, for exactly this
reason — see `docs/roadmap.md`. Severity critical, since the leaked value is
already known (it shipped in a public repository).

## A systemic false-negative fixed by the third benchmark (v0.30)

A third manual-review benchmark (a real FastAPI service with zero authentication
anywhere, per its own manual review) found that `_AUTH_MIDDLEWARE`'s
substring regex (`auth|login|session|...`) was being searched against
`Endpoint.handler` unconditionally. That text means two different things
depending on language: for JS/TS (`treesitter.py`'s `_second_arg_text`) it
is the real middleware-array argument (`[validatedRequest, ...]`); for
Python (`python_ast.py`'s `Endpoint(handler=node.name, ...)`) it is always
just the bare function NAME. Run unscoped, a Python handler merely named
`login` or `create_session` matched the regex on its own name and was
credited with an authentication guard it does not have — which silently
suppressed `missing-authorization` and `service-without-authentication`
across an entire FastAPI/Flask/Django service, not just one finding. Now
scoped to `language in ("javascript", "typescript")`, the only languages
where `Endpoint.handler` genuinely holds middleware-array text. Verified:
`service-without-authentication` now correctly fires on the real repo; the
other two manual-review benchmarks were unaffected.

### LLM-agent tool endpoints

`analyzers/python_ast.py` recognises `Tool(name=..., func=...)` /
`StructuredTool(...)` / `StructuredTool.from_function(...)` calls and a bare
`@tool` decorator (LangChain / LangChain-core) and records them as an
`Endpoint` with `framework="langchain-tool"` — the same IR concept as an HTTP
route, method `"TOOL"`, path = the tool's declared name. Every endpoint-based
view and rule (attack surface, `missing-authorization`'s pattern) therefore
sees agent tools for free. `llm-excessive-agency` is the tool-specific sibling
of `missing-authorization`: instead of a URL path shape, it inspects the
handler function's own parameter names (`rules.py::_looks_like_id_param`,
tokenised so `valid`/`paid`/`grid` don't false-positive on "ends with id").
Static analysis cannot see the natural-language prompt-injection delivery
mechanism an attacker would use — this rule flags the missing server-side
identity check that would stop it regardless of delivery. Python only today;
JS/TS LangChain.js is unimplemented.

`llm-prompt-injection-surface` deliberately maps to **no CWE** — MITRE has no
crisp, widely-agreed CWE id for "LLM prompt injection" as such (CWE-1039 is
about ML classifier evasion, not agent control-flow hijacking); OWASP's LLM
Top 10 is the framework that actually names this risk, so that's the only
mapping given rather than forcing a poor-fit CWE. It is a structural finding —
it fires once per agent-executor construction site, not per data-flow path,
because the risk is inherent to the framework shape, not one traceable line.

### Correlating findings into an attack chain

A single rule reports one location; `repomap investigate` with an objective
like *"prompt injection attack chain"* additionally correlates
`llm-excessive-agency` + an injection-family finding (+ `llm-prompt-injection-
surface` when present) into one end-to-end hypothesis — see
`docs/agent-architecture.md`'s `llm-agent-attack-chain` section.

## Rules added after two manual reviews of real repositories (v0.33)

Seven rules in three modules, each a general shape (a misconfiguration or a code construct) rather than
a match for one repository, gated so it does not fire on the near-misses, and measured for noise on six
repositories. All are leads with a stated confidence and a `reasoning` field naming what was not checked.

| rule | module | fires on | does not fire on |
|---|---|---|---|
| `redos` | `redos.py` | a regex with an exponential shape (`(a+)+`, `(\w\|\d)+`, nested unbounded loops with nothing mandatory between iterations) or ≥3 adjacent unbounded atoms with overlapping classes (`\s*[^>]*?\s*`, O(n³)) | a lone `.*`, atoms separated by a literal or a disjoint class, `(?:\d+,)*`, atomic/possessive groups, lookarounds; quadratic shapes are below the bar |
| `swallowed-exception` | `defect_rules.py` | `except Exception: pass` / empty `catch {}` whose try body touches a database, network, token or crypto call | the same handler around `int(s)`; a handler that logs or re-raises |
| `cors-credentials-wildcard` | `defect_rules.py` | `allow_origins=["*"]` (or a catch-all regex) with `allow_credentials=True`; flask-cors `supports_credentials=True` with no origin list | a wildcard without credentials; an explicit origin list |
| `jwt-long-lived-token` | `defect_rules.py` | `expiresIn: '30d'`, a `makeJWT(info, expiry = '30d')` default, `timedelta(days≥7)`, `TOKEN_EXPIRE_DAYS = 30` next to a JWT signing call | minutes/hours lifetimes |
| `compose-port-published-all-interfaces` | `docker_rules.py` | a datastore image or well-known datastore port published with compose's short syntax (binds `0.0.0.0`, bypasses `ufw`); *high* when the same service sets literal DB credentials | `127.0.0.1:` / `[::1]:` mappings; ordinary app/web ports |
| `docker-root-user` | `docker_rules.py` | the final image stage has no `USER` (or switches back to root) and has a CMD/ENTRYPOINT | distroless/nonroot bases, build-only stages, any non-root `USER` |
| `docker-dev-server-in-image` | `docker_rules.py` | `--reload`, `nodemon`, `FLASK_DEBUG=1`, `npm run dev`, `--inspect` in CMD/ENTRYPOINT/ENV | the same flag in a compose `command:` (not followed) |

**Rules that were added and then removed.** A first pass also shipped `fail-open-validation-guard`,
`missing-input-limit`, `agent-approval-auto-granted`, `static-health-check` and `unused-raw-sql-helper`.
Each matched one shape from one reviewed repository (a tuple-unpacked `validate()` verdict tested as
`not ok and …`; a Pydantic free-text field stored by its handler; a hook named `request…Approval` that always
approves; a literal `"database": "connected"`; an unreferenced function executing its own `query`
argument). None of them fired on any other repository, so their precision on unseen code was unmeasurable,
and the benchmark points they bought were a fit. They were removed (`RULES_VERSION` 24). The benchmark
label that named `missing-input-limit` therefore scored as missed again.

**What the noise looks like.** Findings from these seven rules:

| repository | findings | breakdown |
|---|---:|---|
| a large Express/React chat application | 19 | 12 swallowed-exception, 5 redos, 1 long-lived JWT, 1 root container |
| a deliberately vulnerable LLM training application | 3 | 1 swallowed-exception, 2 root containers |
| a FastAPI/React application | 6 | one each of cors, swallowed-exception, compose port, dev server; 2 root containers |
| a 16-service, 7-language microservice demo | 15 | all `docker-root-user` |
| shopflow | 1 | `docker-root-user` |
| RepoMap itself | 5 | `swallowed-exception` |

The microservice demo's and shopflow's 16 are real (containers that run as root). RepoMap's own 5 are best-effort
`status`/`serve` queries against optional tables, where `except Exception: pass` is a deliberate choice: that
is the rule's known noise (it cannot tell a best-effort display from a lost audit record), which is why it is
`low`, confidence 0.4.

**How `redos` works and where it stops.** `redos.py` parses the pattern (Python `re` and JavaScript syntax:
classes, escapes, counted quantifiers, named/atomic groups, lookarounds) into atoms with character classes,
then looks for the two shapes above. It reads the *pattern*, never the data: a regex only ever run on a short
trusted string is not exploitable, and the finding says so. It does not model backreferences, lookaround
interaction, or engine-specific optimisations.

Two bugs found by running these rules on real code, worth recording: the first `swallowed-exception` located
its `try:` with a regex anchored at end-of-string over the whole file prefix, which did not finish on
the largest file of a real Express monorepo; and `redos`, run over this repository, flagged the first version of the
JS empty-`catch` regex as exponential (a crafted run of `//` could have stalled the scan). Both are fixed
and have regression tests.

## Generic rules for input that is not an HTTP parameter (`generic_rules.py`)

Nothing in these rules names an application. Each describes a shape of code. Python is analysed with `ast`: a function-local taint
pass seeded from an entry point's parameters, plus per-function summaries ("this helper runs its first argument as a query") so a call
through a shared helper is followed across files. A summary is used only when the call can mean one function (a plain call, or a call on
`self`, `cls` or an imported module, to a name defined once). JavaScript/TypeScript, shell, Dockerfile, CI and notebook files are matched as text.

Untrusted entry points (new source categories in `security.py`): `llm-tool-argument` (`@tool`, `@mcp.tool()`, `@function_tool`,
`BaseTool._run`, `tool_call.function.arguments`, a `tool_use` block's `.input`), `queue-message` (Kafka/SQS/RabbitMQ consumers,
`on_message_callback=`), `webhook-body` (handlers on `/webhook`, `/hooks/`, `/callback`, `/events` routes; serverless `event["body"]`),
`graphql-argument` (Strawberry, Ariadne, Graphene resolvers). Celery/RQ/Dramatiq task arguments are a lower-trust source: set by whoever
enqueues the task, so a hit from one is reported at **low**.

| Rule | CWE | OWASP | Severity | Matches | Safe shape (not matched) |
|---|---|---|---|---|---|
| `untrusted-query-execute` | CWE-89 | A03:2021 | high (medium after a guard-named check; low from a background task) | a non-constant query built from an entry point above reaches `execute`/`executemany`/`raw`/`exec_driver_sql`/`read_sql`, a DB client's `.query`/`.sql`, or a helper that does | fixed statements with values as parameters |
| `sql-regex-table-allowlist` | CWE-185 | A01:2021 | high | a regex over FROM and JOIN in a module that allows or refuses something | a SQL parser walking every table node |
| `sql-identifier-quoted-compare` | CWE-863 | A01:2021 | high | `str(table.this)` / `table.this.sql()` on a table/column/identifier node in a sqlglot/sqlparse module | `table.name` (unquoted) |
| `authz-fail-open` | CWE-636 | A01:2021 | high | an authorization-named function (Python or JS/TS) returning allow from `except`/`catch` | returning deny from the handler |
| `optional-tenant-filter` | CWE-639 | A01:2021 | medium | a tenant/org/workspace/`*_id` scope filter added only inside `if <scope>:` / `if <scope> is not None:` | a required scope, or `if not scope: raise` |
| `readonly-tool-writes` | CWE-284 | LLM06:2025 | high | a tool with `readOnlyHint=True` (or a read-only description) that runs INSERT/UPDATE/DELETE/DDL, `.delete()`, `.save()`, a POST, or a helper that writes | reads only |
| `getenv-insecure-default` | CWE-1188 | A05:2021 | medium | `getenv("X_DEBUG", "true")`, `process.env.SKIP_AUTH \|\| "true"`, `VERIFY_SSL` defaulting to false | safe default, unsafe value opted into |
| `unpinned-npx` | CWE-829 | A08:2021 | medium (low in dev/test files) | `npx`/`uvx`/`pnpm dlx`/`bunx` without a version, MCP configs whose `command` is `npx` with an unversioned package | `pkg@1.2.3` |
| `unpinned-package-install` | CWE-829 | A08:2021 | medium (low in dev/test files) | `pip install x`, `npm i -g x`, `gem/go/cargo install` without a version in scripts, Dockerfiles, CI | `x==1.2.3`, `-r requirements.txt` |
| `container-image-latest` | CWE-829 | A08:2021 | medium (low in dev/test files) | `FROM x:latest`, `FROM x`, `image: x` in Dockerfiles, Compose, Kubernetes, Helm | a version tag or `@sha256:` digest |
| `sensitive-data-logged` | CWE-532 | A09:2021 | medium (low for emails only, or `print`) | request bodies, tool arguments, tokens, passwords, cookies, session ids or emails passed to `logger.info/debug`, `console.log/info/debug` | ids and outcomes only |
| `notebook-output-secret` | CWE-798 | A07:2021 | high | a credential in a committed notebook's saved cell output (value never reported) | outputs cleared before commit |
| `notebook-output-personal-data` | CWE-359 | A01:2021 | medium | emails (not example/test domains), SSN-shaped ids, Luhn-valid card numbers, several phone numbers in saved outputs | synthetic or masked data |

`curl | sh` and Actions pinned to tags are `iac_rules.py`'s (`curl-pipe-shell`, `gha-unpinned-action`). Positive and negative fixtures
for every rule: `tests/fixtures/generic_rules/<rule>/{bad,good}/`, run by `tests/test_generic_rules.py`.

### ShellCheck (`external/shellcheck.py`)

An optional external engine (`--external shellcheck`, and `shellcheck` in the pipeline's scanner list). It runs only when the
repository has shell scripts (by extension or shebang) and ShellCheck is installed; otherwise the stack plan records why it was skipped.
Errors and warnings are reported, plus the info-level codes that matter for security (SC2086/SC2046/SC2048/SC2068 unquoted expansion,
SC2091/SC2294 executed output, SC2115 `rm -rf "$VAR/"`), mapped to a category and CWE. `pip install shellcheck-py` provides a pinned binary.

## Confidence factors (`confidence.py`)

Additive, clamped to [0,1], and capped by the path's static-certainty ceiling:

| factor | weight |
|---|---|
| source identified | +0.20 |
| sink identified | +0.20 |
| complete path (certainty ≥ likely) | +0.25 |
| no sanitiser on path | +0.15 |
| no authorization on the handler | +0.10 |
| reaches an HTTP entry point | +0.05 |
| an existing test covers it | −0.05 |
| per inter-procedural hop beyond the first | −0.08 |

Bands: `<0.31` low · `0.31–0.60` medium · `0.61–0.80` high · `≥0.81` very-high.

## Severity adjustments

- Flow through a detected **sanitiser** → severity `low`, `status="suppressed"`,
  confidence ×0.4. Visible for audit, hidden from `findings --severity high`.
- `certainty == "possible"` **and** not reaching an endpoint (e.g. a dynamically
  built SQL string with unproven source) → severity dropped one level, reasoning
  says so.
- `path-traversal` specifically also gets a second, source-text-based pass
  (`securityscan.py::_suppress_safe_path_accessors`, distinct from the
  sanitizer-pattern mechanism above): `Path(x)` performs no I/O by itself, so
  the `sink.path` catalog pattern matching a bare `Path\b` call exists only to
  still catch `Path(x).open()`-style chains (the sink-matcher only inspects a
  call's *own* arguments, and the tainted value there is an argument to the
  inner `Path(...)` call, not to `.open()`). That means a line that narrows
  `Path(x)` down to `.name`/`.stem`/`.suffix`/`.parts` — which strips every
  directory component — matches the same sink pattern despite being safe.
  Confirmed as a real false positive comparing RepoMap against a manual
  review: the flagged line was the project's own verified-safe fix. Fixed by
  reading that finding's source line and suppressing only when it shows
  nothing but the safe accessor and no real I/O method — `Path(x).open()` a
  few lines away is untouched.

## One sink, several paths → one finding

The taint engine reports one `DataFlowPath` per distinct attacker-controlled
route to a sink, so a single dangerous call reachable from several sources
(e.g. both a CLI argument and an HTTP parameter feed the same `subprocess.run`)
produces several paths — but the rule engine's flow-based rules
(`_merge_same_sink` in `rules.py`) collapse everything that shares
`(rule_id, file, line)` — the same sink call — into **one** finding: the
highest-confidence, least-suppressed path is kept, and the others' source
categories are folded into its evidence as `"N additional incoming path(s)
reach this same sink"` rather than repeated as near-identical rows. Fixing
the one sink (parameterise it, validate the path) addresses every converging
route at once, so reporting it once is both less noisy and more accurate.

This merge is deliberately narrow: it only touches flow-based findings at
the *identical* sink location. A structural finding sharing a line with
another (e.g. a Flask route decorated with both `GET` and `DELETE` — two
distinct endpoints on one source line) is never merged, because those are
genuinely different findings that happen to share a line, not the same
finding reached two ways.

## Non-claims

A finding is a **lead with evidence**, not a proof of exploitability.
`missing-authorization` in particular is "review this" — it needs a
parameterised route + a detected resource access + no detected authz, and custom
auth schemes can produce a false positive.
