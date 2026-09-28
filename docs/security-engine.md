# The security layer

Deterministic. No LLM, no network. Entry point: `analyze_repo(..., security=True)`
→ `securityscan.run(files, graphs, repo)` → `SecurityModel` dict, also persisted
to the knowledge store and rendered by `report_security.py`. The *findings
themselves* are always fully deterministic; `report_security.py`'s Markdown
rendering can optionally narrate on top of them with an LLM (`security --llm`)
— see "Report" below.

```
IR (files) + graphs
   │
   ├─ catalog.py        Source / Sink / Sanitizer regex catalog (per language, per framework)
   ├─ security.scan()   → SecurityLocation[]  (points of interest — unchanged from v0.2)
   ├─ taint.run()       → DataFlowPath[]      (intra + ≤3-hop inter-procedural)
   │    + _dynamic_query_flows()          taint-free "dynamically built SQL" signal
   │    + _flask_insecure_run_configs()   .run(debug=True) / .run(host="0.0.0.0"), source-text
   │    + templates.scan()                {{ x | safe }} correlated to render_template(...)
   │    + _suppress_safe_path_accessors() downgrades a Path(x).name false positive
   ├─ context discovery (in securityscan.py):
   │    AuthPoint[]  (decorators + call patterns, associated to endpoints)
   │    DbOperation[]  ExternalService[]  TestCase[] (covers = referenced symbols)
   ├─ deps.parse()      → Dependency[]  (9 manifest formats)
   ├─ secrets.scan_file() → SecretLocation[]  (regex + entropy, redacted; working tree only)
   ├─ history_secrets.scan() → Finding[]  (opt-in --history; same secrets.py vocabulary, git log)
   ├─ repo_hygiene.scan() → Finding[]  (always on; git ls-files, never reads content)
   ├─ rules.evaluate()  → Finding[]   (evidence-based confidence)
   └─ secgraph.build()  → security knowledge graph (nodes + typed edges + Mermaid)
```

## Catalog (`catalog.py`)

`Pattern{id, category, subcategory, regex, confidence, languages, framework}`.
Three lists: `SOURCES`, `SINKS`, `SANITIZERS`. Matched case-insensitively against
an *expression string* (`Call.callee_expr`, an assignment RHS, an argument text).
Extend by appending to the lists or `Catalog(extra=[...])`.

- **Sources**: HTTP params/body/headers/cookies (Flask, Django, FastAPI, Express,
  Spring, Gin/Echo, ASP.NET, PHP superglobals), env vars, CLI args, file uploads,
  deserialised input. Also request *metadata* — `request.host`/`url`/`referrer`/
  `path` (Flask), `request.get_host`/`build_absolute_uri` (Django), `req.hostname`/
  `originalUrl` (Express) — added after a real Host-header SSRF/open-redirect was
  found missed comparing RepoMap against a manual review: these are fully
  attacker-controlled (the client sends the Host header) but aren't a body/query
  parameter, and the original taxonomy only covered those.
- **Sinks**: sql-execution, command-execution, code-eval, path-traversal,
  file-write, ssrf, open-redirect, xss, template-injection,
  insecure-deserialization, weak-crypto, jwt-verification.
- **Sanitizers**: numeric cast, parameterised-query markers (`?`/`%s`/`:name`/`$1`),
  escaping (`shlex.quote`, `htmlspecialchars`, `bleach`), encoding, allowlists,
  path normalisation, schema validation.

## Report (`report_security.py`)

`security.md`'s structure follows a real professional security-review report:
a header (target/scope/date/method), Executive summary (severity counts +
key stats), **Findings** (one rich block per critical/high/medium finding —
Rule, Location, Frameworks (CWE/OWASP/NIST/MITRE), Confidence, Entry point
when grounded via endpoint data, Path (the evidence chain rendered as a
readable arrow sequence), Impact, Evidence (code snippet), Remediation),
**Observations** (low/info-severity and sanitiser-suppressed leads, grouped
by rule when the same pattern repeats across many locations rather than one
near-duplicate line per occurrence), and an **Appendix** with the previous
report's reference material (attack surface, auth points, full data-flow
detail, dependencies, secrets, the security graph, limitations).

Fields a real review commonly includes but RepoMap cannot honestly ground —
an effort estimate, an "owner area," a per-finding verification step, a
Confirmed/Probable/Unconfirmed verdict distinct from the existing confidence
score — are **omitted**, not guessed at.

`security --llm <spec>` (same `ollama:<model>` / `api:<model>` spec as
`ask`/`investigate`) adds two sections that need reasoning across findings,
not pattern matching, so they don't exist without a real provider configured:

- **Executive summary narrative** — a short prose synthesis of the findings
  already in the report.
- **Priority actions** / **Attack chains** — an ordered remediation list and
  any genuine multi-finding attack chains, if the model identifies real ones.

Both are generated strictly from the deterministic findings already in the
report (`agent/llm.py::LLM.converse`, the same interface `ask`/`investigate`
use, with a system prompt instructing "use ONLY the findings given, never
invent one") — never from anything the LLM wasn't handed. Omit `--llm` for a
fully deterministic report, same as every other optional-LLM command in
RepoMap.

## Determinism

Same file bytes + same `TAINT_VERSION`/`RULES_VERSION` ⇒ identical
`DataFlowPath` ids, `Finding` ids and confidences (test `test_determinism`,
`test_investigation_deterministic_and_auditable`). Timestamps are the only
varying output.
