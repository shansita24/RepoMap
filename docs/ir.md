# The Common Intermediate Representation

`repomap/model.py`. Language-neutral, JSON-serialisable, deterministic ids
(`make_id` = first 16 hex of sha1 over `\x1f`-joined parts). The core touches
only these types.

## Parse-layer entities (emitted by analyzers, cached per file)

| Entity | Fields (beyond `id`) |
|---|---|
| `Symbol` | name, qualified_name, kind, language, file, line, end_line, parent, visibility, params[], return_type, decorators[], signature, doc |
| `Import` | file, language, raw, module, names[], line, kind (`internal`/`external`/`stdlib`/`unknown`), resolved_file |
| `Call` | file, language, callee_expr, callee_name, line, caller, status (`resolved`/`ambiguous`/`external`/`unresolved`), callee_symbol, callee_file, **args[]** |
| `Endpoint` | method, path, framework, handler, file, line, language |
| `SecurityLocation` | file, language, line, category (`source`/`sink`), subcategory, evidence, symbol |
| **`Assign`** | file, language, func, target, rhs, line, rhs_names[], rhs_call |
| `FileAnalysis` | path, language, analyzer, analyzer_version, status, sha256, size, lines, + all of the above per file, error |

`Call.args` and `Assign` are the Phase-1 additions that make taint analysis
possible. `Assign.rhs` is verbatim expression text; `rhs_names` the identifiers it
references; `rhs_call` the callee expression when the RHS is a call. Python
f-strings keep their `{…}` interpolation markers so "this string was built
dynamically" survives into the IR.

## Security-layer entities (derived by `securityscan.py`, not per-file cached)

| Entity | Purpose |
|---|---|
| `DataFlowStep` | one hop: kind (`source`/`param`/`assign`/`arg`/`return`/`sanitizer`/`sink`), expr, file, line, symbol, note |
| `DataFlowPath` | ordered `DataFlowStep[]` + source_category, sink_category, certainty (`proven`/`likely`/`possible`), sanitized, sanitizer, hops |
| `Finding` | rule_id, title, severity, confidence (0–1), cwe, owasp, file, line, language, message, evidence[], reasoning, endpoint, source, sink, flow_id, remediation, related_tests[], validation, status (`reported`/`suppressed`) |
| `Dependency` | ecosystem, name, version, manifest, line, direct, scope |
| `SecretLocation` | file, line, kind, evidence (**redacted**), entropy |
| `AuthPoint` | kind (`authentication`/`authorization`/`role-check`/`ownership-check`/`guard`), mechanism, file, line, language, symbol, endpoint, evidence |
| `DbOperation` | kind, library, file, line, language, symbol, raw_sql, evidence |
| `ExternalService` | kind, file, line, language, target, method, symbol, evidence |
| `TestCase` | kind (`unit`/`integration`/`security`/`api`/`auth`), name, file, line, language, covers[] |

## Multi-repo entities (derived after parsing, not per-file cached)

| Entity | Purpose |
|---|---|
| `HttpCall` | an outbound request: file, line, language, client, method, path (templated, `{}` for params), channel (`http`/`graphql`/`websocket`/`supabase-realtime`), host_literal, host_envs[], base_path_envs[], hints[], local, dynamic, confidence, evidence[] — `model["http_calls"]` |
| `Mount` | a route-composition fact (`own` prefix, `include` prefix + target file, `route` synthetic endpoint) — `model["mounts"]` |

Like the security entities these are computed from the IR plus a little source text each time
`analyze` runs, so they never invalidate the parse cache. `linker.py` joins them across repositories;
see `docs/multi-repo.md`.

## Rules

- Never fabricate a `file`/`line` — every entity points at real IR.
- Analyzers must not raise; capture the problem in `FileAnalysis.error`.
- New entity ⇒ bump the owning analyzer's `version` (parse-layer) or
  `TAINT_VERSION` / `RULES_VERSION` (security-layer) so caches recompute.
