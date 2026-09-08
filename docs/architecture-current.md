# RepoMap — current architecture (baseline audit)

Snapshot taken before the Agentic Security Intelligence Platform work.

## Baseline metrics

| | |
|---|---|
| Version | 0.2.0 |
| Source LOC | ~2,950 (`repomap/`), ~3,300 with tests |
| Tests | **29 passed / 0 failed** (`pytest -q`, ~1 s) |
| Languages (working) | Python (stdlib `ast`), + Tree-sitter: JavaScript, TypeScript, Java, Go, Rust, C, C++, C#, PHP |
| Languages (metadata-only) | Kotlin, Swift, Ruby, Scala, Dart, Lua, Shell, … (`status=unsupported`, never crashes) |
| CLI commands | `analyze`, `status`, `clean`, `languages`, `symbols`, `graph` |
| DB schema version | 2 |
| Report formats | Markdown (18-section), JSON (schema 2), Mermaid |
| Pipeline / analyzer versions | `PIPELINE_VERSION=2`; `python-ast` v2; `tree-sitter` v3 |
| Perf (measured) | `requests` 130f/37 analyzed 0.52 s cold, 0.37 s warm; `express` 211f/141 0.88 s; `aho-corasick` 122f/40 2.5 s |

## Module map

| Module | Responsibility | Reuse in security work |
|---|---|---|
| `model.py` | Common IR dataclasses: `Symbol`, `Import`, `Call`, `Endpoint`, `SecurityLocation`, `FileAnalysis`. Deterministic sha1 ids via `make_id`. | **Extend** — add security IR entities; do not fork. |
| `languages.py` | Language detection (ext / filename / shebang); `CODE_LANGUAGES` set. | Reuse as-is. |
| `discovery.py` | `git ls-files` / filtered `os.walk`; configurable `extra_ignores`. | Reuse; add manifest/secret file discovery alongside. |
| `hashing.py` | `sha256_file` — the cache key. | Reuse; also the embedding-invalidation trigger. |
| `analyzers/base.py` | `LanguageAnalyzer` ABC (`languages()`, `analyze()`), must not raise. | Reuse; analyzers gain assignment/arg extraction. |
| `analyzers/registry.py` | `language → analyzer`, the only dispatch point. `analyzer_versions()`. | Reuse unchanged. |
| `analyzers/python_ast.py` | Python via `ast`: symbols (scopes, decorators, docstrings), imports (with `kind`), calls (with `caller`), endpoints (Flask/FastAPI/Django). `_Walker` manual traversal. | **Extend** — emit `Assign` facts + `Call.args`. |
| `analyzers/treesitter.py` | Generic tree-sitter engine driven by `LangSpec`. `_Ctx` per-file state; queries for defs/imports/calls; nesting → qualified names; `@nest` container-only captures. | **Extend** — optional `assign_query`; populate `Call.args` from the `arguments` node. |
| `analyzers/specs.py` | One `LangSpec` per tree-sitter language (queries + endpoint hooks + stdlib prefix sets). | **Extend** — add assign queries + framework auth/route hooks. |
| `graph.py` | Import graph (per-language resolution → `internal`/`external`/`stdlib`/`unknown`), call resolution (`resolved`/`ambiguous`/`external`/`unresolved`, **language-scoped, never fabricated**), DFS cycle detection, bounded Mermaid. | Reuse; the security knowledge graph layers on top. |
| `security.py` | `scan(calls, endpoints, …) → list[SecurityLocation]`. Per-language regex tables for sources/sinks. Endpoint handlers → `source`. | **Refactor** into `catalog.py` (structured Source/Sink/Sanitizer catalog); keep `scan()` as a thin compat wrapper. |
| `store.py` | SQLite knowledge store. Tables: `meta`, `repositories`, `analysis_runs`, `files` (cache, `facts_json` blob), `symbols`, `imports`, `calls`, `endpoints`, `security_locations`. Cache key `(repo_id, path, sha256, analyzer, analyzer_version)`. `rebuild_index` wipes+reinserts derived tables each run. `_migrate` drops derived tables on schema bump. | **Extend** — new tables; keep migration + cache semantics. |
| `core.py` | `analyze_repo()` orchestration: discover → detect → analyzer (cache|parse) → graph → security → store → model. `--since` fast path. | **Extend** — add a security pass after the graph pass, gated so `analyze` stays deterministic-core-only and `security` adds the rest. |
| `report_json.py` | `build_model()` → the language-neutral JSON document + `statistics`. | **Extend** — add `findings`, `data_flows`, `security_graph`, `dependencies`, `auth`, `tests` keys. |
| `report_md.py` | 18-section Markdown intelligence report. | Reuse; add a separate security report renderer. |
| `cli.py` | argparse; `analyze` + read-only subcommands over the `Store`. | **Extend** — `security`, `ask`, `trace`, `attack-surface`, `dependencies`, `findings`, `investigate`. |

## Current IR (what analyzers emit today)

```
Symbol(name, qualified_name, kind, language, file, line, end_line, parent,
       visibility, params, return_type, decorators, signature, doc, id)
Import(file, language, raw, module, names, line, kind, resolved_file, id)
Call(file, language, callee_expr, callee_name, line, caller, status,
     callee_symbol, callee_file, id)
Endpoint(method, path, framework, handler, file, line, language, id)
SecurityLocation(file, language, line, category, subcategory, evidence, symbol, id)
FileAnalysis(path, language, analyzer, analyzer_version, status, sha256, size,
             lines, symbols[], imports[], calls[], endpoints[], security[], error)
```

**Gap for security work:** no representation of *values flowing* — no assignments,
no per-call argument expressions, no returns. `Call` carries `callee_expr` and
`callee_name` but not its arguments. This is the single most important Phase-1
extension.

## What is deterministic today (and must stay so)

Everything. `analyze_repo` has no randomness, no network (except `git`), no LLM.
Given the same file bytes + analyzer versions it produces byte-identical JSON
(modulo the `generated_at` timestamp). The security layer must preserve this for
`repomap analyze` and `repomap security`; only `repomap investigate` / `ask` may
optionally involve an LLM, and both must have a deterministic fallback.

## Constraints carried forward

1. Core stays language-neutral — no `if language == …` outside `analyzers/`.
2. Analyzers never raise on bad input.
3. Deterministic ids; versioned schema; content-hash incremental cache.
4. Never fabricate a source location, call edge, or data-flow.
5. Unsupported languages degrade to metadata, never crash.
6. `repomap analyze` remains usable with zero new dependencies beyond tree-sitter.
