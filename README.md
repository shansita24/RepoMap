# RepoMap

A **language-neutral repository intelligence engine**. Point it at any repo — a
single-language library or a mixed-language monorepo — and it produces a
structured inventory of what's inside: symbols (functions, classes, types),
imports and dependencies, a call graph, HTTP API endpoints, and
*security-relevant locations* (taint sources and sensitive sinks — **not**
vulnerability findings).

Results land in an incremental **SQLite knowledge store**; re-runs only re-parse
files whose content hash changed. The output is designed to be the
code-understanding foundation for an agentic SAST system.

## 1. What it is / why it exists

Static "where is everything and what talks to what" is the boring prerequisite
for almost every code-analysis task — SAST, refactoring, review triage, agent
context. RepoMap does that once, deterministically, incrementally, across
languages, and writes the result somewhere a machine can consume it. It does
**not** run an LLM, embed anything, or claim a bug exists.

## 2. Supported languages

| Language | Parser | Status |
|---|---|---|
| Python | stdlib `ast` | working |
| JavaScript | Tree-sitter | working |
| TypeScript | Tree-sitter | working |
| Java | Tree-sitter | working |
| Go | Tree-sitter | working |
| Rust | Tree-sitter | working |
| C | Tree-sitter | working |
| C++ | Tree-sitter | working |
| C# | Tree-sitter | working |
| PHP | Tree-sitter | working |

Any other language (Kotlin, Swift, Ruby, Scala, Dart, Lua, Shell, …) is
**detected and recorded as file metadata** with analyzer status `unsupported`;
it never aborts the scan. Adding a language = adding one `LangSpec`
(`repomap/analyzers/specs.py`) — no core changes.

## 3. Architecture

```mermaid
flowchart TD
    CLI[RepoMap CLI] --> SCAN[Repository scanner<br/>git ls-files / walk]
    SCAN --> DET[Language detector<br/>ext · filename · shebang]
    DET --> REG[Analyzer registry]
    REG --> PY[Python analyzer<br/>stdlib ast]
    REG --> TS[Tree-sitter analyzer<br/>1 LangSpec per language]
    REG --> X[future analyzer plugins]
    PY --> IR[Common Intermediate Representation<br/>Symbol · Import · Call · Endpoint · SecurityLocation]
    TS --> IR
    X --> IR
    IR --> GRAPH[Graphs<br/>imports · calls · cycles]
    IR --> SEC[Security-relevant pass]
    IR --> STORE[(SQLite knowledge store)]
    GRAPH --> REP[Reports<br/>Markdown · JSON · Mermaid]
    SEC --> REP
    STORE --> REP
    STORE --> FUT[future: embedding / semantic memory<br/>then AI SAST agents]
```

The rule: **language-specific parsing is isolated from language-neutral
repository intelligence**. The core (`discovery`, `store`, `graph`, `report_*`,
`security`) only ever touches the IR in `repomap/model.py`; it contains no
`if language == …` branching.

## 4. Installation

```bash
cd repomap
pip install -e .
```

Python ≥ 3.10. Dependencies: `tree-sitter` + `tree-sitter-language-pack`
(prebuilt grammars, downloaded/cached on first use). SQLite is stdlib.

## 5. CLI

```bash
repomap analyze <repo>                 # -> <repo>/.repomap/report.md + report.json
repomap analyze <repo> --format md     # one format
repomap analyze <repo> -o report.md    # explicit file (extension picks format)
repomap analyze <repo> --since HEAD~20 # trust cache for files unchanged since a ref
repomap analyze <repo> --ignore vendor --ignore gen   # extra skip dirs
repomap analyze <repo> --rebuild       # clear cache, re-parse everything

repomap status    <repo>               # cache + last-run summary
repomap languages <repo>               # per-language file / analyzer coverage
repomap symbols   <repo> [--kind method --language go]
repomap graph     <repo>               # import graph as mermaid
repomap clean     <repo>               # delete the knowledge store
```

## 6. Example output

`repomap analyze` on the `requests` library:

```
requests: 130 files, 37 analyzed / 0 unsupported (37 parsed, 0 cached, 0 pruned) in 0.45s
  830 symbols | 0 endpoints | 426 call edges | 8 security-relevant | 5 cycles
```

The Markdown report has 18 sections (executive summary → language breakdown →
API attack surface → functions → types → imports → call graph →
security-relevant locations → dependency graph → cycles → cache → parser
coverage → limitations → metadata). The JSON mirror is a flat, language-neutral
document (`repository`, `analysis`, `languages`, `files`, `symbols`, `imports`,
`calls`, `endpoints`, `security_locations`, `cycles`, `statistics`) with stable
entity ids.

## 7. Incremental caching

`.repomap/repomap.db` holds one `files` row per source file:
`(repo, path, sha256, language, analyzer, analyzer_version, status, facts_json)`.

On each run: hash every file → cache hit if `(sha256, analyzer, analyzer_version)`
match → rehydrate the IR from `facts_json` without parsing. Changed/new files are
parsed; deleted files are pruned. The normalised tables (`symbols`, `imports`,
`calls`, `endpoints`, `security_locations`) are rebuilt from the full IR each run
so they stay consistent and indexed.

```
First run:              37 parsed / 0 cached
Second run (no change):  0 parsed / 37 cached
One file edited:         1 parsed / 36 cached
One file deleted:        0 parsed / 36 cached / 1 pruned
```

Bumping an analyzer's `version` (in `repomap/analyzers/*`) invalidates just that
analyzer's rows; bumping `PIPELINE_VERSION` forces a full re-index.

## 8. SQLite knowledge store

Language-neutral schema: `repositories`, `analysis_runs`, `files`, `symbols`,
`imports`, `calls`, `endpoints`, `security_locations`, plus `meta`. Multiple
repositories and multiple runs per repo are supported. Indexes on
`(repo_id, kind)`, `(repo_id, qualified_name)`, `(repo_id, callee_name)`, etc.

## 9. Call graph

Each call site is recorded as `caller → callee_expr` with a **resolution
status**:

| status | meaning |
|---|---|
| `resolved` | exactly one in-repo symbol, **same language**, matches → becomes an edge |
| `ambiguous` | several same-named symbols — not guessed |
| `external` | callee head matches an imported / stdlib module |
| `unresolved` | a call we saw but could not tie to a definition |

RepoMap **never fabricates** an edge. Qualified calls (`obj.method()`) only
resolve via an exact/suffix qualified-name match; bare-name resolution is used
only for unqualified calls. Cross-language calls are never linked (a TS→Python
API call surfaces only via the endpoint table).

## 10. API discovery

Detected via decorator / route patterns, per framework:

| Language | Frameworks |
|---|---|
| Python | Flask, FastAPI/Starlette, Django `urls` |
| JS/TS | Express / Koa / Fastify (`app.get("…", h)`), NestJS (`@Controller`/`@Get`) |
| Java | Spring (`@GetMapping` + `@RequestMapping` base), JAX-RS (`@GET`/`@Path`) |
| Go | `net/http` `HandleFunc`, Gin/Echo/Fiber (`r.GET("…", h)`) |
| C# | ASP.NET (`[HttpGet("…")]` + `[Route]`) |
| PHP | Laravel (`Route::get('…', …)`) |

Each endpoint records method, path, framework, handler, file, line, language.

## 11. Security-relevant locations

RepoMap flags **places a SAST rule would want to look**, by pattern-matching
call expressions per language:

- **sources** — HTTP request params/body/headers, env vars, CLI args, uploads
- **sinks** — SQL execution, command execution, code eval, deserialization,
  file writes, network requests, template rendering, redirects, crypto, auth, JWT

Every endpoint handler is also recorded as a `source` (its inputs are attacker-
controlled). Output wording is *"security-relevant location"* — RepoMap does
**not** assert a vulnerability exists; that needs a real SAST rule plus data-flow
analysis.

## 12. Parser / analyzer coverage

Every report has a coverage table: language → supported? → analyzer → files →
analyzed → status. Unsupported languages show `metadata-only`.

## 13. Limitations

Static analysis only. Not resolved: dynamic dispatch, reflection,
monkey-patching, `eval`, runtime route registration, macros (C/C++/Rust),
generated code, cross-language calls. Import resolution for Go/Java/C# uses
path/segment heuristics — an unmatched module is reported `external`, not
guessed. Endpoint detection covers the frameworks above; custom routers may be
missed. See §17 of any generated report for the full list.

## 14. Future AI-memory integration

RepoMap deliberately stops at **deterministic code facts → SQLite**. The next
layers are separate and do not change the parser architecture:

```
RepoMap  →  Repository Knowledge Store (SQLite)  →  Embedding / semantic memory  →  AI SAST agents
```

The store already carries stable ids, source spans and analyzer provenance for
every symbol/call/endpoint. A semantic layer (e.g. `sqlite-vec` in the *same*
`repomap.db`) would embed those rows and gate re-embedding on the existing
content hash. See `docs/ai-memory-tools-survey.md`.

## 15. Layout

```
repomap/
  cli.py              analyze / status / clean / languages / symbols / graph
  core.py             pipeline orchestration (language-neutral)
  discovery.py        git ls-files / filtered walk, configurable ignores
  languages.py        language detection (ext / filename / shebang)
  model.py            the Common IR — Symbol, Import, Call, Endpoint, SecurityLocation
  analyzers/
    base.py           LanguageAnalyzer interface
    registry.py       language -> analyzer  (the only dispatch point)
    python_ast.py     Python analyzer (stdlib ast)
    treesitter.py     generic tree-sitter analyzer, driven by LangSpec
    specs.py          one LangSpec per tree-sitter language  <-- add languages here
  graph.py            import graph, call resolution, cycle detection
  security.py         security-relevant location tagging
  store.py            SQLite knowledge store + incremental cache
  report_json.py      model assembly + JSON
  report_md.py        18-section Markdown report
tests/                pytest suite + fixtures/poly (mixed-language monorepo)
docs/ai-memory-tools-survey.md
```
