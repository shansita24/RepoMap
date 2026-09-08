# Query / tool API (`repomap/query.py`, `repomap/agent/tools.py`)

The stable read-only interface over the SQLite knowledge store. The agent uses
**only** these; it never runs SQL. Results are compact JSON; raw source is
returned only by `snippet(path, line, context)` for an explicit range.

| Tool | Returns |
|---|---|
| `search_symbols(term, kind?, language?, limit?)` | ranked symbol rows |
| `get_symbol(qualified_name)` / `get_function` | one symbol (params, decorators parsed) |
| `get_file(path)` | file meta + its symbols + endpoints |
| `get_callers(qn)` / `get_callees(qn)` | resolved call-graph neighbours |
| `get_imports(path)` / `get_dependents(path)` | import edges in/out |
| `get_endpoints(method?, path_like?)` | HTTP routes |
| `get_security_locations(category?, subcategory?)` · `get_sources()` · `get_sinks(subcategory?)` | points of interest |
| `find_source_sink_paths(source_cat?, sink_cat?, include_sanitized?)` | `DataFlowPath[]` |
| `trace_dataflow(source, sink)` | fuzzy source→sink path search |
| `get_authentication_points()` · `get_authorization_points()` | `AuthPoint[]` |
| `get_database_operations()` · `get_external_services()` | attributed to functions |
| `get_dependencies(name?)` · `get_secrets()` · `get_tests(covers?)` | context |
| `get_findings(severity?, rule?, min_confidence?, include_suppressed?)` | ranked `Finding[]` |
| `explain_finding(id)` | finding + full evidence + its `DataFlowPath` |
| `snippet(path, line, context=3)` | a few real source lines (explicit range only) |
| `overview()` | store counts + last run |

`agent/tools.py` exposes these as named tools with one-line descriptions
(`catalog()`), a `dispatch(query, name, **kwargs)` entry point, and per-call
recording for the audit trail. Adding a capability = adding a `Query` method +
an `@tool` wrapper — the investigator picks it up via the plan.
