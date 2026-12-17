"""Security layer orchestrator (deterministic).

Consumes the parsed IR + graphs, derives security context (auth points, DB
operations, external services, tests, dependencies, secrets), runs the taint
engine and the rule engine, builds the security knowledge graph, and returns a
single ``SecurityModel`` dict. No LLM, no network.
"""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import asdict
from pathlib import Path
from typing import Any

from . import RULES_VERSION, TAINT_VERSION
from .catalog import Catalog
from .deps import is_manifest, parse as parse_manifest
from .lockfiles import MAX_LOCK_BYTES, inventory_summary, is_lockfile, parse_lockfile, resolve as resolve_versions
from .model import AuthPoint, DbOperation, ExternalService, TestCase
from .rules import SEV_ORDER
from .rules import evaluate as evaluate_rules
from .schema import scan_file as scan_schema
from .secrets import scan_file as scan_secrets
from .security import scan as catalog_scan
from .taint import run as run_taint

# ---- context-discovery pattern tables --------------------------------------
_AUTH_DECORATORS = re.compile(
    r"login_required|requires?_auth|authenticated|permission_required|"
    r"PreAuthorize|Secured|RolesAllowed|Authorize|jwt_required|"
    r"IsAuthenticated|has_permission|require_role|auth\.required", re.I)
#: identifiers that, appearing among a route's middleware, mean "this route
#: checks who the caller is / what they may do". Name-based like every other
#: auth heuristic here — a guard called `check` would be missed, one called
#: `authLogger` would be over-matched.
_AUTH_MIDDLEWARE = re.compile(
    r"(?i)auth|login|session|jwt|token|api_?key|role|permission|admin|guard|protect|"
    r"private|passport|valid(?:ated)?(?:request|user|api|token|session)|isloggedin|"
    r"ensureLoggedIn|multiuser|integrity|signature|signed")
_AUTHZ_MIDDLEWARE = re.compile(r"(?i:role|permission|admin|manager|authoriz|acl)|can[A-Z_]")
_AUTHZ_CALLS = re.compile(
    r"\b(check_permission|has_perm|has_role|can_access|authorize|"
    r"current_user|request\.user|get_current_user|"
    r"abort\(403|PermissionDenied|AccessDenied|hasAuthority|hasRole)\b", re.I)
# A more specific signal than _AUTHZ_CALLS: a call whose OWN name says it
# checks the resource against the caller's identity, not just that *some*
# authz-shaped name is present. `callee_expr` is the call target only (no
# arguments — see the SINKS comment in catalog.py), so a co-occurrence check
# against e.g. `.filter(owner=request.user)` would never see the keyword
# argument text; matching the helper's own name is what's actually visible.
_OWNERSHIP_CALLS = re.compile(
    r"\b(is_owner|ensure_owner|verify_owner|assert_owner|check_owner(?:ship)?|"
    r"owns|belongs_to|owner_of)\b", re.I)
_AUTHN_CALLS = re.compile(
    r"\b(authenticate|login|sign_in|verify_password|check_password|jwt\.decode|"
    r"jwt\.verify|verify_token|decode_token|session\[|passport\.|OAuth)\b", re.I)
_DB_LIBS = re.compile(
    r"sqlite3|psycopg2?|pymysql|MySQLdb|sqlalchemy|django\.db|peewee|"
    r"mongoose|sequelize|typeorm|prisma|knex|pg\b|mysql2|"
    r"database/sql|gorm|sqlx|jdbc|hibernate|Dapper|EntityFramework|"
    r"mysqli|PDO|doctrine", re.I)
_TEST_DIR = re.compile(r"(^|/)(tests?|__tests__|spec|testing)(/|$)", re.I)
_TEST_NAME = re.compile(r"(^test[_A-Z]|_test$|Tests?$|Spec$|\.test\.|\.spec\.)")
_SEC_TEST = re.compile(r"auth|permission|access|inject|xss|csrf|security|owner|forbid|401|403", re.I)
_SECRET_SCAN_MAX = 400_000
#: construction of a ReAct-style LLM agent loop (LangChain and friends) — see
#: rules.py::llm-prompt-injection-surface. Every framework of this shape trusts
#: prior conversation turns / tool observations as part of its reasoning
#: context, with no cryptographic boundary between system- and model/user-
#: authored content — a structural risk, not a specific misconfiguration.
_AGENT_EXECUTOR_CALLS = re.compile(
    r"\b(AgentExecutor(\.from_agent_and_tools)?|initialize_agent|"
    r"create_react_agent|create_openai_tools_agent|create_tool_calling_agent|"
    r"create_structured_chat_agent|create_json_chat_agent)\b")


def run(files: list, graphs: dict[str, Any], repo: Path,
        *, catalog: Catalog | None = None, external: str | None = None,
        external_timeout: int = 120, semgrep_config: str | None = None,
        osv: bool = False, history: bool = False,
        derived_invariants_on: bool | None = None,
        graph_query_on: bool | None = None) -> dict[str, Any]:
    # Gap G3 — the data-derived invariant layer. None => read env
    # (REPOMAP_DERIVED_INVARIANTS); True/False forces it. Default off: a normal
    # scan's output is unchanged until the layer is proven.
    # Gap G4 — graph query layer + trust/identity/tenant nodes. None => read env
    # (REPOMAP_SECURITY_GRAPH_QUERY); True/False forces it. Also default off.
    cat = catalog or Catalog()
    lang_by_file = {fa.path: (fa.language or "") for fa in files}
    calls = [c for fa in files for c in fa.calls]
    # a route registered inside a test file (a mock app, a supertest call) is
    # not part of the deployed attack surface — confirmed live: it inflated
    # an endpoint count and seeded taint from test-only "handlers".
    endpoints = [e for fa in files for e in fa.endpoints if not _is_non_prod(e.file)]
    symbols = [s for fa in files for s in fa.symbols]
    sym_by_qual = {s.qualified_name: s for s in symbols}
    sym_by_file: dict[str, list] = defaultdict(list)
    sym_by_name: dict[str, list] = defaultdict(list)
    for s in symbols:
        sym_by_file[s.file].append(s)
        sym_by_name[s.name].append(s)

    # A spec-first service (connexion, API Gateway, a vendor contract) may
    # declare its whole route table in a shipped OpenAPI/Swagger document and
    # register no route in source at all. The workspace flow already folds
    # those operations in; the single-repo scan did not, so such a service
    # presented an *empty* endpoint set — nothing for the access-control rules
    # to weigh and nothing for the AI attack-surface pass to audit. Merge the
    # spec operations here too, and resolve each operationId back to its
    # indexed source symbol so the added endpoint carries a real file/line/body
    # (not the YAML), which is what every downstream endpoint consumer needs.
    openapi_info = {"specs": 0, "added": 0, "resolved": 0, "skipped": 0}
    try:
        from .openapi import (find_specs as _find_specs,
                              resolve_endpoints_to_source as _resolve_eps,
                              spec_endpoints as _spec_eps)
        from .httpcalls import normalize_path as _norm_path
        _known = {(e.method.upper(), _norm_path(e.path) or "/") for e in endpoints}
        _spec_dicts: list[dict] = []
        for _spec in _find_specs(repo):
            if _spec.suffix.lower() != ".json":
                try:
                    import yaml  # noqa: F401
                except ImportError:
                    openapi_info["skipped"] += 1
                    continue
            _eps = _spec_eps(_spec, repo)
            if not _eps:
                continue
            openapi_info["specs"] += 1
            for _e in _eps:
                _key = (_e["method"].upper(), _norm_path(_e["path"]) or "/")
                if _key in _known or _is_non_prod(_e["file"]):
                    continue
                _known.add(_key)
                _spec_dicts.append(_e)
        openapi_info["resolved"] = _resolve_eps(_spec_dicts, sym_by_qual, sym_by_name)
        openapi_info["added"] = len(_spec_dicts)
        from .model import Endpoint as _Endpoint
        for _e in _spec_dicts:
            endpoints.append(_Endpoint(
                method=_e["method"], path=_e["path"], framework=_e.get("framework") or "openapi",
                handler=_e.get("handler") or "", file=_e["file"], line=int(_e.get("line") or 0),
                language=_e.get("language") or "openapi").finalize())
    except Exception:
        pass    # spec merge is best-effort; a malformed spec never fails a scan

    seclocs = catalog_scan(calls, endpoints, {}, lang_by_file)

    # -- taint ----------------------------------------------------
    taint = run_taint(files, endpoints, cat)
    flows = taint["data_flow_paths"]
    # taint-free structural signal: a dynamically *built* SQL string reaching a
    # SQL sink (concatenation / f-string). No source proven -> "possible".
    # Skip any that a real (source-started) taint path already covers.
    _covered = {(p["file"], p["line"]) for p in flows}
    flows += [p for p in _dynamic_query_flows(files, cat)
              if (p["file"], p["line"]) not in _covered]

    # -- auth points --------------------------------------------
    auth_points: list[AuthPoint] = []
    ep_by_handler = {}
    for e in endpoints:
        ep_by_handler.setdefault(e.handler, e)
        ep_by_handler.setdefault(e.handler.split(".")[-1], e)

    # Express/Koa-style middleware: `app.post("/x", [validatedRequest, ...], fn)`.
    # The endpoint's `handler` text holds that second argument, so a guard
    # named in it is an auth point on exactly that route. Without this every
    # route in a middleware-guarded app read as "no authorization detected"
    # (518 of 518 on a real repo whose routes overwhelmingly carry
    # `validatedRequest`).
    #
    # JS/TS-only, deliberately: `Endpoint.handler` holds that middleware-array
    # text only for `_routes_from_calls`' second-positional-argument convention
    # (treesitter.py). For Python, `Endpoint.handler` is always just the bare
    # function NAME (python_ast.py's `Endpoint(handler=node.name, ...)`) — so
    # this same broad regex, run unscoped, matched the substring "session" in
    # a handler function merely named `create_session`/`get_session_history`
    # and credited it as an authentication guard. Confirmed live against a
    # real FastAPI repo with zero real auth anywhere: every session/auth-named
    # handler falsely read as guarded, which silently suppressed
    # missing-authorization and service-without-authentication across the
    # entire service. Flask/Django endpoints have the same bare-name shape and
    # are excluded for the same reason.
    for e in endpoints:
        if e.language not in ("javascript", "typescript") or not _AUTH_MIDDLEWARE.search(e.handler):
            continue
        kind = ("authorization" if _AUTHZ_MIDDLEWARE.search(e.handler) else "authentication")
        auth_points.append(AuthPoint(
            kind=kind, mechanism="middleware", file=e.file, line=e.line,
            language=e.language, symbol=None, endpoint=f"{e.method} {e.path}",
            evidence=e.handler[:100]).finalize())

    # Python authentication above the handler (app/router middleware, before_request hooks, router and route Depends): router_auth.py
    if any((e.language or "") == "python" for e in endpoints):
        from . import router_auth
        py_texts: dict[str, str] = {}
        for fa in files:
            if fa.path.endswith(".py") and not _is_non_prod(fa.path):
                try:
                    p = repo / fa.path
                    py_texts[fa.path] = p.read_text(encoding="utf-8", errors="replace") if p.stat().st_size < 1_000_000 else ""
                except OSError:
                    continue
        auth_points.extend(router_auth.scan(endpoints, py_texts))

    for s in symbols:
        if s.kind not in ("function", "method", "constructor"):
            continue
        ep = ep_by_handler.get(s.qualified_name) or ep_by_handler.get(s.name)
        ep_key = f"{ep.method} {ep.path}" if ep else None
        for dec in s.decorators:
            if _AUTH_DECORATORS.search(dec):
                kind = ("authorization" if re.search(r"role|perm|Authorize|Secured", dec, re.I)
                        else "authentication")
                auth_points.append(AuthPoint(
                    kind=kind, mechanism="decorator", file=s.file, line=s.line,
                    language=s.language, symbol=s.qualified_name, endpoint=ep_key,
                    evidence=f"@{dec}").finalize())
    for c in calls:
        expr = c.callee_expr
        enc = c.caller
        ep = ep_by_handler.get(enc or "") if enc else None
        ep_key = f"{ep.method} {ep.path}" if ep else None
        if _OWNERSHIP_CALLS.search(expr):
            auth_points.append(AuthPoint(
                kind="ownership-check", mechanism="call", file=c.file, line=c.line,
                language=c.language, symbol=enc, endpoint=ep_key,
                evidence=expr[:100]).finalize())
        elif _AUTHZ_CALLS.search(expr):
            auth_points.append(AuthPoint(
                kind="authorization", mechanism="call", file=c.file, line=c.line,
                language=c.language, symbol=enc, endpoint=ep_key,
                evidence=expr[:100]).finalize())
        elif _AUTHN_CALLS.search(expr):
            auth_points.append(AuthPoint(
                kind="authentication", mechanism="call", file=c.file, line=c.line,
                language=c.language, symbol=enc, endpoint=ep_key,
                evidence=expr[:100]).finalize())

    # -- db operations & external services --------------------
    db_ops: list[DbOperation] = []
    ext_svcs: list[ExternalService] = []
    for c in calls:
        lang = c.language
        if cat.match_sink(c.callee_expr, lang) and \
                (p := cat.match_sink(c.callee_expr, lang)).subcategory == "sql-execution":
            lib = _first(_DB_LIBS, c.callee_expr) or _lib_hint(files, c.file) or "unknown"
            db_ops.append(DbOperation(
                kind="raw" if ".raw" in c.callee_expr.lower() else "query",
                library=lib, file=c.file, line=c.line, language=lang,
                symbol=c.caller, raw_sql=True, evidence=c.callee_expr[:100]).finalize())
        sp = cat.match_sink(c.callee_expr, lang)
        if sp and sp.subcategory == "ssrf":
            ext_svcs.append(ExternalService(
                kind="http", file=c.file, line=c.line, language=lang,
                target=_url_in(c.args), method=_method_in(c.callee_expr),
                symbol=c.caller, evidence=c.callee_expr[:100]).finalize())

    # -- tests --------------------------------------------------
    tests: list[TestCase] = []
    # q covers a call to cn when q == cn or q ends with "." + cn: index every dotted suffix of every
    # qualified name once, so each call is one lookup instead of a scan of all symbols
    by_suffix: dict[str, list[str]] | None = None
    for fa in files:
        if not (_TEST_DIR.search(fa.path) or _TEST_NAME.search(Path(fa.path).name)):
            continue
        called = defaultdict(set)
        for c in fa.calls:
            if c.caller:
                called[c.caller].add(c.callee_name)
        for s in fa.symbols:
            if s.kind not in ("function", "method"):
                continue
            if not (_TEST_NAME.search(s.name) or "test" in s.name.lower()):
                continue
            covers = []
            cns = called.get(s.qualified_name, ())
            if cns and by_suffix is None:
                by_suffix = defaultdict(list)
                for q in sym_by_qual:
                    parts = q.split(".")
                    for i in range(len(parts)):
                        by_suffix[".".join(parts[i:])].append(q)
            for cn in cns:
                covers.extend(by_suffix.get(cn, ()))
            kind = ("security" if _SEC_TEST.search(s.name) else
                    "api" if re.search(r"api|endpoint|route|client|request", s.name, re.I)
                    else "integration" if _TEST_DIR.search(fa.path) else "unit")
            tests.append(TestCase(
                kind=kind, name=s.qualified_name, file=fa.path, line=s.line,
                language=s.language, covers=sorted(set(covers))).finalize())

    # -- dependencies, secrets & schema (read from disk) -----
    dependencies = []
    locked, manifests_seen, lockfiles_seen = [], [], []
    secrets = []
    sensitive_columns = []
    for fa in files:
        abs_p = repo / fa.path
        eco = is_manifest(fa.path)
        try:
            if eco is not None and abs_p.is_file():
                dependencies.extend(parse_manifest(fa.path, abs_p.read_bytes()))
                manifests_seen.append(fa.path)
            if is_lockfile(fa.path) and abs_p.is_file() and abs_p.stat().st_size <= MAX_LOCK_BYTES:
                locked.extend(parse_lockfile(fa.path, abs_p.read_bytes()))
                lockfiles_seen.append(fa.path)
        except OSError:
            pass
        if fa.status in ("analyzed", "unsupported", "ignored") and fa.size <= _SECRET_SCAN_MAX:
            try:
                data = abs_p.read_bytes()
            except OSError:
                data = None
            if data is not None:
                secrets.extend(scan_secrets(fa.path, data))
                sensitive_columns.extend(scan_schema(fa.path, data))

    # -- which handlers can reach a DB op (for IDOR rule) ---
    handlers_reaching_db = _handlers_reaching_db(files, graphs, db_ops, seclocs)

    # -- LLM agent-executor construction (for llm-prompt-injection-surface) --
    agent_executors = [
        {"file": c.file, "line": c.line, "expr": c.callee_expr}
        for c in calls if _AGENT_EXECUTOR_CALLS.search(c.callee_expr)
    ]

    dependencies = resolve_versions(dependencies, locked)              # declared vs resolved: a range is never treated as the installed version
    inventory = inventory_summary(dependencies, manifests_seen, lockfiles_seen)
    sec: dict[str, Any] = {
        "versions": {"taint": TAINT_VERSION, "rules": RULES_VERSION},
        "endpoints": [asdict(e) for e in endpoints],
        "openapi": openapi_info,
        "security_locations": [asdict(s) for s in seclocs],
        "data_flow_paths": flows,
        "taint_stats": taint["stats"],
        "unresolved_tainted_calls": taint.get("unresolved_tainted_calls", []),
        "auth_points": [asdict(a) for a in auth_points],
        "db_operations": [asdict(o) for o in db_ops],
        "external_services": [asdict(x) for x in ext_svcs],
        "tests": [asdict(t) for t in tests],
        "dependencies": [asdict(d) for d in dependencies],
        "dependency_inventory": inventory,
        "secrets": [asdict(s) for s in secrets],
        "schema_credential_columns": [asdict(c) for c in sensitive_columns],
        "_lang_by_file": lang_by_file,
        "_handlers_reaching_db": handlers_reaching_db,
        "_handler_params": {q: (s.params or []) for q, s in sym_by_qual.items()
                           if s.kind in ("function", "method", "constructor")},
        "_agent_executors": agent_executors,
    }
    from .repo_hygiene import scan as scan_hygiene
    from .templates import scan as scan_templates
    hygiene_findings, hygiene_diag = scan_hygiene(repo)
    from .env_templates import scan as scan_env_templates
    from . import authz_rules, correlate, defect_rules, derived_invariants, generic_rules, iac_rules, redos, rulekit, siblings, web_rules
    tracked = rulekit.tracked_files(repo)
    auth_point_dicts = [asdict(a) for a in auth_points]
    hygiene_findings = (hygiene_findings + scan_env_templates(repo)
                        + web_rules.scan(repo, tracked) + iac_rules.scan(repo, tracked)
                        + web_rules.service_level(repo, tracked, endpoints, auth_point_dicts)
                        + siblings.route_guard_outliers(endpoints, auth_point_dicts)
                        + derived_invariants.derived_invariant_leads(endpoints, auth_point_dicts, enabled=derived_invariants_on)
                        + authz_rules.idor_scan(repo, endpoints, auth_point_dicts, {(s.file, s.name): (s.line, s.end_line) for s in symbols})
                        + authz_rules.privileged_route_scan(endpoints, auth_point_dicts)
                        + siblings.sink_guard_outliers(files, cat)
                        + correlate.leaked_secret_kept_on_fallback(repo, tracked)
                        + web_rules.write_only_counters(repo, tracked)
                        + redos.scan(repo, tracked) + defect_rules.scan(repo, tracked)
                        + generic_rules.scan(repo, tracked))
    native = _demote_subprocess_without_shell(_demote_flows_with_a_nearby_containment_guard(
        _suppress_safe_path_accessors(
            evaluate_rules(sec) + _flask_insecure_run_configs(calls, repo)
            + scan_templates(files, calls, cat, repo) + hygiene_findings, repo), repo), repo)

    # -- external scanners (opt-in) ---------------------------------
    ext_findings: list = []
    ext_diagnostics: list = []
    if external:
        from .external.runner import run_external
        ext_findings, ext_diagnostics = run_external(
            repo, external, timeout=external_timeout, semgrep_config=semgrep_config)
    from .external.dedup import merge as merge_external
    all_findings = _demote_non_prod(merge_external(native, ext_findings))

    # -- OSV/CVE dependency lookup (opt-in network call; see gitsource.py for
    #    the only other one — cloning a `path` that's itself a git URL) --
    osv_diag: dict[str, Any] = {"requested": False}
    if osv:
        from .osv import check as osv_check
        osv_findings, osv_diag = osv_check(sec["dependencies"])
        all_findings = sorted(all_findings + osv_findings,
                              key=lambda f: (-SEV_ORDER.index(f.severity), -f.confidence))
        osv_diag["requested"] = True

    # -- git-history secret scan (opt-in; see history_secrets.py) --------
    history_diag: dict[str, Any] = {"requested": False}
    if history:
        from .history_secrets import scan as scan_history
        history_findings, hdiag = scan_history(repo)
        all_findings = sorted(all_findings + history_findings,
                              key=lambda f: (-SEV_ORDER.index(f.severity), -f.confidence))
        history_diag = {"requested": True, **asdict(hdiag)}

    sec["findings"] = [asdict(f) for f in all_findings]
    sec["external"] = {
        "requested": external, "timeout": external_timeout,
        "diagnostics": [asdict(d) for d in ext_diagnostics],
        "raw_findings": len(ext_findings),
    }
    sec["osv"] = osv_diag
    sec["history"] = history_diag
    sec["hygiene"] = asdict(hygiene_diag)

    # -- security knowledge graph -----------------------------
    from .secgraph import build as build_secgraph
    g = build_secgraph(sec)
    sec["graph_nodes"] = g["nodes"]
    sec["graph_edges"] = g["edges"]
    sec["mermaid"] = g["mermaid"]

    # Gap G4 — composable query layer + trust-boundary/identity/tenant nodes.
    # Off by default: when the gate is off this is a no-op and the graph above
    # is unchanged. When on, it augments graph_nodes/edges and surfaces the
    # extended query set under sec["graph_queries"].
    from .graphquery import attach as attach_graph_queries
    gq = attach_graph_queries(sec, sec["graph_nodes"], sec["graph_edges"],
                              explicit=graph_query_on)
    if gq is not None:
        sec["graph_queries"] = gq

    sec["summary"] = _summarise(sec)
    return sec


# -- helpers ------------------------------------------------------------

_CONCAT = re.compile(r"\+|%s|%d|\.format\(|f['\"]|`[^`]*\$\{|\$\w+|\"\s*\+|\.\s*join\(")

#: a `.run(...)` call (Flask/Werkzeug's dev-server entry point, but not
#: restricted to a proven Flask instance — like Bandit's own B104/B201,
#: this is a structural signal on the call shape itself, not a taint proof)
#: carrying either a debug flag or a bind-all host. Native, not delegated to
#: Bandit, because Bandit's own B201 needs the `.run()` receiver to resolve
#: to a locally visible `Flask(...)` instantiation in that same file to
#: fire at all — confirmed live against a real multi-app repo where 3 of 9
#: vulnerable apps imported their `app` object from another module and
#: B201 silently never fired for any of them, despite the exact same
#: `debug=True` sitting in the exact same call Bandit *did* correctly flag
#: for `host="0.0.0.0"` on those same lines (B104 has no such requirement).
#:
#: Matched against the **raw source text**, not `Call.args` — the IR's
#: `args` list drops keyword names entirely (`_argtext(k.value)` in
#: python_ast.py keeps only the value, so `debug=True` and an unrelated
#: positional `True` are indistinguishable there). A small line window
#: starting at the call site covers a multi-line `.run(\n  host=...,\n  ...)`
#: call, which a real fixture in the wild uses.
_DEBUG_TRUE = re.compile(r"(?i)\bdebug\s*=\s*True\b")
_BIND_ALL = re.compile(r"""(?i)(host\s*=\s*)?['"]0\.0\.0\.0['"]""")
#: generous enough to cover a real-world formatting style seen in the wild:
#: one arg per line with a blank line between each (confirmed live against
#: a `.run(\n\n    host=...,\n\n    port=...,\n\n    debug=True\n\n)` call
#: that a 6-line window missed entirely).
_WINDOW_LINES = 12


def _to_matching_paren(window: str) -> str:
    """Truncate `window` at the closing paren matching `.run(`'s own opening
    one (paren-depth balanced, not the first `)` seen — a nested call like
    `os.getenv("HOST", "0.0.0.0")` inside the args would otherwise truncate
    before a later `debug=True` on the same call)."""
    start = window.find(".run(")
    if start == -1:
        return window
    open_at = start + len(".run(") - 1
    depth = 0
    for i in range(open_at, len(window)):
        if window[i] == "(":
            depth += 1
        elif window[i] == ")":
            depth -= 1
            if depth == 0:
                return window[:i + 1]
    return window   # unbalanced within the window -- use the whole thing


def _flask_insecure_run_configs(calls, repo: Path) -> list:
    from .model import Finding
    out: list[Finding] = []
    src_cache: dict[str, list[str] | None] = {}
    for c in calls:
        expr = (c.callee_expr or "")
        if not expr.endswith(".run"):
            continue
        if c.file not in src_cache:
            try:
                src_cache[c.file] = (repo / c.file).read_text("utf-8", "replace").splitlines()
            except OSError:
                src_cache[c.file] = None
        lines = src_cache[c.file]
        if not lines or c.line < 1:
            continue
        window = "\n".join(lines[c.line - 1: c.line - 1 + _WINDOW_LINES])
        window = _to_matching_paren(window)
        has_debug = bool(_DEBUG_TRUE.search(window))
        has_bind_all = bool(_BIND_ALL.search(window))
        evidence_text = re.sub(r"\s+", " ", window).strip()[:180]
        if has_debug:
            out.append(Finding(
                rule_id="flask-debug-enabled", title="Debug mode enabled on a dev server",
                severity="high", confidence=0.7, cwe="CWE-489", owasp="A05:2021-Security Misconfiguration",
                file=c.file, line=c.line, language=c.language,
                message="A `.run(..., debug=True)` call exposes the interactive Werkzeug "
                       "debugger, which executes arbitrary Python via its console once an "
                       "unhandled exception is triggered.",
                reasoning="Structural match on a `.run()` call carrying a literal "
                         "`debug=True` argument — independent of whether the receiver can "
                         "be proven to be a Flask instance in this file.",
                remediation="Set debug=False (or omit it) outside local development; use "
                           "explicit logging instead if stack traces are needed.",
                impact="Any request that triggers an unhandled exception hands the "
                      "requester an interactive Python console running as the server "
                      "process — remote code execution once the debugger PIN is known or "
                      "guessed.",
                nist="CM-7", mitre="T1190",
                evidence=[f"{c.file}:{c.line} — {evidence_text}"],
            ).finalize())
        if has_bind_all:
            out.append(Finding(
                rule_id="flask-bind-all-interfaces", title="Server bound to all network interfaces",
                severity="high", confidence=0.6, cwe="CWE-1327", owasp="A05:2021-Security Misconfiguration",
                file=c.file, line=c.line, language=c.language,
                message="A `.run(host=\"0.0.0.0\", ...)` call accepts connections from any "
                       "network interface, not just loopback.",
                reasoning="Structural match on a `.run()` call carrying a literal "
                         "`0.0.0.0` host argument (keyword or positional).",
                remediation="Bind 127.0.0.1 by default; make 0.0.0.0 opt-in via an "
                           "environment variable read at startup, so the insecure binding "
                           "is visible in a diff rather than the hardcoded default.",
                impact="Every endpoint this process serves becomes reachable from the "
                      "local network (or the internet, on a permissively-firewalled host), "
                      "not just from the machine running it.",
                nist="SC-7", mitre="T1190",
                evidence=[f"{c.file}:{c.line} — {evidence_text}"],
            ).finalize())
    return out


#: `Path(x)` (pathlib's constructor) performs no I/O by itself — the
#: `sink.path` catalog pattern still treats a bare `Path\b` call as a
#: path-traversal sink because RepoMap's sink-matching only ever inspects a
#: call's *own* arguments, not what happens to its return value; without
#: that, `Path(user_input).open(...)` (a real vulnerability — `open` is a
#: dangerous method on the value `Path()` returns, but `user_input` is only
#: an argument to the *inner* `Path(...)` call, not to `.open()`) would go
#: undetected entirely. The tradeoff is a false positive on `Path(x).name`
#: (or `.stem`/`.suffix`/`.parts`), which strips every directory component
#: and is the standard safe pattern for turning an arbitrary path into a
#: bare filename — confirmed live as a real false positive comparing
#: RepoMap against a manual review, where the flagged code was the project's
#: own verified-safe fix. Narrowing the catalog regex itself would lose the
#: `Path(x).open()` case entirely (see above), so this reads the source
#: line instead: a `path-traversal` finding on a bare `Path(...)` call is
#: suppressed only when that same line shows nothing but a safe accessor
#: chained on — never when a real I/O method is also present.
_SAFE_PATH_CHAIN = re.compile(r"Path\([^()]*\)\s*\.\s*(name|stem|suffix|suffixes|parts)\b")
_DANGEROUS_PATH_METHOD = re.compile(
    r"\.(open|read_text|read_bytes|write_text|write_bytes|unlink|rglob|glob"
    r"|iterdir|rename|replace|touch|mkdir|rmdir|chmod|symlink_to)\b")


def _suppress_safe_path_accessors(findings: list, repo: Path) -> list:
    from .model import Finding
    src_cache: dict[str, list[str] | None] = {}
    out: list[Finding] = []
    for f in findings:
        if f.rule_id != "path-traversal" or f.status != "reported":
            out.append(f)
            continue
        if f.file not in src_cache:
            try:
                src_cache[f.file] = (repo / f.file).read_text("utf-8", "replace").splitlines()
            except OSError:
                src_cache[f.file] = None
        lines = src_cache[f.file]
        line = lines[f.line - 1] if lines and 1 <= f.line <= len(lines) else ""
        if _SAFE_PATH_CHAIN.search(line) and not _DANGEROUS_PATH_METHOD.search(line):
            f.status = "suppressed"
            f.reasoning += (" Suppressed: Path(...) here is immediately narrowed to "
                           ".name/.stem/.suffix/.parts before use, which strips every "
                           "directory component — not a traversal-capable access.")
        out.append(f)
    return out


#: a boundary check applied as a SEPARATE `if (!guard(a, b)) throw` after the
#: path is already built (`isWithin(path.resolve(base), path.resolve(target))`)
#: is invisible to the sanitizer catalog by construction — that catalog only
#: matches a sanitizer as part of an ASSIGNMENT's right-hand side, because
#: that's the only place the taint engine currently looks. Confirmed live
#: against a real repo: `renameLogoFile` in server/utils/files/logo.js builds
#: a path with path.join(...) then immediately validates it with `if
#: (!isWithin(...)) throw` a few lines later — a real, working containment
#: check the finding didn't see at all. Fixing this properly means teaching
#: taint.py to recognise a guard clause between an assign and a sink as a
#: control-flow sanitizer, not a text-window heuristic (a real project TODO
#: — see docs/limitations.md); until then, DEMOTE (not suppress) a
#: path-traversal/file-write finding whose sink line sits near a call shaped
#: like this, since the heuristic cannot confirm the guard applies to this
#: exact value.
_CONTAINMENT_GUARD = re.compile(
    r"(?i)\bis[_-]?within\b|\bpath[_-]?contains?\b|\bwithin[_-]?directory\b|"
    r"\bis[_-]?safe[_-]?path\b|\bis[_-]?inside\b")


#: `subprocess.run/call/Popen/check_output/check_call` **without** `shell=True`
#: never invokes a shell — Python passes the argument list to `execve` directly, so
#: no shell metacharacter (`;`, `|`, `` ` ``, `$(...)`) is ever interpreted. That is
#: precisely why the list form is the documented-safe alternative to `os.system`, and
#: is the same distinction Bandit itself draws (B602 `shell=True` vs. the much
#: lower-severity B603 without it). Confirmed live: a real false positive where a
#: value reached `subprocess.run([...], input=tainted.encode(), ...)` — the tainted
#: data flows to the process's STDIN, not argv or a shell, and was flagged as
#: "command-execution" regardless. `os.system`/`os.popen`/`commands.getoutput` are
#: excluded from this demotion — those always invoke a shell, no `shell=True` to check.
_SUBPROCESS_CALL = re.compile(r"subprocess\.(run|call|Popen|check_output|check_call)\s*\(")
_SHELL_TRUE = re.compile(r"shell\s*=\s*True\b")


def _demote_subprocess_without_shell(findings: list, repo: Path) -> list:
    src_cache: dict[str, list[str] | None] = {}
    for f in findings:
        if f.rule_id != "command-injection" or f.status != "reported" or f.language != "python":
            continue
        if f.file not in src_cache:
            try:
                src_cache[f.file] = (repo / f.file).read_text("utf-8", "replace").splitlines()
            except OSError:
                src_cache[f.file] = None
        lines = src_cache[f.file]
        if not lines or not (1 <= f.line <= len(lines)):
            continue
        window = "\n".join(lines[f.line - 1: min(len(lines), f.line + 7)])
        if not _SUBPROCESS_CALL.match(window.lstrip()) and not _SUBPROCESS_CALL.search(
                lines[f.line - 1]):
            continue          # os.system/os.popen/commands.getoutput — always a shell
        if _SHELL_TRUE.search(window):
            continue          # shell=True IS present — genuinely shell-reachable, leave it
        if f.severity in ("critical", "high"):
            f.severity = "low"
        f.confidence = round(min(f.confidence, 0.3), 3)
        f.reasoning = (f.reasoning + " " if f.reasoning else "") + (
            "Demoted: subprocess.*() with no shell=True in this call never invokes a shell — "
            "Python passes the argument list straight to execve, so no shell metacharacter "
            "is interpreted. The tainted value may still reach one argv element (a narrower "
            "risk than shell injection, or none at all if it only reaches input=/stdin=) — "
            "confirm by hand.")
    return findings


def _demote_flows_with_a_nearby_containment_guard(findings: list, repo: Path) -> list:
    src_cache: dict[str, list[str] | None] = {}
    for f in findings:
        if f.rule_id not in ("path-traversal", "file-write") or f.status != "reported" \
                or f.severity not in ("medium", "high", "critical"):
            continue
        if f.file not in src_cache:
            try:
                src_cache[f.file] = (repo / f.file).read_text("utf-8", "replace").splitlines()
            except OSError:
                src_cache[f.file] = None
        lines = src_cache[f.file]
        if not lines:
            continue
        lo, hi = max(0, f.line - 30), min(len(lines), f.line + 5)
        if _CONTAINMENT_GUARD.search("\n".join(lines[lo:hi])):
            f.severity = "low"
            f.reasoning = (f.reasoning + " " if f.reasoning else "") + (
                "Demoted: a containment-guard-shaped call (isWithin/pathContains/...) appears "
                "nearby in this file. The taint engine only recognises a sanitizer applied as "
                "a value transform, not a separate `if (!guard(...)) throw` validation "
                "afterward, so this may already be handled — confirm by hand.")
    return findings


from .rulekit import is_non_prod as _is_non_prod  # noqa: E402


def _demote_non_prod(findings: list) -> list:
    """A finding whose location is a test, fixture, mock, example or docs
    file is real data but not a deployed-code vulnerability — a secret in a
    test fixture or a "path traversal" in a unit test's own setup. Demoted
    to low (which the report files under Observations), never dropped:
    `secrets.py` deliberately doesn't skip test paths outright because a real
    secret leaking into a fixture is still a leak (docs/limitations.md), so
    this keeps it visible without letting it outrank production findings.
    On one real repo this moved ~30 of 39 "high" secret findings (test
    fixtures, setup docs) out of the top tier."""
    for f in findings:
        # an env *template* is by definition named ".example" — exactly the
        # file this rule exists to inspect, so it is never "non-production".
        if f.rule_id == "secret-default-in-env-template":
            continue
        if f.severity in ("critical", "high", "medium") and _is_non_prod(f.file):
            f.severity = "low"
            f.reasoning = (f.reasoning + " " if f.reasoning else "") + (
                "Located in a test/fixture/example/docs path, so demoted to low — not "
                "part of the deployed code.")
    return findings


_INTERP = re.compile(r"\$\{([^{}]*)\}")
#: an interpolated expression that can't carry per-request data: a no-argument
#: call (`PGVector.tableName()`), an UPPER_CASE constant, or an instance
#: property (`this.operator.cosine`, configured at construction).
_STATIC_EXPR = re.compile(
    r"^\s*(?:[A-Z][A-Z0-9_]*(?:\.[A-Z][A-Z0-9_]*)*|[\w$.]+\(\s*\)|this(?:\.\w+)+)\s*$")
_REAL_CONCAT = re.compile(r"\+|%s|%d|\.format\(|\.join\(")


def _only_static_interpolations(arg_blob: str) -> bool:
    """A template-literal query whose every `${...}` is a static expression
    (a no-arg method call or a constant) and which has no other string
    building isn't "dynamically built from attacker input" — it's a fixed
    query with a configured identifier spliced in. Confirmed live: nine
    "critical" SQL-injection findings on one real repo were all
    `` `SELECT COUNT(id) FROM "${PGVector.tableName()}"` ``, where the
    table name is admin configuration, not request data. A `${id}` or
    `${req.body.x}` in the same template is *not* static and still fires."""
    parts = _INTERP.findall(arg_blob)
    if not parts or not all(_STATIC_EXPR.match(p) for p in parts):
        return False
    return not _REAL_CONCAT.search(_INTERP.sub("", arg_blob))


def _dynamic_query_flows(files, cat):
    """SQL sink whose argument (or a local assignment feeding it) is a built
    string. Emits a `DataFlowPath` with source_category='dynamic-sql-string'."""
    from .model import DataFlowPath, DataFlowStep
    out = []
    for fa in files:
        assigns_by_func = defaultdict(list)
        for a in fa.assigns:
            assigns_by_func[a.func].append(a)
        for c in fa.calls:
            sp = cat.match_sink(c.callee_expr, c.language)
            if not sp or sp.subcategory != "sql-execution":
                continue
            # the query text only: the rest are bound parameters (`execute("... ?", (a, k * 10))`), and building one of
            # those is not building SQL -- they also render arithmetic as `+`
            arg_blob = c.args[0] if c.args else ""
            built_here = bool(_CONCAT.search(arg_blob)) and not _only_static_interpolations(arg_blob)
            feeder = None
            arg_ids = set(re.findall(r"[A-Za-z_]\w*", arg_blob))
            for a in assigns_by_func.get(c.caller, []):
                if a.target in arg_ids and _CONCAT.search(a.rhs) and \
                        re.search(r"(?i)select|insert|update|delete|where|from", a.rhs):
                    feeder = a
                    break
            if not built_here and feeder is None:
                continue
            steps = []
            if feeder is not None:
                steps.append(DataFlowStep("assign", f"{feeder.target} = {feeder.rhs}"[:120],
                                          fa.path, feeder.line, c.caller, "dynamic-sql-string"))
            steps.append(DataFlowStep("sink", c.callee_expr[:120], fa.path, c.line,
                                      c.caller, sp.id))
            p = DataFlowPath(source_category="dynamic-sql-string",
                             sink_category="sql-execution", steps=steps,
                             certainty="possible", sanitized=False, hops=0).finalize()
            out.append({**asdict(p), "steps": [asdict(s) for s in p.steps]})
    return out


def _first(rx, text):
    m = rx.search(text)
    return m.group(0) if m else None


def _lib_hint(files, path):
    for fa in files:
        if fa.path == path:
            for imp in fa.imports:
                if _DB_LIBS.search(imp.module):
                    return imp.module.split(".")[0]
    return None


def _url_in(args):
    for a in args:
        m = re.search(r"https?://[^\s'\"]+", a)
        if m:
            return m.group(0)
    return None


def _method_in(expr):
    m = re.search(r"\.(get|post|put|delete|patch|head|Get|Post|NewRequest)\b", expr)
    return m.group(1).upper() if m else None


def _handlers_reaching_db(files, graphs, db_ops, seclocs) -> set[str]:
    db_funcs = {o.symbol for o in db_ops if o.symbol}
    db_funcs |= {s.symbol for s in seclocs
                 if s.subcategory == "sql-execution" and s.symbol}
    if not db_funcs:
        return set()
    # reverse call graph over resolved edges
    callers: dict[str, set[str]] = defaultdict(set)
    for e in graphs.get("call_edges", []):
        callers[e["callee"]].add(e["caller"])
    reaching: set[str] = set()
    frontier = set(db_funcs)
    for _ in range(12):
        nxt = set()
        for f in frontier:
            for c in callers.get(f, ()):
                if c not in reaching:
                    reaching.add(c)
                    nxt.add(c)
        if not nxt:
            break
        frontier = nxt
    return reaching | db_funcs


def _summarise(sec):
    from collections import Counter
    fs = sec["findings"]
    reported = [f for f in fs if f["status"] == "reported"]
    engines_ran = [d["engine"] for d in sec.get("external", {}).get("diagnostics", [])
                  if d.get("ran")]
    corroborated = sum(1 for f in reported if len(f.get("engines", ["repomap"])) > 1)
    by_engine: Counter = Counter()
    for f in reported:
        for e in f.get("engines", ["repomap"]):
            by_engine[e] += 1
    return {
        "findings_total": len(fs),
        "findings_reported": len(reported),
        "by_severity": dict(Counter(f["severity"] for f in reported).most_common()),
        "by_rule": dict(Counter(f["rule_id"] for f in reported).most_common()),
        "by_engine": dict(by_engine.most_common()),
        "external_engines_ran": engines_ran,
        "corroborated_findings": corroborated,
        "data_flow_paths": len(sec["data_flow_paths"]),
        "unsanitized_paths": sum(1 for p in sec["data_flow_paths"] if not p["sanitized"]),
        "endpoints": len(sec["endpoints"]),
        "endpoints_without_authz": _eps_without_authz(sec),
        "auth_points": len(sec["auth_points"]),
        "db_operations": len(sec["db_operations"]),
        "external_services": len(sec["external_services"]),
        "dependencies": len(sec["dependencies"]),
        "secrets": len(sec["secrets"]),
        "tests": len(sec["tests"]),
    }


def _eps_without_authz(sec) -> int:
    guarded = {a["endpoint"] for a in sec["auth_points"] if a.get("endpoint")}
    guarded |= {a["symbol"] for a in sec["auth_points"]
                if a["kind"] in ("authorization", "role-check", "ownership-check")}
    n = 0
    for e in sec["endpoints"]:
        key = f"{e['method']} {e['path']}"
        if key not in guarded and e["handler"] not in guarded:
            n += 1
    return n
