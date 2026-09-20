"""The agent's toolbox — thin, named wrappers over :class:`repomap.query.Query`.

Every tool takes JSON-able kwargs and returns a JSON-able result. The investigator
records every call (name, args, short result summary) for the audit trail.
"""
from __future__ import annotations

import inspect
from typing import Any, Callable

from ..query import Query
from . import priority

# name -> (callable(query, **kwargs), one-line description)
TOOLS: dict[str, tuple[Callable, str]] = {}


def tool(desc: str):
    def deco(fn):
        TOOLS[fn.__name__] = (fn, desc)
        return fn
    return deco


@tool("Full-text search over symbol names / qualified names.")
def search_symbols(q: Query, term: str, kind: str | None = None,
                   language: str | None = None, limit: int = 50):
    return q.search_symbols(term, kind, language, limit)


@tool("Get one symbol (function/class/...) by qualified name.")
def get_symbol(q: Query, qualified_name: str):
    return q.get_symbol(qualified_name)


@tool("List a file's symbols, endpoints and metadata.")
def get_file(q: Query, path: str):
    return q.get_file(path)


@tool("Resolved callers of a function.")
def get_callers(q: Query, qualified_name: str):
    return q.get_callers(qualified_name)


@tool("Calls made by a function (with resolution status).")
def get_callees(q: Query, qualified_name: str):
    return q.get_callees(qualified_name)


@tool("List HTTP endpoints (optionally filtered by method / path substring).")
def get_endpoints(q: Query, method: str | None = None, path_like: str | None = None):
    return q.get_endpoints(method, path_like)


@tool("Security-relevant locations (sources / sinks).")
def get_security_locations(q: Query, category: str | None = None, subcategory: str | None = None):
    return q.get_security_locations(category, subcategory)


@tool("Data-flow paths from a source category to a sink category.")
def find_source_sink_paths(q: Query, source_category: str | None = None,
                           sink_category: str | None = None, include_sanitized: bool = False):
    return q.find_source_sink_paths(source_category, sink_category, include_sanitized)


@tool("Fuzzy source->sink trace, e.g. trace_dataflow('HTTP input', 'SQL execution').")
def trace_dataflow(q: Query, source: str, sink: str):
    return q.trace_dataflow(source, sink)


@tool("Detected authentication points.")
def get_authentication_points(q: Query):
    return q.get_authentication_points()


@tool("Detected authorization / ownership / role checks.")
def get_authorization_points(q: Query):
    return q.get_authorization_points()


@tool("Database operations (query/exec/raw) with attributed function.")
def get_database_operations(q: Query):
    return q.get_database_operations()


@tool("Outbound external-service calls (HTTP clients, etc.).")
def get_external_services(q: Query):
    return q.get_external_services()


@tool("Third-party dependencies (optionally filtered by name).")
def get_dependencies(q: Query, name: str | None = None):
    return q.get_dependencies(name)


@tool("Hardcoded-secret locations (redacted).")
def get_secrets(q: Query):
    return q.get_secrets()


@tool("Tests, optionally those covering a symbol/endpoint.")
def get_tests(q: Query, covers: str | None = None):
    return q.get_tests(covers)


@tool("Deterministic security findings (filter by severity / rule / confidence).")
def get_findings(q: Query, severity: str | None = None, rule: str | None = None,
                 min_confidence: float = 0.0, include_suppressed: bool = False):
    return q.get_findings(severity, rule, min_confidence, include_suppressed)


@tool("Full evidence + data-flow for one finding id.")
def explain_finding(q: Query, finding_id: str):
    return q.explain_finding(finding_id)


@tool("Read a few source lines around a location (explicit range only).")
def snippet(q: Query, path: str, line: int, context: int = 3):
    return q.snippet(path, line, context)


@tool("Endpoints ranked by investigation-order signals (id param, reaches a "
      "resource, missing authz/ownership, existing finding) — a starting-point "
      "hint, not a vulnerability score.")
def get_investigation_priorities(q: Query):
    return priority.score_endpoints(q)


def dispatch(q: Query, name: str, **kwargs) -> Any:
    if name not in TOOLS:
        raise KeyError(f"unknown tool: {name}")
    return TOOLS[name][0](q, **kwargs)


def catalog(detailed: bool = False) -> list[dict]:
    """`detailed=True` adds each tool's parameter names/requiredness (via
    `inspect.signature`, excluding the leading `q: Query` argument) — used
    by the dynamic (ReAct) loop to render a tool spec the LLM can call
    correctly. The plain form is unchanged for any other caller."""
    out = []
    for n, (fn, d) in sorted(TOOLS.items()):
        entry: dict[str, Any] = {"name": n, "description": d}
        if detailed:
            params = list(inspect.signature(fn).parameters.values())[1:]  # skip `q`
            entry["params"] = [
                {"name": p.name, "required": p.default is inspect.Parameter.empty,
                 "default": None if p.default is inspect.Parameter.empty else p.default}
                for p in params
            ]
        out.append(entry)
    return out
