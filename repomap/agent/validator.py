"""Deterministic validation — run BEFORE any LLM reasoning.

Every check answers "does this actually exist in the knowledge store / on disk?"
A hypothesis that fails a structural check is marked ``rejected`` or
``insufficient`` — never confirmed on narrative alone.
"""
from __future__ import annotations

import re

from ..query import Query

#: an id/pk-shaped path parameter (`<order_id>`, `:id`, `{pk}`) — shared
#: between the business-logic ownership-check heuristic (investigator.py)
#: and the investigation-priority scorer (agent/priority.py) so both use
#: the exact same definition of "this endpoint takes a resource id."
ID_PARAM_IN_PATH = re.compile(r"[:{<](?:[a-zA-Z_]*_)?(?:id|pk)\b", re.I)


def check_location(q: Query, path: str, line: int) -> bool:
    snip = q.snippet(path, line, 0)
    return "error" not in snip and bool(snip.get("lines"))


def check_flow(q: Query, flow: dict | None) -> tuple[bool, str]:
    if not flow:
        return False, "no data-flow path attached"
    steps = flow.get("steps", [])
    if len(steps) < 2:
        return False, "path has fewer than 2 steps"
    if steps[0]["kind"] not in ("source", "param"):
        return False, "path does not start at a source"
    if steps[-1]["kind"] != "sink":
        return False, "path does not end at a sink"
    for s in steps:
        if not check_location(q, s["file"], s["line"]):
            return False, f"step location {s['file']}:{s['line']} not found on disk"
    return True, "source, sink and all connecting steps verified on disk"


def check_no_authz(q: Query, endpoint_key: str, handler: str) -> tuple[bool, str]:
    az = q.get_authorization_points()
    for a in az:
        if a.get("endpoint") == endpoint_key or a.get("symbol") == handler \
                or (handler and a.get("symbol") and handler.endswith(a["symbol"].split(".")[-1])):
            return False, f"authorization check present at {a['file']}:{a['line']}"
    return True, "no authorization / ownership check associated with this handler"


def check_ownership_verified(q: Query, handler: str) -> tuple[bool, str]:
    for a in q.get_authorization_points():
        if a.get("kind") != "ownership-check":
            continue
        if a.get("symbol") == handler \
                or (handler and a.get("symbol") and handler.endswith(a["symbol"].split(".")[-1])):
            return True, f"ownership check present at {a['file']}:{a['line']}"
    return False, "no ownership-check (resource id vs. caller identity) found for this handler"


def check_guard_nearby(q: Query, file: str, line: int, end_line: int,
                        guard_pattern: re.Pattern) -> tuple[bool, str]:
    """Does a guard-shaped term appear anywhere in this handler's own source?

    A heuristic text-pattern check, same trust tier as the secret/schema
    scanners: a guard keyword in a comment or an unrelated branch still
    counts as "present" here. It answers "is there a plausible guard
    nearby," not "is the guard actually load-bearing."
    """
    span = max(1, end_line - line)
    snip = q.snippet(file, line, context=span)
    if "error" in snip or not snip.get("lines"):
        return False, "handler source not found on disk"
    body = "\n".join(l["text"] for l in snip["lines"] if l["n"] >= line)
    if guard_pattern.search(body):
        return True, "guard-shaped term found in handler body"
    return False, "no guard-shaped term found in handler body"


def check_reaches_resource(q: Query, handler: str) -> tuple[bool, str]:
    for o in q.get_database_operations():
        if o.get("symbol") == handler:
            return True, f"database operation at {o['file']}:{o['line']}"
    for s in q.get_sinks("sql-execution"):
        if s.get("symbol") == handler:
            return True, f"SQL execution at {s['file']}:{s['line']}"
    # transitive: any callee reaches a db op
    for c in q.get_callees(handler):
        if c.get("callee_symbol"):
            for o in q.get_database_operations():
                if o.get("symbol") == c["callee_symbol"]:
                    return True, (f"reaches DB via {c['callee_symbol']} "
                                  f"({o['file']}:{o['line']})")
    return False, "no resource lookup found in or below this handler"


def check_reaches_external(q: Query, handler: str) -> tuple[bool, str]:
    for x in q.get_external_services():
        if x.get("symbol") == handler:
            return True, f"external service call at {x['file']}:{x['line']}"
    for c in q.get_callees(handler):
        if c.get("callee_symbol"):
            for x in q.get_external_services():
                if x.get("symbol") == c["callee_symbol"]:
                    return True, (f"reaches external service via {c['callee_symbol']} "
                                  f"({x['file']}:{x['line']})")
    return False, "no outbound external-service call found in or below this handler"


def check_finding_exists(q: Query, finding_id: str) -> tuple[bool, str]:
    d = q.explain_finding(finding_id)
    if not d:
        return False, f"finding {finding_id} not found"
    if d.get("status") == "suppressed":
        return False, f"finding {finding_id} is suppressed (sanitiser detected on its flow)"
    return True, f"finding {finding_id} ({d['rule_id']}, {d['file']}:{d['line']}) confirmed present"


def check_secret(q: Query, path: str, line: int) -> tuple[bool, str]:
    snip = q.snippet(path, line, 0)
    if "error" in snip or not snip.get("lines"):
        return False, "line not found"
    text = snip["lines"][0]["text"].strip().lower()
    if any(p in text for p in ("example", "changeme", "your_", "<", "dummy", "placeholder")):
        return False, "looks like a placeholder"
    return True, "credential-shaped literal present on the line"
