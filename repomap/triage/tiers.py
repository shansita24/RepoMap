"""Complexity tiers: how much investigation a finding deserves, decided BEFORE any hosted model is called.

    TIER 0  the finding is its own evidence: a committed secret or key, a file that should not be tracked, an exact insecure setting
            (debug flag, bind-all, root container, unpinned action). Reading the flagged spot is the whole investigation.
    TIER 1  a local code issue: the source and the sink are in the flagged function (a request handler that formats a query), or the rule
            is a plain construct (weak hash, `assert`, shell=True) with no flow to trace.
    TIER 2  a flow that crosses a function or file boundary: the flagged function is not itself a handler, so the attacker's input has to
            be traced through its callers.
    TIER 3  access control, business logic, multi-service or framework-dependent behaviour: whether a check is MISSING can only be
            judged by reading what the rest of the application does.

The tier sets the tool budget of both agents (`Thresholds.tier_tool_calls`), whether the local model is tried first, and nothing else:
it never decides whether a finding is real and never removes one. Classification uses only facts already in the finding and RepoMap's
code model, so it is deterministic and costs no tokens. A finding is escalated to a higher tier by the agent stage when its evidence
turns out to be thinner than the tier assumed (see `escalate`).
"""
from __future__ import annotations

from ..sast.context import SecurityContext
from .families import rule_family
from .schema import Finding

_TIER0_FAMILIES = {
    "hardcoded-secret", "secret-in-history", "committed-bytecode", "committed-database", "committed-os-metadata", "committed-env-file",
    "committed-private-key", "committed-backup", "committed-credential-file", "committed-vendored-dependencies", "committed-log-file",
    "flask-bind-all-interfaces", "flask-debug-enabled", "container-root-user", "container-dev-server", "curl-pipe-shell",
    "unpinned-ci-action", "ci-permissions", "unpinned-container-image", "missing-subresource-integrity", "dependency-update-policy",
    "permissive-cors", "assert-used", "dangerous-subprocess-import", "missing-request-timeout", "swallowed-exception",
}
_TIER0_CATEGORIES = {"secret", "repository-hygiene", "dependency"}
_TIER3_FAMILIES = {"missing-authorization", "missing-csrf"}
_TIER3_CATEGORIES = {"authorization", "authentication", "business-logic", "llm"}
_FLOW_FAMILIES = {"sqli", "command-injection", "code-injection", "path-traversal", "ssrf", "open-redirect", "xss", "template-injection",
                  "insecure-deserialization"}


def classify(f: Finding, ctx: SecurityContext | None) -> tuple[int, str]:
    fam = rule_family(f.scanner, f.rule_id, f.category)
    if f.scanner in ("gitleaks", "checkov") or fam in _TIER0_FAMILIES or f.category in _TIER0_CATEGORIES or f.metadata.get("history"):
        return 0, f"the finding is its own evidence ({fam})"
    if fam in _TIER3_FAMILIES or f.category in _TIER3_CATEGORIES:
        return 3, f"access control or business logic ({fam}): needs what the rest of the application does"
    if fam in _FLOW_FAMILIES or f.category in ("sql-injection", "command-injection", "xss", "path-traversal", "ssrf", "deserialization", "injection"):
        if ctx is None:
            return 2, "a flow class, and no code model to say whether it is local"
        sym = ctx.symbol_at(f.file, f.line_start)
        if sym is None:
            return 1, "module-level code: nothing else can call it"
        handler = any(ep["file"] == f.file and (ep.get("handler") or "").endswith((sym["name"], sym["qualified_name"])) for ep in ctx.endpoints)
        if handler:
            return 1, "the flagged function is itself a request handler: source and sink are local"
        callers = ctx.callers_of(sym["qualified_name"])
        if not callers:
            return 1, "the flagged function has no callers in the code model"
        cross = any(c["file"] != f.file for c in callers)
        return 2, ("callers in other files: the input must be traced across files" if cross else "reached through callers in the same file: trace the input")
    return 1, f"a local construct ({fam})"


def tier_budget(tier: int, th) -> tuple[int, int]:
    """(hypothesis tool calls, verifier tool calls) for a tier, never above the global ceilings."""
    table = th.tier_tool_calls or {}
    h, v = table.get(str(max(tier, 0)), [th.max_hypothesis_tool_calls, th.max_verifier_tool_calls])
    return min(int(h), th.max_hypothesis_tool_calls), min(int(v), th.max_verifier_tool_calls)


def escalate(tier: int) -> int:
    return min(tier + 1, 3)
