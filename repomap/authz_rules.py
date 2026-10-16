"""Access-control rules that need the handler's *source*, not just the route table.

Two generic checks (nothing here names a repository, a file or a route):

* `idor-missing-ownership-check` -- a route takes a resource identifier, the handler looks that identifier up directly, and nothing in the
  handler compares the record to the caller (no current-user / owner / tenant / permission reference). Authentication alone is NOT treated as
  authorisation: `@login_required` proves who the caller is, not that the order is theirs. `rules.py`'s `missing-authorization` only speaks when
  the handler has no guard at all and a recognised DB call; this covers the authenticated-but-unchecked and ORM-lookup shape. Fires only on
  authenticated routes: an unauthenticated lookup by id is a missing-authentication question and may be a public resource.
* `privileged-route-unguarded` -- a route whose path says it is privileged (`/admin/...`, `/internal/...`, `/delete_user`) carries no guard
  although other routes of the same application do. A route-population check (`siblings.route_guard_outliers`) needs six routes in one file
  to form an opinion; a path that announces itself as privileged does not need a population.

Both state what they looked for and what they did not prove, and report as leads (medium/low confidence), never as confirmed vulnerabilities.
"""
from __future__ import annotations

import re
from collections import defaultdict
from pathlib import Path

from . import rulekit as rk
from .model import Finding

_AUTHZ_KINDS = ("authorization", "role-check", "ownership-check", "guard")
_PATH_PARAM = re.compile(r"<(?:\w+:)?(\w+)>|:(\w+)|\{(\w+)\}")
_ID_NAME = re.compile(r"(?i)(^|_)(id|pk|uuid|guid|slug|key|ref|number|no)$|id$")
#: a lookup of a record by that identifier
_LOOKUP = r"(\.|->)(get|get_or_404|first_or_404|find|findById|find_by_id|findOne|findByPk|find_one|findUnique|retrieve|filter_by|filter|where|fetch|load|delete|update|destroy|remove|query|execute|read)\w*\s*\("
#: any reference to the caller's identity, an owner/tenant field, or a permission decision
_OWNERSHIP = re.compile(
    r"(?i)current_user|g\.user|request\.user|req\.user|req\.session|request\.session|\bsession\b|\bowner\w*|\btenant\w*|\buser_?id\b|\buserId\b"
    r"|\baccount_?id\b|\.user\b|\bis_admin\b|\bisAdmin\b|has_perm|permission|\bauthoriz|\bcan\(|\bability\b|abort\(\s*40[13]|\b40[13]\b|Forbidden"
    r"|PermissionDenied|Unauthorized|\bgetPrincipal\b|\bPrincipal\b|@PreAuthorize|\bAuthentication\b")
_PRIVILEGED_PATH = re.compile(r"(?i)(^|[/_-])(admin|administrator|internal|superuser|sudo|impersonate|root|manage|management|debug|backoffice)([/_-]|$)"
                              r"|(^|/)(delete|remove|purge|wipe|drop|reset|promote|ban)_?\w*")
_NEXT_ROUTE = re.compile(r"(?m)^\s*(@\w+\.(route|get|post|put|delete|patch)\b|(app|router|api)\.(get|post|put|delete|patch|all|use)\s*\()")
_SOURCE_LANGS = ("python", "javascript", "typescript", "java", "php", "ruby", "go", "csharp")


def _read_lines(repo: Path, rel: str) -> list[str]:
    return (rk.read_text(repo, rel) or "").splitlines()


def _handler_body(lines: list[str], start: int, symbol_end: int | None, other_starts: list[int]) -> str:
    """The handler's text: its symbol span when the IR has one, otherwise from the route line to the next route (capped)."""
    first = max(start - 1, 0)
    if symbol_end and symbol_end >= start:
        last = symbol_end
    else:
        later = [n for n in other_starts if n > start]
        last = min(later) - 1 if later else start + 40
        last = min(last, start + 60)
    return "\n".join(lines[first:last])


def _param_names(path: str) -> list[str]:
    return [next(g for g in m.groups() if g) for m in _PATH_PARAM.finditer(path)]


def idor_scan(repo: Path, endpoints: list, auth_points: list[dict], symbols: dict | None = None) -> list[Finding]:
    symbols = symbols or {}
    authz_syms = {a.get("symbol") for a in auth_points if a.get("kind") in _AUTHZ_KINDS}
    authz_eps = {a.get("endpoint") for a in auth_points if a.get("endpoint") and a.get("kind") in _AUTHZ_KINDS}
    starts: dict[str, list[int]] = defaultdict(list)
    for e in endpoints:
        starts[e.file].append(e.line)
    cache: dict[str, list[str]] = {}
    out: list[Finding] = []
    for e in endpoints:
        if e.language not in _SOURCE_LANGS or rk.is_non_prod(e.file):
            continue
        ids = [p for p in _param_names(e.path) if _ID_NAME.search(p)]
        if not ids or e.handler in authz_syms or f"{e.method} {e.path}" in authz_eps:
            continue
        lines = cache.setdefault(e.file, _read_lines(repo, e.file))
        sym = symbols.get((e.file, e.handler))
        body = _handler_body(lines, sym[0] if sym else e.line, sym[1] if sym else None, starts[e.file])
        if not body:
            continue
        # Only where the caller is authenticated: that is when "whose record is this?" has an answer. An unauthenticated lookup by id is a
        # missing-authentication question (`missing-authorization` / `service-without-authentication` speak to it), and may be a public resource.
        if not any(a.get("endpoint") == f"{e.method} {e.path}" or a.get("symbol") == e.handler for a in auth_points):
            continue
        param = next((p for p in ids if re.search(_LOOKUP + r"[^;\n]*\b" + re.escape(p) + r"\b", body)), None)
        if param is None:
            continue
        if _OWNERSHIP.search(body):
            continue
        out.append(rk.make(
            "idor-missing-ownership-check", "Resource looked up by identifier with no ownership check", "medium", 0.4, e.file, e.line,
            f"`{e.method} {e.path}` loads a record by `{param}` straight from the request, and its handler never refers to the caller, an owner/tenant field "
            f"or a permission check (it is authenticated, which says who the caller is, not that the record is theirs).",
            cwe="CWE-639", owasp="A01:2021-Broken Access Control",
            reasoning="Searched the handler body for a lookup keyed by the route's identifier and for any reference to current-user / owner / tenant / "
                      "permission. Ownership enforced in a model default scope, a middleware or a shared helper is invisible here: confirm by reading "
                      "what the lookup returns for another user's identifier.",
            remediation="Scope the lookup to the caller (`filter(id=..., owner=current_user)`) or compare the record's owner to the caller and return 403/404.",
            impact="Any signed-in caller can read or change another user's record by changing the identifier (insecure direct object reference).",
            evidence=[f"{e.file}:{e.line} — {e.method} {e.path} -> {e.handler}", f"lookup keyed by `{param}`; no caller/owner/permission reference in the handler"],
            category="missing-authorization", language=e.language, nist="AC-3"))
    return out


def privileged_route_scan(endpoints: list, auth_points: list[dict]) -> list[Finding]:
    guarded = {a["endpoint"] for a in auth_points if a.get("endpoint")}
    by_file: dict[str, list] = defaultdict(list)
    for e in endpoints:
        if not rk.is_non_prod(e.file):
            by_file[e.file].append(e)
    out: list[Finding] = []
    for file, eps in by_file.items():
        sample = [e for e in eps if f"{e.method} {e.path}" in guarded]
        if not sample:                      # no convention to deviate from: `service-without-authentication` speaks to that case
            continue
        for e in sorted(eps, key=lambda x: x.line):
            if f"{e.method} {e.path}" in guarded or not _PRIVILEGED_PATH.search(e.path):
                continue
            out.append(rk.make(
                "privileged-route-unguarded", "Privileged-looking route without an access guard", "medium", 0.4, e.file, e.line,
                f"`{e.method} {e.path}` looks like an administrative or destructive route, and no authentication/authorization guard was detected on it, "
                f"although {len(sample)} other route(s) in `{file}` carry one.",
                cwe="CWE-862", owasp="A01:2021-Broken Access Control",
                reasoning="The path names a privileged operation and the route has no detected guard while its siblings do. A guard applied by a proxy, a "
                          "blueprint-level hook or an unrecognised name is a false positive; this is a lead to check, not a claim.",
                remediation="Require authentication and an administrator/role check on the route, or confirm it is intentionally public.",
                impact="If unintentional, anyone who can reach the route can perform the privileged operation.",
                evidence=[f"{e.file}:{e.line} — {e.method} {e.path} (no guard detected)"] + [f"{x.file}:{x.line} — {x.method} {x.path} (guarded)" for x in sample[:2]],
                category="missing-authorization", language=e.language, nist="AC-3"))
    return out
