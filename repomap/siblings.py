"""Sibling-inconsistency analysis.

Every other security module here asks one of two questions: "is this call
dangerous" (`taint.py`, `rules.py`) or "is a control present *anywhere* in
this service/file" (`web_rules.py`'s absence rules). Neither can express what
a manual review disproportionately finds once the obvious gaps are fixed:
**this call site lacks a control that its siblings — other call sites doing
the same thing in this repository — apply.** One connector skips the SSRF
check its neighbours use; one route in an otherwise-guarded router carries no
guard; one Prisma mutation lacks the scoping filter every sibling mutation on
the same model has.

Every finding here is a **population comparison**, stated as one: "N of M
sibling call sites have X; this one doesn't." That is falsifiable by a
reviewer and is explicitly not a claim that X is required, or that the
outlier is wrong to lack it — a genuinely public health-check route in an
otherwise-authenticated router will still be flagged, at low confidence,
because the analysis cannot tell "deliberately different" from "forgotten"
apart. It can only tell you where the repository disagrees with itself.

Both analyses here are pure IR: no file is re-read from disk, so they run on
every language `endpoints`/`calls` are extracted for, not just JS.
"""
from __future__ import annotations

import re
from collections import defaultdict

from .catalog import Catalog
from .derived_invariants import HOLDS, VIOLATES, Member, derive_outliers
from .model import Call, Endpoint, Finding
from .rulekit import GUARD_VERB, is_non_prod, make

# Deliberately broad: this list is never matched against a fixed catalog of
# known-good sanitizers (that's `catalog.py`'s job, used by the taint engine).
# It exists only to decide, empirically, whether *this repository's own
# convention* at a sink category looks like "call a guard first" — so a false
# match here just adds noise to what counts as "guarded" and costs recall,
# it cannot manufacture an accusation against code that has no such call.
# Shared with agent/adversary.py — see rulekit.GUARD_VERB's own docstring.
_GUARD_VERB = GUARD_VERB

_SEV_BY_CATEGORY = {
    "ssrf": "medium", "sql-execution": "medium", "command-execution": "medium",
    "path-traversal": "medium", "code-eval": "medium", "insecure-deserialization": "medium",
}
_WINDOW = 30       # line proximity used only when a call has no enclosing symbol
_MAX_PER_CATEGORY = 8


def _area(path: str, depth: int) -> str:
    return "/".join(path.replace("\\", "/").split("/")[:depth])


def sink_guard_outliers(files: list, catalog: Catalog | None = None, *,
                        min_population: int = 4, min_guarded_fraction: float = 0.6,
                        scope_depth: int = 2) -> list[Finding]:
    """For every (language, sink-category, area) with at least `min_population`
    call sites, if at least `min_guarded_fraction` of them have an apparent
    guard call nearby, flag the remaining ones as outliers against their own
    siblings. A category where guarding is rare or absent produces nothing —
    this only fires when *that area of the repository* has a dominant
    convention.

    "Area" is the call site's path truncated to `scope_depth` leading
    directory segments (e.g. `collector/utils`) — comparing across the WHOLE
    repository dilutes any real local convention into noise: a repo with 600
    unrelated `fetch()` calls and 5 guarded connector-loader calls under one
    subsystem will never clear a 60% threshold repo-wide, even though those 5
    are a real local convention with one outlier. This groups by *where* the
    call lives instead, on the same reasoning a manual reviewer uses when
    comparing "this connector" against "its sibling connectors" — a directory
    convention, not a whole-codebase one. The trade-off: two truly unrelated
    subsystems that happen to share a `scope_depth`-deep path prefix (e.g. two
    unrelated services both under `services/`) get compared as if they were
    siblings; `scope_depth` is a coarse knob, not a package-boundary detector.

    "Nearby": another call in the same enclosing function (`Call.caller`) when
    one is known, else another call within `_WINDOW` lines in the same file —
    a route handler registered as an inline anonymous callback has no
    enclosing symbol in the IR, so the line-window fallback is what lets those
    still participate; it trades some precision for not silently excluding
    that call shape entirely.
    """
    cat = catalog or Catalog()
    calls_by_fn: dict[tuple[str, str], list[Call]] = defaultdict(list)
    calls_by_file: dict[str, list[Call]] = defaultdict(list)
    groups: dict[tuple[str, str], list[Call]] = defaultdict(list)
    for fa in files:
        if is_non_prod(fa.path):
            continue
        lang = fa.language or ""
        for c in fa.calls:
            calls_by_fn[(c.file, c.caller or "")].append(c)
            calls_by_file[c.file].append(c)
            # A chained call's callee_expr embeds its whole receiver as text — for
            # `fetch(url).then(cb)`, the `.then` call's own callee_expr is
            # "fetch(url).then", which still contains the substring "fetch(" and
            # would otherwise inflate the sink population by one extra "site" per
            # link in the chain. A genuine callee reference never has "(" in it.
            if "(" in c.callee_expr or "\n" in c.callee_expr:
                continue
            pat = cat.match_sink(c.callee_expr, lang)
            if pat:
                groups[(lang, pat.subcategory, _area(c.file, scope_depth))].append(c)

    def has_guard(c: Call) -> bool:
        if c.caller:
            return any(g is not c and _GUARD_VERB.search(g.callee_expr)
                      for g in calls_by_fn.get((c.file, c.caller), ()))
        return any(g is not c and abs(g.line - c.line) <= _WINDOW
                  and _GUARD_VERB.search(g.callee_expr)
                  for g in calls_by_file.get(c.file, ()))

    # The population/outlier decision (min size, dominant majority, which members
    # are outliers) lives in one place — derived_invariants.derive_outliers. This
    # check only supplies the grouping key and the per-member property, then
    # phrases the result; it is the same mechanism the derived-invariant layer uses.
    members = [
        Member(group=key, status=HOLDS if has_guard(c) else VIOLATES,
               file=c.file, line=c.line, sort_key=(c.file, c.line), payload=c)
        for key, sites in groups.items() for c in sites
    ]
    out: list[Finding] = []
    for pop, violator, examples in derive_outliers(
            members, min_population=min_population, min_support_fraction=min_guarded_fraction):
        lang, category, _area_key = pop.group
        c = violator.payload
        frac = pop.support_fraction
        conf = round(min(0.3 + 0.3 * frac, 0.6), 2)
        sev = _SEV_BY_CATEGORY.get(category, "low")
        examples = [m.payload for m in examples]
        out.append(make(
            "sibling-guard-inconsistency",
            f"Call lacks the guard most sibling {category} calls in this repository use",
            sev, conf, c.file, c.line,
            f"{pop.support} of {pop.resolved} `{category}`-shaped sink calls in this repository "
            f"have an apparent guard (validate/authorize/allow/check/…-named call) in the same "
            f"function; `{c.callee_expr}` here does not.",
            cwe="CWE-693", owasp="A04:2021-Insecure Design",
            reasoning="A population comparison over this repository's own call sites, not a "
                      "fixed rule about what needs a guard. It cannot tell a deliberate "
                      "exception from a forgotten check apart, so confidence scales with how "
                      "dominant the sibling pattern is and never exceeds 0.6; a same-named "
                      "guard applied by an *outer* caller one level up is invisible here.",
            remediation="Confirm by hand whether this call site is meant to differ from its "
                        "siblings; if not, add the same guard they use.",
            impact="If the omission is unintentional, this call inherits none of the "
                   "protection its siblings apply to the same kind of operation.",
            evidence=[f"{c.file}:{c.line} — {c.callee_expr} (no guard found nearby)"] +
                     [f"{g.file}:{g.line} — {g.callee_expr} (guarded)" for g in examples
                      if (g.file, g.line) != (c.file, c.line)],
            category="sibling-inconsistency", language=lang))
    return out


def route_guard_outliers(endpoints: list[Endpoint], auth_points: list[dict], *,
                         min_routes: int = 6, min_guarded_fraction: float = 0.7) -> list[Finding]:
    """Within one router file, if most routes carry a detected auth guard, flag
    the routes that don't — the SR-38 shape (`/setup-complete` unguarded among
    51-of-57 guarded routes in the same file). Deliberately public routes
    (health checks, the login route itself, onboarding) will still be
    flagged; severity stays low for exactly that reason, and the message says
    so — this is a lead to check by hand, not a claim every route needs a
    guard."""
    guarded_keys = {a["endpoint"] for a in auth_points if a.get("endpoint")}
    # Grouped by file; the population/outlier decision is derive_outliers' —
    # the same single implementation the sink check and the derived-invariant
    # layer use. This check only supplies the key and the per-route property.
    members = [
        Member(group=e.file,
               status=HOLDS if f"{e.method} {e.path}" in guarded_keys else VIOLATES,
               file=e.file, line=e.line, sort_key=(e.file, e.line), payload=e)
        for e in endpoints if not is_non_prod(e.file)
    ]

    out: list[Finding] = []
    for pop, violator, examples in derive_outliers(
            members, min_population=min_routes, min_support_fraction=min_guarded_fraction):
        file = pop.group
        e = violator.payload
        frac = pop.support_fraction
        conf = round(min(0.25 + 0.25 * frac, 0.5), 2)
        examples = [m.payload for m in examples]
        out.append(make(
            "sibling-route-missing-guard",
            "Route lacks the guard most sibling routes in this file carry",
            "low", conf, e.file, e.line,
            f"{pop.support} of {pop.resolved} routes registered in `{file}` carry a detected "
            f"authentication/authorization guard; `{e.method} {e.path}` does not. This may be "
            f"a deliberately public route (a health check, the login/onboarding route itself) "
            f"— confirm by hand.",
            cwe="CWE-862", owasp="A01:2021-Broken Access Control",
            reasoning="Population comparison over this file's own routes, not a fixed list of "
                      "routes that must be guarded — kept at low severity because a genuinely "
                      "public endpoint in an otherwise-guarded router produces exactly this "
                      "same signal.",
            remediation="Add the same guard this file's other routes use, or confirm the "
                        "route is meant to be public and returns nothing sensitive.",
            impact="If unintentional, this route inherits none of its siblings' access "
                   "control — including ones that merely disclose configuration.",
            evidence=[f"{e.file}:{e.line} — {e.method} {e.path} (no guard detected)"] +
                     [f"{x.file}:{x.line} — {x.method} {x.path} (guarded)" for x in examples],
            category="sibling-inconsistency", language=e.language))
    return out
