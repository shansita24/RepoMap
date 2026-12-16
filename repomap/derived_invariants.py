"""Data-derived security invariants (Gap G3).

Almost every invariant this engine checks is *authored* — a rule that says, in
advance, "a privileged route needs a guard", "a GET must not mutate". The one
exception has always been the sibling-outlier machinery in `siblings.py`: it
forms its opinion from *this repository's own majority behaviour* ("most sibling
routes here carry an auth guard; this one doesn't") rather than from a fixed
rule. This module generalizes that one data-derived idea into a small, reusable
layer, and makes `siblings.py` a caller of it so there is exactly **one**
population/outlier implementation, not two.

The shape, stated once:

    group comparable operations  →  measure how consistently an ENFORCEMENT
    property holds across the group  →  when it holds for a clear majority of a
    sufficiently large group, treat that as a DERIVED INVARIANT for the group
    and flag the resolved minority that violate it.

What a derived-invariant lead claims, and what it does NOT:

* It is a **population comparison**, falsifiable by a reviewer: "N of M members
  of this group enforce X; this one does not." It is **evidence of an
  inconsistency, not a proven vulnerability** — the layer cannot tell a
  deliberate exception (a genuinely public health-check route, a deliberately
  unscoped lookup of a public record) from a forgotten control apart.
* An **UNKNOWN** member — one whose property status could not be *resolved* —
  is a **gap, never a violation**. It never counts toward the population, never
  toward the support fraction, and is never flagged. Only an *established*
  absence makes a member a violator. This is the layer's main false-positive
  bound: silence on uncertainty.
* An invariant is asserted only when the supporting majority is both **large
  enough** (`min_population` resolved members) and **dominant enough**
  (`min_support_fraction`). A split group asserts nothing.

Everything here is pure IR / already-computed signals — no file is re-read, no
new deep analysis is invented; the layer only composes signals the engine has
already derived.
"""
from __future__ import annotations

import os
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Hashable, Iterator

from .model import Finding
from .rulekit import is_non_prod, make

# -- the three resolved states a member's property can be in -----------------
HOLDS = "holds"        # the property is established present
VIOLATES = "violates"  # the property is established ABSENT (resolved, not merely unknown)
UNKNOWN = "unknown"    # could not be resolved — a gap, never a violation

_MAX_VIOLATORS = 8     # per group; mirrors siblings._MAX_PER_CATEGORY
_MAX_EXAMPLES = 3


@dataclass
class Member:
    """One comparable operation in a candidate population.

    `group` is the grouping key (two members with the same key are siblings).
    `status` is HOLDS / VIOLATES / UNKNOWN. `sort_key` orders members within a
    group deterministically. `payload` is carried untouched to the finding
    builder."""
    group: Hashable
    status: str
    file: str
    line: int
    sort_key: tuple = ()
    payload: Any = None


@dataclass
class Population:
    """A group that cleared the thresholds: its majority defines a derived
    invariant, and `violates` are the resolved members that break it."""
    group: Hashable
    holds: list[Member] = field(default_factory=list)
    violates: list[Member] = field(default_factory=list)
    unknown: list[Member] = field(default_factory=list)

    @property
    def support(self) -> int:
        return len(self.holds)

    @property
    def resolved(self) -> int:
        """Members whose status is established either way. UNKNOWN is excluded:
        it neither supports nor refutes the invariant."""
        return len(self.holds) + len(self.violates)

    @property
    def support_fraction(self) -> float:
        return self.support / self.resolved if self.resolved else 0.0


def derive_outliers(members, *, min_population: int, min_support_fraction: float,
                    max_violators: int = _MAX_VIOLATORS,
                    ) -> Iterator[tuple[Population, Member, list[Member]]]:
    """The single population/outlier implementation.

    Groups `members` by `.group`, and for every group that qualifies as a
    derived invariant yields `(population, violator, examples)` once per
    resolved violator (capped at `max_violators`, ordered by `sort_key`).

    A group qualifies when ALL of:

    * at least `min_population` members are RESOLVED (HOLDS or VIOLATES) —
      UNKNOWN members do not count toward the population;
    * at least one member HOLDS and at least one VIOLATES (an all-holding or
      all-violating group has no outlier and no convention to deviate from);
    * the holding members are at least `min_support_fraction` of the resolved
      members — i.e. a clear majority established the convention.

    `examples` are up to three holding members (the supporting majority), for
    evidence. Nothing is yielded for UNKNOWN members: they are gaps.
    """
    groups: dict[Hashable, Population] = defaultdict(lambda: Population(group=None))  # type: ignore[arg-type]
    for m in members:
        pop = groups[m.group]
        pop.group = m.group
        (pop.holds if m.status == HOLDS
         else pop.violates if m.status == VIOLATES
         else pop.unknown).append(m)
    for pop in groups.values():
        if pop.resolved < min_population or not pop.holds or not pop.violates:
            continue
        if pop.support_fraction < min_support_fraction:
            continue
        examples = sorted(pop.holds, key=lambda m: m.sort_key)[:_MAX_EXAMPLES]
        for violator in sorted(pop.violates, key=lambda m: m.sort_key)[:max_violators]:
            yield pop, violator, examples


# ===========================================================================
# Default-off derived-invariant leads.
#
# These compose already-computed signals (endpoints + auth_points) into
# explicit derived invariants. They are gated OFF by default so a normal scan's
# output is unchanged until the layer is proven; the existing sibling-outlier
# checks in siblings.py keep emitting exactly as before regardless of this gate.
# ===========================================================================

_ENABLE_ENV = "REPOMAP_DERIVED_INVARIANTS"
#: auth_point kinds that establish an *authorization* decision, not merely that
#: the caller was authenticated. Mirrors authz_rules._AUTHZ_KINDS.
_AUTHZ_KINDS = ("authorization", "role-check", "ownership-check", "guard")


def _enabled(explicit: bool | None) -> bool:
    if explicit is not None:
        return explicit
    return (os.environ.get(_ENABLE_ENV) or "").strip().lower() in ("1", "true", "yes", "on")


def _area(path: str, depth: int) -> str:
    return "/".join(path.replace("\\", "/").split("/")[:depth])


def derived_invariant_leads(endpoints: list, auth_points: list[dict], *,
                            enabled: bool | None = None, scope_depth: int = 2,
                            min_population: int = 6, min_support_fraction: float = 0.7,
                            ) -> list[Finding]:
    """Emit `derived-invariant-violation` leads for routes that break a
    convention their sibling routes (grouped by directory area) hold to.

    Two properties, both pure IR over signals the engine already computed:

    * **authentication consistency** — most routes in an area are authenticated;
      this one is not. (Binary: a route either has an auth point or it does not.)
    * **authorization-depth consistency** — among the *authenticated* routes in
      an area, most carry an authorization-level guard (role / ownership /
      permission), not merely authentication; this one carries authentication
      only. A route with no auth point at all is UNKNOWN here — a gap, not a
      violation — because "is it authenticated?" is answered by the first
      property, not this one.

    Default OFF; see module docstring and the engine gate.
    """
    if not _enabled(enabled):
        return []
    eps = [e for e in endpoints if not is_non_prod(e.file)]
    out: list[Finding] = []
    out += _authn_invariant(eps, auth_points, scope_depth, min_population, min_support_fraction)
    out += _authz_depth_invariant(eps, auth_points, scope_depth, min_population, min_support_fraction)
    return out


def _ep_key(e) -> str:
    return f"{e.method} {e.path}"


def _authn_invariant(eps, auth_points, scope_depth, min_population, min_support_fraction):
    authenticated = {a["endpoint"] for a in auth_points if a.get("endpoint")}
    members = [
        Member(group=_area(e.file, scope_depth),
               status=HOLDS if _ep_key(e) in authenticated else VIOLATES,
               file=e.file, line=e.line, sort_key=(e.file, e.line), payload=e)
        for e in eps
    ]
    return list(_emit(
        members, min_population, min_support_fraction,
        prop="requires authentication",
        title="Route breaks the authentication convention its sibling routes hold to",
        describe=lambda e: f"{e.method} {e.path}",
        cwe="CWE-306", owasp="A07:2021-Identification and Authentication Failures",
        absent="no authentication guard was detected on it",
        remediation="Add the same authentication guard this area's other routes use, or confirm "
                    "the route is meant to be public and exposes nothing sensitive.",
        impact="If the omission is unintentional, this route is reachable without the "
               "authentication every sibling route in its area requires.",
    ))


def _authz_depth_invariant(eps, auth_points, scope_depth, min_population, min_support_fraction):
    by_ep: dict[str, list[dict]] = defaultdict(list)
    for a in auth_points:
        if a.get("endpoint"):
            by_ep[a["endpoint"]].append(a)

    def status(e) -> str:
        aps = by_ep.get(_ep_key(e))
        if not aps:
            return UNKNOWN                               # not authenticated here -> a gap, not this property's business
        if any(a.get("kind") in _AUTHZ_KINDS for a in aps):
            return HOLDS
        return VIOLATES                                  # authenticated, but authentication only — established absence

    members = [
        Member(group=_area(e.file, scope_depth), status=status(e),
               file=e.file, line=e.line, sort_key=(e.file, e.line), payload=e)
        for e in eps
    ]
    return list(_emit(
        members, min_population, min_support_fraction,
        prop="applies an authorization check beyond authentication",
        title="Route breaks the authorization-depth convention its sibling routes hold to",
        describe=lambda e: f"{e.method} {e.path}",
        cwe="CWE-862", owasp="A01:2021-Broken Access Control",
        absent="it is authenticated but carries no role/ownership/permission check",
        remediation="Apply the same authorization-level check (role / ownership / permission) its "
                    "sibling routes use, or confirm authentication alone is sufficient here.",
        impact="If unintentional, any authenticated caller can reach this route without the "
               "authorization every sibling route in its area enforces.",
    ))


def _emit(members, min_population, min_support_fraction, *, prop, title, describe,
          cwe, owasp, absent, remediation, impact):
    for pop, violator, examples in derive_outliers(
            members, min_population=min_population, min_support_fraction=min_support_fraction):
        e = violator.payload
        frac = pop.support_fraction
        conf = round(min(0.25 + 0.25 * frac, 0.5), 2)
        area = pop.group
        invariant = f"routes under `{area}/` {prop}"
        yield make(
            "derived-invariant-violation", title, "low", conf, e.file, e.line,
            f"Derived invariant (inferred from this repository's own code): {invariant} — "
            f"{pop.support} of {pop.resolved} sibling routes in this area enforce it, and "
            f"`{describe(e)}` here does not ({absent}). "
            f"This is an inconsistency to check by hand, not a proven vulnerability: the route "
            f"may differ from its siblings deliberately.",
            cwe=cwe, owasp=owasp,
            reasoning=(
                "A derived invariant: a property inferred from a clear majority of comparable "
                f"routes grouped by directory area ({pop.support} of {pop.resolved} resolved "
                "siblings enforce it), then checked against the minority. It is a population "
                "comparison over the repository's own norms, not a fixed rule about what this "
                "route must do, so confidence scales with how dominant the convention is and "
                "never exceeds 0.5. A member whose status could not be resolved is treated as a "
                "gap, not a violation, and a guard applied by an outer proxy, middleware or an "
                "unrecognised name is invisible here."),
            remediation=remediation, impact=impact,
            evidence=[f"derived invariant: {invariant} ({pop.support}/{pop.resolved} siblings enforce it)",
                      f"{e.file}:{e.line} — {describe(e)} (violates: {absent})"] +
                     [f"{x.payload.file}:{x.payload.line} — {describe(x.payload)} (enforces)"
                      for x in examples if (x.payload.file, x.payload.line) != (e.file, e.line)],
            category="derived-invariant", language=getattr(e, "language", ""))
