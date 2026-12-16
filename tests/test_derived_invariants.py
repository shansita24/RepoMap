"""Data-derived security invariants (repomap/derived_invariants.py, Gap G3).

Two layers of test:

* the generic core `derive_outliers` — the single population/outlier
  implementation that siblings.py and the derived-invariant leads both use —
  tested directly on synthetic Member objects (fast, exact, and the only way to
  exercise the UNKNOWN == gap path without a property that can be unknown);
* the default-off `derived_invariant_leads` over Endpoint/AuthPoint objects
  built directly, mirroring tests/test_siblings.py's route tests.
"""
from __future__ import annotations

from dataclasses import asdict

from repomap.derived_invariants import (
    HOLDS, UNKNOWN, VIOLATES, Member, derive_outliers, derived_invariant_leads,
)
from repomap.model import AuthPoint, Endpoint


# -- generic core: derive_outliers ------------------------------------------

def _m(group, status, line, file="a.py"):
    return Member(group=group, status=status, file=file, line=line,
                  sort_key=(file, line), payload=(file, line))


def _flag(members, **kw):
    kw.setdefault("min_population", 6)
    kw.setdefault("min_support_fraction", 0.7)
    return list(derive_outliers(members, **kw))


def test_clear_majority_with_one_outlier_is_flagged_with_support_counts():
    members = [_m("g", HOLDS, i) for i in range(6)] + [_m("g", VIOLATES, 99)]
    out = _flag(members)
    assert len(out) == 1
    pop, violator, examples = out[0]
    assert pop.support == 6 and pop.resolved == 7
    assert violator.line == 99
    assert len(examples) == 3 and all(e.status == HOLDS for e in examples)


def test_below_minimum_population_asserts_no_invariant():
    members = [_m("g", HOLDS, i) for i in range(4)] + [_m("g", VIOLATES, 99)]
    assert _flag(members) == []                  # 5 resolved < min_population 6


def test_no_clear_majority_asserts_no_invariant():
    # 4 hold / 3 violate = 0.57 support, below 0.7: the group is split
    members = [_m("g", HOLDS, i) for i in range(4)] + [_m("g", VIOLATES, 10 + i) for i in range(3)]
    assert _flag(members) == []


def test_all_holding_or_all_violating_has_no_outlier():
    assert _flag([_m("g", HOLDS, i) for i in range(7)]) == []
    assert _flag([_m("g", VIOLATES, i) for i in range(7)]) == []


def test_unknown_members_are_a_gap_not_a_violation_and_do_not_count():
    # 6 hold, 0 violate, 4 unknown. UNKNOWN is never a violator and never counts
    # toward the population or the fraction, so there is nothing to flag.
    members = [_m("g", HOLDS, i) for i in range(6)] + [_m("g", UNKNOWN, 50 + i) for i in range(4)]
    assert _flag(members) == []


def test_unknown_does_not_dilute_an_otherwise_clear_majority():
    # 6 hold, 1 violate, 5 unknown. If unknowns counted against support the
    # fraction would be 6/12 = 0.5 and nothing would fire; because they are a
    # gap the fraction is 6/7 and the one established violator is flagged.
    members = ([_m("g", HOLDS, i) for i in range(6)]
               + [_m("g", VIOLATES, 99)]
               + [_m("g", UNKNOWN, 50 + i) for i in range(5)])
    out = _flag(members)
    assert len(out) == 1
    pop, violator, _ = out[0]
    assert pop.support == 6 and pop.resolved == 7 and violator.line == 99


def test_violators_are_capped_per_group():
    members = [_m("g", HOLDS, i) for i in range(20)] + [_m("g", VIOLATES, 100 + i) for i in range(12)]
    # support fraction 20/32 = 0.625 < 0.7 -> nothing; raise support
    members += [_m("g", HOLDS, 200 + i) for i in range(10)]   # 30/42 = 0.71
    out = _flag(members)
    assert len(out) == 8                         # _MAX_VIOLATORS, not 12


def test_groups_are_independent():
    members = ([_m("g1", HOLDS, i) for i in range(6)] + [_m("g1", VIOLATES, 99)]
               + [_m("g2", VIOLATES, i) for i in range(6)] + [_m("g2", HOLDS, 99)])
    out = _flag(members)
    groups = {pop.group for pop, _, _ in out}
    assert groups == {"g1"}                       # g2 has no majority (1 of 7 holds)


# -- derived_invariant_leads over endpoints + auth_points -------------------

def _ep(path, method="GET", file="api/routes.py", line=1):
    return Endpoint(method=method, path=path, framework="flask", handler="h",
                    file=file, line=line, language="python").finalize()


def _ap(method, path, kind="authentication", file="api/routes.py", line=1):
    return asdict(AuthPoint(kind=kind, mechanism="decorator", file=file, line=line,
                            language="python", endpoint=f"{method} {path}",
                            evidence="guard").finalize())


def test_leads_are_off_by_default(monkeypatch):
    monkeypatch.delenv("REPOMAP_DERIVED_INVARIANTS", raising=False)
    eps = [_ep(f"/r{i}", line=i) for i in range(6)] + [_ep("/open", line=99)]
    aps = [_ap("GET", f"/r{i}") for i in range(6)]
    assert derived_invariant_leads(eps, aps) == []            # env unset -> silent
    assert derived_invariant_leads(eps, aps, enabled=False) == []


def test_env_var_enables_leads(monkeypatch):
    monkeypatch.setenv("REPOMAP_DERIVED_INVARIANTS", "1")
    eps = [_ep(f"/r{i}", line=i) for i in range(6)] + [_ep("/open", line=99)]
    aps = [_ap("GET", f"/r{i}") for i in range(6)]
    out = derived_invariant_leads(eps, aps)
    ids = {f.rule_id for f in out}
    assert ids == {"derived-invariant-violation"}


def test_authentication_invariant_flags_the_unauthenticated_outlier():
    # 6 authenticated routes under one area, one is not: derived invariant
    # "routes under api/ require authentication"; the outlier violates it.
    eps = [_ep(f"/r{i}", line=i) for i in range(6)] + [_ep("/open", line=99)]
    aps = [_ap("GET", f"/r{i}") for i in range(6)]
    out = derived_invariant_leads(eps, aps, enabled=True)
    authn = [f for f in out if "authentication convention" in f.title]
    assert len(authn) == 1
    f = authn[0]
    assert f.line == 99 and f.severity == "low" and f.confidence <= 0.5
    assert "6 of 7" in f.message
    assert "Derived invariant" in f.message
    assert "not a proven vulnerability" in f.message
    assert any("enforce it" in e for e in f.evidence)


def test_authorization_depth_unknown_route_is_a_gap_not_a_violation():
    # 6 routes carry an ownership-check (authorization-level); one route carries
    # authentication only (a violation); a seventh route has NO auth point at all
    # — UNKNOWN for the authz-depth property, so it must not be flagged by it.
    eps = ([_ep(f"/r{i}", line=i) for i in range(6)]
           + [_ep("/shallow", line=90)] + [_ep("/public", line=91)])
    aps = ([_ap("GET", f"/r{i}", kind="ownership-check") for i in range(6)]
           + [_ap("GET", "/shallow", kind="authentication")])
    out = derived_invariant_leads(eps, aps, enabled=True)
    depth = [f for f in out if "authorization-depth" in f.title]
    assert [f.line for f in depth] == [90]       # /shallow only; /public (unknown) is a gap


def test_split_area_asserts_no_invariant():
    eps = [_ep(f"/r{i}", line=i) for i in range(4)] + [_ep(f"/o{i}", line=20 + i) for i in range(3)]
    aps = [_ap("GET", f"/r{i}") for i in range(4)]   # 4 of 7 authenticated = 0.57
    assert derived_invariant_leads(eps, aps, enabled=True) == []


def test_consistent_area_produces_no_noise():
    eps = [_ep(f"/r{i}", line=i) for i in range(6)]
    aps = [_ap("GET", f"/r{i}", kind="authorization") for i in range(6)]
    assert derived_invariant_leads(eps, aps, enabled=True) == []


def test_non_prod_routes_are_excluded_from_the_population():
    eps = ([_ep(f"/r{i}", line=i, file="api/routes.py") for i in range(3)]
           + [_ep("/open", line=99, file="api/routes.py")]
           + [_ep(f"/t{i}", line=i, file="tests/test_api.py") for i in range(5)])
    aps = [_ap("GET", f"/r{i}") for i in range(3)]
    # prod population is 4 (<6): no invariant even though tests/ would pad it
    assert derived_invariant_leads(eps, aps, enabled=True) == []
