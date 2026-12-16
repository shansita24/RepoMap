"""Gap G4 — the composable query layer over the security graph plus the
trust-boundary / identity / tenant nodes (repomap/graphquery.py).

Everything is gated OFF by default, so the first guarantee tested here is that
a scan's graph output is unchanged until the gate is opened.
"""
from __future__ import annotations

from repomap import graphquery
from repomap.graphquery import GraphView, attach, augment, enabled, queries
from repomap.model import make_id
from repomap.secgraph import build as build_secgraph


# -- a small, self-contained security model --------------------------------

def _sec() -> dict:
    """Two endpoints behind one handler each: /items is authenticated and
    ownership-scoped and hits the DB; /admin/users is wide open and also hits
    the DB. One tainted source->sql path through the /items handler."""
    return {
        "endpoints": [
            {"method": "GET", "path": "/items", "handler": "items.list", "framework": "flask"},
            {"method": "GET", "path": "/admin/users", "handler": "admin.users", "framework": "flask"},
        ],
        "auth_points": [
            {"id": "a1", "kind": "authentication", "mechanism": "jwt",
             "endpoint": "GET /items", "symbol": "items.list"},
            {"id": "a2", "kind": "ownership-check", "mechanism": "tenant_id",
             "endpoint": "GET /items", "symbol": "items.list"},
        ],
        "db_operations": [
            {"id": "d1", "kind": "select", "library": "sqlalchemy", "symbol": "items.list"},
            {"id": "d2", "kind": "select", "library": "sqlalchemy", "symbol": "admin.users"},
        ],
        "external_services": [{"id": "x1", "kind": "http", "target": "pay.example", "symbol": "items.list"}],
        "data_flow_paths": [{
            "id": "p1", "source_category": "http-param", "sink_category": "sql-execution",
            "sanitized": False,
            "steps": [
                {"file": "items.py", "line": 3, "symbol": "items.list"},
                {"file": "items.py", "line": 9, "symbol": "items.list"},
            ],
        }],
        "security_locations": [
            {"file": "admin.py", "line": 12, "subcategory": "command-execution"},
        ],
        "findings": [],
    }


def _built():
    sec = _sec()
    g = build_secgraph(sec)
    return sec, g["nodes"], g["edges"]


# -- gate ------------------------------------------------------------------

def test_gate_defaults_off(monkeypatch):
    monkeypatch.delenv("REPOMAP_SECURITY_GRAPH_QUERY", raising=False)
    assert enabled() is False
    assert enabled(False) is False
    assert enabled(True) is True          # explicit wins over env


def test_gate_reads_env(monkeypatch):
    monkeypatch.setenv("REPOMAP_SECURITY_GRAPH_QUERY", "1")
    assert enabled() is True
    monkeypatch.setenv("REPOMAP_SECURITY_GRAPH_QUERY", "off")
    assert enabled() is False


def test_attach_off_is_a_noop():
    sec, nodes, edges = _built()
    before_n, before_e = len(nodes), len(edges)
    assert attach(sec, nodes, edges, explicit=False) is None
    assert len(nodes) == before_n and len(edges) == before_e      # untouched


# -- GraphView primitives --------------------------------------------------

def test_graphview_indexes_kinds_and_edges():
    nodes = [{"id": "a", "kind": "endpoint", "label": "A"},
             {"id": "b", "kind": "function", "label": "B"},
             {"id": "c", "kind": "sink", "label": "C"}]
    edges = [{"src": "a", "dst": "b", "kind": "handles"},
             {"src": "b", "dst": "c", "kind": "taints"}]
    v = GraphView(nodes, edges)
    assert [n["id"] for n in v.of_kind("endpoint")] == ["a"]
    assert v.out("a", "handles")[0]["dst"] == "b"
    assert v.inn("c", "taints")[0]["src"] == "b"
    assert v.has_in("c", "taints") and not v.has_in("a", "taints")


def test_graphview_reachable_follows_only_named_edges():
    nodes = [{"id": n, "kind": "function", "label": n} for n in "abcd"]
    edges = [{"src": "a", "dst": "b", "kind": "calls"},
             {"src": "b", "dst": "c", "kind": "calls"},
             {"src": "c", "dst": "d", "kind": "other"}]
    v = GraphView(nodes, edges)
    assert v.reachable("a", edge_kinds={"calls"}) == {"b", "c"}   # d is behind "other"
    assert "d" in v.reachable("a")                                # any-kind reaches d


def test_graphview_reachable_terminates_on_cycle():
    nodes = [{"id": n, "kind": "function", "label": n} for n in "ab"]
    edges = [{"src": "a", "dst": "b", "kind": "calls"},
             {"src": "b", "dst": "a", "kind": "calls"}]
    v = GraphView(nodes, edges)
    assert v.reachable("a", edge_kinds={"calls"}) == {"a", "b"}


# -- node augmentation -----------------------------------------------------

def test_augment_adds_trust_identity_tenant_only_additively():
    sec, nodes, edges = _built()
    before_ids = {n["id"] for n in nodes}
    augment(sec, nodes, edges)
    after_ids = {n["id"] for n in nodes}
    assert before_ids <= after_ids                               # nothing removed/renamed
    kinds = {n["kind"] for n in nodes}
    assert {"trust_boundary", "identity", "tenant"} <= kinds

    v = GraphView(nodes, edges)
    boundary = make_id("gn", "trust_boundary", "external")
    crossed = {v.node(e["dst"])["label"] for e in v.out(boundary, "crosses")}
    assert crossed == {"GET /items", "GET /admin/users"}         # every endpoint is an entry point

    items_ep = make_id("gn", "endpoint", "GET /items")
    assert v.has_in(items_ep, "proves")                          # /items has an identity
    assert v.has_in(items_ep, "scopes")                          # ...and a tenant scope
    admin_ep = make_id("gn", "endpoint", "GET /admin/users")
    assert not v.has_in(admin_ep, "proves")                      # /admin/users has neither
    assert not v.has_in(admin_ep, "scopes")


def test_augment_is_idempotent_on_node_set():
    sec, nodes, edges = _built()
    augment(sec, nodes, edges)
    n1 = len(nodes)
    augment(sec, nodes, edges)                                   # second pass
    assert len(nodes) == n1                                      # no duplicate nodes


# -- query layer -----------------------------------------------------------

def test_base_queries_reproduce_the_canned_set():
    # the five base queries must match secgraph._canned_queries exactly
    from repomap.secgraph import _canned_queries
    sec, nodes, edges = _built()
    canned = _canned_queries(sec)
    got = queries(sec, GraphView(nodes, edges), extended=False)
    for k, v in canned.items():
        assert got[k] == v, k
    assert set(got) == set(canned)                               # no extras when not extended


def test_extended_queries_find_the_open_admin_path():
    sec, nodes, edges = _built()
    augment(sec, nodes, edges)
    got = queries(sec, GraphView(nodes, edges), extended=True)

    assert "GET /admin/users" in got["unauthenticated_entrypoints"]
    assert "GET /items" not in got["unauthenticated_entrypoints"]

    # /items reaches a sql sink and crosses the boundary
    assert "GET /items" in got["trust_boundary_crossings_to_sink"]

    # admin.users hits the DB with no tenant scope; items.list is scoped
    assert "admin.users" in got["untenanted_db_functions"]
    assert "items.list" not in got["untenanted_db_functions"]


def test_attach_on_augments_and_returns_queries():
    sec, nodes, edges = _built()
    n_before = len(nodes)
    out = attach(sec, nodes, edges, explicit=True)
    assert out is not None
    assert len(nodes) > n_before                                 # nodes were added
    assert "unauthenticated_entrypoints" in out                  # extended set present
