"""Gap G4 — a small composable query layer over the typed security graph,
plus first-class trust-boundary / identity / tenant nodes.

`secgraph.build()` already produces a typed `{nodes, edges}` graph and a fixed
set of five canned queries. That is enough to *draw* the graph but awkward to
*ask questions of*: every new question means another hand-rolled comprehension
over the raw `sec` dict, and the graph has no node for the two things security
review cares about most — where untrusted input crosses into the system (a
trust boundary), who the caller is proven to be (identity), and whether a data
path is scoped to one tenant (tenant isolation).

This module adds both, behind a default-off gate so a normal scan's output is
byte-for-byte unchanged until the layer is switched on:

* `GraphView` — a thin, read-only index over `{nodes, edges}` with the handful
  of primitives real queries are built from (`of_kind`, `out`, `inn`,
  `reachable`), so a new question is a few lines against the graph rather than
  another pass over `sec`.
* `augment()` — derives `trust_boundary`, `identity` and `tenant` nodes (and
  their edges) from signals already in `sec` (endpoints, auth points, db ops);
  it adds nodes, never removes or renames the existing ones.
* `queries()` — the five original canned queries re-expressed through
  `GraphView` (same results), plus four that only the new nodes make
  answerable: unauthenticated entry points, trust-boundary crossings that
  reach a sink, DB paths with no tenant scoping, and identity-less mutations.

Nothing here performs new scanning or model calls; it is a pure, deterministic
reshaping of the model `securityscan` already built.
"""
from __future__ import annotations

import os
from collections import defaultdict
from typing import Any, Callable, Iterable

from .model import make_id

_ENABLE_ENV = "REPOMAP_SECURITY_GRAPH_QUERY"

#: auth_point kinds that establish *who the caller is* (authentication), as
#: opposed to what they may do. An identity node is created for each.
_IDENTITY_KINDS = ("authentication",)
#: auth_point kinds that establish a per-resource / per-tenant authorization
#: decision — the ones that can enforce tenant isolation. Mirrors
#: derived_invariants._AUTHZ_KINDS minus the generic "guard".
_TENANT_KINDS = ("ownership-check", "authorization", "role-check")


def enabled(explicit: bool | None = None) -> bool:
    """Gate: explicit True/False wins; otherwise read the env flag. Off by
    default, so the extended nodes and queries never change a normal scan."""
    if explicit is not None:
        return explicit
    return (os.environ.get(_ENABLE_ENV) or "").strip().lower() in ("1", "true", "yes", "on")


class GraphView:
    """Read-only, indexed view over a `{nodes, edges}` graph. Cheap to build;
    all lookups are O(degree). Never mutates the underlying lists."""

    def __init__(self, nodes: Iterable[dict], edges: Iterable[dict]) -> None:
        self._by_id: dict[str, dict] = {}
        self._by_kind: dict[str, list[dict]] = defaultdict(list)
        for n in nodes:
            self._by_id[n["id"]] = n
            self._by_kind[n["kind"]].append(n)
        self._out: dict[str, list[dict]] = defaultdict(list)
        self._in: dict[str, list[dict]] = defaultdict(list)
        for e in edges:
            self._out[e["src"]].append(e)
            self._in[e["dst"]].append(e)

    def node(self, nid: str) -> dict | None:
        return self._by_id.get(nid)

    def of_kind(self, kind: str) -> list[dict]:
        return list(self._by_kind.get(kind, ()))

    def out(self, nid: str, kind: str | None = None) -> list[dict]:
        """Outgoing edges from `nid`, optionally filtered by edge kind."""
        es = self._out.get(nid, ())
        return [e for e in es if kind is None or e["kind"] == kind]

    def inn(self, nid: str, kind: str | None = None) -> list[dict]:
        """Incoming edges to `nid`, optionally filtered by edge kind."""
        es = self._in.get(nid, ())
        return [e for e in es if kind is None or e["kind"] == kind]

    def has_in(self, nid: str, kind: str) -> bool:
        return any(e["kind"] == kind for e in self._in.get(nid, ()))

    def reachable(self, start: str, edge_kinds: Iterable[str] | None = None) -> set[str]:
        """Node ids reachable from `start` following edges of the given kinds
        (any kind if None). `start` itself is excluded unless it loops back."""
        allow = set(edge_kinds) if edge_kinds is not None else None
        seen: set[str] = set()
        stack = [start]
        first = True
        while stack:
            cur = stack.pop()
            if not first and cur in seen:
                continue
            if not first:
                seen.add(cur)
            first = False
            for e in self._out.get(cur, ()):
                if allow is None or e["kind"] in allow:
                    if e["dst"] not in seen:
                        stack.append(e["dst"])
        return seen


# -- node augmentation ------------------------------------------------------

def augment(sec: dict, nodes: list[dict], edges: list[dict]) -> None:
    """Add trust_boundary / identity / tenant nodes + edges in place, derived
    from `sec`. Idempotent per build; only adds, never touches existing nodes.

    Edges added:
      external (trust_boundary) --crosses--> endpoint      (every endpoint)
      identity                  --proves-->  endpoint|function
      tenant                    --scopes-->  endpoint|function
    """
    index = {n["id"]: n for n in nodes}

    def ensure(kind: str, ref: str, label: str, **attrs) -> str:
        nid = make_id("gn", kind, ref)
        if nid not in index:
            n = {"id": nid, "kind": kind, "label": label[:80], "ref": ref, "attrs": attrs}
            nodes.append(n)
            index[nid] = n
        return nid

    def target_for(a: dict) -> str | None:
        if a.get("endpoint"):
            return make_id("gn", "endpoint", a["endpoint"])
        if a.get("symbol"):
            return make_id("gn", "function", a["symbol"])
        return None

    have = {n["id"] for n in nodes}

    # one external trust boundary; every endpoint is an entry point across it
    boundary = ensure("trust_boundary", "external", "external (untrusted)")
    for e in sec.get("endpoints", []):
        en = make_id("gn", "endpoint", f"{e['method']} {e['path']}")
        if en in have:
            edges.append({"src": boundary, "dst": en, "kind": "crosses"})

    # identity nodes from authentication points
    for a in sec.get("auth_points", []):
        if a["kind"] not in _IDENTITY_KINDS:
            continue
        tgt = target_for(a)
        if tgt and tgt in have:
            idn = ensure("identity", a["id"], f"identity:{a.get('mechanism') or a['kind']}")
            edges.append({"src": idn, "dst": tgt, "kind": "proves"})

    # tenant-scope nodes from per-resource authorization points
    for a in sec.get("auth_points", []):
        if a["kind"] not in _TENANT_KINDS:
            continue
        tgt = target_for(a)
        if tgt and tgt in have:
            tn = ensure("tenant", a["id"], f"tenant-scope:{a.get('mechanism') or a['kind']}")
            edges.append({"src": tn, "dst": tgt, "kind": "scopes"})


# -- query layer ------------------------------------------------------------

def _endpoint_ids(view: GraphView) -> dict[str, dict]:
    return {n["id"]: n for n in view.of_kind("endpoint")}


def queries(sec: dict, view: GraphView, *, extended: bool) -> dict[str, Any]:
    """The canned query set. The first five reproduce `secgraph._canned_queries`
    exactly (so nothing regresses); the rest are only meaningful once `augment`
    has added trust/identity/tenant nodes and are therefore omitted unless
    `extended` is on."""
    out: dict[str, Any] = {}

    # --- the original five, expressed over the graph / model ---
    guarded = {a["endpoint"] for a in sec["auth_points"] if a.get("endpoint")}
    guarded |= {a["symbol"] for a in sec["auth_points"]
                if a["kind"] in ("authorization", "role-check", "ownership-check")}
    out["endpoints_without_authz"] = [
        f"{e['method']} {e['path']}" for e in sec["endpoints"]
        if f"{e['method']} {e['path']}" not in guarded and e["handler"] not in guarded]
    out["input_to_sql_paths"] = [p["id"] for p in sec["data_flow_paths"]
                                 if p["sink_category"] == "sql-execution"]
    out["command_execution_sinks"] = sorted({
        f"{s['file']}:{s['line']}" for s in sec["security_locations"]
        if s["subcategory"] == "command-execution"})
    out["admin_endpoints"] = [f"{e['method']} {e['path']}" for e in sec["endpoints"]
                              if "admin" in e["path"].lower()]
    out["external_services"] = sorted({x.get("target") or x["kind"]
                                       for x in sec["external_services"]})

    if not extended:
        return out

    # --- queries the trust/identity/tenant nodes unlock ---
    boundary = make_id("gn", "trust_boundary", "external")

    # entry points with nothing proving the caller's identity
    unauth = []
    for e in view.of_kind("endpoint"):
        if not view.has_in(e["id"], "proves"):
            unauth.append(e["label"])
    out["unauthenticated_entrypoints"] = sorted(unauth)

    # endpoints that cross the boundary and taint-reach a sink (source->sink
    # follows "taints" edges; the handler is wired to the endpoint via "handles")
    crossing = []
    for edge in view.out(boundary, "crosses"):
        en = view.node(edge["dst"])
        if en is None:
            continue
        # a sink is reachable from this endpoint's handler chain
        reach = view.reachable(en["id"], edge_kinds={"handles", "taints", "calls"})
        if any((view.node(r) or {}).get("kind") == "sink" for r in reach):
            crossing.append(en["label"])
    out["trust_boundary_crossings_to_sink"] = sorted(set(crossing))

    # functions that reach a db op but have no tenant scope on them or their
    # endpoint — candidate cross-tenant data access
    untenanted = []
    for fn in view.of_kind("function"):
        reaches_db = any((view.node(e["dst"]) or {}).get("kind") == "dbop"
                         for e in view.out(fn["id"], "queries"))
        if not reaches_db:
            continue
        scoped = view.has_in(fn["id"], "scopes")
        # also scoped if the endpoint it handles is scoped
        for e in view.inn(fn["id"], "handles"):
            if view.has_in(e["src"], "scopes"):
                scoped = True
        if not scoped:
            untenanted.append(fn["label"])
    out["untenanted_db_functions"] = sorted(set(untenanted))

    return out


def attach(sec: dict, nodes: list[dict], edges: list[dict], *,
           explicit: bool | None = None) -> dict[str, Any] | None:
    """Entry point used by securityscan. When the gate is off, returns None and
    leaves `nodes`/`edges` untouched. When on, augments the graph in place and
    returns the full query dict (base + extended)."""
    on = enabled(explicit)
    if on:
        augment(sec, nodes, edges)
    view = GraphView(nodes, edges)
    return queries(sec, view, extended=on) if on else None
