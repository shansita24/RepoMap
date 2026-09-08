"""Security knowledge graph — typed nodes + edges over the security context.

Node kinds:  endpoint · function · source · sink · dbop · extservice · authpoint ·
             dependency · finding
Edge kinds:  handles · calls · taints · reaches · guards · queries · about
"""
from __future__ import annotations

from .model import make_id

_MERMAID_MAX = 70


def build(sec: dict) -> dict:
    nodes: dict[str, dict] = {}
    edges: list[dict] = []

    def node(kind: str, ref: str, label: str, **attrs) -> str:
        nid = make_id("gn", kind, ref)
        nodes.setdefault(nid, {"id": nid, "kind": kind, "label": label[:80],
                               "ref": ref, "attrs": attrs})
        return nid

    def edge(src: str, dst: str, kind: str) -> None:
        edges.append({"src": src, "dst": dst, "kind": kind})

    # endpoints -> handler function
    for e in sec["endpoints"]:
        en = node("endpoint", f"{e['method']} {e['path']}",
                  f"{e['method']} {e['path']}", framework=e["framework"])
        fn = node("function", e["handler"], e["handler"])
        edge(en, fn, "handles")

    # auth points guard endpoints/functions
    for a in sec["auth_points"]:
        an = node("authpoint", a["id"], f"{a['kind']}:{a['mechanism']}")
        if a.get("endpoint"):
            edge(an, node("endpoint", a["endpoint"], a["endpoint"]), "guards")
        elif a.get("symbol"):
            edge(an, node("function", a["symbol"], a["symbol"]), "guards")

    # db ops / external services attributed to functions
    for o in sec["db_operations"]:
        dn = node("dbop", o["id"], f"{o['kind']}@{o['library']}")
        if o.get("symbol"):
            edge(node("function", o["symbol"], o["symbol"]), dn, "queries")
    for x in sec["external_services"]:
        xn = node("extservice", x["id"], x.get("target") or x["kind"])
        if x.get("symbol"):
            edge(node("function", x["symbol"], x["symbol"]), xn, "reaches")

    # data-flow paths: source -> ...functions... -> sink
    for p in sec["data_flow_paths"]:
        s0, s1 = p["steps"][0], p["steps"][-1]
        sn = node("source", f"{p['source_category']}@{s0['file']}:{s0['line']}",
                  p["source_category"])
        kn = node("sink", f"{p['sink_category']}@{s1['file']}:{s1['line']}",
                  p["sink_category"])
        prev = sn
        for st in p["steps"]:
            if st.get("symbol"):
                fn = node("function", st["symbol"], st["symbol"])
                edge(prev, fn, "taints")
                prev = fn
        edge(prev, kn, "taints")

    # findings point at their sink location
    for f in sec["findings"]:
        fn = node("finding", f["id"], f"{f['severity']}:{f['rule_id']}",
                  confidence=f["confidence"], status=f["status"])
        edge(fn, node("sink", f"{f.get('sink')}@{f['file']}:{f['line']}",
                      f.get("sink") or "location"), "about")

    return {
        "nodes": list(nodes.values()),
        "edges": edges,
        "mermaid": _mermaid(nodes, edges),
        "queries": _canned_queries(sec),
    }


def _mermaid(nodes: dict, edges: list) -> str:
    if not edges:
        return ""
    shape = {"endpoint": ('([', '])'), "function": ('[', ']'), "source": ('>', ']'),
             "sink": ('[[', ']]'), "dbop": ('[(', ')]'), "extservice": ('{{', '}}'),
             "authpoint": ('{', '}'), "finding": ('[/', '/]')}
    lines = ["graph LR"]
    shown = edges[:_MERMAID_MAX]
    used = set()
    for e in shown:
        used.add(e["src"])
        used.add(e["dst"])
    for nid, n in nodes.items():
        if nid not in used:
            continue
        o, c = shape.get(n["kind"], ('[', ']'))
        lines.append(f'    {_sid(nid)}{o}"{n["label"]}"{c}')
    for e in shown:
        lines.append(f'    {_sid(e["src"])} -->|{e["kind"]}| {_sid(e["dst"])}')
    if len(edges) > _MERMAID_MAX:
        lines.append(f"    %% {len(edges) - _MERMAID_MAX} more edges omitted")
    return "\n".join(lines)


def _sid(x: str) -> str:
    return "n" + x


def _canned_queries(sec: dict) -> dict:
    guarded = {a["endpoint"] for a in sec["auth_points"] if a.get("endpoint")}
    guarded |= {a["symbol"] for a in sec["auth_points"]
                if a["kind"] in ("authorization", "role-check", "ownership-check")}
    return {
        "endpoints_without_authz": [
            f"{e['method']} {e['path']}" for e in sec["endpoints"]
            if f"{e['method']} {e['path']}" not in guarded and e["handler"] not in guarded],
        "input_to_sql_paths": [p["id"] for p in sec["data_flow_paths"]
                               if p["sink_category"] == "sql-execution"],
        "command_execution_sinks": sorted({
            f"{s['file']}:{s['line']}" for s in sec["security_locations"]
            if s["subcategory"] == "command-execution"}),
        "admin_endpoints": [f"{e['method']} {e['path']}" for e in sec["endpoints"]
                            if "admin" in e["path"].lower()],
        "external_services": sorted({x.get("target") or x["kind"]
                                     for x in sec["external_services"]}),
    }
