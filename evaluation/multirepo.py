"""Cross-repo linking evaluated on a multi-service checkout whose dependencies are declared in a helm chart.

Two independent checks, because they fail differently:

* **Declared-edge recall/precision.** The chart says which service gets which
  `<NAME>_ADDRESS` (a value `<prefix>-<service>`). That is ground truth the linker never reads as an
  answer -- it only reads the env bindings -- so comparing its service graph to the chart is a real test.
* **Endpoint-level goldens (optional).** A JSON file you write, each row checked by hand against the
  callee's source (route annotation / router registration) before being written down:
  ``[{"caller": "web", "method": "GET", "path": "/users", "callee": "users-service", "file": "routes.py"}]``.

    python -m evaluation.multirepo <checkout> [--src src] [--values chart/values.yaml] [--prefix NAME] \
        [--golden links.json] [--infra redis,postgres] [--alias frontend=frontend-nextjs]

Numbers are printed, not gated: the repository does not own the checkout's ground truth.
"""
from __future__ import annotations

import json
import re
import sys
import tempfile
from pathlib import Path

from repomap.workspace import analyze_workspace, init_manifest, parse_workspace

Golden = dict[tuple[str, str, str], tuple[str, str]]          # (caller, method, call path) -> (callee, callee file suffix)


def load_golden(path: Path | None) -> Golden:
    if not path:
        return {}
    rows = json.loads(Path(path).read_text("utf-8"))
    return {(r["caller"], r["method"].upper(), r["path"]): (r["callee"], r["file"]) for r in rows}


def _kebab(key: str, aliases: dict[str, str] | None = None) -> str:
    name = re.sub(r"(?<!^)(?=[A-Z])", "-", key).lower()
    return (aliases or {}).get(name, name)


def declared_edges(values_yaml: Path, members: set[str], prefix: str, aliases: dict[str, str] | None = None
                   ) -> tuple[set[tuple[str, str]], set[tuple[str, str]]]:
    """(service edges, infrastructure edges) the helm chart declares: every
    `<NAME>_ADDRESS: <prefix>-<x>` env binding under a service's key is that service depending
    on `<x>`. Only `_ADDRESS` keys count -- `IGNORED_DEPLOYMENTS: <prefix>-user-simulator` also
    contains a service name and is not a network dependency."""
    import yaml
    data = yaml.safe_load(values_yaml.read_text("utf-8"))
    edges: set[tuple[str, str]] = set()
    infra: set[tuple[str, str]] = set()

    def walk(node, owner):
        if isinstance(node, dict):
            for k, v in node.items():
                if isinstance(v, str) and re.fullmatch(r"[A-Z0-9_]+_ADDRESS", str(k)):
                    m = re.fullmatch(rf"{re.escape(prefix)}-([a-z0-9-]+)", v.strip())
                    if m and m.group(1) != owner:
                        (edges if m.group(1) in members else infra).add((owner, m.group(1)))
                else:
                    walk(v, owner)
        elif isinstance(node, list):
            for v in node:
                walk(v, owner)

    for key, value in data.items():
        owner = _kebab(key, aliases)
        if owner in members:
            walk(value, owner)
    return edges, infra


def evaluate(root: Path, out_dir: Path | None = None, *, use_chart: bool = True, src: str = "src",
             values: str = "chart/values.yaml", prefix: str | None = None, golden: Golden | None = None,
             aliases: dict[str, str] | None = None) -> dict:
    """`prefix` is the deployment-name prefix in the chart (default: the checkout folder's name)."""
    golden = golden or {}
    prefix = prefix or root.name
    src_dir, values_yaml = root / src, root / values
    manifest = init_manifest(src_dir, depth=1)
    # use_chart=False withholds the helm values from the linker, leaving only the env-var *names*
    manifest["manifests"] = [values_yaml.as_posix()] if use_chart else []
    ws = parse_workspace(manifest, src_dir, prefix)
    out_dir = out_dir or Path(tempfile.mkdtemp(prefix="repomap-multirepo-"))
    model = analyze_workspace(ws, out_dir, tiers=None)

    found = {(e["caller"], e["callee"]) for e in model["edges"]}
    declared, infra = declared_edges(values_yaml, {m.name for m in ws.members}, prefix, aliases)
    hit = found & declared

    got: dict[tuple[str, str, str], dict] = {}
    for l in model["links"]:
        got.setdefault((l["caller"], l["method"], l["call_path"]), l)
    golden_ok, golden_bad = [], []
    for key, (callee, file_suffix) in golden.items():
        l = got.get(key)
        ok = bool(l) and l["callee"] == callee and (l["callee_file"] or "").endswith(file_suffix)
        (golden_ok if ok else golden_bad).append(key)

    missed = declared - found
    why: dict[tuple[str, str], list[str]] = {}
    for u in model["unlinked"]:
        for c, d in missed:
            if u["caller"] == c and d in (u["detail"] or ""):
                why.setdefault((c, d), []).append(u["reason"])
    return {
        "stats": model["stats"],
        "declared_edges": len(declared),
        "found_edges": len(found),
        "edge_recall": round(len(hit) / len(declared), 3) if declared else None,
        "edge_precision_vs_declared": round(len(hit) / len(found), 3) if found else None,
        "missed": sorted(missed),
        "missed_because": {f"{c}->{d}": sorted(set(r)) for (c, d), r in why.items()},
        "found_not_declared": sorted(found - declared),
        "infrastructure_edges_ignored": sorted(infra),
        "golden_total": len(golden),
        "golden_correct": len(golden_ok),
        "golden_wrong_or_missing": golden_bad,
        "out_dir": str(out_dir),
        "model": model,
    }


def main(argv: list[str] | None = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(prog="python -m evaluation.multirepo", description="cross-repo linking vs a helm chart")
    ap.add_argument("checkout", type=Path)
    ap.add_argument("--src", default="src")
    ap.add_argument("--values", default="chart/values.yaml")
    ap.add_argument("--prefix", default=None, help="deployment-name prefix in the chart (default: the checkout folder's name)")
    ap.add_argument("--golden", type=Path, default=None, help="hand-verified endpoint links (JSON)")
    ap.add_argument("--alias", action="append", default=[], metavar="CHART_KEY=MEMBER")
    a = ap.parse_args(argv)
    aliases = dict(x.split("=", 1) for x in a.alias)
    for use_chart in (True, False):
        r = evaluate(a.checkout, use_chart=use_chart, src=a.src, values=a.values, prefix=a.prefix,
                     golden=load_golden(a.golden), aliases=aliases)
        r.pop("model")
        print(f"--- {'with' if use_chart else 'WITHOUT'} the helm chart's env bindings")
        print(json.dumps(r, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
