"""Cross-repo linking evaluated on Unguard (https://github.com/dynatrace-oss/unguard):
16 services in 7 languages whose dependencies are declared in a helm chart.

Two independent checks, because they fail differently:

* **Declared-edge recall/precision.** The chart says which service gets which
  `<NAME>_SERVICE_ADDRESS`. That is ground truth the linker never reads as an answer —
  it only reads the env bindings — so comparing its service graph to the chart is a real test.
* **Endpoint-level goldens.** Each `GOLDEN` row was checked by hand against the callee's
  source (route annotation / router registration / `Route::` line) before being written down.

    python -m evaluation.multirepo D:/multirepo-targets/unguard-upstream

Numbers are printed, not gated: the repository does not own Unguard's ground truth.
"""
from __future__ import annotations

import json
import re
import sys
import tempfile
from pathlib import Path

from repomap.workspace import analyze_workspace, init_manifest, parse_workspace

#: helm top-level key -> workspace member name, where it is not the plain kebab-case
_ALIASES = {"frontend": "frontend-nextjs"}
#: backing stores in the chart: dependencies, but not workspace members
INFRA = {"redis", "mariadb", "jaeger", "ollama"}

# (caller, method, call path) -> (callee, callee file suffix). Verified by hand.
GOLDEN: dict[tuple[str, str, str], tuple[str, str]] = {
    ("microblog-service", "POST", "/user/username"): ("user-auth-service", "routes/user.js"),
    ("microblog-service", "POST", "/user/useridForName"): ("user-auth-service", "routes/user.js"),
    ("microblog-service", "POST", "/auth/isValid"): ("user-auth-service", "routes/auth.js"),
    ("ad-service", "POST", "/auth/isValid"): ("user-auth-service", "routes/auth.js"),
    ("like-service", "POST", "/auth/isValid"): ("user-auth-service", "routes/auth.js"),
    ("frontend-nextjs", "GET", "/user/register"): ("user-auth-service", "routes/user.js"),
    ("frontend-nextjs", "GET", "/user/login"): ("user-auth-service", "routes/user.js"),
    ("frontend-nextjs", "POST", "/user/useridForName"): ("user-auth-service", "routes/user.js"),
    ("microblog-service", "POST", "/classifyPost"): ("rag-service", "routers/classification.py"),
    ("feedback-ingestion-service", "POST", "/ingestBatch"): ("rag-service", "routers/ingestion.py"),
    ("microblog-service", "POST", "/addToQueue"): ("feedback-ingestion-service", "FeedbackIngestionController.java"),
    ("frontend-nextjs", "POST", "/post"): ("microblog-service", "MicroblogController.java"),
    ("frontend-nextjs", "GET", "/timeline"): ("microblog-service", "MicroblogController.java"),
    ("frontend-nextjs", "GET", "/mytimeline"): ("microblog-service", "MicroblogController.java"),
    ("frontend-nextjs", "GET", "/post/{}"): ("microblog-service", "MicroblogController.java"),
    ("frontend-nextjs", "POST", "/users/{}/follow"): ("microblog-service", "MicroblogController.java"),
    ("frontend-nextjs", "GET", "/users/{}/followers"): ("microblog-service", "MicroblogController.java"),
    ("frontend-nextjs", "POST", "/spam-prediction-user-rating/{}/upvote"):
        ("microblog-service", "MicroblogController.java"),
    ("frontend-nextjs", "GET", "/like"): ("like-service", "routes/web.php"),
    ("frontend-nextjs", "POST", "/like/{}"): ("like-service", "routes/web.php"),
    ("frontend-nextjs", "DELETE", "/like"): ("like-service", "routes/web.php"),
    ("frontend-nextjs", "POST", "/add/{}"): ("membership-service", "Controllers/MembershipController.cs"),
    ("frontend-nextjs", "GET", "/payment-info/{}"): ("payment-service", "payment_service/routes.py"),
    ("frontend-nextjs", "POST", "/payment-info/{}"): ("payment-service", "payment_service/routes.py"),
    ("frontend-nextjs", "GET", "/user/{}/bio"): ("profile-service", "BioController.java"),
    ("frontend-nextjs", "POST", "/user/{}/bio"): ("profile-service", "BioController.java"),
    ("frontend-nextjs", "GET", "/image"): ("proxy-service", "ProxyController.java"),
    ("frontend-nextjs", "GET", "/"): ("proxy-service", "ProxyController.java"),
    ("frontend-nextjs", "POST", "/ads/upload"): ("ad-service", "Pages/ads/upload.cshtml.cs"),      # Razor OnPostAsync
    ("frontend-nextjs", "GET", "/ads"): ("ad-service", "Pages/ads.cshtml.cs"),                      # Razor OnGet
    ("frontend-nextjs", "POST", "/ads/delete"): ("ad-service", "Pages/ads/delete.cshtml.cs"),       # Razor OnPostAsync
    ("frontend-nextjs", "GET", "/deployments"): ("status-service", "server.go"),
    ("frontend-nextjs", "GET", "/users"): ("status-service", "server.go"),
}


def _kebab(key: str) -> str:
    name = re.sub(r"(?<!^)(?=[A-Z])", "-", key).lower()
    return _ALIASES.get(name, name)


def declared_edges(values_yaml: Path, members: set[str]) -> tuple[set[tuple[str, str]], set[tuple[str, str]]]:
    """(service edges, infrastructure edges) the helm chart declares: every
    `<NAME>_ADDRESS: unguard-<x>` env binding under a service's key is that service depending
    on `<x>`. Only `_ADDRESS` keys count — `IGNORED_DEPLOYMENTS: unguard-user-simulator` also
    contains a service name and is not a network dependency."""
    import yaml
    data = yaml.safe_load(values_yaml.read_text("utf-8"))
    edges: set[tuple[str, str]] = set()
    infra: set[tuple[str, str]] = set()

    def walk(node, owner):
        if isinstance(node, dict):
            for k, v in node.items():
                if isinstance(v, str) and re.fullmatch(r"[A-Z0-9_]+_ADDRESS", str(k)):
                    m = re.fullmatch(r"unguard-([a-z0-9-]+)", v.strip())
                    if m and m.group(1) != owner:
                        (edges if m.group(1) in members else infra).add((owner, m.group(1)))
                else:
                    walk(v, owner)
        elif isinstance(node, list):
            for v in node:
                walk(v, owner)

    for key, value in data.items():
        owner = _kebab(key)
        if owner in members:
            walk(value, owner)
    return edges, infra


def evaluate(unguard: Path, out_dir: Path | None = None, *, use_chart: bool = True) -> dict:
    src = unguard / "src"
    manifest = init_manifest(src, depth=1)
    # use_chart=False withholds the helm values from the linker, leaving only the env-var *names*
    manifest["manifests"] = [(unguard / "chart" / "values.yaml").as_posix()] if use_chart else []
    ws = parse_workspace(manifest, src, "unguard")
    out_dir = out_dir or Path(tempfile.mkdtemp(prefix="repomap-ug-"))
    model = analyze_workspace(ws, out_dir, tiers=None)

    found = {(e["caller"], e["callee"]) for e in model["edges"]}
    declared, infra = declared_edges(unguard / "chart" / "values.yaml", {m.name for m in ws.members})
    hit = found & declared

    got: dict[tuple[str, str, str], dict] = {}
    for l in model["links"]:
        got.setdefault((l["caller"], l["method"], l["call_path"]), l)
    golden_ok, golden_bad = [], []
    for key, (callee, file_suffix) in GOLDEN.items():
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
        "golden_total": len(GOLDEN),
        "golden_correct": len(golden_ok),
        "golden_wrong_or_missing": golden_bad,
        "out_dir": str(out_dir),
        "model": model,
    }


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        print(__doc__)
        return 2
    for use_chart in (True, False):
        r = evaluate(Path(argv[0]), use_chart=use_chart)
        r.pop("model")
        print(f"--- {'with' if use_chart else 'WITHOUT'} the helm chart's env bindings")
        print(json.dumps(r, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
