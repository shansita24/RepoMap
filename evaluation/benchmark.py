"""Score a RepoMap scan against a manual security review.

    python -m evaluation.benchmark path/to/security.json
    python -m evaluation.benchmark path/to/security.json --labels path/to/labels.json
    python -m evaluation.benchmark path/to/security.json --json

`security.json` is the `security` block RepoMap writes (or a full model with a
`security` key). For every manual finding the scorer answers one question —
did the tool report *this defect*, *this place*, or nothing? —

- **exact**   a reported finding in one of the finding's files whose `rule_id`
              is in the label's `hit_rules` (same defect, same file);
- **partial** no exact hit, but some other reported finding lies inside a
              labelled line range (right code, generic or different diagnosis);
- **missed**  neither.

It also reports recall by *kind* (pattern / config / absence / sibling /
logic), because a single number hides that a pattern engine is expected to do
well on `config` and `pattern` and cannot do `logic`, and that split is what
tells you where to invest next. See `benchmarks/*.json` for how labels are
written (and `notes` in each file for the scoring contract).

This measures **recall against one reviewer's list**. It says nothing about
precision: a finding that is real but absent from the review counts as
neither a hit nor a false positive. Use `--extra` to list what the tool
reported that the review did not mention, so a human can judge those.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_LABELS = Path(__file__).parent / "benchmarks" / "labels.json"     # the made-up benchmark repository (benchmark_repo/)
LINE_TOLERANCE = 30     # the review's line numbers drift against a newer checkout
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")


@dataclass
class Outcome:
    id: str
    title: str
    severity: str
    kind: str
    status: str                      # exact | partial | missed
    capability: str = "unlabelled"   # existing (a miss = failed detector) | gap (no rule claims it)
    by: list[str] = field(default_factory=list)   # "rule_id file:line" that earned it


def _norm(path: str) -> str:
    p = path.replace("\\", "/")
    return p[2:] if p.startswith("./") else p


def load_findings(path: Path) -> list[dict]:
    data = json.loads(path.read_text("utf-8"))
    sec = data.get("security", data)
    return [f for f in sec.get("findings", []) if f.get("status", "reported") == "reported"]


def score(labels: dict, findings: list[dict]) -> list[Outcome]:
    by_file: dict[str, list[dict]] = defaultdict(list)
    for f in findings:
        by_file[_norm(f["file"])].append(f)
    out: list[Outcome] = []
    for lab in labels["findings"]:
        hit_rules = set(lab.get("hit_rules", []))
        exact: list[str] = []
        partial: list[str] = []
        for loc in lab["locations"]:
            fp = _norm(loc["file"])
            lines = loc.get("lines")
            for f in by_file.get(fp, []):
                tag = f'{f["rule_id"]} {fp}:{f.get("line")}'
                if f["rule_id"] in hit_rules:
                    exact.append(tag)
                elif lines is not None and (lines[0] - LINE_TOLERANCE
                                            <= int(f.get("line") or 0)
                                            <= lines[1] + LINE_TOLERANCE):
                    partial.append(tag)
        status = "exact" if exact else "partial" if partial else "missed"
        out.append(Outcome(lab["id"], lab["title"], lab["severity"], lab["kind"], status,
                           lab.get("capability", "unlabelled"), sorted(set(exact or partial))[:4]))
    return out


def summarize(outcomes: list[Outcome]) -> dict:
    def block(items: list[Outcome]) -> dict:
        c = Counter(o.status for o in items)
        n = len(items)
        return {"total": n, "exact": c["exact"], "partial": c["partial"], "missed": c["missed"],
                "exact_rate": round(c["exact"] / n, 3) if n else 0.0,
                "found_rate": round((c["exact"] + c["partial"]) / n, 3) if n else 0.0}
    kinds = sorted({o.kind for o in outcomes})
    sevs = [s for s in SEVERITY_ORDER if any(o.severity == s for o in outcomes)]
    caps = sorted({o.capability for o in outcomes})
    return {"overall": block(outcomes),
            "by_capability": {c: block([o for o in outcomes if o.capability == c]) for c in caps},
            "by_kind": {k: block([o for o in outcomes if o.kind == k]) for k in kinds},
            "by_severity": {s: block([o for o in outcomes if o.severity == s]) for s in sevs}}


def extra_findings(labels: dict, findings: list[dict], *, min_severity: str = "medium") -> list[dict]:
    """Reported findings at/above `min_severity` sitting in no labelled file:
    candidates for a human to judge (real find, or false positive)."""
    files = {_norm(loc["file"]) for lab in labels["findings"] for loc in lab["locations"]}
    keep = SEVERITY_ORDER[: SEVERITY_ORDER.index(min_severity) + 1]
    return [f for f in findings if _norm(f["file"]) not in files and f["severity"] in keep]


def render(outcomes: list[Outcome], summary: dict) -> str:
    lines = []
    o = summary["overall"]
    lines.append(f"manual findings: {o['total']}   exact {o['exact']} ({o['exact_rate']:.0%})   "
                 f"partial {o['partial']}   missed {o['missed']}   "
                 f"located (exact+partial) {o['found_rate']:.0%}")
    lines.append("")
    lines.append(f"{'':8}{'total':>6}{'exact':>7}{'partial':>9}{'missed':>8}{'exact%':>8}")
    tables = [("kind", summary["by_kind"]), ("severity", summary["by_severity"])]
    if set(summary["by_capability"]) != {"unlabelled"}:
        tables.append(("capability (existing = a miss is a FAILED detector; gap = no rule claims it)",
                       summary["by_capability"]))
    for title, table in tables:
        lines.append(f"by {title}:")
        for k, b in table.items():
            lines.append(f"  {k:<10}{b['total']:>4}{b['exact']:>7}{b['partial']:>9}{b['missed']:>8}"
                         f"{b['exact_rate']:>8.0%}")
    lines.append("")
    mark = {"exact": "EXACT  ", "partial": "partial", "missed": "missed "}
    for x in outcomes:
        via = f"  <- {x.by[0]}" if x.by else ""
        lines.append(f"{mark[x.status]} {x.id} [{x.severity[:4]}/{x.kind}] {x.title[:70]}{via}")
    return "\n".join(lines)


def compare(labels: dict, runs: dict[str, list[dict]]) -> str:
    """Side-by-side table for several scans (e.g. old vs new RepoMap) of one repo."""
    scored = {name: score(labels, f) for name, f in runs.items()}
    sums = {name: summarize(o) for name, o in scored.items()}
    names = list(runs)
    w = max(len(n) for n in names) + 2
    rows = [("exact", lambda s: s["overall"]["exact"]), ("partial", lambda s: s["overall"]["partial"]),
            ("missed", lambda s: s["overall"]["missed"]),
            ("reported findings", None)]
    lines = [f"{'':24}" + "".join(f"{n:>{w}}" for n in names)]
    for label, fn in rows:
        if fn is None:
            vals = [str(len(runs[n])) for n in names]
        else:
            vals = [str(fn(sums[n])) for n in names]
        lines.append(f"{label:24}" + "".join(f"{v:>{w}}" for v in vals))
    for title, key in (("kind", "by_kind"), ("capability", "by_capability")):
        for k in sorted({k for n in names for k in sums[n][key]}):
            vals = []
            for n in names:
                b = sums[n][key].get(k)
                vals.append(f"{b['exact']}/{b['total']}" if b else "-")
            lines.append(f"{title + ': ' + k:24}" + "".join(f"{v:>{w}}" for v in vals))
    lines.append("")
    for lab in labels["findings"]:
        cells = []
        for n in names:
            o = next(x for x in scored[n] if x.id == lab["id"])
            cells.append(o.status)
        lines.append(f"{lab['id']} [{lab['kind']}/{lab.get('capability', '?')}] "
                     + " | ".join(f"{n}={c}" for n, c in zip(names, cells)) + f"  {lab['title'][:60]}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("security_json", type=Path, nargs="+",
                   help="one scan to score, or several to compare side by side (name=path)")
    p.add_argument("--labels", type=Path, default=DEFAULT_LABELS)
    p.add_argument("--json", action="store_true")
    p.add_argument("--extra", action="store_true",
                   help="list reported medium+ findings in files the review never mentions")
    args = p.parse_args(argv)
    labels = json.loads(args.labels.read_text("utf-8"))
    if len(args.security_json) > 1:
        runs = {}
        for i, item in enumerate(args.security_json):
            name, _, path = str(item).partition("=")
            runs[name if path else f"run{i + 1}"] = load_findings(Path(path or name))
        print(compare(labels, runs))
        return 0
    findings = load_findings(args.security_json[0])
    outcomes = score(labels, findings)
    summary = summarize(outcomes)
    if args.json:
        print(json.dumps({"summary": summary, "outcomes": [o.__dict__ for o in outcomes]}, indent=2))
        return 0
    print(render(outcomes, summary))
    if args.extra:
        extra = extra_findings(labels, findings)
        print(f"\n{len(extra)} reported medium+ findings in files the review never mentions:")
        for f in sorted(extra, key=lambda f: (f["rule_id"], f["file"], f["line"] or 0)):
            print(f"  [{f['severity'][:4]}] {f['rule_id']:32} {f['file']}:{f['line']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
