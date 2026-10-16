"""Build the labelled DVWA corpus used to calibrate Clef-flash and to test a model's tool calling.

    python -m evaluation.build_triage_corpus_dvwa --repo <DVWA checkout> --scan <repomap triage scan output> --out <corpus.json>

WHERE THE LABELS COME FROM (and why they are not just my opinion)
DVWA ships every vulnerability class at four documented difficulty levels, in `vulnerabilities/<class>/source/<level>.php`:

    low         intentionally vulnerable                      -> exploitable
    medium      "bad security practice", easy to bypass       -> exploitable (a filter is present, so it is the harder positives)
    high        partial defences; some remain bypassable      -> ambiguous
    impossible  the documented secure implementation          -> false_positive

A scanner finding inside an `impossible.php` is therefore a pattern match on code DVWA documents as secure. I read each such finding
before accepting that label (see EXPLICIT below); one finding outside the level files was added the same way. The `md5-loose-equality`
family is excluded because whether it matters depends on the hash source and needs a case-by-case reading, and `.github/` workflow
findings are excluded because they are policy findings, not application vulnerabilities.

LIMITS: this is one application, PHP only, labelled by a design convention plus one reader. It is enough to see whether Clef separates
the classes at all; it is not enough to set a production threshold.
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

LEVELS = {"low": "exploitable", "medium": "exploitable", "high": "ambiguous", "impossible": "false_positive"}
LEVEL_REASON = {
    "low": "DVWA low level: intentionally vulnerable",
    "medium": "DVWA medium level: a weak or bypassable filter is present, still exploitable",
    "high": "DVWA high level: partial defences; whether the remaining gap is exploitable depends on analysis",
    "impossible": "DVWA impossible level: the documented secure implementation; the scanner matched a pattern on protected code",
}
EXCLUDED_RULES = ("md5-loose-equality",)
#: findings outside the level files that were read by hand: (file, line) -> (label, reason)
EXPLICIT = {
    ("instructions.php", 26): ("false_positive",
                               "the path comes from a whitelist: `$_GET['doc']` only selects an array key (array_key_exists, else 'readme') "
                               "and the file is the constant stored under that key"),
}
_SOURCE = re.compile(r"\$_(GET|POST|REQUEST|COOKIE|FILES)\b")
_SEV = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def level_of(path: str) -> str | None:
    m = re.search(r"/source/(low|medium|high|impossible)\.php$", path)
    return m.group(1) if m else None


def complexity(repo: Path, file: str, line: int) -> str:
    """simple: a request source sits within 12 lines above the flagged line in the same file; otherwise dataflow.
    (cross_file needs the call graph and is assigned by the tool-calling experiment, not guessed here.)"""
    try:
        lines = (repo / file).read_text("utf-8", "replace").splitlines()
    except OSError:
        return "dataflow"
    window = lines[max(line - 13, 0): line]
    return "simple" if any(_SOURCE.search(l) for l in window) else "dataflow"


def graph_complexity(ctx, file: str, line: int, window: int = 20) -> str:
    """Complexity from RepoMap's own call graph, not a guess:
    cross_file  the flagged code calls a project function declared in a DIFFERENT file within `window` lines above it
    simple      otherwise, a request source ($_GET/$_POST/...) sits within `window` lines above it
    dataflow    otherwise (the tainted value travels further than that)
    The window (20 lines, about a typical function) was chosen AFTER seeing the counts: at 12 lines DVWA offers only 4 cross_file findings
    (4 / 15 / 23 cross_file / simple / dataflow), at 20 it offers 11 / 13 / 18, enough for ten of each. It is a convention, not a measurement."""
    for c in ctx.calls:
        if c["file"] == file and line - window <= c["line"] <= line and c.get("callee_file") and c["callee_file"] != file:
            return "cross_file"
    lines = (ctx.text(file) or "").splitlines()
    return "simple" if any(_SOURCE.search(l) for l in lines[max(line - window - 1, 0): line]) else "dataflow"


def build_toolcall_corpus(repo: Path, scan: dict, per_bucket: int = 10) -> dict:
    """A corpus for the tool-calling experiment: `per_bucket` findings each of simple / cross_file / dataflow, every scanner finding in
    the application eligible (the label does not matter here, only whether the model can investigate), spread across files."""
    import tempfile

    from repomap.core import analyze_repo
    from repomap.sast.context import SecurityContext
    ctx = SecurityContext(repo, analyze_repo(repo, Path(tempfile.mkdtemp()), security=True))
    seen: dict[tuple, dict] = {}
    for f in scan["findings"]:
        if f["file"].startswith(".github/") or any(x in f["rule_id"] for x in EXCLUDED_RULES) or f["file"].startswith("tests/"):
            continue
        key = (f["file"], f["line_start"])
        if key not in seen or (0 if "tainted" in f["rule_id"] else 1) < (0 if "tainted" in seen[key]["rule_id"] else 1):
            seen[key] = f
    buckets: dict[str, list[dict]] = {"simple": [], "cross_file": [], "dataflow": []}
    for (file, line), f in sorted(seen.items()):
        buckets[graph_complexity(ctx, file, line)].append(f)
    picked = []
    for name, rows in buckets.items():
        by_file: dict[str, list[dict]] = {}
        for f in rows:
            by_file.setdefault(f["file"], []).append(f)
        order = []                                         # round-robin over files so one file cannot fill a bucket
        while any(by_file.values()) and len(order) < per_bucket:
            for fl in sorted(by_file):
                if by_file[fl] and len(order) < per_bucket:
                    order.append(by_file[fl].pop(0))
        for f in order:
            picked.append({"id": f"tc-{len(picked) + 1:02d}", "scanner": f["scanner"], "rule_id": f["rule_id"], "category": f["category"],
                           "severity": f["severity"], "confidence": f["confidence"], "file": f["file"], "line_start": f["line_start"],
                           "line_end": f["line_end"], "message": f["message"], "label": "ambiguous",
                           "label_reason": "not labelled: this corpus tests tool calling, not classification", "complexity": name})
    return {"repo": str(repo), "source": "DVWA (github.com/digininja/DVWA), shallow clone", "purpose": "tool-calling validation",
            "bucket_sizes_available": {k: len(v) for k, v in buckets.items()}, "per_bucket": per_bucket,
            "complexity_method": graph_complexity.__doc__.strip(), "findings": picked}


def build(repo: Path, scan: dict) -> dict:
    by_loc: dict[tuple, list[dict]] = {}
    for f in scan["findings"]:
        if f["file"].startswith(".github/") or any(x in f["rule_id"] for x in EXCLUDED_RULES):
            continue
        key = (f["file"], f["line_start"])
        lvl = level_of(f["file"])
        if lvl is None and key not in EXPLICIT:
            continue
        by_loc.setdefault(key, []).append(f)
    out = []
    for (file, line), group in sorted(by_loc.items()):
        # several rules on one line are one finding: keep the most specific (a `tainted-*` rule), then the most severe
        group.sort(key=lambda f: (0 if "tainted" in f["rule_id"] else 1, _SEV.get(f["severity"], 5), f["rule_id"]))
        f = group[0]
        lvl = level_of(file)
        label, reason = (LEVELS[lvl], LEVEL_REASON[lvl]) if lvl else EXPLICIT[(file, line)]
        out.append({"id": f"dvwa-{len(out) + 1:02d}", "scanner": f["scanner"], "rule_id": f["rule_id"], "category": f["category"],
                    "severity": f["severity"], "confidence": f["confidence"], "file": file, "line_start": line,
                    "line_end": f["line_end"], "message": f["message"], "label": label, "label_reason": reason,
                    "level": lvl or "n/a", "complexity": complexity(repo, file, line),
                    "also_matched_by": [g["rule_id"] for g in group[1:]]})
    counts = {k: sum(1 for x in out if x["label"] == k) for k in ("exploitable", "false_positive", "ambiguous")}
    return {"repo": str(repo), "source": "DVWA (github.com/digininja/DVWA), shallow clone", "counts": counts,
            "labelling_method": __doc__.split("WHERE THE LABELS COME FROM")[1].strip(), "findings": out}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", type=Path, required=True)
    ap.add_argument("--scan", type=Path, required=True, help="JSON written by `repomap triage scan`")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--toolcall-out", type=Path, default=None, help="also write the tool-calling corpus (10 simple / 10 cross_file / 10 dataflow)")
    a = ap.parse_args()
    doc = build(a.repo.resolve(), json.loads(a.scan.read_text("utf-8")))
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(doc, indent=1), encoding="utf-8")
    print(f"{len(doc['findings'])} findings {doc['counts']} -> {a.out}")
    if a.toolcall_out:
        tc = build_toolcall_corpus(a.repo.resolve(), json.loads(a.scan.read_text("utf-8")))
        a.toolcall_out.write_text(json.dumps(tc, indent=1), encoding="utf-8")
        got = {k: sum(1 for x in tc["findings"] if x["complexity"] == k) for k in ("simple", "cross_file", "dataflow")}
        print(f"tool-calling corpus {got} (available: {tc['bucket_sizes_available']}) -> {a.toolcall_out}")


if __name__ == "__main__":
    main()
