"""Detection-coverage evaluation: does RepoMap's detection layer turn known vulnerability classes into findings?

    repomap eval coverage [--fixtures tests/fixtures/coverage] [--no-external] [--json out.json]

Each fixture is a tiny invented repository with an expected label (see tests/fixtures/coverage/manifest.json). The harness materialises it as a
real git repository (hygiene and history detectors read git state), runs RepoMap's native engine and the offline external scanners, converts
what they report into the pipeline's canonical `Finding`, and checks it against the label:

  * a POSITIVE case is detected when a finding in the expected file has a rule/family matching the case's `match` pattern;
  * a NEGATIVE case is a safe variant: a match there is a false positive.

It measures DETECTION (a finding was produced), not exploitability: a finding is a candidate for the AI pipeline, never a verdict. It uses only
offline, deterministic engines, so the same repository and tool versions give the same numbers.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

GIT = ["git", "-c", "user.name=coverage", "-c", "user.email=coverage@example.test", "-c", "commit.gpgsign=false"]


@dataclass
class CaseResult:
    id: str
    category: str
    expected: bool
    detected: bool
    detectors: list = field(default_factory=list)      # "engine:rule" pairs that matched
    findings_total: int = 0
    findings_after_filtering: int = 0
    findings_filtered: int = 0
    findings_deduplicated: int = 0
    note: str = ""

    @property
    def outcome(self) -> str:
        return ("TP" if self.detected else "FN") if self.expected else ("FP" if self.detected else "TN")


def _git(repo: Path, *args: str) -> None:
    subprocess.run([*GIT, "-C", str(repo), *args], capture_output=True, check=True, timeout=60)


def materialise(fixture: Path, case: dict, dest: Path) -> Path:
    repo = dest / case["id"]
    src = fixture / case["id"]
    if src.is_dir():
        shutil.copytree(src, repo)
    else:
        repo.mkdir(parents=True)
    # Files a .gitignore keeps out of this repository (a committed .env, bytecode, a compiled class) are what some cases are about.
    # They are written here from the manifest instead of being committed to RepoMap, and force-added so no ignore rule hides them.
    for g in case.get("generate") or []:
        p = repo / g["path"]
        p.parent.mkdir(parents=True, exist_ok=True)
        if "hex" in g:
            p.write_bytes(bytes.fromhex(g["hex"]))
        else:
            p.write_text(g["content"], encoding="utf-8")
    _git(repo, "init", "-q")
    _git(repo, "add", "-A", "-f")
    _git(repo, "commit", "-q", "--allow-empty", "-m", "fixture")
    for step in case.get("history") or []:
        if "write" in step:
            p = repo / step["write"]
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(step["content"], encoding="utf-8")
        if "delete" in step:
            (repo / step["delete"]).unlink(missing_ok=True)
        _git(repo, "add", "-A")
        _git(repo, "commit", "-q", "-m", step.get("commit", "step"))
    return repo


def detect(repo: Path, case: dict, *, external: bool) -> tuple[list, list[dict]]:
    """(canonical findings, scanner diagnostics) for one fixture repository."""
    from .core import analyze_repo
    from .triage.native import convert
    diags: list[dict] = []
    model = analyze_repo(repo, Path(tempfile.mkdtemp(prefix="repomap-cov-")), security=True, history=bool(case.get("history")), use_cache=False)
    findings = [convert(f, repo) for f in model["security"]["findings"] if f.get("status", "reported") != "suppressed"]
    hyg = model["security"].get("hygiene") or {}
    if hyg.get("error") and (repo / ".git").exists():
        diags.append({"engine": "hygiene", "error": hyg["error"]})
    if external:
        from .external.runner import run_external
        ext, ed = run_external(repo, "all", timeout=180)
        findings += [convert(__import__("dataclasses").asdict(f), repo, engine=f.engines[0]) for f in ext if f.status != "suppressed"]
        diags += [{"engine": d.engine, "ran": d.ran, "available": d.available, "error": d.error, "suspicious": d.suspicious} for d in ed]
    return findings, diags


def evaluate_case(repo: Path, case: dict, *, external: bool) -> tuple[CaseResult, list[dict]]:
    from .triage.dedupe import cluster_duplicates
    from .triage.families import rule_family
    from .triage.prefilter import run_prefilter
    findings, diags = detect(repo, case, external=external)
    rx = re.compile(case["match"], re.I)
    want = (case.get("file") or "").replace("\\", "/")
    def label(f) -> str:
        raw = f"{f.scanner}:{f.rule_id} {rule_family(f.scanner, f.rule_id, f.category)}"
        return raw + " " + raw.replace("_", "-")                  # a pattern may be written with either spelling

    matched = [f for f in findings if (not want or f.file == want or want.startswith(f.file.rstrip("/") + "/")) and rx.search(label(f))]
    res = CaseResult(case["id"], case["category"], bool(case["expected"]), bool(matched), sorted({f"{f.scanner}:{f.rule_id.split('.')[-1]}" for f in matched}),
                     findings_total=len(findings), note=case.get("detector", ""))
    groups = cluster_duplicates(findings)
    res.findings_deduplicated = len(findings) - len(groups)
    pre = run_prefilter(findings, repo, None)
    res.findings_after_filtering = len(pre.kept)
    res.findings_filtered = len([d for d in pre.dropped if d.code != "DUPLICATE"])
    return res, diags


def run(fixtures: Path, *, external: bool = True, only: set[str] | None = None, progress=lambda m: None) -> dict:
    manifest = json.loads((fixtures / "manifest.json").read_text("utf-8"))
    work = Path(tempfile.mkdtemp(prefix="repomap-coverage-"))
    results: list[CaseResult] = []
    diagnostics: dict[str, list] = {}
    t0 = time.time()
    try:
        for case in manifest["cases"]:
            if only and case["id"] not in only:
                continue
            progress(case["id"])
            repo = materialise(fixtures, case, work)
            try:
                r, diags = evaluate_case(repo, case, external=external)
            except Exception as e:                       # a crashing detector is a result, never a silent zero
                r, diags = CaseResult(case["id"], case["category"], bool(case["expected"]), False, note=f"DETECTOR ERROR: {type(e).__name__}: {e}"), [
                    {"engine": "native", "error": f"{type(e).__name__}: {e}"}]
            results.append(r)
            diagnostics[case["id"]] = diags
    finally:
        shutil.rmtree(work, ignore_errors=True)
    pos = [r for r in results if r.expected]
    neg = [r for r in results if not r.expected]
    by_cat: dict[str, dict] = {}
    for r in pos:
        c = by_cat.setdefault(r.category, {"expected": 0, "detected": 0})
        c["expected"] += 1
        c["detected"] += int(r.detected)
    errors = [{"case": k, **d} for k, v in diagnostics.items() for d in v if d.get("error")]
    quiet = sorted({d["engine"] for v in diagnostics.values() for d in v if d.get("suspicious") and not d.get("error")})
    return {"seconds": round(time.time() - t0, 1), "expected": len(pos), "detected": sum(r.detected for r in pos),
            "missed": [r.id for r in pos if not r.detected], "recall": round(sum(r.detected for r in pos) / len(pos), 4) if pos else None,
            "negatives": len(neg), "false_positives": [r.id for r in neg if r.detected],
            "false_positive_rate": round(sum(r.detected for r in neg) / len(neg), 4) if neg else None, "by_category": by_cat,
            "scanner_errors": errors, "ran_but_found_nothing": quiet, "findings": {"total": sum(r.findings_total for r in results), "filtered": sum(r.findings_filtered for r in results),
                                                   "deduplicated": sum(r.findings_deduplicated for r in results),
                                                   "after_filtering": sum(r.findings_after_filtering for r in results)},
            "cases": [{**asdict(r), "outcome": r.outcome} for r in results]}


def format_report(m: dict) -> str:
    lines = ["Detection Coverage", "-" * 18, f"Expected:   {m['expected']}", f"Detected:   {m['detected']}", f"Missed:     {len(m['missed'])}",
             f"Recall:     {100 * m['recall']:.1f}%" if m["recall"] is not None else "Recall:     n/a",
             f"False positives on safe variants: {len(m['false_positives'])}/{m['negatives']}", "", "By category:"]
    for c, d in sorted(m["by_category"].items()):
        lines.append(f"  {c:<22}{d['detected']}/{d['expected']}")
    f = m["findings"]
    lines += ["", f"Findings: {f['total']} total, {f['deduplicated']} deduplicated (kept as provenance), {f['filtered']} filtered, {f['after_filtering']} entering the AI pipeline"]
    if m["missed"]:
        lines.append("Missed: " + ", ".join(m["missed"]))
    if m["false_positives"]:
        lines.append("False positives: " + ", ".join(m["false_positives"]))
    lines.append(f"Scanner errors: {len(m['scanner_errors'])}" + "".join(f"\n  {e['case']} {e.get('engine')}: {e['error']}" for e in m["scanner_errors"][:8]))
    if m.get("ran_but_found_nothing"):
        lines.append("Ran but found nothing on some fixtures (expected on tiny repos): " + ", ".join(m["ran_but_found_nothing"]))
    lines += ["", "Per case (detector responsible):"]
    for c in m["cases"]:
        lines.append(f"  {c['id']:<10}{c['outcome']:<3} {', '.join(c['detectors'])[:80] or ('-' if c['expected'] else '')}  {c['note'][:50] if c['outcome'] in ('FN', 'FP') else ''}")
    return "\n".join(lines)
