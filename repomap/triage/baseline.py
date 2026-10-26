"""Pull-request runs of the agentic pipeline: tell findings this change introduced from pre-existing ones BEFORE any
model call, with the same baseline comparison `repomap ci` uses (`repomap/prscope.py`).

The base side is the merge base checked out in a temporary worktree, analysed by RepoMap and scanned by the same
scanners the head run used. Both sides' triage findings are put in the shape `prscope.match` reads, keyed by the
finding's rule family and CWE (so a Semgrep rule and the native rule for the same defect line up, whichever copy
deduplication kept), and native findings the engine suppressed at the base join the base pool, so a sanitizer the
change removes comes out *worsened*, not new. Nothing here calls a model."""
from __future__ import annotations

from pathlib import Path
from typing import Callable

from .. import prscope
from .families import rule_family
from .schema import Finding


def _key(scanner: str, rule_id: str, category: str, cwe: str) -> str:
    return f"{rule_family(scanner, rule_id, category)}|{(cwe or '').upper()}"


def adapt(f: Finding) -> dict:
    md = f.metadata or {}
    # Semgrep and Bandit findings often carry no CWE of their own; the report derives one from the category (standards.py). The key
    # uses the same derivation, so one issue reported by two tools at one line is one issue in the pre-existing and fixed lists (on a
    # real pull request, Semgrep's formatted-sql-query and RepoMap's sqli at store.py:15 were listed as fixed twice).
    from .standards import standards as _std
    cwe = f.cwe or _std(f).get("cwe") or ""
    return {"id": f.id, "rule_id": _key(f.scanner, f.rule_id, f.category, cwe), "file": f.file, "line": f.line_start,
            "source": md.get("source") or "", "sink": md.get("sink") or "", "evidence": list(f.evidence or []),
            "severity": f.severity, "status": "reported", "confidence": f.confidence_score or 0.0, "title": f.title}


def adapt_native(d: dict) -> dict:
    """A native finding straight from an `analyze_repo` model (used for the ones the triage scan leaves out because
    the engine suppressed them)."""
    return {"id": "native:" + str(d.get("id")), "rule_id": _key("repomap", str(d.get("rule_id") or ""), str(d.get("category") or ""),
                                                               str(d.get("cwe") or "")),
            "file": d.get("file", ""), "line": int(d.get("line") or 0), "source": d.get("source") or "", "sink": d.get("sink") or "",
            "evidence": list(d.get("evidence") or []), "severity": d.get("severity", "info"), "status": d.get("status", "reported"),
            "confidence": float(d.get("confidence") or 0.0), "title": d.get("title", "")}


def classify(repo: Path, merge_base: str, head_findings: list[Finding], head_model: dict,
             scan_base_tree: Callable[[Path], tuple[dict, list[Finding]]], cache_root: Path | None = None,
             base_tree: Path | None = None, diff: "prscope.Diff | None" = None) -> dict:
    """`scan_base_tree(tree)` analyses and scans the base worktree and returns `(analyze_repo model, triage findings)`.
    Returns `prscope.classify`'s tiers (lists of adapted dicts whose `id` is the head triage finding's id) plus
    `diff` and `base_seconds`.

    `base_tree` + `diff` (impact-slice mode, prslice.py): the merge base's slice is already written to `base_tree` and
    `repo` is the head's slice tree, not a git checkout; the base is scanned there instead of in a new worktree."""
    import time

    from ..store import Store

    def analyse(tree: Path, _scratch: Path) -> dict:
        model, found = scan_base_tree(tree)
        suppressed = [adapt_native(d) for d in (model.get("security") or {}).get("findings", []) if d.get("status") == "suppressed"]
        return {**model, "security": {**(model.get("security") or {}), "findings": [adapt(f) for f in found] + suppressed}}

    forget = (lambda tree: Store(cache_root / "repomap.db").forget_repo(str(tree.resolve()))) if cache_root else None
    t0 = time.time()
    if base_tree is not None:
        base = analyse(base_tree, base_tree)
        texts: dict = {}
        for f in base["security"]["findings"]:
            f["line_text"] = prscope._line_text(base_tree, f["file"], int(f.get("line") or 0), texts)
        if forget is not None:
            try:
                forget(base_tree)
            except Exception:  # noqa: BLE001
                pass
    else:
        base = prscope.scan_base(repo, merge_base, analyse, forget=forget)
    seconds = time.time() - t0
    head = {**head_model, "security": {**(head_model.get("security") or {}), "findings": [adapt(f) for f in head_findings]}}
    diff = diff if diff is not None else prscope.read_diff(repo, merge_base)
    tiers = prscope.classify(head, repo, base, diff)
    return {**tiers, "diff": diff, "base_seconds": seconds}
