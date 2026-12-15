"""The manual-review scorer: exact / partial / missed, and per-kind recall."""
from __future__ import annotations

import json
from pathlib import Path

from evaluation import benchmark

LABELS = {"findings": [
    {"id": "A", "title": "t", "severity": "high", "kind": "config",
     "locations": [{"file": ".github/wf.yaml", "lines": None}], "hit_rules": ["gha-x"]},
    {"id": "B", "title": "t", "severity": "medium", "kind": "pattern",
     "locations": [{"file": "src/a.js", "lines": [100, 110]}], "hit_rules": ["cors-permissive"]},
    {"id": "C", "title": "t", "severity": "medium", "kind": "logic",
     "locations": [{"file": "src/b.js", "lines": [10, 12]}], "hit_rules": []},
    {"id": "D", "title": "t", "severity": "low", "kind": "logic",
     "locations": [{"file": "src/c.js", "lines": None}], "hit_rules": []},
]}


def _f(rule, file, line, status="reported"):
    return {"rule_id": rule, "file": file, "line": line, "status": status, "severity": "medium"}


def test_exact_partial_missed_and_kind_split():
    findings = [
        _f("gha-x", ".github/wf.yaml", 3),            # exact (dotted path survives normalising)
        _f("path-traversal", "src/a.js", 105),        # right place, wrong rule -> partial for B
        _f("ssrf", "src/b.js", 500),                  # far outside the labelled range -> not located
    ]
    out = {o.id: o.status for o in benchmark.score(LABELS, findings)}
    assert out == {"A": "exact", "B": "partial", "C": "missed", "D": "missed"}
    s = benchmark.summarize(benchmark.score(LABELS, findings))
    assert s["overall"]["exact"] == 1 and s["overall"]["partial"] == 1
    assert s["by_kind"]["config"]["exact_rate"] == 1.0 and s["by_kind"]["logic"]["exact"] == 0


def test_rule_match_needs_the_right_file_and_suppressed_findings_do_not_count(tmp_path: Path):
    p = tmp_path / "sec.json"
    p.write_text(json.dumps({"security": {"findings": [
        _f("cors-permissive", "src/other.js", 105),               # right rule, wrong file
        _f("cors-permissive", "src/a.js", 105, status="suppressed"),
    ]}}))
    out = benchmark.score(LABELS, benchmark.load_findings(p))
    assert {o.id: o.status for o in out}["B"] == "missed"


def test_shipped_labels_are_well_formed():
    labels = json.loads(benchmark.DEFAULT_LABELS.read_text("utf-8"))
    ids = [f["id"] for f in labels["findings"]]
    assert ids == [f"B-{i:02d}" for i in range(1, 6)]
    kinds = {"pattern", "config", "absence", "sibling", "logic"}
    assert all(f["kind"] in kinds and f["locations"] for f in labels["findings"])
    repo = benchmark.DEFAULT_LABELS.parents[2] / labels["repo"]          # every cited line exists in the made-up repository
    for f in labels["findings"]:
        for loc in f["locations"]:
            n = len((repo / loc["file"]).read_text("utf-8").splitlines())
            assert all(1 <= x <= n for x in loc["lines"]), (f["id"], loc)


def test_capability_split_and_compare(tmp_path: Path):
    labels = {"findings": [
        {"id": "A", "title": "t", "severity": "high", "kind": "config", "capability": "existing",
         "locations": [{"file": "a.yml", "lines": None}], "hit_rules": ["r1"]},
        {"id": "B", "title": "t", "severity": "low", "kind": "logic", "capability": "gap",
         "locations": [{"file": "b.py", "lines": None}], "hit_rules": []}]}
    old = [_f("other", "zzz.py", 1)]
    new = [_f("r1", "a.yml", 2)]
    s = benchmark.summarize(benchmark.score(labels, new))
    assert s["by_capability"]["existing"]["exact"] == 1 and s["by_capability"]["gap"]["missed"] == 1
    text = benchmark.compare(labels, {"old": old, "new": new})
    assert "A [config/existing] old=missed | new=exact" in text
    assert "B [logic/gap] old=missed | new=missed" in text
