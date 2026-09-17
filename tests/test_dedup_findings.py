"""`rules._merge_same_sink` — multiple data-flow paths converging on the
exact same sink call collapse to one finding instead of one row per path.
A structural duplicate at the same line (a different entity, not a
different path to the same call) must NOT be touched by this merge.
"""
from __future__ import annotations

from repomap.model import Finding
from repomap.rules import _merge_same_sink


def _f(**over) -> Finding:
    base = dict(
        rule_id="sqli", title="SQL injection", severity="high", confidence=0.65,
        cwe="CWE-89", owasp="A03:2021-Injection", file="app.py", line=42,
        language="python", message="SQL injection", evidence=["step a", "step b"],
        source="http-parameter", sink="sql-execution", flow_id="flow-1",
        status="reported",
    )
    base.update(over)
    f = Finding(**base)
    f.finalize()
    return f


def test_two_paths_to_the_same_sink_collapse_to_one():
    a = _f(confidence=0.65, source="http-parameter", flow_id="flow-a")
    b = _f(confidence=0.45, source="cli-argument", flow_id="flow-b")
    out = _merge_same_sink([a, b])
    assert len(out) == 1
    kept = out[0]
    assert kept.confidence == 0.65                # highest-confidence one kept
    assert kept.source == "http-parameter"
    assert any("1 additional incoming path" in e for e in kept.evidence)
    assert any("cli-argument" in e for e in kept.evidence)


def test_three_paths_all_noted():
    findings = [_f(confidence=c, source=s, flow_id=f"flow-{i}")
               for i, (c, s) in enumerate([(0.3, "a"), (0.7, "b"), (0.5, "c")])]
    out = _merge_same_sink(findings)
    assert len(out) == 1
    assert out[0].confidence == 0.7
    assert "2 additional incoming path(s)" in out[0].evidence[-1]


def test_different_lines_are_never_merged():
    a = _f(line=10, flow_id="flow-a")
    b = _f(line=20, flow_id="flow-b")
    out = _merge_same_sink([a, b])
    assert len(out) == 2


def test_different_rules_at_the_same_line_are_never_merged():
    a = _f(rule_id="sqli", flow_id="flow-a")
    b = _f(rule_id="command-injection", flow_id="flow-b")
    out = _merge_same_sink([a, b])
    assert len(out) == 2


def test_reported_beats_suppressed_when_choosing_the_primary():
    suppressed = _f(confidence=0.9, status="suppressed", flow_id="flow-a")
    reported = _f(confidence=0.3, status="reported", flow_id="flow-b")
    out = _merge_same_sink([suppressed, reported])
    assert len(out) == 1
    assert out[0].status == "reported"             # visible one wins even at lower confidence


def test_single_finding_passes_through_unchanged():
    a = _f()
    out = _merge_same_sink([a])
    assert out == [a]
    assert len(a.evidence) == 2                     # no merge note appended


def test_empty_list():
    assert _merge_same_sink([]) == []
