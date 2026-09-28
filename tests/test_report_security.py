"""report_security.py — the restructured report: only critical/high/medium
findings get a full write-up, low/info + suppressed go to a grouped
Observations section, and the LLM-narrated sections (Priority actions,
Attack chains) appear only when a real (non-null) LLM is passed in.
"""
from __future__ import annotations

from pathlib import Path

from repomap.report_security import finding_block, write_security_markdown


def _finding(**over) -> dict:
    base = {
        "rule_id": "sqli", "title": "SQL injection", "severity": "high",
        "confidence": 0.7, "cwe": "CWE-89", "owasp": "A03:2021-Injection",
        "file": "app.py", "line": 1, "language": "python", "message": "m",
        "evidence": ["app.py:1 — evidence"], "reasoning": "", "endpoint": None,
        "source": None, "sink": None, "flow_id": None, "remediation": "fix it",
        "impact": "bad things", "nist": "SI-10", "mitre": "T1190",
        "related_tests": [], "validation": "not-run", "status": "reported",
        "category": None, "engines": ["repomap"], "id": "find-1",
    }
    base.update(over)
    return base


def _model(findings: list[dict]) -> dict:
    return {
        "repository": {"root": "/x", "name": "x", "commit": "abc123"},
        "analysis": {"generated_at": "2026-01-01T00:00:00Z"},
        "languages": [{"language": "python", "files": 3}],
        "coverage": [],
        "security": {
            "summary": {"data_flow_paths": 0, "unsanitized_paths": 0,
                       "endpoints": 0, "endpoints_without_authz": 0},
            "findings": findings,
            "data_flow_paths": [], "endpoints": [], "auth_points": [],
            "dependencies": [], "secrets": [], "external": {"requested": False},
            "history": {"requested": False}, "mermaid": "", "taint_stats": {},
            "versions": {},
        },
    }


class _StubLLM:
    name = "stub"

    def __init__(self, reply: str):
        self.reply = reply
        self.calls: list[tuple[str, str]] = []

    def converse(self, system, user):
        self.calls.append((system, user))
        return self.reply


def test_only_critical_high_medium_get_full_writeups(tmp_path):
    findings = [
        _finding(id="f1", severity="critical", rule_id="secret-in-history", file="a.py", line=1),
        _finding(id="f2", severity="high", rule_id="command-injection", file="b.py", line=1),
        _finding(id="f3", severity="medium", rule_id="ssrf", file="c.py", line=1),
        _finding(id="f4", severity="low", rule_id="bandit:B101", file="d.py", line=1),
        _finding(id="f5", severity="info", rule_id="os-metadata-committed", file="e.py", line=1),
    ]
    out = tmp_path / "security.md"
    write_security_markdown(_model(findings), out)
    text = out.read_text(encoding="utf-8")

    assert "[F-01]" in text and "[F-02]" in text and "[F-03]" in text
    assert "[F-04]" not in text   # low/info never get an F-NN write-up
    assert "## Findings" in text
    assert "## Observations" in text
    obs = text.split("## Observations")[1].split("## Appendix")[0]
    assert "bandit:B101" in obs
    assert "os-metadata-committed" in obs


def test_observations_groups_repeated_rule_ids(tmp_path):
    findings = [_finding(id=f"f{i}", severity="low", rule_id="bandit:B101",
                        file=f"file{i}.py", line=1) for i in range(6)]
    out = tmp_path / "security.md"
    write_security_markdown(_model(findings), out)
    text = out.read_text(encoding="utf-8")
    obs = text.split("## Observations")[1]
    assert "`bandit:B101` — 6 occurrences" in obs
    # grouped into one line, not six
    assert obs.count("bandit:B101") == 1


def test_suppressed_findings_land_in_observations_not_findings(tmp_path):
    findings = [
        _finding(id="f1", severity="high", status="suppressed", rule_id="path-traversal",
                file="a.py", line=1, reasoning="sanitised"),
    ]
    out = tmp_path / "security.md"
    write_security_markdown(_model(findings), out)
    text = out.read_text(encoding="utf-8")
    assert "_No findings._" in text
    assert "path-traversal" in text.split("## Observations")[1]


def test_no_llm_omits_priority_actions_and_attack_chains(tmp_path):
    findings = [_finding(id="f1", severity="critical")]
    out = tmp_path / "security.md"
    write_security_markdown(_model(findings), out, narrate=None)
    text = out.read_text(encoding="utf-8")
    assert "## Priority actions" not in text
    assert "## Attack chains" not in text


def test_llm_narration_adds_sections_grounded_only_in_given_findings(tmp_path):
    findings = [
        _finding(id="f1", severity="critical", rule_id="secret-in-history"),
        _finding(id="f2", severity="high", rule_id="ssrf", file="b.py", line=5),
    ]
    llm = _StubLLM("1. F-01 — rotate the leaked credential before anything else, it is already public.")
    out = tmp_path / "security.md"
    write_security_markdown(_model(findings), out, narrate=llm)
    text = out.read_text(encoding="utf-8")
    assert "## Priority actions" in text
    assert "rotate the leaked credential before anything else" in text
    # the prompt handed to the LLM must reference only real findings
    for system, user in llm.calls:
        assert "secret-in-history" in user or "ssrf" in user or "F-01" in user or "F-02" in user


def test_attack_chains_omitted_when_llm_finds_none(tmp_path):
    findings = [
        _finding(id="f1", severity="critical"),
        _finding(id="f2", severity="high", file="b.py", line=2),
    ]
    llm = _StubLLM("NONE")
    out = tmp_path / "security.md"
    write_security_markdown(_model(findings), out, narrate=llm)
    text = out.read_text(encoding="utf-8")
    assert "## Attack chains" not in text


def test_public_finding_block_still_works_standalone_for_ci_reuse():
    """ci.py's PR-comment summary calls this directly with no F-NN id."""
    lines: list[str] = []
    write = lines.append
    f = _finding()
    finding_block(write, f, {"data_flow_paths": []})
    text = "\n".join(lines)
    assert "SQL injection" in text
    assert "sqli" in text
    assert "[F-" not in text   # no report-level numbering in this context


def test_entry_point_reflects_authorization_state(tmp_path):
    findings = [_finding(id="f1", severity="high", endpoint="POST /admin")]
    model = _model(findings)
    model["security"]["auth_points"] = [{"kind": "authentication", "endpoint": "POST /admin",
                                         "file": "a.py", "line": 1, "mechanism": "decorator",
                                         "evidence": "@login_required"}]
    out = tmp_path / "security.md"
    write_security_markdown(model, out)
    text = out.read_text(encoding="utf-8")
    assert "POST /admin" in text
    assert "authorization detected" in text


def _two_findings():
    return [_finding(id="f1", severity="critical", rule_id="secret-in-history"),
            _finding(id="f2", severity="high", rule_id="ssrf", file="b.py", line=5)]


def test_priority_actions_rejects_a_bare_id_list_and_unknown_ids(tmp_path):
    # ranking nothing and explaining nothing, and citing a finding that doesn't exist
    llm = _StubLLM("\n".join(["1. F-01", "2. F-02",
                              "3. F-99 fix the thing that is completely made up here"]))
    out = tmp_path / "security.md"
    write_security_markdown(_model(_two_findings()), out, narrate=llm)
    assert "## Priority actions" not in out.read_text(encoding="utf-8")


def test_summary_with_headers_lists_or_generic_advice_is_dropped(tmp_path):
    for bad in ("### Recommendations\n1. Enable HTTPS", "Two findings.\n- one\n- two",
                "You should follow security best practices everywhere."):
        out = tmp_path / "security.md"
        write_security_markdown(_model(_two_findings()), out, narrate=_StubLLM(bad))
        head = out.read_text(encoding="utf-8").split("| Severity")[0]
        assert "Recommendations" not in head and "best practices" not in head
        assert "- one" not in head


def test_summary_that_obeys_the_format_is_kept(tmp_path):
    good = "Both findings stem from credentials and outbound requests left unguarded."
    out = tmp_path / "security.md"
    write_security_markdown(_model(_two_findings()), out, narrate=_StubLLM(good))
    assert good in out.read_text(encoding="utf-8")


def test_attack_chain_echoing_the_fact_lines_is_dropped(tmp_path):
    echo = ("- F-01 [critical] x at a.py:1 — source: ?, sink: ?, endpoint: ? — m\n\n"
            "F-01 leaks the key that F-02 then relies on to reach the internal service.")
    out = tmp_path / "security.md"
    write_security_markdown(_model(_two_findings()), out, narrate=_StubLLM(echo))
    text = out.read_text(encoding="utf-8")
    assert "## Attack chains" in text
    assert "leaks the key that F-02" in text
    assert "source: ?" not in text


def test_same_rule_and_file_findings_collapse_into_one_block(tmp_path):
    findings = [_finding(id=f"p{i}", severity="high", rule_id="path-traversal",
                        file="save.ts", line=10 + i) for i in range(5)]
    findings.append(_finding(id="o", severity="high", rule_id="path-traversal",
                            file="other.ts", line=1))
    out = tmp_path / "security.md"
    write_security_markdown(_model(findings), out)
    text = out.read_text(encoding="utf-8")
    assert text.count("### [F-") == 2
    assert "5 sites, lines 10, 11, 12, 13, 14" in text


def test_credential_exposure_folds_into_its_sqli(tmp_path):
    findings = [
        _finding(id="s", severity="critical", rule_id="sqli", file="db.js", line=7),
        _finding(id="c", severity="critical", rule_id="sqli-credential-exposure",
                file="db.js", line=7, message="reads users.password too"),
    ]
    out = tmp_path / "security.md"
    write_security_markdown(_model(findings), out)
    text = out.read_text(encoding="utf-8")
    assert text.count("### [F-") == 1
    assert "reads users.password too" in text


def test_checkov_checks_on_one_file_read_as_one_block(tmp_path):
    findings = [_finding(id=f"c{i}", severity="medium", rule_id=f"checkov:CKV_K8S_{i}",
                        title=f"check {i}", file="manifest.yaml", line=40,
                        engines=["checkov"]) for i in range(5)]
    out = tmp_path / "security.md"
    write_security_markdown(_model(findings), out)
    text = out.read_text(encoding="utf-8")
    assert text.count("### [F-") == 1
    assert "5 infrastructure hardening checks failed" in text
    assert "CKV_K8S_3 — check 3" in text
