"""Taint engine + rule engine, per language, against the security fixtures."""
from pathlib import Path

import pytest

from repomap.core import analyze_repo

FX = Path(__file__).parent / "fixtures" / "security"


def _scan(tmp_path, sub: str):
    return analyze_repo(FX / sub, tmp_path / sub.replace("/", "_"), security=True)["security"]


# -- Python -----------------------------------------------------------

def test_python_vulnerable(tmp_path):
    s = _scan(tmp_path, "python/vulnerable")
    rules = {f["rule_id"] for f in s["findings"] if f["status"] == "reported"}
    assert "sqli" in rules
    assert "command-injection" in rules
    assert "open-redirect" in rules
    assert "hardcoded-secret" in rules
    sqli = next(f for f in s["findings"] if f["rule_id"] == "sqli")
    assert sqli["severity"] == "high" and sqli["confidence"] >= 0.6
    assert sqli["cwe"] == "CWE-89"
    # evidence chain points at real lines
    assert any("app.py:" in e for e in sqli["evidence"])
    # a full source->sink flow was recorded
    assert any(p["sink_category"] == "sql-execution" and not p["sanitized"]
               for p in s["data_flow_paths"])


def test_python_safe_has_no_reported_injection(tmp_path):
    s = _scan(tmp_path, "python/safe")
    reported = {f["rule_id"] for f in s["findings"] if f["status"] == "reported"}
    assert "sqli" not in reported
    assert "command-injection" not in reported
    # if any flow reached a sink at all, it must be marked sanitised
    for p in s["data_flow_paths"]:
        if p["sink_category"] in ("sql-execution", "command-execution"):
            assert p["sanitized"], f"unsanitised flow in safe fixture: {p}"


# -- JavaScript -----------------------------------------------------

def test_javascript_vulnerable(tmp_path):
    s = _scan(tmp_path, "javascript/vulnerable")
    rules = {f["rule_id"] for f in s["findings"] if f["status"] == "reported"}
    assert "sqli" in rules
    assert "command-injection" in rules


def test_javascript_safe(tmp_path):
    s = _scan(tmp_path, "javascript/safe")
    assert not [f for f in s["findings"]
                if f["status"] == "reported" and f["rule_id"] in ("sqli", "command-injection")]


# -- Java / Go ----------------------------------------------------

def test_java_vulnerable(tmp_path):
    s = _scan(tmp_path, "java/vulnerable")
    rules = {f["rule_id"] for f in s["findings"] if f["status"] == "reported"}
    assert "sqli" in rules and "command-injection" in rules


def test_go_vulnerable(tmp_path):
    s = _scan(tmp_path, "go/vulnerable")
    rules = {f["rule_id"] for f in s["findings"] if f["status"] == "reported"}
    assert "sqli" in rules
    assert "command-injection" in rules


# -- no fabrication ------------------------------------------------

def test_no_fabricated_locations(tmp_path):
    s = _scan(tmp_path, "python/vulnerable")
    src = (FX / "python/vulnerable/app.py").read_text().splitlines()
    for p in s["data_flow_paths"]:
        for step in p["steps"]:
            assert 1 <= step["line"] <= len(src), f"bad line {step}"
    for f in s["findings"]:
        assert 1 <= f["line"] <= len(src) or f["file"] != "app.py"


def test_determinism(tmp_path):
    a = _scan(tmp_path / "a", "python/vulnerable")
    b = _scan(tmp_path / "b", "python/vulnerable")
    fa = sorted((f["rule_id"], f["file"], f["line"], f["confidence"]) for f in a["findings"])
    fb = sorted((f["rule_id"], f["file"], f["line"], f["confidence"]) for f in b["findings"])
    assert fa == fb
