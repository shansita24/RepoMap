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
    # every finding carries an impact statement, and framework mappings are
    # populated where a clean fit exists (and deliberately left None where
    # forcing one would be noise — see rules.py's mapping comments)
    assert sqli["impact"] and sqli["nist"] == "SI-10" and sqli["mitre"] == "T1190"
    secret = next(f for f in s["findings"] if f["rule_id"] == "hardcoded-secret")
    assert secret["impact"] and secret["nist"] == "IA-5" and secret["mitre"] == "T1552"
    redirect = next(f for f in s["findings"] if f["rule_id"] == "open-redirect")
    assert redirect["impact"] and redirect["nist"] == "SI-10" and redirect["mitre"] is None


def test_sqli_correlated_with_credential_bearing_schema(tmp_path):
    """A SQLi sink in a codebase that also declares a `CREATE TABLE ... password`
    column gets a paired `sqli-credential-exposure` finding — the DVLA-style
    "UNION SELECT the password column" attack, named explicitly rather than
    left implicit in the plain `sqli` finding's impact text."""
    s = _scan(tmp_path, "python/sqli_credential")
    reported = [f for f in s["findings"] if f["status"] == "reported"]
    rules = {f["rule_id"] for f in reported}
    assert "sqli" in rules and "sqli-credential-exposure" in rules

    cred = next(f for f in reported if f["rule_id"] == "sqli-credential-exposure")
    sqli = next(f for f in reported if f["rule_id"] == "sqli")
    assert cred["file"] == sqli["file"] and cred["line"] == sqli["line"]
    assert cred["severity"] == "critical"
    assert cred["cwe"] == "CWE-200" and cred["nist"] == "IA-5" and cred["mitre"] is None
    assert "Users.password" in cred["message"]
    assert cred["confidence"] < sqli["confidence"]     # derived, discounted
    assert any("db.py:" in e and "password" in e for e in cred["evidence"])


def test_no_credential_exposure_finding_without_a_credential_column(tmp_path):
    # the plain `vulnerable` fixture's sqli has no CREATE TABLE anywhere in
    # the repo, so the correlation must not fire (no evidence -> no finding)
    s = _scan(tmp_path, "python/vulnerable")
    rules = {f["rule_id"] for f in s["findings"]}
    assert "sqli-credential-exposure" not in rules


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
