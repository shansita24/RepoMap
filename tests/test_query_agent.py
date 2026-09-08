"""Query/tool API + deterministic agent investigation."""
from pathlib import Path

import pytest

from repomap.agent.investigator import Investigation
from repomap.ask import answer
from repomap.core import analyze_repo
from repomap.query import Query

FX = Path(__file__).parent / "fixtures" / "security" / "python" / "vulnerable"


@pytest.fixture()
def scanned(tmp_path):
    analyze_repo(FX, tmp_path / "c", security=True)
    return tmp_path / "c"


def test_query_api(scanned):
    with Query(scanned, FX) as q:
        assert q.get_endpoints()
        assert q.search_symbols("get_user")
        findings = q.get_findings()
        assert findings and all("id" in f for f in findings)
        fid = findings[0]["id"]
        ex = q.explain_finding(fid)
        assert ex and ex["id"] == fid and ex["evidence"]
        # snippet returns real source lines only for an explicit range
        snip = q.snippet("app.py", 11, 1)
        assert snip["lines"] and snip["start"] <= 11 <= snip["end"]
        paths = q.trace_dataflow("http input", "sql")
        assert paths and paths[0]["sink_category"] == "sql-execution"


def test_ask_grounded(scanned):
    r = answer(scanned, FX, "which endpoints lack authorization?")
    assert r["intent"] == "no_authz"
    assert "endpoints" in r["answer"].lower()
    assert r["evidence"]  # real endpoint refs

    r2 = answer(scanned, FX, "which functions execute shell commands?")
    assert r2["intent"] == "shell"
    assert any("app.py" in e for e in r2["evidence"])


def test_investigation_deterministic_and_auditable(scanned):
    rec = Investigation(FX, scanned, "Find broken access control vulnerabilities",
                        budget=30).run()
    assert rec["family"] == "broken-access-control"
    assert rec["actions"], "no audit trail recorded"
    assert rec["hypotheses"]
    # every confirmed hypothesis carries evidence referencing real locations
    for h in rec["hypotheses"]:
        if h["status"] == "confirmed":
            assert h["evidence"]
            assert any(":" in e for e in h["evidence"])
    # rerun -> same hypotheses / statuses (LLM-free determinism)
    rec2 = Investigation(FX, scanned, "Find broken access control vulnerabilities",
                         budget=30).run()
    k1 = sorted((h["kind"], h["target"], h["status"]) for h in rec["hypotheses"])
    k2 = sorted((h["kind"], h["target"], h["status"]) for h in rec2["hypotheses"])
    assert k1 == k2


def test_investigation_injection(scanned):
    rec = Investigation(FX, scanned, "find sql injection and command injection",
                        budget=30).run()
    assert rec["family"] == "injection"
    kinds = {h["kind"] for h in rec["hypotheses"]}
    assert "sqli" in kinds or "command-injection" in kinds
    confirmed = [h for h in rec["hypotheses"] if h["status"] == "confirmed"]
    assert confirmed, "expected at least one confirmed injection hypothesis"
