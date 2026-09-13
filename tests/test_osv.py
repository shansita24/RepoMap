"""OSV/CVE dependency lookup — the only network-calling feature in RepoMap.

All tests mock the HTTP layer (`osv._post_json` / `osv._get_json`) directly;
none of this suite makes a real network call.
"""
from __future__ import annotations

import urllib.error

import pytest

from repomap import osv


def _dep(name="flask", version="0.12.2", ecosystem="pypi", manifest="requirements.txt", line=3):
    return {"name": name, "version": version, "ecosystem": ecosystem,
            "manifest": manifest, "line": line}


def test_check_skips_deps_with_no_version_or_unmapped_ecosystem(monkeypatch):
    called = []
    monkeypatch.setattr(osv, "_post_json", lambda *a, **k: called.append(1) or {"results": []})
    deps = [_dep(version=None), {"name": "x", "version": "1", "ecosystem": "made-up-eco",
                                 "manifest": "m", "line": 1}]
    findings, diag = osv.check(deps)
    assert findings == []
    assert not called                      # never even called the API — nothing queryable
    assert diag["skipped_no_version"] == 1
    assert diag["skipped_unmapped_ecosystem"] == 1


def test_check_maps_ecosystem_and_returns_findings(monkeypatch):
    posted = {}

    def fake_post(url, body, timeout):
        posted["url"], posted["body"] = url, body
        return {"results": [{"vulns": [{"id": "PYSEC-2019-1"}]}]}

    def fake_get(url, timeout):
        assert url.endswith("/vulns/PYSEC-2019-1")
        return {"summary": "Flask before 0.12.3 has an XSS issue.",
                "aliases": ["CVE-2019-1010083"],
                "severity": [{"type": "CVSS_V3", "score": "7.5"}]}

    monkeypatch.setattr(osv, "_post_json", fake_post)
    monkeypatch.setattr(osv, "_get_json", fake_get)

    findings, diag = osv.check([_dep()])
    assert posted["body"]["queries"] == [{"package": {"name": "flask", "ecosystem": "PyPI"},
                                          "version": "0.12.2"}]
    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == "osv:flask"              # one finding per dependency, not per advisory id
    assert f.severity == "high"                 # CVSS 7.5 -> high
    assert "CVE-2019-1010083" in f.message
    assert "PYSEC-2019-1" in f.evidence[0]
    assert f.source == "flask"                  # lets the dashboard match it back to the dep row
    assert f.file == "requirements.txt" and f.line == 3
    assert diag["queried"] == 1 and diag["vulnerable"] == 1 and diag["detail_lookups"] == 1


def test_check_dedupes_multiple_ids_reporting_the_same_cve(monkeypatch):
    """GHSA + PyPI Advisory DB (PYSEC) routinely both publish the same CVE —
    that must collapse into one advisory in one finding, not two rows."""
    monkeypatch.setattr(osv, "_post_json", lambda *a, **k: {
        "results": [{"vulns": [{"id": "GHSA-aaaa"}, {"id": "PYSEC-2023-1"}]}]})

    def fake_get(url, timeout):
        # both ids describe the same underlying CVE
        return {"aliases": ["CVE-2023-99999"], "summary": "same bug, two databases"}
    monkeypatch.setattr(osv, "_get_json", fake_get)

    findings, diag = osv.check([_dep()])
    assert len(findings) == 1
    assert len(findings[0].evidence) == 1        # deduped down to a single advisory
    assert diag["detail_lookups"] == 2           # both were still looked up to discover the alias


def test_check_handles_no_vulns_found(monkeypatch):
    monkeypatch.setattr(osv, "_post_json", lambda *a, **k: {"results": [{"vulns": []}]})
    findings, diag = osv.check([_dep()])
    assert findings == [] and diag["vulnerable"] == 0 and diag["queried"] == 1


def test_check_never_raises_on_network_failure(monkeypatch):
    def boom(*a, **k):
        raise urllib.error.URLError("no network")
    monkeypatch.setattr(osv, "_post_json", boom)
    findings, diag = osv.check([_dep()])
    assert findings == []
    assert "URLError" in diag["error"]


def test_check_survives_detail_lookup_failure(monkeypatch):
    monkeypatch.setattr(osv, "_post_json",
                        lambda *a, **k: {"results": [{"vulns": [{"id": "GHSA-xxxx"}]}]})

    def boom(*a, **k):
        raise urllib.error.URLError("detail unavailable")
    monkeypatch.setattr(osv, "_get_json", boom)

    findings, diag = osv.check([_dep()])
    assert len(findings) == 1                  # still reports the id even without detail
    assert findings[0].rule_id == "osv:flask"
    assert "GHSA-xxxx" in findings[0].message


def test_severity_falls_back_to_medium_when_unscored():
    assert osv._severity_of({}) == "medium"
    assert osv._severity_of({"severity": [{"type": "CVSS_V3", "score": "9.8"}]}) == "critical"
    assert osv._severity_of({"severity": [{"type": "CVSS_V3", "score": "3.1"}]}) == "low"


def test_detail_lookup_cap_is_respected(monkeypatch):
    monkeypatch.setattr(osv, "MAX_DETAIL_LOOKUPS", 1)
    monkeypatch.setattr(osv, "_post_json", lambda *a, **k: {
        "results": [{"vulns": [{"id": "A"}, {"id": "B"}]}]})
    calls = []
    monkeypatch.setattr(osv, "_get_json", lambda *a, **k: calls.append(1) or {})
    findings, diag = osv.check([_dep()])
    assert len(findings) == 1                    # one finding for the dependency...
    assert len(findings[0].evidence) == 2        # ...listing both advisory ids...
    assert len(calls) == 1                       # ...but only one detail lookup was made
    assert diag["detail_lookups"] == 1


@pytest.mark.skipif(True, reason="opt-in live check, not part of the normal suite")
def test_live_osv_query():                       # pragma: no cover
    """Manual sanity check against the real API — run with -k test_live_osv_query
    --no-skip if you want to verify connectivity; not part of CI."""
    findings, diag = osv.check([_dep()])
    assert diag["queried"] == 1
