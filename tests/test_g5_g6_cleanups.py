"""Gap G5 (schema versioning + first-class root-cause fingerprint) and G6 (scanner version in the verdict-cache key).

G5 is additive: `Finding` carries a `schema_version` mirroring `FindingAnalysis`, and the already-computed
`logical_fingerprint` is surfaced to the report as a stable root-cause id. None of this changes dedup.
G6 threads the scanner's version token into `VerdictCache.key`, so a scanner upgrade invalidates stale verdicts.
"""
import json
from pathlib import Path

from repomap.triage import pipeline as PL
from repomap.triage import report as R
from repomap.triage.cache import VerdictCache
from repomap.triage.config import TriageConfig
from repomap.triage.schema import (FINDING_SCHEMA_VERSION, Finding, FindingAnalysis, State, logical_fingerprint)


def F(file="app.py", line=3, scanner="bandit", rule="B602", cat="command-injection", **md):
    f = Finding(scanner, rule, "shell=True", cat, "high", "high", file, line, line, "subprocess with shell=True")
    if md:
        f.metadata.update(md)
    return f


# ---------------------------------------------------------------------------
# G5 — Finding schema version round-trips, fingerprint is first-class
# ---------------------------------------------------------------------------

def test_finding_round_trips_old_and_new_shapes():
    f = F()
    # a current record keeps its version and fingerprint across a serialize/load cycle
    back = Finding.from_dict(f.as_dict())
    assert back.schema_version == FINDING_SCHEMA_VERSION == f.schema_version
    assert back.fingerprint == f.fingerprint and back.fingerprint

    # an old record (no schema_version, no fingerprint) still loads, with safe defaults, and the fingerprint is recomputed
    old = {"scanner": "bandit", "rule_id": "B602", "title": "t", "category": "command-injection",
           "severity": "high", "confidence": "high", "file": "app.py", "line_start": 3, "line_end": 3, "message": "m"}
    loaded = Finding.from_dict(old)
    assert loaded.schema_version == FINDING_SCHEMA_VERSION
    assert loaded.fingerprint == logical_fingerprint(loaded) and loaded.fingerprint


def test_fingerprint_is_populated_on_every_finding():
    # scanner finding, and a finding with a sink anchor, both get a non-empty fingerprint
    assert F().fingerprint.startswith("lfp_")
    assert F(metadata={}).fingerprint == F().fingerprint


def test_fingerprint_is_stable_across_two_runs_of_the_same_input():
    # the same logical issue produces the same fingerprint every time: a durable id for triage / incremental reuse
    assert F(file="x/y.py", line=42).fingerprint == F(file="x/y.py", line=99).fingerprint  # line does not enter the logical id
    assert F(scanner="semgrep").fingerprint == F(scanner="bandit").fingerprint              # same issue, whichever tool found it


def test_fingerprint_surfaced_in_verified_json_and_report():
    f = F()
    f.state = State.CONFIRMED.value
    a = FindingAnalysis(f.id, state="CONFIRMED", verification_status="confirmed")
    row = PL.verified_json([f], {f.id: a})[0]
    assert row["fingerprint"] == f.fingerprint

    md = R.render("md", [row], {}, {"run_id": "r", "repository": "repo"})
    assert f.fingerprint in md and "Root-cause fingerprint" in md
    sarif = json.loads(R.render("sarif", [row], {}, {"run_id": "r", "repository": "repo"}))
    assert sarif["runs"][0]["results"][0]["partialFingerprints"]["repomapRootCause/v1"] == f.fingerprint


# ---------------------------------------------------------------------------
# G6 — the scanner's version enters the verdict-cache key
# ---------------------------------------------------------------------------

def _key(f, repo):
    vc = VerdictCache(repo / "cache", enabled=True)
    a = FindingAnalysis(f.id, state="CONFIRMED")
    return vc.key(f, a, repo, TriageConfig(), "cfgfp", None)


def test_scanner_version_changes_the_cache_key(tmp_path):
    repo = tmp_path
    (repo / "app.py").write_text("import subprocess\nx = 1\nsubprocess.run(cmd, shell=True)\n", "utf-8")

    old = _key(F(scanner_version="v1.0.0"), repo)
    upgraded = _key(F(scanner_version="v1.1.0"), repo)
    assert old != upgraded                              # a scanner upgrade invalidates the cached verdict

    same = _key(F(scanner_version="v1.0.0"), repo)
    assert old == same                                 # identical findings with the same scanner version still hit


def test_no_scanner_version_matches_prior_behaviour(tmp_path):
    repo = tmp_path
    (repo / "app.py").write_text("import subprocess\nx = 1\nsubprocess.run(cmd, shell=True)\n", "utf-8")
    # a finding with no stamped version produces a key identical to one whose version is the empty string: the
    # scanner component is absent, so nothing is invalidated for scanners that expose no version signal
    assert _key(F(), repo) == _key(F(scanner_version=""), repo)


def test_stamp_scanner_versions_reads_the_scan_diagnostics():
    findings = [F(scanner="semgrep"), F(scanner="bandit"), F(scanner="repomap")]
    diagnostics = {
        "semgrep": {"rulesets": ["p/python", "p/security-audit"], "packs": {"p/python": "registry"}},
        "bandit": {"rulesets": [], "packs": {}},        # no version signal → left unstamped
        "repomap": {"rulesets": ["rules 7", "taint 3"]},
    }
    PL._stamp_scanner_versions(findings, diagnostics)
    semgrep, bandit, repomap = findings
    assert semgrep.metadata.get("scanner_version")
    assert "scanner_version" not in bandit.metadata     # unstamped, so its key is unchanged from before
    assert repomap.metadata.get("scanner_version")
    # the token tracks the version-bearing fields: a ruleset bump changes it
    bumped = [F(scanner="repomap")]
    PL._stamp_scanner_versions(bumped, {"repomap": {"rulesets": ["rules 8", "taint 3"]}})
    assert bumped[0].metadata["scanner_version"] != repomap.metadata["scanner_version"]
