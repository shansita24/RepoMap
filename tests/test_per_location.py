"""Gap G1: per-location verification of a grouped root-cause finding.

A GROUPABLE group is investigated once at a representative; before G1 the other locations were dropped GROUPED and
reported as "NOT individually verified". These tests cover the per-location pass that gives each affected location
its own evidence and status: an identical sibling inherits the representative's verdict with evidence attached, a
materially different sibling triggers a single bounded model check, the feature-off path is byte-for-byte today's
behaviour, and the analysis record round-trips old and new shapes.
"""
from pathlib import Path

import pytest
from test_triage_pipeline import HYPO_ROUND, VERIFY_ROUND, Model, clients

from repomap.triage import pipeline as PL
from repomap.triage import precision as P
from repomap.triage import per_location as PLoc
from repomap.triage.config import Thresholds, TriageConfig, load_config
from repomap.triage.scanners import ScanReport
from repomap.triage.schema import Finding, FindingAnalysis, State


def write(root: Path, files: dict) -> Path:
    for name, body in files.items():
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, "utf-8")
    return root


def G(file, line, rule="B201", sev="high", scanner="bandit", cat="configuration"):
    f = Finding(scanner, rule, rule, cat, sev, "high", file, line, line, "m")
    f.state = State.PREFILTERED.value
    return f


def grouped(tmp_path, files: dict):
    """Three findings of one GROUPABLE family at line 1 of each file, grouped. Returns (findings, rep, analyses, repo)."""
    repo = write(tmp_path, files)
    fs = [G(name, 1) for name in files]
    an: dict = {}
    P.group_repeatable(fs, an)
    rep = next(f for f in fs if f.state == State.PREFILTERED.value)
    return fs, rep, an, repo


# ---------------------------------------------------------------------------
# the per-location building block
# ---------------------------------------------------------------------------

def test_a_structurally_identical_sibling_inherits_the_verdict_with_evidence_attached(tmp_path):
    fs, rep, an, repo = grouped(tmp_path, {"a.py": "app.run(debug=True)\n", "b.py": "app.run(debug=True)\n"})
    a = FindingAnalysis(rep.id, state="CONFIRMED", verification_status="confirmed")
    by_id = {f.id: f for f in fs}
    locs = PLoc.affected_locations(rep, a, repo, by_id)
    assert locs[0]["verification_status"] == PLoc.STATUS_REPRESENTATIVE and locs[0]["verdict"] == "confirmed"
    sib = next(l for l in locs if l["finding_id"] != rep.id)
    assert sib["verification_status"] == PLoc.STATUS_INHERITED and sib["inherits"] == "confirmed"
    # evidence is a verbatim quote re-checked against disk
    assert sib["evidence"] and sib["evidence"][0]["verified"] is True and "debug=True" in sib["evidence"][0]["quote"]


def test_a_materially_different_sibling_triggers_one_bounded_model_check(tmp_path):
    fs, rep, an, repo = grouped(tmp_path, {"a.py": "app.run(debug=True)\n",
                                           "b.py": "app.run(debug=True)\n",            # identical -> inherits, no call
                                           "c.py": "app.run(debug=app.testing)\n"})    # different -> one bounded check
    a = FindingAnalysis(rep.id, state="CONFIRMED", verification_status="confirmed")
    by_id = {f.id: f for f in fs}
    calls = []

    def model_check(sib):
        calls.append(sib.file)
        return {"status": "refuted", "reason": "guarded by app.testing", "evidence": []}

    locs = PLoc.affected_locations(rep, a, repo, by_id, model_check=model_check, max_model_checks=3)
    assert calls == ["c.py"]                                       # only the materially different one was sent to the model
    c = next(l for l in locs if l["location"].startswith("c.py"))
    assert c["verification_status"] == PLoc.STATUS_INDIVIDUAL and c["verdict"] == "refuted"
    b = next(l for l in locs if l["location"].startswith("b.py"))
    assert b["verification_status"] == PLoc.STATUS_INHERITED


def test_the_bounded_check_budget_is_respected(tmp_path):
    fs, rep, an, repo = grouped(tmp_path, {"a.py": "f(1)\n", "b.py": "f(2)\n", "c.py": "f(3)\n", "d.py": "f(4)\n"})
    a = FindingAnalysis(rep.id, state="CONFIRMED", verification_status="confirmed")
    by_id = {f.id: f for f in fs}
    calls = []
    locs = PLoc.affected_locations(rep, a, repo, by_id,
                                   model_check=lambda s: (calls.append(s.file) or {"status": "confirmed", "reason": ""}),
                                   max_model_checks=1)
    assert len(calls) == 1                                          # at most max_model_checks siblings reach the model
    unver = [l for l in locs if l["verification_status"] == PLoc.STATUS_UNVERIFIED]
    assert unver and "not individually verified" in unver[0]["note"]


def test_with_no_checker_a_different_sibling_is_unverified_not_silently_confirmed(tmp_path):
    fs, rep, an, repo = grouped(tmp_path, {"a.py": "f(1)\n", "b.py": "g(2)\n"})
    a = FindingAnalysis(rep.id, state="CONFIRMED", verification_status="confirmed")
    locs = PLoc.affected_locations(rep, a, repo, {f.id: f for f in fs})
    sib = next(l for l in locs if l["finding_id"] != rep.id)
    assert sib["verification_status"] == PLoc.STATUS_UNVERIFIED and "verdict" not in sib


# ---------------------------------------------------------------------------
# what the report receives
# ---------------------------------------------------------------------------

def test_verified_json_surfaces_the_per_location_breakdown_when_the_pass_ran(tmp_path):
    fs, rep, an, repo = grouped(tmp_path, {"a.py": "app.run(debug=True)\n", "b.py": "app.run(debug=True)\n"})
    a = FindingAnalysis(rep.id, state="CONFIRMED", verification_status="confirmed")
    a.affected_locations = PLoc.affected_locations(rep, a, repo, {f.id: f for f in fs})
    rep.state = "CONFIRMED"
    row = PL.verified_json([rep], {rep.id: a})[0]
    assert row["affected_locations"] and row["location_status"].get("validated_by_pattern") == 1
    assert "each with its own evidence and status" in row["group_note"]
    assert "NOT individually verified" not in row["group_note"]


def test_feature_off_reproduces_todays_group_note_exactly(tmp_path):
    fs, rep, an, repo = grouped(tmp_path, {"a.py": "x=1\n", "b.py": "x=1\n"})
    rep.state = "CONFIRMED"
    a = FindingAnalysis(rep.id, state="CONFIRMED")          # no affected_locations: the pass did not run
    row = PL.verified_json([rep], {rep.id: a})[0]
    assert row["affected_locations"] == [] and row["location_status"] == {}
    assert row["group_note"] == (f"Investigated at {rep.normalized_location} only. The other 1 location(s) share the pattern "
                                 "and were NOT individually verified.")


# ---------------------------------------------------------------------------
# schema versioning and round-trip (G5)
# ---------------------------------------------------------------------------

def test_analysis_round_trips_old_and_new_shapes():
    # a new-shape record with per-location data round-trips
    a = FindingAnalysis("fnd_x", affected_locations=[{"location": "a.py:1-1", "verification_status": "validated_by_pattern"}])
    back = FindingAnalysis.from_dict(a.as_dict())
    assert back.affected_locations == a.affected_locations and back.schema_version == a.schema_version
    # an old-shape record (no affected_locations, no schema_version) still loads, with safe defaults
    old = {"finding_id": "fnd_y", "verification_status": "confirmed", "state": "CONFIRMED"}
    loaded = FindingAnalysis.from_dict(old)
    assert loaded.affected_locations == [] and loaded.verification_status == "confirmed"


def test_an_ordinary_finding_carries_no_affected_locations():
    assert FindingAnalysis("fnd_z").affected_locations == []


# ---------------------------------------------------------------------------
# config flag (default off, REPOMAP_* env, YAML)
# ---------------------------------------------------------------------------

def test_the_per_location_flag_is_off_by_default():
    assert Thresholds().per_location_verification is False


def test_the_flag_honours_the_env_var_and_yaml(tmp_path):
    assert load_config(env={}).thresholds.per_location_verification is False
    assert load_config(env={"REPOMAP_PER_LOCATION": "1"}).thresholds.per_location_verification is True
    cfg_file = tmp_path / "repomap.triage.yaml"
    cfg_file.write_text("thresholds:\n  per_location_verification: true\n  max_location_model_calls: 5\n", "utf-8")
    cfg = load_config(cfg_file, env={})
    assert cfg.thresholds.per_location_verification is True and cfg.thresholds.max_location_model_calls == 5


# ---------------------------------------------------------------------------
# end to end: the pipeline fills per-location status for a grouped finding
# ---------------------------------------------------------------------------

DEBUG_APP = "import flask\napp = flask.Flask(__name__)\napp.run(debug=True)\n"


def _debug_report(repo: Path) -> ScanReport:
    fs = [Finding("bandit", "B201", "flask debug", "configuration", "high", "high", f, 3, 3, "debug mode enabled",
                  snippet="app.run(debug=True)", repository="proj") for f in ("a/app.py", "b/app.py")]
    return ScanReport(findings=fs, raw_counts={"bandit": 2}, unique={"bandit": 2})


def test_pipeline_fills_per_location_status_for_a_grouped_finding_when_the_flag_is_on(tmp_path):
    repo = write(tmp_path / "proj", {"a/app.py": DEBUG_APP, "b/app.py": DEBUG_APP})
    cl, luna, sol, _ = clients(luna=Model(HYPO_ROUND(), name="luna"), sol=Model(VERIFY_ROUND(), name="sol"))
    cfg = TriageConfig(thresholds=Thresholds(clef_low=0.3, clef_high=0.85, per_location_verification=True))
    res = PL.Pipeline(cfg, cl, tmp_path / "runs").run(repo, run_id="g1", scan_report=_debug_report(repo))
    row = next(r for r in res.verified if r["family"] == "flask-debug-enabled")
    assert row["group_size"] == 2 and len(row["affected_locations"]) == 2
    # the representative is verified in full; the identical sibling inherited its verdict (no extra investigation)
    assert row["location_status"].get("verified") == 1 and row["location_status"].get("validated_by_pattern") == 1
    assert "NOT individually verified" not in row["group_note"] and "each with its own evidence and status" in row["group_note"]
    sib = next(p for p in row["affected_locations"] if p["verification_status"] == PLoc.STATUS_INHERITED)
    assert sib["evidence"][0]["verified"] is True and "debug=True" in sib["evidence"][0]["quote"]


def test_pipeline_feature_off_leaves_locations_unverified_exactly_as_today(tmp_path):
    repo = write(tmp_path / "proj2", {"a/app.py": DEBUG_APP, "b/app.py": DEBUG_APP})
    cl, luna, sol, _ = clients(luna=Model(HYPO_ROUND(), name="luna"), sol=Model(VERIFY_ROUND(), name="sol"))
    cfg = TriageConfig(thresholds=Thresholds(clef_low=0.3, clef_high=0.85))   # flag off (default)
    res = PL.Pipeline(cfg, cl, tmp_path / "runs").run(repo, run_id="g2", scan_report=_debug_report(repo))
    row = next(r for r in res.verified if r["family"] == "flask-debug-enabled")
    assert row["affected_locations"] == [] and row["location_status"] == {}
    assert "NOT individually verified" in row["group_note"]
