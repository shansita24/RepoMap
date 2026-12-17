"""Stack detection and scanner selection: look first, then run only the scanners that can find something."""
import tempfile
from pathlib import Path

from test_triage_cost_and_surface import write
from test_triage_pipeline import FILES, canned

from repomap.core import analyze_repo
from repomap.sast.context import SecurityContext
from repomap.triage import pipeline as PL
from repomap.triage.config import Thresholds, TriageConfig, load_config
from repomap.triage.scanners import ScanReport
from repomap.triage.stack import detect_stack, plan_scanners

ALL = TriageConfig().scanners


def stack_of(files):
    root = write(Path(tempfile.mkdtemp()) / "r", files)
    return detect_stack(SecurityContext(root, analyze_repo(root, Path(tempfile.mkdtemp()), security=True, use_cache=False))), root


def test_languages_frameworks_and_infrastructure_are_detected_from_the_repository():
    st, _ = stack_of({"app.py": "from flask import Flask\napp = Flask(__name__)\n", "requirements.txt": "Flask==3.0.0\n", "web/index.js": "const a = 1;\n",
                      "Dockerfile": "FROM python:3.12\n", ".github/workflows/ci.yml": "name: ci\non: push\njobs: {}\n"})
    assert st.languages == {"python": 1, "javascript": 1} and st.frameworks == ["flask"] and st.iac == {"docker": 1, "ci": 1}
    assert "languages python (1)" in st.line() and "frameworks flask" in st.line()


def test_a_repository_without_python_does_not_run_bandit_and_one_without_infrastructure_does_not_run_checkov():
    st, _ = stack_of({"main.go": "package main\n\nfunc main() {}\n", "go.mod": "module x\n"})
    plan = plan_scanners(st, ALL)
    assert plan.run == ("semgrep", "gitleaks", "repomap") and plan.skipped["bandit"] == "no Python files"
    assert plan.skipped["checkov"].startswith("no Dockerfile") and "semgrep" in plan.why and "go" in plan.why["semgrep"]
    assert "skipped bandit (no Python files)" in plan.line()


def test_gitleaks_and_the_native_engine_always_run_even_on_a_repository_with_no_source():
    st, _ = stack_of({"README.md": "# docs\n"})
    plan = plan_scanners(st, ALL)
    assert "gitleaks" in plan.run and "repomap" in plan.run and plan.skipped["semgrep"] and plan.skipped["bandit"] and plan.skipped["checkov"]


def test_infrastructure_alone_keeps_checkov_and_semgrep():
    st, _ = stack_of({"Dockerfile": "FROM alpine\n"})
    plan = plan_scanners(st, ALL)
    assert "checkov" in plan.run and "semgrep" in plan.run and "bandit" not in plan.run


def test_osv_runs_only_when_asked_and_only_when_there_are_dependencies():
    st, _ = stack_of({"app.py": "x = 1\n"})
    assert plan_scanners(st, ("gitleaks", "osv")).skipped == {"osv": "no dependencies found"}
    st2, _ = stack_of({"app.py": "x = 1\n", "requirements.txt": "flask==3.0.0\n"})
    assert "osv" in plan_scanners(st2, ("gitleaks", "osv")).run and "osv" not in plan_scanners(st2, ("gitleaks",)).run


def test_a_persons_explicit_choice_and_scanner_selection_all_are_never_overridden():
    st, _ = stack_of({"main.go": "package main\n"})
    assert plan_scanners(st, ("bandit", "gitleaks"), explicit=True).run == ("bandit", "gitleaks")
    assert plan_scanners(st, ALL, auto=False).run == ALL and plan_scanners(st, ALL, auto=False).mode == "all"


def test_config_reads_the_selection_mode_and_whether_scanners_were_named(tmp_path):
    f = tmp_path / "t.yaml"
    f.write_text("scanner_selection: all\nscanners: [semgrep, gitleaks]\n", encoding="utf-8")
    c = load_config(f, env={})
    assert c.scanner_selection == "all" and c.scanners == ("semgrep", "gitleaks") and c.scanners_explicit
    assert not load_config(env={}).scanners_explicit and load_config(env={}).scanner_selection == "auto"


def test_the_pipeline_records_the_stack_and_the_plan_and_runs_only_the_planned_scanners(tmp_path):
    from test_triage_pipeline import Model, clients
    root = write(tmp_path / "p", {"main.go": "package main\n\nfunc main() {}\n"})
    seen = {}

    def fake_run(repo, which, **kw):
        seen["which"] = which
        return ScanReport()
    import repomap.triage.pipeline as P
    orig = P.run_scanners
    P.run_scanners = fake_run
    try:
        cl, *_ = clients(luna=Model([], name="l"), sol=Model([], name="s"))
        res = PL.Pipeline(TriageConfig(thresholds=Thresholds(clef_low=0.3, clef_high=0.85), history=False), cl, tmp_path / "runs").run(root, run_id="st1")
    finally:
        P.run_scanners = orig
    assert seen["which"] == ("semgrep", "gitleaks", "repomap")
    assert any(n.startswith("stack: languages go") for n in res.notes) and any("skipped bandit (no Python files)" in n for n in res.notes)
    assert res.metrics["stack"]["scanner_plan"]["skipped"]["bandit"] == "no Python files" and res.metrics["stack"]["languages"] == {"go": 1}


def test_no_ai_runs_every_deterministic_stage_and_lists_what_remains_as_unverified_leads(tmp_path):
    """--no-ai: no key needed. Nothing is confirmed or refuted; the leads say so; running again with models continues from there."""
    from test_triage_pipeline import HYPO_ROUND, VERIFY_ROUND, ClefStub, Model, clients
    root = write(tmp_path / "p", FILES)
    luna, sol = Model([], name="luna"), Model([], name="sol")
    cl, *_ = clients(luna=luna, sol=sol, clef=ClefStub({"secret": (0.6, 0.3), "sql-injection": (0.6, 0.3)}))
    cfgx = TriageConfig(thresholds=Thresholds(clef_low=0.3, clef_high=0.85), history=False)
    res = PL.Pipeline(cfgx, cl, tmp_path / "runs", use_models=False).run(root, run_id="na1", scan_report=canned(root))
    assert not luna.calls and not sol.calls
    assert {f.state for f in res.findings} == {"UNVERIFIED"} and all(a.verification_status == "unverified_lead" for a in res.analyses.values())
    assert any(n.startswith("RUNNING WITHOUT MODELS") for n in res.notes)
    assert all(r["unverified"] and r["status"] == "UNVERIFIED" for r in res.verified) and res.metrics["final"]["confirmed_vulnerabilities"] == 0
    from repomap.triage.report import render
    md = render("md", res.verified, res.metrics, {"run_id": "na1"}, res.notes)
    assert "Not verified (2)" in md and "--no-ai" in md and "RUNNING WITHOUT MODELS" in md
    # the same run with models picks the leads up again
    luna2, sol2 = Model(HYPO_ROUND() * 2, name="luna"), Model(VERIFY_ROUND() * 2, name="sol")
    cl2, *_ = clients(luna=luna2, sol=sol2, clef=ClefStub(err=AssertionError("Clef must not run again")))
    res2 = PL.Pipeline(cfgx, cl2, tmp_path / "runs").run(root, run_id="na1", retry_failed=True)
    assert res2.resumed and {f.state for f in res2.findings} <= {"CONFIRMED", "DIRECT_REPORT"} and luna2.calls


def test_the_cli_runs_with_no_ai_even_when_no_model_is_available(tmp_path, monkeypatch, capsys):
    import repomap.cli as cli
    from repomap.triage.llm import StageClient
    from repomap.triage.config import ModelSpec
    from test_triage_pipeline import clients
    root = write(tmp_path / "p", FILES)
    cl, *_ = clients()
    cl.hypothesis = StageClient(ModelSpec("openai", "x"), None)
    cl.verifier = StageClient(ModelSpec("openai", "y"), None)
    cl.hypothesis_fallback = None
    monkeypatch.setattr(PL, "build_clients", lambda c, env=None: (cl, ["no credentials"]))
    monkeypatch.setattr(PL, "run_scanners", lambda *a, **k: canned(root))
    monkeypatch.setattr("repomap.triage.config.load_config", lambda path=None, env=None: TriageConfig(thresholds=Thresholds(clef_low=0.3, clef_high=0.85), history=False))
    assert cli.main(["security", str(root), "--agentic", "--no-ai", "--run-id", "na2", "-o", str(tmp_path / "o"), "--quiet"]) == 0
    assert "0 confirmed" in capsys.readouterr().out and (tmp_path / "o" / "triage" / "na2" / "triage-report.md").is_file()
    # without --no-ai it no longer refuses: AI is the default, so a missing model
    # degrades to the deterministic scan (exit 0) with a warning instead of exit 2
    assert cli.main(["security", str(root), "--agentic", "--run-id", "na3", "-o", str(tmp_path / "o2"), "--quiet", "--no-external"]) == 0
    assert "AI enabled" in capsys.readouterr().err
