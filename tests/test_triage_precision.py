"""False-positive reduction: framework applicability, guard present, repository purpose, by_design, report grouping and sections.

The scenarios are the ones a manual review of an intentionally vulnerable Flask project exposed: a Django CSRF rule on Flask templates, a form that
does render its token, the same debug flag in ten apps, a lab whose flaws are the exercise.
"""
import subprocess
import json
from pathlib import Path

import pytest
from test_triage_cost_and_surface import write
from test_triage_pipeline import ClefStub, Model, clients, hyp, tool, verdict

from repomap.core import analyze_repo
from repomap.sast.context import SecurityContext
from repomap.triage import pipeline as PL
from repomap.triage import precision as P
from repomap.triage import report as RP
from repomap.triage.config import Thresholds, TriageConfig
from repomap.triage.scanners import ScanReport, categorize
from repomap.triage.schema import DROP_REASONS, Finding, FindingAnalysis, State
from repomap.triage.verifier import VerificationAgent, validate_verdict

FLASK = {
    "app.py": "from flask import Flask, render_template, request\napp = Flask(__name__)\n\n\n@app.route('/ask', methods=['POST'])\n"
              "def ask():\n    return render_template('ask.html', q=request.form['q'])\n\n\nif __name__ == '__main__':\n    app.run(host='0.0.0.0', debug=True)\n",
    "templates/ask.html": "<form method=\"post\" action=\"/ask\">\n  <input name=\"q\">\n</form>\n",
    "templates/safe.html": "<form method=\"post\" action=\"/buy\">\n  {{ form.hidden_tag() }}\n  <input name=\"item\">\n</form>\n",
    "requirements.txt": "Flask==3.0.0\nrequests==2.31.0\n",
}
README_LAB = "# Demo\n\nThis is an intentionally vulnerable application for security training. Work through the challenges.\n"


@pytest.fixture(scope="module")
def flask_repo(tmp_path_factory):
    return write(tmp_path_factory.mktemp("fp") / "proj", FLASK)


@pytest.fixture(scope="module")
def flask_ctx(flask_repo):
    return SecurityContext(flask_repo, analyze_repo(flask_repo, flask_repo.parent / "c", security=True))


def F(file, line, rule, scanner="semgrep", cat="authentication", sev="medium"):
    f = Finding(scanner, rule, rule, cat, sev, "high", file, line, line, "m")
    f.state = State.PREFILTERED.value
    return f


# ---------------------------------------------------------------------------
# framework applicability
# ---------------------------------------------------------------------------

def test_the_frameworks_a_repository_uses_come_from_its_imports_and_dependencies(flask_ctx):
    assert P.frameworks_in_use(flask_ctx) == {"flask"}


@pytest.mark.parametrize("rule,fw", [("python.django.security.django-no-csrf-token.django-no-csrf-token", "django"),
                                     ("python.flask.security.audit.debug-enabled.debug-enabled", "flask"),
                                     ("javascript.express.security.audit.xss", "express"), ("python.lang.security.audit.exec-detected", None),
                                     ("B608", None), ("generic.secrets.security.detected-generic-api-key", None)])
def test_a_rule_names_its_framework_in_its_namespace_only(rule, fw):
    assert P.rule_framework(rule) == fw


def test_a_django_rule_on_a_flask_project_is_removed_with_the_reason_and_a_flask_rule_is_kept(flask_repo, flask_ctx):
    django = F("templates/ask.html", 1, "python.django.security.django-no-csrf-token.django-no-csrf-token")
    flask_rule = F("app.py", 11, "python.flask.security.audit.debug-enabled.debug-enabled", cat="configuration")
    an = {}
    counts = P.apply_precision([django, flask_rule], an, flask_repo, flask_ctx)
    assert counts == {"FRAMEWORK_MISMATCH": 1} and django.state == "DROPPED" and django.drop_reason == "FRAMEWORK_MISMATCH"
    assert flask_rule.state == State.PREFILTERED.value
    assert "written for django" in an[django.id].prefilter["reason"] and "flask" in an[django.id].prefilter["reason"]
    assert "FRAMEWORK_MISMATCH" in DROP_REASONS and "GUARD_PRESENT" in DROP_REASONS


def test_a_rule_for_a_framework_the_project_does_use_is_never_removed(tmp_path):
    root = write(tmp_path / "dj", {"views.py": "from django.http import HttpResponse\n\n\ndef v(request):\n    return HttpResponse('x')\n",
                                    "requirements.txt": "Django==5.0\n"})
    ctx = SecurityContext(root, analyze_repo(root, tmp_path / "djc", security=True))
    f = F("t.html", 1, "python.django.security.django-no-csrf-token.django-no-csrf-token")
    assert P.apply_precision([f], {}, root, ctx) == {} and f.state == State.PREFILTERED.value


def test_attack_surface_nominations_are_never_removed_by_the_checks(flask_repo, flask_ctx):
    f = F("templates/ask.html", 1, "python.django.surface", scanner="attack_surface")
    assert P.apply_precision([f], {}, flask_repo, flask_ctx) == {}


# ---------------------------------------------------------------------------
# guard present
# ---------------------------------------------------------------------------

def test_a_form_that_renders_its_csrf_token_is_not_missing_one(flask_repo, flask_ctx):
    guarded = F("templates/safe.html", 1, "missing-csrf-token", scanner="bandit")
    bare = F("templates/ask.html", 1, "missing-csrf-token", scanner="bandit")
    counts = P.apply_precision([guarded, bare], {}, flask_repo, flask_ctx)
    assert counts == {"GUARD_PRESENT": 1} and guarded.drop_reason == "GUARD_PRESENT" and bare.state == State.PREFILTERED.value


def test_the_guard_must_be_next_to_the_finding_not_anywhere_in_the_repository(tmp_path):
    far = "\n".join(["<p>x</p>"] * 60)
    root = write(tmp_path / "g", {"t.html": "<form method=post><input name=a></form>\n" + far + "\n{{ form.hidden_tag() }}\n", "app.py": "from flask import Flask\n"})
    ctx = SecurityContext(root, analyze_repo(root, tmp_path / "gc", security=True))
    f = F("t.html", 1, "missing-csrf-token", scanner="bandit")
    assert P.guard_present(f, root) == ""


def test_a_csrf_rule_is_categorised_as_authentication_not_secret():
    assert categorize("python.django.security.django-no-csrf-token.django-no-csrf-token") == "authentication"
    assert categorize("generic-api-key") == "secret" and categorize("B105", "hardcoded_password_string") == "secret"


# ---------------------------------------------------------------------------
# what kind of repository this is
# ---------------------------------------------------------------------------

def test_an_intentionally_vulnerable_project_is_recognised_from_its_own_words_and_layout(tmp_path):
    lab = write(tmp_path / "ctf-lab", {"README.md": README_LAB, "challenges/c1/app.py": "x = 1\n"})
    rc = P.detect_repo_context(lab)
    assert rc["kind"] == "intentionally_vulnerable" and rc["lab_paths"] == ["challenges"] and any("README.md says" in s for s in rc["signals"])


def test_one_sentence_or_one_directory_alone_is_not_enough(tmp_path):
    only_readme = write(tmp_path / "shop", {"README.md": "# Shop\n\nWe test with a deliberately vulnerable fixture in tests.\n"})
    only_dir = write(tmp_path / "svc", {"README.md": "# Service\n", "challenges/a.py": "x = 1\n"})
    assert P.detect_repo_context(only_readme)["kind"] == "normal" and P.detect_repo_context(only_dir)["kind"] == "normal"


def test_an_ordinary_project_gets_no_purpose_paragraph(tmp_path):
    assert P.context_brief(P.detect_repo_context(write(tmp_path / "p", {"README.md": "# Billing API\n"}))) == ""
    assert "REPOSITORY PURPOSE" in P.context_brief({"kind": "intentionally_vulnerable", "signals": ["README.md says: x"]})


# ---------------------------------------------------------------------------
# by_design: the verifier may say a flaw is the exercise, only in a lab
# ---------------------------------------------------------------------------

LAB = {"README.md": README_LAB, "challenges/c1/app.py": "from flask import Flask, request\napp = Flask(__name__)\nFLAG = 'flag{abc}'\n\n\n@app.route('/')\ndef i():\n    return FLAG\n",
       "requirements.txt": "Flask==3.0.0\n"}


def _lab_run(tmp_path, root, by_design):
    scan = ScanReport(findings=[Finding("bandit", "B105", "hardcoded", "secret", "low", "high", "challenges/c1/app.py", 3, 3, "hardcoded string",
                                        repository="lab")], raw_counts={"bandit": 1}, unique={"bandit": 1})
    hy = {"action": "final", "hypothesis": {"verdict": "hypothesis", "vulnerability_type": "hardcoded secret", "root_cause": "the flag is in source",
                                            "attack_path": ["GET /"], "confidence": 0.9, "evidence": [{"file": "challenges/c1/app.py", "start_line": 3, "end_line": 3,
                                                                                                         "quote": "FLAG = 'flag{abc}'", "reason": "x"}], "counter_evidence": []}}
    rd = tool(("read_file", {"path": "challenges/c1/app.py"}))
    ver = verdict("confirmed", evidence=[{"file": "challenges/c1/app.py", "start_line": 3, "end_line": 3, "quote": "FLAG = 'flag{abc}'", "reason": "x"}], by_design=by_design)
    luna, sol = Model([rd, hy], name="luna"), Model([rd, ver], name="sol")
    cl, *_ = clients(luna=luna, sol=sol, clef=ClefStub({"secret": (0.6, 0.3)}))
    cfg = TriageConfig(thresholds=Thresholds(clef_low=0.3, clef_high=0.85, low_value_families=()))
    return PL.Pipeline(cfg, cl, tmp_path / "runs").run(root, run_id="lab", scan_report=scan), luna, sol


def test_the_agents_are_told_the_project_is_a_lab_and_a_by_design_verdict_is_honoured_there(tmp_path):
    root = write(tmp_path / "lab-ctf", LAB)
    res, luna, sol = _lab_run(tmp_path, root, True)
    assert "REPOSITORY PURPOSE" in luna.calls[0][1]["content"] and "REPOSITORY PURPOSE" in sol.calls[0][1]["content"]
    a = res.analyses[res.findings[0].id]
    assert res.findings[0].state == "CONFIRMED" and a.by_design and a.by_design_reason
    row = res.verified[0]
    assert row["by_design"] is True
    f = res.metrics["final"]
    assert f["by_design"] == 1 and f["confirmed_vulnerabilities"] == 0 and f["confirmed_incl_by_design"] == 1


def test_by_design_is_ignored_in_a_project_that_does_not_say_it_is_a_lab(tmp_path):
    root = write(tmp_path / "shop", {**LAB, "README.md": "# Shop\n"})
    res, luna, sol = _lab_run(tmp_path, root, True)
    assert not res.analyses[res.findings[0].id].by_design and "REPOSITORY PURPOSE" not in luna.calls[0][1]["content"]
    assert res.metrics["final"]["confirmed_vulnerabilities"] == 1


def test_by_design_must_be_a_boolean_and_a_refutation_cannot_carry_it():
    ok = verdict("confirmed")
    assert validate_verdict({**ok, "by_design": "yes"}) and validate_verdict({**ok, "by_design": True}) is None
    from repomap.triage.verifier import VerificationResult
    r = VerificationResult()
    VerificationAgent(None)._accept(r, {**verdict("refuted", counter_evidence=[]), "by_design": True}, type("C", (), {"repo": Path(".")})())
    assert r.by_design is False


# ---------------------------------------------------------------------------
# the report: grouped, with the lab and unverified findings set apart
# ---------------------------------------------------------------------------

def row(i, family, file, status="CONFIRMED", sev="high", **kw):
    r = {"id": f"f{i}", "status": status, "scanner": "bandit", "rule_id": "r", "title": f"{family} issue", "category": "configuration", "severity": sev,
         "file": file, "line_start": 1, "line_end": 1, "location": f"{file}:1", "function": None, "message": "m", "snippet": "", "also_reported_by": [],
         "vulnerability_type": "x", "root_cause": "rc", "attack_path": [], "evidence": [], "counter_evidence": [], "exploitable": None,
         "exploitability_confidence": None, "reasoning": "", "verification_status": status.lower(), "verifier_reasoning": "vr", "missing_information": [],
         "remediation": "fix", "rounds": 1, "failure": "", "family": family, "routing": {"prefilter_model": "", "confidence_model": "", "hypothesis_model": "",
                                                                                       "verification_model": "", "fallback_used": False, "hypothesis_route": "", "escalated": False}}
    r.update(kw)
    return r


def test_the_same_repeatable_defect_in_many_places_is_one_entry_with_every_location():
    rows = [row(i, "flask-debug-enabled", f"app{i}.py") for i in range(1, 7)] + [row(9, "hardcoded-secret", "a.py"), row(10, "hardcoded-secret", "b.py")]
    ctx = RP.build_context(rows, {"final": {}}, {})
    titles = [f["title"] for f in ctx["findings"]]
    assert titles.count("flask-debug-enabled issue (6 locations)") == 1 and len(ctx["findings"]) == 3          # secrets are never grouped
    g = next(f for f in ctx["findings"] if "locations" in f["title"])
    assert g["locations"] == [f"app{i}.py:1" for i in range(1, 7)]


def test_different_verdicts_or_severities_are_not_hidden_inside_a_group():
    rows = [row(1, "flask-debug-enabled", "a.py"), row(2, "flask-debug-enabled", "b.py", status="INCONCLUSIVE")]
    assert len(RP.build_context(rows, {"final": {}}, {})["findings"]) == 2


def test_by_design_and_unverified_findings_are_listed_apart_and_never_in_the_main_list():
    rows = [row(1, "sqli", "a.py"), row(2, "hardcoded-secret", "c.py", by_design=True, by_design_reason="the flag is the exercise"),
            row(3, "ssrf", "d.py", status="INCONCLUSIVE", unverified=True, failure="HTTP 500")]
    ctx = RP.build_context(rows, {"final": {"confirmed_vulnerabilities": 1, "by_design": 1}, "precision": {"repo_context": {"kind": "intentionally_vulnerable", "signals": ["README.md says: x"]}}}, {})
    assert [f["id"] for f in ctx["findings"]] == ["f1"] and [f["id"] for f in ctx["by_design"]] == ["f2"] and [f["id"] for f in ctx["unverified"]] == ["f3"]
    md = RP.render("md", rows, {"final": {"confirmed_vulnerabilities": 1, "by_design": 1}, "precision": {"repo_context": {"kind": "intentionally_vulnerable", "signals": ["README.md says: x"]}}}, {"run_id": "r"})
    assert "Intentional by design (1)" in md and "Not verified (1)" in md and md.index("Intentional by design") > md.index("sqli issue")
    html = RP.render("html", rows, {"final": {}}, {"run_id": "r"})
    assert "Intentional by design (1)" in html and "Not verified (1)" in html
    sarif = json.loads(RP.render("sarif", rows, {"final": {}}, {"run_id": "r"}))
    assert len(sarif["runs"][0]["results"]) == 1                                                       # only the real finding


def test_history_is_scanned_by_default_and_can_be_turned_off(monkeypatch):
    from repomap.triage.config import load_config
    assert TriageConfig().history is True and load_config(env={}).history is True
    from repomap import cli
    p = cli.build_parser() if hasattr(cli, "build_parser") else None
    if p is not None:
        assert p.parse_args(["security", ".", "--agentic", "--no-history"]).no_history is True


# ---------------------------------------------------------------------------
# grouping the same repeatable defect before any model sees it
# ---------------------------------------------------------------------------

def G(file, line, rule="B201", sev="high", scanner="bandit", cat="configuration"):
    f = Finding(scanner, rule, rule, cat, sev, "high", file, line, line, "m")
    f.state = State.PREFILTERED.value
    return f


def test_the_same_repeatable_defect_in_many_files_becomes_one_candidate_with_the_rest_recorded():
    fs = [G(f"c/app{i}.py", 10) for i in (3, 1, 2)] + [G("c/other.py", 5, rule="B608", cat="sql-injection", sev="medium")]
    an = {}
    n = P.group_repeatable(fs, an)
    rep = next(f for f in fs if f.state == State.PREFILTERED.value and f.rule_id == "B201")
    assert n == 2 and rep.file == "c/app1.py" and rep.metadata["group_size"] == 3
    assert [g["location"] for g in rep.metadata["group"]] == ["c/app1.py:10-10", "c/app2.py:10-10", "c/app3.py:10-10"]
    gone = [f for f in fs if f.state == "DROPPED"]
    assert len(gone) == 2 and all(f.drop_reason == "GROUPED" and an[f.id].prefilter["grouped_into"] == rep.id for f in gone)
    assert next(f for f in fs if f.rule_id == "B608").state == State.PREFILTERED.value                     # a different class is untouched


def test_grouping_never_mixes_severities_or_touches_families_with_different_root_causes():
    fs = [G("a.py", 1, sev="high"), G("b.py", 1, sev="medium"), G("c.py", 1, rule="B105", cat="secret", sev="low"), G("d.py", 1, rule="B105", cat="secret", sev="low")]
    assert P.group_repeatable(fs, {}) == 0 and all(f.state == State.PREFILTERED.value for f in fs)          # secrets are never grouped
    h = [G("a.py", 1), G("b.py", 1)]
    h[0].metadata["history"] = True
    assert P.group_repeatable(h, {}) == 0


def test_the_agents_are_told_about_the_other_locations_and_the_report_lists_them_all(tmp_path):
    root = write(tmp_path / "g", {"a.py": "x = 1\n", "b.py": "x = 1\n"})
    a, b = G("a.py", 1), G("b.py", 1)
    P.group_repeatable([a, b], {})
    from repomap.triage.hypothesis import opening
    from repomap.triage.tools import TriageTools
    from repomap.sast.tools import ToolBox
    from repomap.sast.prompts import DataBoundary
    ctx = SecurityContext(root, analyze_repo(root, tmp_path / "c", security=True))
    text = opening(a, FindingAnalysis(a.id), ctx, TriageTools(ctx, ToolBox(ctx)), DataBoundary())
    assert "THE SAME PATTERN WAS FLAGGED AT 1 OTHER LOCATION(S): b.py:1-1" in text and "NOT investigated separately" in text
    from repomap.triage.verifier import evidence_packet
    pk = evidence_packet(a, FindingAnalysis(a.id, hypothesis={"root_cause": "r"}), Thresholds(), 1, [])
    assert pk["same_pattern_also_at"] == ["b.py:1-1"] and "not examined individually" in pk["note"]
    row = PL.verified_json([a, b], {a.id: FindingAnalysis(a.id, state="CONFIRMED"), b.id: FindingAnalysis(b.id)})
    a.state = "CONFIRMED"
    row = PL.verified_json([a], {a.id: FindingAnalysis(a.id)})[0]
    assert row["locations"] == ["a.py:1-1", "b.py:1-1"] and row["group_size"] == 2
    ctxr = RP.build_context([{**row, "family": "flask-debug-enabled"}], {"final": {}}, {})
    assert ctxr["findings"][0]["title"].endswith("(2 locations)")


# ---------------------------------------------------------------------------
# a by-design claim is honoured only for an exercise; a credential in history is reported without asking a tool that cannot read history
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("rule,cat,ok", [("B608", "sql-injection", True), ("ssrf", "ssrf", True), ("B105", "secret", True),
                                         ("B201", "configuration", False), ("B104", "configuration", False), ("missing-user", "configuration", False),
                                         ("curl-pipe-shell", "configuration", False), ("B113", "dos", False)])
def test_only_application_weaknesses_can_be_by_design(rule, cat, ok):
    assert P.by_design_allowed(G("a.py", 1, rule=rule, cat=cat)) is ok


def test_a_secret_in_history_can_never_be_by_design():
    f = G("a.py", 1, rule="secret-in-history", cat="secret", scanner="repomap")
    assert not P.by_design_allowed(f)
    g = G("a.py", 1, rule="B105", cat="secret")
    g.metadata["history"] = True
    assert not P.by_design_allowed(g)


def test_a_by_design_claim_about_a_debug_console_is_rejected_and_says_so(tmp_path):
    flask = {"README.md": README_LAB, "challenges/c1/app.py": "from flask import Flask\napp = Flask(__name__)\n\nif __name__ == '__main__':\n    app.run(host='0.0.0.0', debug=True)\n",
             "requirements.txt": "Flask==3.0.0\n"}
    root = write(tmp_path / "lab-ctf", flask)
    scan = ScanReport(findings=[Finding("bandit", "B201", "debug", "configuration", "high", "high", "challenges/c1/app.py", 5, 5, "debug", repository="lab")],
                      raw_counts={"bandit": 1}, unique={"bandit": 1})
    hy = {"action": "final", "hypothesis": {"verdict": "hypothesis", "vulnerability_type": "debug", "root_cause": "debug=True", "attack_path": ["x"], "confidence": 0.9,
                                            "evidence": [{"file": "challenges/c1/app.py", "start_line": 5, "end_line": 5, "quote": "debug=True", "reason": "x"}], "counter_evidence": []}}
    rd = tool(("read_file", {"path": "challenges/c1/app.py"}))
    ver = verdict("confirmed", evidence=[{"file": "challenges/c1/app.py", "start_line": 5, "end_line": 5, "quote": "debug=True", "reason": "x"}], by_design=True)
    cl, *_ = clients(luna=Model([rd, hy], name="luna"), sol=Model([rd, ver], name="sol"), clef=ClefStub({"configuration": (0.6, 0.3)}))
    cfgx = TriageConfig(thresholds=Thresholds(clef_low=0.3, clef_high=0.85, low_value_families=()), history=False)
    res = PL.Pipeline(cfgx, cl, tmp_path / "runs").run(root, run_id="bd1", scan_report=scan)
    a = res.analyses[res.findings[0].id]
    assert res.findings[0].state == "CONFIRMED" and not a.by_design and a.verifier_reasoning.startswith("[by-design claim rejected")
    assert res.metrics["final"]["confirmed_vulnerabilities"] == 1


def test_a_credential_in_git_history_is_reported_directly_with_no_model_call(tmp_path):
    root = write(tmp_path / "h", {"a.py": "x = 1\n", "gone/box.json": "{}\n", "gone/x.json": "{}\n"})
    g = ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", "-C", str(root)]
    subprocess.run(["git", "init", "-q", "-b", "main", str(root)], check=True)
    subprocess.run([*g, "add", "-A"], check=True)
    subprocess.run([*g, "commit", "-qm", "init"], check=True)
    subprocess.run([*g, "rm", "-q", "-r", "gone"], check=True)
    subprocess.run([*g, "commit", "-qm", "remove"], check=True)
    hist = Finding("gitleaks", "generic-api-key", "k", "secret", "high", "high", "gone/box.json", 3, 3, "Possible secret in git history (commit abc1234)",
                   metadata={"history": True, "commit": "abc1234def", "secret_shape": {"placeholder_like": False}})
    placeholder = Finding("gitleaks", "generic-api-key", "k", "secret", "high", "high", "gone/x.json", 3, 3, "m",
                          metadata={"history": True, "secret_shape": {"placeholder_like": True}})
    luna, sol = Model([], name="luna"), Model([], name="sol")
    cl, *_ = clients(luna=luna, sol=sol, clef=ClefStub({"secret": (0.6, 0.3)}))
    cfgx = TriageConfig(thresholds=Thresholds(clef_low=0.3, clef_high=0.85, low_value_families=()), history=False)
    res = PL.Pipeline(cfgx, cl, tmp_path / "runs", use_models=False).run(root, run_id="hs1", scan_report=ScanReport(findings=[hist, placeholder], raw_counts={"gitleaks": 2}, unique={"gitleaks": 2}))
    states = {f.file: f.state for f in res.findings}
    assert states["gone/box.json"] == "DIRECT_REPORT" and states["gone/x.json"] != "DIRECT_REPORT"            # a placeholder-looking value is left to the models
    a = res.analyses[next(f.id for f in res.findings if f.file == "gone/box.json")]
    assert "Git itself confirms this" in a.verifier_reasoning and "no investigation tool can read past commits" in a.verifier_reasoning and "rotate" in a.remediation
    assert not luna.calls and not sol.calls
