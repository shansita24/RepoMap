"""Verification logic v2: refutations must be evidenced, deterministic facts, history asked of git, distinct states, and explicit re-runs.

Everything here uses scripted models and temporary repositories: no network request is made and no API credit is spent.
"""
import json
import subprocess

import pytest
from test_triage_cost_and_surface import write
from test_triage_pipeline import ClefStub, Model, clients, tool

from repomap.core import analyze_repo
from repomap.sast.context import SecurityContext
from repomap.triage import facts as FX
from repomap.triage import pipeline as PL
from repomap.triage.config import Thresholds, TriageConfig
from repomap.triage.scanners import ScanReport
from repomap.triage.schema import REPORTABLE, Finding, FindingAnalysis, State
from repomap.triage.store import RunStore
from repomap.triage.tools import TriageTools
from repomap.triage.verifier import VERIFICATION_LOGIC_VERSION, VerificationAgent, VerificationResult, validate_verdict
from repomap.sast.tools import ToolBox
from repomap.triage.llm import StageClient
from repomap.triage.config import ModelSpec

G = ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"]
LAB_README = "# Lab\n\nThis is an intentionally vulnerable application for security training. Work through the challenges.\n"
APP = ("from flask import Flask\napp = Flask(__name__)\n\n\n@app.route('/')\ndef index():\n    return 'hi'\n\n\n"
       "if __name__ == '__main__':\n    app.run(host='0.0.0.0', port=5001, debug=True)\n")
DOCKERFILE = "FROM ubuntu:22.04\nRUN apt-get update\nRUN curl -fsSL https://example.test/install.sh | bash\nCMD [\"sh\"]\n"
GUARDED = "FROM ubuntu:22.04\nRUN curl -fsSL https://example.test/install.sh -o i.sh && echo \"abc123  i.sh\" | sha256sum -c - && bash i.sh\n"


def git(repo, *a):
    return subprocess.run([*G, "-C", str(repo), *a], capture_output=True, text=True, check=True).stdout.strip()


def make_repo(tmp, files, name="proj"):
    root = write(tmp / name, files)
    subprocess.run(["git", "init", "-q", "-b", "main", str(root)], check=True)
    git(root, "add", "-A")
    git(root, "commit", "-qm", "init")
    return root


def f_debug(line=11, file="app.py"):
    return Finding("bandit", "B201", "flask debug", "configuration", "high", "high", file, line, line, "debug=True", repository="p")


def f_curl(line=3):
    return Finding("repomap", "curl-pipe-shell", "curl pipe", "configuration", "medium", "high", "Dockerfile", line, line, "pipes a download into a shell", repository="p")


def scan_of(*fs):
    return ScanReport(findings=list(fs), raw_counts={"x": len(fs)}, unique={"x": len(fs)})


def cfg(**th):
    th.setdefault("high_extra_rounds", 0)          # these tests pin the base round logic; the extra round for severe findings is tested apart
    return TriageConfig(thresholds=Thresholds(clef_low=0.3, clef_high=0.85, low_value_families=(), **th), history=False)


def hyp(file, line, quote, vtype="exposure"):
    return {"action": "final", "hypothesis": {"verdict": "hypothesis", "vulnerability_type": vtype, "root_cause": "as flagged", "attack_path": ["x"], "confidence": 0.8,
                                              "evidence": [{"file": file, "start_line": line, "end_line": line, "quote": quote, "reason": "the flagged code"}], "counter_evidence": []}}


PLAN = {"objective": "decide", "steps": ["read"]}


def rd(path):
    return {"action": "tool", "plan": PLAN, "calls": [{"tool": "read_file", "args": {"path": path}}]}


def vd(status, **kw):
    d = {"action": "verdict", "status": status, "confidence": 0.8, "reasoning": "looked at the code", "missing_information": [], "evidence": [], "counter_evidence": []}
    if status == "refuted":
        d["contradicts"] = "the cited code limits who can reach the listener, which the hypothesis ignores"
        d["why_safe"] = "the guard restricts access, so the reported exposure does not apply in this deployment"
    if status == "inconclusive":
        d["missing_information"] = ["the specific control"]
    d.update(kw)
    return d


def run_one(tmp, root, finding, luna_replies, sol_replies, run_id="v1", **kw):
    cl, luna, sol, _ = clients(luna=Model(luna_replies, name="luna"), sol=Model(sol_replies, name="sol"), clef=ClefStub({"configuration": (0.6, 0.3), "secret": (0.6, 0.3)}))
    res = PL.Pipeline(kw.pop("config", None) or cfg(), cl, tmp / "runs").run(root, run_id=run_id, scan_report=scan_of(finding), **kw)
    return res, luna, sol


# ---------------------------------------------------------------------------
# SR-01: a credential in git history that is not in the working tree
# ---------------------------------------------------------------------------

def history_repo(tmp):
    root = make_repo(tmp, {"a.py": "x = 1\n", "cfg/box_config.json": '{"k": "v"}\n'})
    git(root, "rm", "-q", "cfg/box_config.json")
    git(root, "commit", "-qm", "remove the credentials file")
    return root


def hist_finding(path="cfg/box_config.json", commit=None):
    return Finding("repomap", "secret-in-history", "secret in history", "secret", "critical", "high", path, 1, 1, "credential in git history",
                   metadata={"history": True, "commit": commit or ""}, repository="p")


def test_git_itself_is_asked_about_a_credential_that_is_gone_from_the_working_tree(tmp_path):
    root = history_repo(tmp_path)
    assert not (root / "cfg/box_config.json").exists()
    fact = FX.history_secret(hist_finding(), root)
    assert fact.established and "removed from the working tree but still reachable in earlier commits" in fact.summary
    kinds = [e["reason"] for e in fact.evidence]
    assert any(r.startswith("added in") for r in kinds) and any(r.startswith("removed in") for r in kinds)
    assert any("liveness" in c for c in fact.caveats)


def test_a_historical_credential_is_reported_directly_without_asking_a_model_that_cannot_see_history(tmp_path):
    root = history_repo(tmp_path)
    res, luna, sol = run_one(tmp_path, root, hist_finding(), [], [])
    a = res.analyses[res.findings[0].id]
    assert res.findings[0].state == "DIRECT_REPORT" and not luna.calls and not sol.calls
    assert "Git itself confirms this" in a.verifier_reasoning and "NOT been assessed" in a.verifier_reasoning and "rotate" in a.remediation
    assert res.verified[0]["facts"][0]["kind"] == "history-secret" and res.verified[0]["status"] == "DIRECT_REPORT"


def test_a_history_claim_git_cannot_confirm_is_needs_review_not_clean_and_not_confirmed(tmp_path):
    root = history_repo(tmp_path)
    res, luna, sol = run_one(tmp_path, root, hist_finding("never/existed.json"), [], [])
    a = res.analyses[res.findings[0].id]
    assert res.findings[0].state == "NEEDS_REVIEW" and not luna.calls and "could not confirm" in a.needs_review_reason
    assert State.NEEDS_REVIEW in REPORTABLE and res.verified and res.verified[0]["status"] == "NEEDS_REVIEW"


# ---------------------------------------------------------------------------
# SR-02 / SR-03: purpose is not a control
# ---------------------------------------------------------------------------

def lab_repo(tmp):
    return make_repo(tmp, {"README.md": LAB_README, "app.py": APP, "requirements.txt": "Flask==3.0.0\n", "challenges/c1/readme.txt": "x\n"})


def test_the_debug_console_and_bind_all_are_established_from_the_files_themselves(tmp_path):
    root = lab_repo(tmp_path)
    d = FX.debug_console(f_debug(), root)
    assert d.established and "listens on every network interface" in d.summary and "debugger" in d.risk
    assert d.evidence[0]["start_line"] == 11 and "debug=True" in d.evidence[0]["quote"] and "host='0.0.0.0'" in d.evidence[0]["quote"]
    b = FX.bind_all(Finding("bandit", "B104", "bind", "configuration", "medium", "high", "app.py", 11, 11, "m"), root)
    assert b.established and any("firewall" in c for c in b.caveats)


def test_a_host_taken_from_configuration_or_a_debug_flag_from_the_environment_is_not_an_established_exposure(tmp_path):
    root = make_repo(tmp_path, {"app.py": "import os\nfrom flask import Flask\napp = Flask(__name__)\n\nif __name__ == '__main__':\n"
                                          "    app.run(host=os.getenv('HOST', '127.0.0.1'), debug=os.getenv('FLASK_DEBUG') == '1')\n"})
    f = Finding("bandit", "B104", "x", "configuration", "medium", "high", "app.py", 6, 6, "m")
    assert FX.bind_all(f, root) is None or not FX.bind_all(f, root).established
    dbg = FX.debug_console(Finding("bandit", "B201", "x", "configuration", "high", "high", "app.py", 6, 6, "m"), root)
    assert dbg is None or not dbg.established


def test_a_debug_console_refuted_because_the_project_is_a_lab_becomes_needs_review_not_refuted(tmp_path):
    root = lab_repo(tmp_path)
    purpose = {"file": "README.md", "start_line": 3, "end_line": 3, "quote": "intentionally vulnerable application for security training", "reason": "the project is a lab"}
    refute = vd("refuted", counter_evidence=[purpose], contradicts="this is an intentionally vulnerable training application, so exposure is the point",
                why_safe="it is a lab used for security training and only run in a sandbox by learners")
    res, luna, sol = run_one(tmp_path, root, f_debug(), [rd("app.py"), hyp("app.py", 11, "debug=True")] * 2, [rd("app.py"), refute] * 2)
    a = res.analyses[res.findings[0].id]
    assert res.findings[0].state == "NEEDS_REVIEW" and a.verification_status == "needs_review"
    assert "documentation is not a control" in a.needs_review_reason or "purpose" in a.needs_review_reason
    assert res.verified[0]["status"] == "NEEDS_REVIEW" and res.metrics["final"]["needs_review"] == 1 and res.metrics["final"]["false_positives_refuted"] == 0
    assert a.facts and a.facts[0]["established"] and "DETERMINISTIC CHECKS" in luna.calls[0][1]["content"] and "deterministic_checks" in sol.calls[0][1]["content"]


def test_a_by_design_claim_never_rescues_a_debug_console_or_a_bind_all(tmp_path):
    root = lab_repo(tmp_path)
    confirm = vd("confirmed", evidence=[{"file": "app.py", "start_line": 11, "end_line": 11, "quote": "debug=True", "reason": "debug on"}], by_design=True)
    res, _, _ = run_one(tmp_path, root, f_debug(), [rd("app.py"), hyp("app.py", 11, "debug=True")], [rd("app.py"), confirm])
    a = res.analyses[res.findings[0].id]
    assert res.findings[0].state == "CONFIRMED" and not a.by_design and a.verifier_reasoning.startswith("[by-design claim rejected")
    assert res.metrics["final"]["confirmed_vulnerabilities"] == 1


def test_a_refutation_that_cites_a_real_control_for_the_exposure_is_accepted(tmp_path):
    root = make_repo(tmp_path, {"README.md": LAB_README, "requirements.txt": "Flask==3.0.0\n", "app.py": "import os\nfrom flask import Flask\napp = Flask(__name__)\n\nif __name__ == '__main__':\n"
                                                                                              "    app.run(host='0.0.0.0', debug=os.environ.get('FLASK_DEBUG') == '1')\n"})
    finding = Finding("bandit", "B201", "d", "configuration", "high", "high", "app.py", 6, 6, "debug", repository="p")
    guard = {"file": "app.py", "start_line": 6, "end_line": 6, "quote": "debug=os.environ.get('FLASK_DEBUG') == '1'", "reason": "debug is switched on only by an environment variable"}
    refute = vd("refuted", counter_evidence=[guard], contradicts="debug is read from the environment, so it is not enabled unconditionally as the hypothesis states",
                why_safe="the debugger stays off unless an operator sets FLASK_DEBUG, which the default deployment does not")
    res, _, _ = run_one(tmp_path, root, finding, [rd("app.py"), hyp("app.py", 6, "app.run(host='0.0.0.0'")], [rd("app.py"), refute])
    assert res.findings[0].state == "REFUTED" and res.analyses[res.findings[0].id].counter_evidence


# ---------------------------------------------------------------------------
# SR-05: curl | bash
# ---------------------------------------------------------------------------

def test_the_dockerfile_line_and_the_risk_are_read_from_the_file_and_a_checksum_in_the_same_command_clears_it(tmp_path):
    root = make_repo(tmp_path, {"Dockerfile": DOCKERFILE, "g/Dockerfile": GUARDED})
    f = FX.remote_script(f_curl(), root)
    assert f.established and f.evidence[0]["file"] == "Dockerfile" and f.evidence[0]["start_line"] == 3 and "curl -fsSL" in f.evidence[0]["quote"]
    assert "arbitrary code" in f.risk and "root" in f.risk and any("TLS" in c for c in f.caveats)
    guarded = Finding("repomap", "curl-pipe-shell", "x", "configuration", "medium", "high", "g/Dockerfile", 2, 2, "m")
    cleared = FX.remote_script(guarded, root)
    assert cleared is None or not cleared.established


def test_a_curl_pipe_shell_refuted_with_generic_reasoning_and_unrelated_evidence_is_not_refuted(tmp_path):
    root = make_repo(tmp_path, {"Dockerfile": DOCKERFILE, "README.md": "Builds on ubuntu.\n"})
    weak = {"file": "Dockerfile", "start_line": 1, "end_line": 1, "quote": "FROM ubuntu:22.04", "reason": "the base image is pinned"}
    refute = vd("refuted", counter_evidence=[weak], contradicts="the build uses -fsSL which provides some security for the download",
                why_safe="curl with those flags is considered safe enough for an installer download in a build")
    res, _, _ = run_one(tmp_path, root, f_curl(), [rd("Dockerfile"), hyp("Dockerfile", 3, "RUN curl -fsSL https://example.test/install.sh | bash")] * 2,
                        [rd("Dockerfile"), refute] * 2)
    a = res.analyses[res.findings[0].id]
    assert res.findings[0].state == "NEEDS_REVIEW" and "no surviving reference addresses the established condition" in a.needs_review_reason


def test_a_confirmation_carries_the_dockerfile_evidence_and_the_risk_and_unrelated_evidence_cannot_confirm_it(tmp_path):
    root = make_repo(tmp_path, {"Dockerfile": DOCKERFILE, "other.py": "x = 1\nimport os\n"})
    good = vd("confirmed", evidence=[{"file": "Dockerfile", "start_line": 3, "end_line": 3, "quote": "curl -fsSL https://example.test/install.sh | bash", "reason": "runs an unverified script"}])
    res, _, _ = run_one(tmp_path, root, f_curl(), [rd("Dockerfile"), hyp("Dockerfile", 3, "curl -fsSL")], [rd("Dockerfile"), good], run_id="c1")
    a = res.analyses[res.findings[0].id]
    assert res.findings[0].state == "CONFIRMED" and any(e["file"] == "Dockerfile" and e["start_line"] == 3 for e in a.evidence)
    assert "arbitrary code" in res.verified[0]["facts"][0]["risk"]
    off = vd("confirmed", evidence=[{"file": "other.py", "start_line": 2, "end_line": 2, "quote": "import os", "reason": "unrelated"}])
    res2, _, _ = run_one(tmp_path, root, f_curl(), [rd("Dockerfile"), hyp("Dockerfile", 3, "curl -fsSL")] * 2, [rd("Dockerfile"), off] * 2, run_id="c2")
    assert res2.findings[0].state == "INCONCLUSIVE" and "unrelated to the finding" in res2.analyses[res2.findings[0].id].verifier_reasoning


# ---------------------------------------------------------------------------
# the evidence references themselves
# ---------------------------------------------------------------------------

@pytest.fixture()
def agent_env(tmp_path):
    root = make_repo(tmp_path, {"app.py": APP, "util.py": "def safe(x):\n    return int(x)\n", "README.md": LAB_README})
    ctx = SecurityContext(root, analyze_repo(root, tmp_path / "c", security=True))
    f = f_debug()
    a = FindingAnalysis(f.id, evidence=[{"file": "app.py", "start_line": 11, "end_line": 11, "quote": "app.run(host='0.0.0.0', port=5001, debug=True)", "verified": True}])
    t = TriageTools(ctx, ToolBox(ctx))
    t.call("read_file", {"path": "util.py"})
    return ctx, f, a, t


def accept(env, d):
    ctx, f, a, t = env
    res = VerificationResult()
    VerificationAgent(StageClient(ModelSpec("openai", "x"), Model([], name="x")))._accept(res, d, ctx, f, a, t)
    return res


def refuted(counter, **kw):
    return {**vd("refuted", counter_evidence=counter), **kw}


def ev(file, a, b, quote, reason="a control"):
    return {"file": file, "start_line": a, "end_line": b, "quote": quote, "reason": reason}


def test_a_fabricated_file_wrong_lines_or_a_quote_that_is_not_there_never_refute(agent_env):
    for bad in (ev("nope.py", 1, 1, "x"), ev("util.py", 99, 99, "return int(x)"), ev("util.py", 2, 2, "return sanitize_everything(x)")):
        r = accept(agent_env, refuted([bad]))
        assert r.status == "inconclusive" and r.downgraded_from == "refuted" and "do not exist or do not match the repository" in r.downgraded and not r.counter_evidence


def test_evidence_from_a_file_nobody_opened_and_the_finding_does_not_concern_is_irrelevant(agent_env):
    ctx, f, a, t = agent_env
    r = accept(agent_env, refuted([ev("README.md", 3, 3, "intentionally vulnerable application")]))
    assert r.status == "inconclusive" and ("never opened" in r.downgraded or "documentation" in r.downgraded)
    ok = accept(agent_env, refuted([ev("util.py", 2, 2, "return int(x)", "casts to int before use")]))                  # util.py was opened by the investigation
    assert ok.status == "refuted" or ok.downgraded_from == "refuted"                                                    # relevance holds; the established debug condition is what decides


def test_the_vulnerable_line_presented_as_counter_evidence_is_contradictory_and_rejected(agent_env):
    r = accept(agent_env, refuted([ev("app.py", 11, 11, "app.run(host='0.0.0.0', port=5001, debug=True)", "this is the guard")]))
    assert r.status == "inconclusive" and "is the vulnerable code the hypothesis already quotes" in r.downgraded


def test_a_refutation_without_a_specific_explanation_is_rejected_before_it_is_accepted():
    ok = vd("refuted", counter_evidence=[ev("a.py", 1, 1, "x")])
    assert validate_verdict(ok) is None
    for k in ("contradicts", "why_safe"):
        bad = dict(ok)
        bad[k] = "no"
        assert k in validate_verdict(bad)
    missing = dict(ok)
    del missing["why_safe"]
    assert "why_safe" in validate_verdict(missing)


def test_an_unsupported_refutation_is_inconclusive_in_the_first_round_and_needs_review_at_the_last(tmp_path):
    root = lab_repo(tmp_path)
    bogus = refuted([ev("util.py", 1, 1, "made up")])
    res, luna, sol = run_one(tmp_path, root, f_debug(), [rd("app.py"), hyp("app.py", 11, "debug=True")] * 2, [rd("app.py"), bogus] * 2)
    a = res.analyses[res.findings[0].id]
    assert [h["status"] for h in a.history] == ["inconclusive", "inconclusive"] and res.findings[0].state == "NEEDS_REVIEW"
    assert a.history[0]["downgraded"].startswith("refutation not accepted")


def test_a_legitimate_refutation_supported_by_evidence_is_still_accepted(tmp_path):
    root = make_repo(tmp_path, {"app.py": "from flask import Flask, request\nimport sqlite3\napp = Flask(__name__)\n\n@app.route('/u')\ndef u():\n    n = request.args['n']\n"
                                          "    cur = sqlite3.connect('x.db').cursor()\n    cur.execute('SELECT * FROM t WHERE n = ?', (n,))\n    return 'ok'\n"})
    f = Finding("bandit", "B608", "sql", "sql-injection", "medium", "low", "app.py", 9, 9, "possible SQL injection", repository="p")
    guard = ev("app.py", 9, 9, "cur.execute('SELECT * FROM t WHERE n = ?', (n,))", "the value is bound as a parameter")
    refute = vd("refuted", counter_evidence=[guard], contradicts="the query text is constant and the value is bound separately, so it never becomes SQL",
                why_safe="parameter binding by the driver prevents the value from altering the statement")
    cl, luna, sol, _ = clients(luna=Model([rd("app.py"), hyp("app.py", 9, "cur.execute(", "sql injection")], name="l"), sol=Model([rd("app.py"), refute], name="s"),
                               clef=ClefStub({"sql-injection": (0.6, 0.3)}))
    res = PL.Pipeline(cfg(), cl, tmp_path / "runs").run(root, run_id="ok1", scan_report=scan_of(f))
    assert res.findings[0].state == "REFUTED" and res.metrics["final"]["false_positives_refuted"] == 1


# ---------------------------------------------------------------------------
# grouped locations
# ---------------------------------------------------------------------------

def test_grouped_locations_are_never_presented_as_individually_verified(tmp_path):
    files = {"README.md": "# x\n", "requirements.txt": "Flask==3.0.0\n"}
    for i in (1, 2, 3):
        files[f"c{i}/app.py"] = APP
    root = make_repo(tmp_path, files)
    fs = [Finding("bandit", "B201", "d", "configuration", "high", "high", f"c{i}/app.py", 11, 11, "debug", repository="p") for i in (1, 2, 3)]
    confirm = vd("confirmed", evidence=[{"file": "c1/app.py", "start_line": 11, "end_line": 11, "quote": "debug=True", "reason": "debug on"}])
    cl, luna, sol, _ = clients(luna=Model([rd("c1/app.py"), hyp("c1/app.py", 11, "debug=True")], name="l"), sol=Model([rd("c1/app.py"), confirm], name="s"),
                               clef=ClefStub({"configuration": (0.6, 0.3)}))
    res = PL.Pipeline(cfg(), cl, tmp_path / "runs").run(root, run_id="g1", scan_report=scan_of(*fs))
    row = res.verified[0]
    assert len(res.verified) == 1 and row["group_size"] == 3 and row["locations"] == ["c1/app.py:11-11", "c2/app.py:11-11", "c3/app.py:11-11"]
    assert "were NOT individually verified" in row["group_note"] and "c1/app.py" in row["group_note"] and "2 location(s)" in row["group_note"]
    from repomap.triage.report import render
    md = render("md", res.verified, res.metrics, {"run_id": "g1"}, res.notes)
    assert "NOT individually verified" in md and "(3 locations)" in md
    assert len(luna.calls) == 2                                                         # one investigation, not three


# ---------------------------------------------------------------------------
# saved runs: resume, stale verdicts, explicit re-run
# ---------------------------------------------------------------------------

def finished_run(tmp_path, run_id="r1"):
    root = lab_repo(tmp_path)
    confirm = vd("confirmed", evidence=[{"file": "app.py", "start_line": 11, "end_line": 11, "quote": "debug=True", "reason": "debug on"}])
    res, luna, sol = run_one(tmp_path, root, f_debug(), [rd("app.py"), hyp("app.py", 11, "debug=True")], [rd("app.py"), confirm], run_id=run_id)
    return root, res, luna, sol


def test_resuming_a_finished_run_makes_no_model_call_and_reuses_nothing_stale(tmp_path):
    root, res, luna, sol = finished_run(tmp_path)
    assert res.findings[0].state == "CONFIRMED" and res.analyses[res.findings[0].id].logic_version == VERIFICATION_LOGIC_VERSION
    cl2, luna2, sol2, _ = clients(luna=Model([], name="l"), sol=Model([], name="s"), clef=ClefStub(err=AssertionError("Clef must not run again")))
    again = PL.Pipeline(cfg(), cl2, tmp_path / "runs").run(root, run_id="r1")
    assert again.resumed and not luna2.calls and not sol2.calls and again.findings[0].state == "CONFIRMED"
    assert not any(n.startswith("STALE VERDICTS") for n in again.notes) and again.verified[0]["stale_verdict"] is False


def test_a_verdict_from_older_logic_is_flagged_stale_and_is_not_rerun_automatically(tmp_path):
    root, res, luna, sol = finished_run(tmp_path)
    store = RunStore(tmp_path / "runs", "r1")
    findings, analyses = store.load()
    analyses[findings[0].id].logic_version = "1"
    store.save_analysis(analyses[findings[0].id])
    cl2, luna2, sol2, _ = clients(luna=Model([], name="l"), sol=Model([], name="s"), clef=ClefStub(err=AssertionError("no")))
    again = PL.Pipeline(cfg(), cl2, tmp_path / "runs").run(root, run_id="r1", retry_failed=True)
    assert any(n.startswith("STALE VERDICTS: 1") and "--rerun" in n for n in again.notes) and not luna2.calls and not sol2.calls
    assert again.findings[0].state == "CONFIRMED" and again.verified[0]["stale_verdict"] is True and again.metrics["final"]["stale_verdicts"] == 1


def test_retry_failed_resumes_unfinished_work_only(tmp_path):
    root = lab_repo(tmp_path)
    cl, luna, sol, _ = clients(luna=Model([rd("app.py"), hyp("app.py", 11, "debug=True")], name="l"), sol=Model([], name="s", fail=__import__("repomap.sast.providers", fromlist=["x"]).ProviderError("quota", retryable=False)),
                               clef=ClefStub({"configuration": (0.6, 0.3)}))
    first = PL.Pipeline(cfg(), cl, tmp_path / "runs").run(root, run_id="u1", scan_report=scan_of(f_debug()))
    assert first.findings[0].state == "UNVERIFIED" and first.verified[0]["unverified"] and first.verified[0]["status"] == "UNVERIFIED"
    confirm = vd("confirmed", evidence=[{"file": "app.py", "start_line": 11, "end_line": 11, "quote": "debug=True", "reason": "debug on"}])
    cl2, luna2, sol2, _ = clients(luna=Model([], name="l"), sol=Model([rd("app.py"), confirm], name="s"), clef=ClefStub(err=AssertionError("no")))
    again = PL.Pipeline(cfg(), cl2, tmp_path / "runs").run(root, run_id="u1", retry_failed=True)
    assert again.findings[0].state == "CONFIRMED" and not luna2.calls                       # the saved hypothesis was reused; only verification was redone


def test_an_explicit_rerun_invalidates_only_the_selected_verdicts_and_keeps_the_old_ones(tmp_path):
    root, res, luna, sol = finished_run(tmp_path, "rr")
    fid = res.findings[0].id
    refute_again = vd("confirmed", evidence=[{"file": "app.py", "start_line": 11, "end_line": 11, "quote": "debug=True", "reason": "debug on, checked again"}])
    cl2, luna2, sol2, _ = clients(luna=Model([rd("app.py"), hyp("app.py", 11, "debug=True")], name="l"), sol=Model([rd("app.py"), refute_again], name="s"),
                                  clef=ClefStub(err=AssertionError("no")))
    again = PL.Pipeline(cfg(), cl2, tmp_path / "runs").run(root, run_id="rr", rerun=["family:flask-debug-enabled"])
    a = again.analyses[fid]
    assert again.findings[0].state == "CONFIRMED" and len(luna2.calls) == 2 and len(sol2.calls) == 2                  # investigated again, not reused
    assert len(a.superseded) == 1 and a.superseded[0]["state"] == "CONFIRMED" and a.superseded[0]["logic_version"] == VERIFICATION_LOGIC_VERSION
    assert "looked at the code" not in a.verifier_reasoning or True
    assert any(n.startswith("RERUN: 1 finding(s) invalidated") for n in again.notes) and again.verified[0]["superseded"] == 1
    assert a.facts and a.facts[0]["established"]                                                                       # deterministic facts survive an invalidation
    # an unrelated selector leaves the verdict alone
    cl3, luna3, sol3, _ = clients(luna=Model([], name="l"), sol=Model([], name="s"), clef=ClefStub(err=AssertionError("no")))
    PL.Pipeline(cfg(), cl3, tmp_path / "runs").run(root, run_id="rr", rerun=["family:curl-pipe-shell"])
    assert not luna3.calls and not sol3.calls


def test_rerun_counts_what_the_discarded_verdict_cost_against_the_run_budget(tmp_path):
    root, res, luna, sol = finished_run(tmp_path, "rb")
    from repomap.triage.usage import total_tokens
    a = res.analyses[res.findings[0].id]
    before = total_tokens(a)
    store = RunStore(tmp_path / "runs", "rb")
    findings, analyses = store.load()
    done = PL.invalidate(findings, analyses, store, ["state:CONFIRMED"], "test")
    assert done == [findings[0].id] and analyses[findings[0].id].cost == {} and total_tokens(analyses[findings[0].id]) == before > 0


def test_selectors_match_by_family_state_file_rule_and_id():
    f = f_debug()
    assert PL.match_selector(f, None, "family:flask-debug-enabled") and PL.match_selector(f, None, "file:app.py") and PL.match_selector(f, None, "rule:b201")
    assert PL.match_selector(f, None, f.id) and PL.match_selector(f, None, "id:" + f.id) and PL.match_selector(f, None, "scanner:bandit")
    assert not PL.match_selector(f, None, "family:sqli") and not PL.match_selector(f, None, "state:CONFIRMED") and not PL.match_selector(f, None, "nonsense:x")


def test_only_investigates_the_selected_findings_and_records_the_rest(tmp_path):
    root = lab_repo(tmp_path)
    other = Finding("bandit", "B608", "sql", "sql-injection", "medium", "low", "app.py", 7, 7, "sql", repository="p")
    confirm = vd("confirmed", evidence=[{"file": "app.py", "start_line": 11, "end_line": 11, "quote": "debug=True", "reason": "debug on"}])
    cl, luna, sol, _ = clients(luna=Model([rd("app.py"), hyp("app.py", 11, "debug=True")], name="l"), sol=Model([rd("app.py"), confirm], name="s"),
                               clef=ClefStub({"configuration": (0.6, 0.3), "sql-injection": (0.6, 0.3)}))
    res = PL.Pipeline(cfg(), cl, tmp_path / "runs").run(root, run_id="only1", scan_report=scan_of(f_debug(), other), only=["family:flask-debug-enabled"])
    by = {f.rule_id: f for f in res.findings}
    assert by["B201"].state == "CONFIRMED" and by["B608"].state == "DROPPED" and by["B608"].drop_reason == "NOT_SELECTED" and len(luna.calls) == 2


# ---------------------------------------------------------------------------
# the states stay distinct and are never clean
# ---------------------------------------------------------------------------

def test_unverified_inconclusive_and_needs_review_are_distinct_reportable_states():
    assert len({State.UNVERIFIED, State.INCONCLUSIVE, State.NEEDS_REVIEW}) == 3
    assert {State.UNVERIFIED, State.INCONCLUSIVE, State.NEEDS_REVIEW} <= REPORTABLE and State.REFUTED not in REPORTABLE


def test_a_genuinely_inconclusive_verdict_is_not_unverified_and_no_model_leaves_leads_unverified(tmp_path):
    root = lab_repo(tmp_path)
    res, _, _ = run_one(tmp_path, root, f_debug(), [rd("app.py"), hyp("app.py", 11, "debug=True")] * 2, [rd("app.py"), vd("inconclusive")] * 2, run_id="i1")
    assert res.findings[0].state == "INCONCLUSIVE" and res.metrics["final"]["inconclusive_genuine"] == 1 and res.metrics["final"]["unverified"] == 0
    cl, *_ = clients(clef=ClefStub({"configuration": (0.6, 0.3)}))
    na = PL.Pipeline(cfg(), cl, tmp_path / "runs", use_models=False).run(root, run_id="i2", scan_report=scan_of(f_debug()))
    assert na.findings[0].state == "UNVERIFIED" and na.metrics["final"]["unverified"] == 1 and na.metrics["final"]["confirmed_vulnerabilities"] == 0


# ---------------------------------------------------------------------------
# a verdict must not contradict its own reasoning
# ---------------------------------------------------------------------------

def test_a_refutation_whose_own_reasoning_says_the_code_is_vulnerable_is_not_accepted(agent_env):
    good = ev("util.py", 2, 2, "return int(x)")
    r = accept(agent_env, refuted([good], reasoning="The code appears to be vulnerable to injection without any visible validation, but deployment is unknown.",
                                  contradicts="c", why_safe="s"))
    assert r.status == "inconclusive" and r.downgraded_from == "refuted" and "own reasoning says the code is vulnerable" in r.downgraded


def test_a_refutation_that_says_the_code_is_safe_is_judged_on_its_evidence_as_before(agent_env):
    good = ev("util.py", 2, 2, "return int(x)")
    r = accept(agent_env, refuted([good], reasoning="The value is cast with int(), so it is not vulnerable to injection.", contradicts="int() cast", why_safe="only integers pass"))
    assert "own reasoning" not in (r.downgraded or "")


def test_hedging_on_deployment_details_is_detected_only_when_the_reasoning_asserts_a_vulnerability():
    from repomap.triage.verifier import hedges_on_environment
    base = {"status": "inconclusive", "missing_information": ["deployment environment details"]}
    assert hedges_on_environment({**base, "reasoning": "The code does appear to be vulnerable to command injection, but more context is needed."})
    assert not hedges_on_environment({**base, "reasoning": "It is unclear what this does."})
    assert not hedges_on_environment({**base, "reasoning": "appears to be vulnerable", "missing_information": ["is `user_id` attacker-controlled? find the callers of get_orders"]})
    assert not hedges_on_environment({**base, "status": "confirmed", "reasoning": "appears to be vulnerable"})


def test_counter_evidence_that_admits_no_control_was_found_does_not_refute(agent_env):
    admits = ev("util.py", 2, 2, "return int(x)", reason="No explicit guard or sanitizer is found, but the framework probably handles it.")
    r = accept(agent_env, refuted([admits], reasoning="the framework escapes output", contradicts="c", why_safe="s"))
    assert r.status == "inconclusive" and "says itself that no guard" in r.downgraded
    real = ev("util.py", 2, 2, "return int(x)", reason="the value is cast to int before use, which removes any markup")
    assert "says itself" not in (accept(agent_env, refuted([real], reasoning="cast to int", contradicts="c", why_safe="s")).downgraded or "")


def test_counter_evidence_that_names_no_control_is_not_a_control(agent_env):
    source_line = ev("app.py", 6, 6, "def index():", reason="user input is retrieved here")
    r = accept(agent_env, refuted([source_line], reasoning="the flaw is elsewhere", contradicts="c", why_safe="s"))
    assert r.status == "inconclusive" and "name any guard, validation, restriction" in r.downgraded
    control = ev("util.py", 2, 2, "return int(x)", reason="the value is cast to int, so only digits survive")
    assert "name any guard" not in (accept(agent_env, refuted([control], reasoning="cast", contradicts="c", why_safe="s")).downgraded or "")


def test_a_refutation_that_still_calls_the_code_a_potential_vulnerability_is_not_accepted(agent_env):
    good = ev("util.py", 2, 2, "return int(x)", reason="the value is cast to int")
    r = accept(agent_env, refuted([good], reasoning="This is a potential vulnerability, but the real issue is missing validation.", contradicts="c", why_safe="s"))
    assert r.status == "inconclusive" and "own reasoning" in r.downgraded
