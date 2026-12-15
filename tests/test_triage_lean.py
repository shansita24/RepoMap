"""The lean profile: a batched single pass for simple findings, escalation for the rest, and a hard token budget.

Every model is scripted and every repository is a temporary one: no network request is made and no credit is spent.
"""
import re

import pytest
from test_triage_pipeline import ClefStub, Model, clients
from test_triage_verification_v2 import APP, DOCKERFILE, LAB_README, f_curl, f_debug, make_repo, scan_of

from repomap.sast.providers import ProviderError
from repomap.triage import pipeline as PL
from repomap.triage.config import CacheConfig, ConfigError, LeanConfig, Thresholds, TriageConfig, apply_profile, load_config
from repomap.triage.schema import Finding
from repomap.triage.store import config_fingerprint

CONF_DEBUG = {"status": "confirmed", "confidence": 0.9, "vulnerability_type": "debug console", "root_cause": "debug=True starts the Werkzeug debugger",
              "attack_path": ["request", "debugger"], "reasoning": "debug is on and the app listens on every interface", "remediation": "set debug=False",
              "evidence": [{"file": "app.py", "start_line": 11, "end_line": 11, "quote": "debug=True", "reason": "debug on"}], "counter_evidence": []}
CONF_CURL = {"status": "confirmed", "confidence": 0.85, "vulnerability_type": "unverified script", "root_cause": "curl output piped to bash",
             "attack_path": ["build", "download", "bash"], "reasoning": "the script is executed without a checksum", "remediation": "verify a checksum",
             "evidence": [{"file": "Dockerfile", "start_line": 3, "end_line": 3, "quote": "curl -fsSL https://example.test/install.sh | bash", "reason": "piped"}],
             "counter_evidence": []}
INCONCLUSIVE = {"status": "inconclusive", "confidence": 0.3, "reasoning": "the code shown does not say who can reach it", "missing_information": ["who calls this function"],
                "evidence": [], "counter_evidence": []}


def answering(answers):
    """A scripted assessor: for each finding block in the prompt, the answer whose key appears on the block's `rule:` line."""
    def fn(messages):
        out = []
        for part in re.split(r"### FINDING ", messages[-1]["content"])[1:]:
            lines = part.split("\n")
            for key, ans in answers.items():
                if key in lines[1]:
                    out.append({"id": lines[0].strip(), **ans})
                    break
        return {"results": out}
    return fn


def lean_cfg(cache=False, **kw):
    kw.setdefault("adversarial_min_severity", "critical")                          # most tests exercise the single pass itself; the default ("high") has its own test
    lean = LeanConfig(enabled=True, **{k: kw.pop(k) for k in list(kw) if k in LeanConfig.__dataclass_fields__ and k != "enabled"})
    th = Thresholds(clef_low=0.3, clef_high=0.85, low_value_families=(), **kw)
    return TriageConfig(thresholds=th, history=False, lean=lean, profile="lean", cache=CacheConfig(enabled=cache))


def bind(line=11):
    return Finding("bandit", "B104", "bind all", "configuration", "medium", "high", "app.py", line, line, "binds to all interfaces", repository="p")


@pytest.fixture()
def lab(tmp_path):
    return make_repo(tmp_path, {"README.md": LAB_README, "app.py": APP, "Dockerfile": DOCKERFILE, "requirements.txt": "Flask==3.0.0\n"})


def run_lean(tmp_path, root, findings, sol_fn, luna=None, config=None, run_id="l1", **kw):
    cl, luna_m, sol, _ = clients(luna=luna or Model([], name="luna"), sol=Model(fn=sol_fn, name="sol") if callable(sol_fn) else sol_fn,
                                 clef=ClefStub({"configuration": (0.6, 0.3), "sql-injection": (0.6, 0.3), "authorization": (0.6, 0.3)}))
    res = PL.Pipeline(config or lean_cfg(), cl, tmp_path / "runs").run(root, run_id=run_id, scan_report=scan_of(*findings), **kw)
    return res, luna_m, sol


def by_rule(res, rule):
    f = next(f for f in res.findings if f.rule_id == rule)
    return f, res.analyses[f.id]


# ---------------------------------------------------------------------------
# the single pass
# ---------------------------------------------------------------------------

def test_simple_findings_share_one_model_call_and_use_no_tools(tmp_path, lab):
    res, luna, sol = run_lean(tmp_path, lab, [f_debug(), f_curl()], answering({"B201": CONF_DEBUG, "curl-pipe-shell": CONF_CURL}))
    assert len(sol.calls) == 1 and not luna.calls                              # both findings in one call; no hypothesis agent, no tool loop
    d, ad = by_rule(res, "B201")
    c, ac = by_rule(res, "curl-pipe-shell")
    assert d.state == "CONFIRMED" and c.state == "CONFIRMED"
    assert ad.assessment_mode == "single-pass" and ac.rounds == 0 and ad.verification_status == "confirmed"
    assert {e["file"] for e in ac.evidence} == {"Dockerfile"} and all(e["verified"] for e in ad.evidence)
    assert res.verified[0]["assessment_mode"] == "single-pass"


def test_the_single_pass_is_accounted_as_its_own_stage_and_counts_against_the_run_budget(tmp_path, lab):
    res, luna, sol = run_lean(tmp_path, lab, [f_debug(), f_curl()], answering({"B201": CONF_DEBUG, "curl-pipe-shell": CONF_CURL}))
    u = res.metrics["usage"]
    asr = u["stages"]["assessor"]
    assert asr["model_calls"] == 1 and asr["tokens"] == 15 and u["total"]["hosted_tokens"] == 15 and u["total"]["model_calls"] >= 1     # Usage(10, 5) per call
    assert sum(a.cost["assessor"]["tokens_in"] for a in res.analyses.values() if "assessor" in a.cost) == 10          # shared out, never lost or doubled
    assert res.metrics["lean"]["assessed"] == 2 and res.metrics["lean"]["settled_confirmed"] == 2 and res.metrics["lean"]["model_calls"] == 1
    assert any(n.startswith("LEAN PROFILE: 2 of 2") and "NOT adversarially verified" in n for n in res.notes)
    assert res.metrics["usage"]["budget"]["used"] == 15


def test_the_prompt_carries_the_deterministic_checks_the_group_note_and_the_code_and_nothing_else(tmp_path, lab):
    res, luna, sol = run_lean(tmp_path, lab, [f_debug()], answering({"B201": CONF_DEBUG}))
    user = sol.calls[0][-1]["content"]
    assert "DETERMINISTIC CHECKS" in user and "debug-console-exposed ESTABLISHED" in user and "app.run(host='0.0.0.0'" in user
    assert "<repo_data" in user and "You have no tools" in sol.calls[0][0]["content"]
    assert len(sol.calls[0][0]["content"]) < 4200                                # the shared system prompt stays small


def test_an_evidence_quote_that_is_not_in_the_file_cannot_confirm_and_the_finding_is_not_settled(tmp_path, lab):
    fake = {**CONF_CURL, "evidence": [{"file": "Dockerfile", "start_line": 3, "end_line": 3, "quote": "RUN rm -rf /", "reason": "invented"}]}
    res, _, _ = run_lean(tmp_path, lab, [f_curl()], answering({"curl-pipe-shell": fake}), config=lean_cfg(escalate=False))
    c, a = by_rule(res, "curl-pipe-shell")
    # the Dockerfile fact is established and its own line verifies, so the deterministic evidence stands in for the invented quote
    assert c.state == "CONFIRMED" and all(e["verified"] for e in a.evidence) and not any("rm -rf" in e["quote"] for e in a.evidence)
    no_fact = {**CONF_DEBUG, "evidence": [{"file": "app.py", "start_line": 2, "end_line": 2, "quote": "import nothing", "reason": "invented"}]}
    plain = Finding("bandit", "B999", "x", "configuration", "medium", "high", "app.py", 2, 2, "m", repository="p")
    res2, _, _ = run_lean(tmp_path, lab, [plain], answering({"B999": no_fact}), config=lean_cfg(escalate=False, tiers=(0, 1)), run_id="l2")
    p, ap = by_rule(res2, "B999")
    assert p.state == "INCONCLUSIVE" and "single-pass" in ap.verifier_reasoning.lower() and ap.assessment_mode == "single-pass"


def test_a_purpose_based_refutation_is_rejected_by_the_same_rules_as_the_adversarial_verifier(tmp_path, lab):
    purpose = {"status": "refuted", "confidence": 0.95, "reasoning": "this is an intentionally vulnerable training lab", "evidence": [],
               "counter_evidence": [{"file": "README.md", "start_line": 3, "end_line": 3, "quote": "intentionally vulnerable application for security training", "reason": "a lab"}],
               "contradicts": "the project is an intentionally vulnerable training application so exposure is the point",
               "why_safe": "it is a lab used for training and only run in a sandbox by learners"}
    res, luna, sol = run_lean(tmp_path, lab, [f_debug()], answering({"B201": purpose}), config=lean_cfg(escalate=False))
    d, a = by_rule(res, "B201")
    assert d.state == "NEEDS_REVIEW" and "purpose" in a.needs_review_reason and a.verification_status == "needs_review"
    assert res.metrics["final"]["false_positives_refuted"] == 0 and not luna.calls


def test_a_refutation_that_cites_a_real_control_is_accepted_but_only_when_the_model_is_confident(tmp_path):
    root = make_repo(tmp_path, {"README.md": LAB_README, "requirements.txt": "Flask==3.0.0\n", "app.py": "import os\nfrom flask import Flask\napp = Flask(__name__)\n\n"
                                "if __name__ == '__main__':\n    app.run(host='0.0.0.0', debug=os.environ.get('FLASK_DEBUG') == '1')\n"})
    finding = Finding("bandit", "B201", "d", "configuration", "high", "high", "app.py", 6, 6, "debug", repository="p")
    guard = {"status": "refuted", "confidence": 0.9, "reasoning": "debug is read from the environment",
             "counter_evidence": [{"file": "app.py", "start_line": 6, "end_line": 6, "quote": "debug=os.environ.get('FLASK_DEBUG') == '1'", "reason": "debug only when an operator sets it"}],
             "contradicts": "debug is read from the environment, so it is not enabled unconditionally as the finding states",
             "why_safe": "the debugger stays off unless an operator sets FLASK_DEBUG, which the default deployment does not", "evidence": []}
    res, _, _ = run_lean(tmp_path, root, [finding], answering({"B201": guard}), config=lean_cfg(escalate=False))
    d, a = by_rule(res, "B201")
    assert d.state == "REFUTED" and a.assessment_mode == "single-pass" and a.counter_evidence
    shaky = {**guard, "confidence": 0.5}
    res2, _, _ = run_lean(tmp_path, root, [finding], answering({"B201": shaky}), config=lean_cfg(escalate=False), run_id="l2")
    d2, a2 = by_rule(res2, "B201")
    assert d2.state == "NEEDS_REVIEW" and "below" in a2.needs_review_reason                  # a refutation the model is unsure of is a person's call, not a dismissal


# ---------------------------------------------------------------------------
# escalation
# ---------------------------------------------------------------------------

def test_what_the_single_pass_cannot_settle_goes_to_the_full_pipeline_with_its_open_question(tmp_path, lab):
    rd = {"action": "tool", "plan": {"objective": "find the callers", "steps": ["callers"]}, "calls": [{"tool": "read_file", "args": {"path": "app.py"}}]}
    hyp = {"action": "final", "hypothesis": {"verdict": "hypothesis", "vulnerability_type": "debug console", "root_cause": "debug on", "attack_path": ["x"],
                                             "confidence": 0.8, "evidence": [{"file": "app.py", "start_line": 11, "end_line": 11, "quote": "debug=True", "reason": "debug"}],
                                             "counter_evidence": []}}
    verdict = {"action": "tool", "calls": [{"tool": "read_file", "args": {"path": "app.py"}}]}
    final = {"action": "verdict", "status": "confirmed", "confidence": 0.9, "reasoning": "checked", "missing_information": [], "counter_evidence": [],
             "evidence": [{"file": "app.py", "start_line": 11, "end_line": 11, "quote": "debug=True", "reason": "debug on"}]}
    seq = iter([{"results": [{"id": "?", **INCONCLUSIVE}]}])
    state = {"n": 0}

    def sol_fn(messages):
        state["n"] += 1
        if state["n"] == 1:
            ids = re.findall(r"### FINDING (fnd_[0-9a-f]+)", messages[-1]["content"])
            return {"results": [{"id": ids[0], **INCONCLUSIVE}]}
        return verdict if state["n"] == 2 else final

    res, luna, sol = run_lean(tmp_path, lab, [f_debug()], sol_fn, luna=Model([rd, hyp], name="luna"))
    d, a = by_rule(res, "B201")
    assert d.state == "CONFIRMED" and a.assessment_mode == "single-pass"                      # the deep path produced this verdict
    assert len(luna.calls) == 2 and "who calls this function" in luna.calls[0][-1]["content"] and "YOUR EARLIER HYPOTHESIS" in luna.calls[0][-1]["content"]
    assert res.metrics["lean"]["escalated_to_full_pipeline"] == 1 and a.rounds == 1


def test_a_batch_the_model_cannot_shape_is_halved_until_every_finding_is_answered(tmp_path, lab):
    calls = {"sizes": []}

    def sol_fn(messages):
        text = messages[1]["content"]                      # the prompt itself: after a failed validation the last message is the correction
        ids = re.findall(r"### FINDING (fnd_[0-9a-f]+)", text)
        if messages[-1]["role"] == "user" and "failed validation" not in messages[-1]["content"]:
            calls["sizes"].append(len(ids))
        if len(ids) > 1:
            return {"verdict": "not the format asked for"}
        ans = CONF_DEBUG if "B201" in text else CONF_CURL
        return {"results": [{"id": ids[0], **ans}]}

    res, _, sol = run_lean(tmp_path, lab, [f_debug(), f_curl()], sol_fn)
    assert sorted(f.state for f in res.findings if f.rule_id in ("B201", "curl-pipe-shell")) == ["CONFIRMED", "CONFIRMED"]
    assert calls["sizes"][0] == 2 and calls["sizes"].count(1) == 2                           # the full batch failed, then one call per finding


def test_a_finding_the_model_forgot_to_answer_is_escalated_alone(tmp_path, lab):
    def sol_fn(messages):
        ids = re.findall(r"### FINDING (fnd_[0-9a-f]+)", messages[-1]["content"])
        return {"results": [{"id": ids[0], **CONF_DEBUG}]}                                    # one answer for two findings

    res, luna, _ = run_lean(tmp_path, lab, [f_debug(), f_curl()], sol_fn, config=lean_cfg(escalate=False))
    states = {f.rule_id: f.state for f in res.findings if f.rule_id in ("B201", "curl-pipe-shell")}
    assert sorted(states.values()) == ["CONFIRMED", "INCONCLUSIVE"]


def test_a_confirmation_at_critical_severity_is_still_adversarially_verified(tmp_path, lab):
    crit = Finding("repomap", "curl-pipe-shell", "curl pipe", "configuration", "critical", "high", "Dockerfile", 3, 3, "pipes a download into a shell", repository="p")
    state = {"n": 0}
    search = {"action": "tool", "calls": [{"tool": "grep_repo", "args": {"pattern": "sha256"}}]}
    final = {"action": "verdict", "status": "confirmed", "confidence": 0.9, "reasoning": "no checksum anywhere", "missing_information": [], "counter_evidence": [],
             "evidence": [{"file": "Dockerfile", "start_line": 3, "end_line": 3, "quote": "curl -fsSL https://example.test/install.sh | bash", "reason": "piped"}]}

    def sol_fn(messages):
        state["n"] += 1
        if state["n"] == 1:
            ids = re.findall(r"### FINDING (fnd_[0-9a-f]+)", messages[-1]["content"])
            return {"results": [{"id": ids[0], **CONF_CURL}]}
        return search if state["n"] == 2 else final

    res, luna, sol = run_lean(tmp_path, lab, [crit], sol_fn)
    c, a = by_rule(res, "curl-pipe-shell")
    assert c.state == "CONFIRMED" and a.assessment_mode == "single-pass+adversarial" and a.rounds == 1 and not luna.calls
    assert res.metrics["lean"]["adversarially_verified"] == 1
    from repomap.triage.report import render
    assert "then adversarially verified" in render("md", res.verified, res.metrics, {"run_id": "l1"}, res.notes)


def test_by_default_a_high_severity_confirmation_is_adversarially_verified_and_a_medium_one_is_not(tmp_path, lab):
    assert LeanConfig().adversarial_min_severity == "high" and LeanConfig().tiers == (0, 1) and LeanConfig().tool_verified_tiers == (1,)
    medium = Finding("repomap", "curl-pipe-shell", "curl pipe", "configuration", "medium", "high", "Dockerfile", 3, 3, "pipes a download into a shell", repository="p")
    res, luna, sol = run_lean(tmp_path, lab, [medium], answering({"curl-pipe-shell": CONF_CURL}), config=lean_cfg(adversarial_min_severity="high"))
    c, a = by_rule(res, "curl-pipe-shell")
    assert c.state == "CONFIRMED" and a.assessment_mode == "single-pass" and len(sol.calls) == 1
    state = {"n": 0}
    search = {"action": "tool", "calls": [{"tool": "grep_repo", "args": {"pattern": "sha256"}}]}
    final = {"action": "verdict", "status": "confirmed", "confidence": 0.9, "reasoning": "no checksum anywhere", "missing_information": [], "counter_evidence": [],
             "evidence": [{"file": "app.py", "start_line": 11, "end_line": 11, "quote": "debug=True", "reason": "debug on"}]}

    def sol_fn(messages):
        state["n"] += 1
        if state["n"] == 1:
            ids = re.findall(r"### FINDING (fnd_[0-9a-f]+)", messages[-1]["content"])
            return {"results": [{"id": ids[0], **CONF_DEBUG}]}
        return search if state["n"] == 2 else final

    res2, luna2, sol2 = run_lean(tmp_path, lab, [f_debug()], sol_fn, config=lean_cfg(adversarial_min_severity="high"), run_id="l2")      # B201 is high
    d, ad = by_rule(res2, "B201")
    assert d.state == "CONFIRMED" and ad.assessment_mode == "single-pass+adversarial" and len(sol2.calls) == 3


def test_tier_two_and_three_findings_are_not_assessed_in_a_batch(tmp_path, lab):
    sql = Finding("bandit", "B608", "sql", "sql-injection", "medium", "low", "app.py", 7, 7, "possible SQL injection", repository="p")
    rd = {"action": "tool", "plan": {"objective": "x", "steps": ["x"]}, "calls": [{"tool": "read_file", "args": {"path": "app.py"}}]}
    res, luna, sol = run_lean(tmp_path, lab, [sql], answering({}), luna=Model([rd, rd, rd, rd, rd, rd], name="luna"),
                              config=lean_cfg(tiers=()))
    assert not any("### FINDING" in m["content"] for call in sol.calls for m in call if m["role"] == "user")


# ---------------------------------------------------------------------------
# budgets and outages
# ---------------------------------------------------------------------------

def test_when_the_run_budget_cannot_cover_a_batch_nothing_is_called_and_nothing_is_called_clean(tmp_path, lab):
    res, luna, sol = run_lean(tmp_path, lab, [f_debug(), f_curl()], answering({"B201": CONF_DEBUG}), config=lean_cfg(max_run_tokens=5, run_token_reserve=100))
    assert not sol.calls and not luna.calls
    assert {f.state for f in res.findings if f.rule_id in ("B201", "curl-pipe-shell")} == {"UNVERIFIED"}
    assert all("budget_exhausted" in res.analyses[f.id].failure for f in res.findings if f.rule_id in ("B201", "curl-pipe-shell"))


def test_a_quota_that_runs_out_mid_run_leaves_the_rest_unverified(tmp_path, lab):
    cl, luna, sol, _ = clients(sol=Model([], name="sol", fail=ProviderError("daily quota", retryable=False)), clef=ClefStub({"configuration": (0.6, 0.3)}))
    res = PL.Pipeline(lean_cfg(), cl, tmp_path / "runs").run(lab, run_id="q1", scan_report=scan_of(f_debug(), f_curl()))
    assert {f.state for f in res.findings if f.rule_id in ("B201", "curl-pipe-shell")} == {"UNVERIFIED"}
    assert res.metrics["final"]["confirmed_vulnerabilities"] == 0


def test_a_finished_lean_run_is_resumed_without_a_single_model_call(tmp_path, lab):
    res, _, _ = run_lean(tmp_path, lab, [f_debug(), f_curl()], answering({"B201": CONF_DEBUG, "curl-pipe-shell": CONF_CURL}), run_id="r1")
    cl, luna, sol, _ = clients(clef=ClefStub(err=AssertionError("no")))
    again = PL.Pipeline(lean_cfg(), cl, tmp_path / "runs").run(lab, run_id="r1")
    assert again.resumed and not sol.calls and not luna.calls
    assert {f.state for f in again.findings if f.rule_id in ("B201", "curl-pipe-shell")} == {"CONFIRMED"} and again.metrics["usage"]["stages"]["assessor"]["tokens"] == 15


def test_the_standard_profile_is_untouched(tmp_path, lab):
    state = {"n": 0}
    final = {"action": "verdict", "status": "confirmed", "confidence": 0.9, "reasoning": "checked", "missing_information": [], "counter_evidence": [],
             "evidence": [{"file": "app.py", "start_line": 11, "end_line": 11, "quote": "debug=True", "reason": "debug on"}]}
    rd = {"action": "tool", "plan": {"objective": "x", "steps": ["x"]}, "calls": [{"tool": "read_file", "args": {"path": "app.py"}}]}
    hyp = {"action": "final", "hypothesis": {"verdict": "hypothesis", "vulnerability_type": "debug", "root_cause": "debug on", "attack_path": ["x"], "confidence": 0.8,
                                             "evidence": [{"file": "app.py", "start_line": 11, "end_line": 11, "quote": "debug=True", "reason": "d"}], "counter_evidence": []}}
    std = TriageConfig(thresholds=Thresholds(clef_low=0.3, clef_high=0.85, low_value_families=()), history=False)
    cl, luna, sol, _ = clients(luna=Model([rd, hyp], name="luna"), sol=Model([{"action": "tool", "calls": [{"tool": "read_file", "args": {"path": "app.py"}}]}, final], name="sol"),
                               clef=ClefStub({"configuration": (0.6, 0.3)}))
    res = PL.Pipeline(std, cl, tmp_path / "runs").run(lab, run_id="s1", scan_report=scan_of(f_debug()))
    f, a = by_rule(res, "B201")
    assert f.state == "CONFIRMED" and a.assessment_mode == "" and res.metrics["lean"] is None and "assessor" not in a.cost
    assert "Assessor" not in PL.format_usage(res.metrics) and res.verified[0]["assessment_mode"] == ""


# ---------------------------------------------------------------------------
# configuration
# ---------------------------------------------------------------------------

def test_the_lean_profile_tightens_only_what_is_still_at_its_default():
    cfg = TriageConfig()
    cfg.thresholds.max_run_tokens = 500000                                                 # an explicit choice wins
    apply_profile(cfg, "lean")
    assert cfg.lean.enabled and cfg.profile == "lean" and cfg.thresholds.max_run_tokens == 500000
    assert cfg.thresholds.max_verification_rounds == 1 and cfg.thresholds.tier_tool_calls["2"] == [4, 2] and cfg.thresholds.run_token_reserve == 12000
    with pytest.raises(ConfigError):
        apply_profile(TriageConfig(), "turbo")


def test_a_yaml_file_and_the_environment_can_select_the_profile(tmp_path):
    y = tmp_path / "t.yaml"
    y.write_text("profile: lean\nlean: {batch_size: 3, assessor: hypothesis}\nthresholds: {max_run_tokens: 90000}\n", encoding="utf-8")
    cfg = load_config(y, env={})
    assert cfg.lean.enabled and cfg.lean.batch_size == 3 and cfg.lean.assessor == "hypothesis" and cfg.thresholds.max_run_tokens == 90000
    assert load_config(None, env={"REPOMAP_PROFILE": "lean"}).lean.enabled and not load_config(None, env={}).lean.enabled
    y.write_text("lean: {assessor: nobody}\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(y, env={})


def test_a_lean_run_and_a_standard_run_never_share_a_fingerprint_but_a_bigger_budget_does_not_orphan_a_lean_run():
    std, lean = TriageConfig(), apply_profile(TriageConfig(), "lean")
    assert config_fingerprint(std) != config_fingerprint(lean)
    bigger = apply_profile(TriageConfig(), "lean")
    bigger.thresholds.max_run_tokens = 900000
    assert config_fingerprint(bigger) == config_fingerprint(lean)


def test_the_command_line_offers_the_profile(capsys):
    from repomap.cli import main
    with pytest.raises(SystemExit):
        main(["security", "--help"])
    assert "--profile {standard,lean}" in capsys.readouterr().out


def test_findings_on_the_same_code_send_it_once_per_prompt(tmp_path, lab):
    res, luna, sol = run_lean(tmp_path, lab, [f_debug(), bind()], answering({"B201": CONF_DEBUG, "B104": {**CONF_DEBUG}}))
    user = sol.calls[0][-1]["content"]
    assert user.count("<repo_data id=") == 1 and "the same lines as FINDING" in user                  # one copy of the code, two findings about it
    assert len(re.findall(r"### FINDING", user)) == 2 and len(sol.calls) == 1


# ---------------------------------------------------------------------------
# the safeguards the first full run showed to be necessary
# ---------------------------------------------------------------------------

TRUE_LAB = {"README.md": "# Prompt Lab\n\nHands-on challenges: an intentionally vulnerable training application. Each challenge is a deliberate exercise.\n",
            "index.md": "This is security training material.\n", "challenges/c1/app.py": "SECRET = 'flag{demo}'  # CTF secret flag\nx = 1\n",
            "__pycache__/m.cpython-310.pyc": "bytecode", ".gitignore": "__pycache__/\n", "requirements.txt": "Flask==3.0.0\n"}


@pytest.fixture()
def lab2(tmp_path):
    from test_triage_verification_v2 import git
    root = make_repo(tmp_path, TRUE_LAB, name="lab2")
    git(root, "add", "-f", "__pycache__/m.cpython-310.pyc")                # committed despite .gitignore, exactly as in the real repository
    git(root, "commit", "-qm", "force-add bytecode")
    return root


def purpose_refutation(file, line, quote):
    return {"status": "refuted", "confidence": 0.95, "reasoning": "this is a challenge in a training lab",
            "counter_evidence": [{"file": file, "start_line": line, "end_line": line, "quote": quote, "reason": "it is the exercise"}],
            "contradicts": "the project is a training lab where this secret is part of the challenge, so it is not a real credential",
            "why_safe": "it is a deliberate exercise for learners and is not a production secret", "evidence": []}


def test_git_is_asked_whether_a_committed_file_is_tracked_and_gitignore_cannot_refute_it(tmp_path, lab2):
    from repomap.triage import facts as FX
    pyc = Finding("repomap", "committed-bytecode", "bytecode", "repository-hygiene", "medium", "high", "__pycache__", 1, 1, "compiled bytecode is committed", repository="p")
    fact = FX.tracked_in_git(pyc, lab2)
    assert fact.established and "git tracks 1 file(s)" in fact.summary and any("ls-files" in e["reason"] for e in fact.evidence)
    assert not FX.addresses(fact.as_dict(), {"file": ".gitignore", "start_line": 1, "quote": "__pycache__/", "reason": "ignored"})
    ignored = Finding("repomap", "committed-bytecode", "bytecode", "repository-hygiene", "medium", "high", "never/tracked.pyc", 1, 1, "m", repository="p")
    assert not FX.tracked_in_git(ignored, lab2).established
    gi = purpose_refutation(".gitignore", 1, "__pycache__/")
    gi.update(reasoning="the .gitignore ignores these files", contradicts="the .gitignore lists __pycache__ so the files are not part of the repository content",
              why_safe="ignored files are not committed so the finding does not apply to this repository")
    res, _, _ = run_lean(tmp_path, lab2, [pyc], answering({"committed-bytecode": gi}), config=lean_cfg(escalate=False), run_id="g1")
    f, a = by_rule(res, "committed-bytecode")
    assert f.state == "NEEDS_REVIEW" and res.metrics["final"]["false_positives_refuted"] == 0 and a.facts[0]["kind"] == "tracked-in-git"


def test_in_an_intentionally_vulnerable_project_a_refutation_that_rests_on_the_purpose_is_rejected_for_every_family(tmp_path, lab2):
    sec = Finding("gitleaks", "generic-api-key", "secret", "secret", "high", "high", "challenges/c1/app.py", 1, 1, "a hardcoded secret", repository="p")
    res, _, _ = run_lean(tmp_path, lab2, [sec], answering({"generic-api-key": purpose_refutation("challenges/c1/app.py", 1, "SECRET = 'flag{demo}'  # CTF secret flag")}),
                         config=lean_cfg(escalate=False, tiers=(0, 1)), run_id="p1")
    f, a = by_rule(res, "generic-api-key")
    assert f.state == "NEEDS_REVIEW" and "purpose" in a.needs_review_reason
    # the same argument in an ordinary project is not blocked by this rule (it has to stand on its evidence like any refutation)
    plain = make_repo(tmp_path, {"README.md": "# shop\n", "a.py": "SECRET = 'x'  # test fixture value\nx = 1\n", "requirements.txt": "Flask==3.0.0\n"}, name="plain")
    s2 = Finding("gitleaks", "generic-api-key", "secret", "secret", "high", "high", "a.py", 1, 1, "a hardcoded secret", repository="p")
    ok = {**purpose_refutation("a.py", 1, "SECRET = 'x'  # test fixture value"), "contradicts": "the value is a fixture used only by the tests",
          "why_safe": "it never reaches production code and is not a real credential"}
    res2, _, _ = run_lean(tmp_path, plain, [s2], answering({"generic-api-key": ok}), config=lean_cfg(escalate=False, tiers=(0, 1)), run_id="p2")
    assert by_rule(res2, "generic-api-key")[0].state == "REFUTED"


def test_a_committed_file_finding_is_confirmed_on_what_git_says_even_when_the_model_cites_no_line(tmp_path, lab2):
    pyc = Finding("repomap", "committed-bytecode", "bytecode", "repository-hygiene", "medium", "high", "__pycache__", 1, 1, "compiled bytecode is committed", repository="p")
    said = {"status": "confirmed", "confidence": 0.9, "reasoning": "the bytecode directory is committed", "evidence": [], "counter_evidence": [], "vulnerability_type": "repository hygiene"}
    res, _, _ = run_lean(tmp_path, lab2, [pyc], answering({"committed-bytecode": said}), config=lean_cfg(escalate=False), run_id="t1")
    f, a = by_rule(res, "committed-bytecode")
    assert f.state == "CONFIRMED" and a.assessment_mode == "single-pass"
    assert a.evidence and a.evidence[0]["source"] == "deterministic" and "git ls-files" in a.evidence[0]["quote"] and a.evidence[0]["file"] == "__pycache__"


def test_the_prompt_tells_the_model_how_to_cite_a_line_that_holds_a_redacted_secret():
    from repomap.triage import lean
    assert "leave" in lean.SYSTEM and "quote" in lean.SYSTEM and "REDACTED_SECRET" in lean.SYSTEM and "range is then the evidence" in lean.SYSTEM


def test_a_single_pass_refutation_must_quote_the_flagged_statement_not_a_neighbouring_line(tmp_path):
    root = make_repo(tmp_path, {"README.md": "# shop\n", "requirements.txt": "x==1\n",
                                ".github/workflows/ci.yml": "steps:\n  - uses: actions/checkout@v4\n  - run: echo hi\n  - uses: owasp/validate@0123456789012345678901234567890123456789\n"})
    pinned = Finding("repomap", "unpinned-ci-action", "unpinned", "dependency", "medium", "high", ".github/workflows/ci.yml", 2, 2, "action pinned to a mutable tag", repository="p")
    other_line = {"status": "refuted", "confidence": 0.95, "reasoning": "the action is pinned to a full commit hash",
                  "counter_evidence": [{"file": ".github/workflows/ci.yml", "start_line": 4, "end_line": 4, "quote": "uses: owasp/validate@0123456789012345678901234567890123456789",
                                        "reason": "a pinned action"}],
                  "contradicts": "the workflow pins its action to a full commit hash, so it is not a mutable tag",
                  "why_safe": "an immutable commit hash cannot be moved by the action's maintainers, so the supply-chain risk does not apply", "evidence": []}
    res, _, _ = run_lean(tmp_path, root, [pinned], answering({"unpinned-ci-action": other_line}), config=lean_cfg(escalate=False))
    f, a = by_rule(res, "unpinned-ci-action")
    assert f.state == "NEEDS_REVIEW" and "not about the flagged lines" in a.needs_review_reason                  # line 4 is a different step from the flagged line 2
    own = {**other_line, "counter_evidence": [{**other_line["counter_evidence"][0], "start_line": 2, "end_line": 2, "quote": "uses: actions/checkout@v4"}],
           "contradicts": "this action reference is pinned to a version and handled by the dependabot policy in this repository",
           "why_safe": "the checkout action is maintained by GitHub and the reference is reviewed through automated updates"}
    res2, _, _ = run_lean(tmp_path, root, [pinned], answering({"unpinned-ci-action": own}), config=lean_cfg(escalate=False), run_id="l2")
    assert by_rule(res2, "unpinned-ci-action")[0].state == "REFUTED"                                            # quoting the flagged statement itself is accepted


# ---------------------------------------------------------------------------
# tier 1: the single pass proposes, the tool-using verifier decides
# ---------------------------------------------------------------------------

def flow_finding():
    return Finding("bandit", "B999", "x", "configuration", "medium", "high", "app.py", 7, 7, "a local construct", repository="p")


CONF_FLOW = {"status": "confirmed", "confidence": 0.8, "vulnerability_type": "x", "root_cause": "the value is returned", "reasoning": "the function returns the value",
             "evidence": [{"file": "app.py", "start_line": 7, "end_line": 7, "quote": "return 'hi'", "reason": "returned"}], "counter_evidence": []}


def test_a_tier_one_confirmation_is_proposed_by_the_single_pass_and_decided_by_the_tool_verifier(tmp_path, lab):
    state = {"n": 0}
    search = {"action": "tool", "calls": [{"tool": "grep_repo", "args": {"pattern": "Flask"}}]}
    final = {"action": "verdict", "status": "confirmed", "confidence": 0.9, "reasoning": "checked", "missing_information": [], "counter_evidence": [],
             "evidence": [{"file": "app.py", "start_line": 7, "end_line": 7, "quote": "return 'hi'", "reason": "returned"}]}

    def sol_fn(messages):
        state["n"] += 1
        if state["n"] == 1:
            assert "RepoMap structure:" in messages[-1]["content"]                       # what RepoMap knows about callers, since the model has no tools
            ids = re.findall(r"### FINDING (fnd_[0-9a-f]+)", messages[-1]["content"])
            return {"results": [{"id": ids[0], **CONF_FLOW}]}
        return search if state["n"] == 2 else final

    res, luna, sol = run_lean(tmp_path, lab, [flow_finding()], sol_fn, config=lean_cfg(tiers=(0, 1)))
    f, a = by_rule(res, "B999")
    assert a.tier == 1 and f.state == "CONFIRMED" and a.assessment_mode == "single-pass+adversarial" and a.rounds == 1 and not luna.calls and len(sol.calls) == 3


def test_a_tier_one_refutation_is_never_accepted_on_a_pass_without_tools(tmp_path, lab):
    refute = {"status": "refuted", "confidence": 0.99, "reasoning": "it only returns a constant",
              "counter_evidence": [{"file": "app.py", "start_line": 7, "end_line": 7, "quote": "return 'hi'", "reason": "a constant"}],
              "contradicts": "the function returns a constant string so no input reaches any sink at all",
              "why_safe": "a constant cannot be influenced by an attacker so the reported flow cannot happen here", "evidence": []}
    res, luna, sol = run_lean(tmp_path, lab, [flow_finding()], answering({"B999": refute}), config=lean_cfg(tiers=(0, 1), escalate=False))
    f, a = by_rule(res, "B999")
    assert f.state == "NEEDS_REVIEW" and "callers traced" in a.needs_review_reason and res.metrics["final"]["false_positives_refuted"] == 0
