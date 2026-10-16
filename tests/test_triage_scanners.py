"""Phase A: scanner adapters and the normalized finding schema.

The adapters are tested twice: against canned output in each scanner's real JSON format (no process is spawned),
and against the real scanners on a tiny repository when they are installed (skipped otherwise)."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from repomap.triage import scanners as S
from repomap.triage.redact import REDACTED, contains_secret, redact_span, redact_text, secret_shape, shannon_entropy, span_text
from repomap.triage.schema import (Finding, FindingAnalysis, ModelRouting, State, normalize_confidence, normalize_severity,
                                   REPORTABLE, TERMINAL)

CODE = {
    "app/db.py": ("import sqlite3\n\n\ndef find(user):\n    conn = sqlite3.connect('x.db')\n"
                  "    return conn.execute(\"SELECT * FROM t WHERE u = '%s'\" % user).fetchall()\n"),
    "app/util.py": ("import subprocess\n\n\ndef run(cmd):\n    return subprocess.call(cmd, shell=True)\n\n\n"
                    "def quiet():\n    try:\n        run('x')\n    except Exception:\n        pass\n"),
    "app/config.py": "  • token: sk-live-abcdef1234567890ABCDEF\nAWS = 'AKIAABCDEFGHIJKLMNOP'\n",
}


@pytest.fixture()
def repo(tmp_path):
    for rel, body in CODE.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
    return tmp_path


def fake_runner(outputs: dict):
    """A runner that answers per scanner from a dict {name: (rc, stdout, stderr)} and records the argv it was given."""
    calls = []

    def run(argv, timeout, cwd=None):
        name = Path(argv[0]).stem
        calls.append(argv)
        if name == "gitleaks":
            rp = Path(argv[argv.index("--report-path") + 1])
            rp.write_text(outputs["gitleaks"][1], encoding="utf-8")
            return outputs["gitleaks"][0], "", outputs["gitleaks"][2] if len(outputs["gitleaks"]) > 2 else ""
        res = outputs[name]
        if isinstance(res, Exception):
            raise res
        return res[0], res[1], res[2] if len(res) > 2 else ""
    run.calls = calls
    return run


SEMGREP_DOC = {"results": [{
    "check_id": "python.lang.security.audit.subprocess-shell-true.subprocess-shell-true", "path": "app/util.py",
    "start": {"line": 5, "col": 12}, "end": {"line": 5, "col": 45},
    "extra": {"message": "Found subprocess with shell=True", "severity": "ERROR", "lines": "requires login",
              "metadata": {"cwe": ["CWE-78: OS Command Injection"], "confidence": "HIGH", "owasp": ["A03:2021"],
                           "references": ["https://a", "https://b", "https://c", "https://d"], "likelihood": "LOW"},
              "fingerprint": "abc"}}], "errors": []}

BANDIT_DOC = {"results": [{
    "filename": "app/db.py", "line_number": 6, "line_range": [6], "test_id": "B608", "test_name": "hardcoded_sql_expressions",
    "issue_text": "Possible SQL injection vector through string-based query construction.", "issue_severity": "MEDIUM",
    "issue_confidence": "LOW", "issue_cwe": {"id": 89, "link": "x"}, "more_info": "https://bandit"}]}

GITLEAKS_DOC = [{"RuleID": "generic-api-key", "Description": "Detected a Generic API Key", "StartLine": 1, "EndLine": 1,
                 "StartColumn": 0, "EndColumn": 0, "Match": "token: REDACTED", "Secret": "REDACTED", "File": "app/config.py",
                 "Entropy": 4.1, "Tags": [], "Fingerprint": "app/config.py:generic-api-key:1", "Commit": ""}]


# ---------------------------------------------------------------------------
# schema
# ---------------------------------------------------------------------------

def test_finding_normalizes_severity_confidence_paths_and_gets_a_stable_id():
    f = Finding("semgrep", "r", "t", "xss", "ERROR", "HIGH", ".\\app\\x.py".replace(".\\", "./"), 3, 0, "m")
    assert f.severity == "high" and f.confidence == "high" and f.file == "app/x.py" and f.line_end == 3
    assert f.normalized_location == "app/x.py:3-3"
    g = Finding("semgrep", "r", "other title", "xss", "low", None, "app/x.py", 3, 3, "m")
    assert g.id == f.id and g.confidence == "medium"                   # identity is scanner + rule + place, not wording
    assert Finding.from_dict(f.as_dict()).id == f.id


def test_severity_and_confidence_vocabularies_map_every_scanner_dialect():
    assert [normalize_severity(x) for x in ("ERROR", "WARNING", "INFO", "HIGH", "moderate", "weird", None)] == [
        "high", "medium", "info", "high", "medium", "medium", "medium"]
    assert normalize_confidence(0.9) == "high" and normalize_confidence(0.5) == "medium" and normalize_confidence(0.1) == "low"
    assert normalize_confidence("LOW") == "low" and normalize_confidence("???") == "medium"


def test_lifecycle_states_and_the_reportable_set():
    assert {s.value for s in State} >= {"SCANNER_FOUND", "PREFILTERED", "CLEF_SCORED", "HYPOTHESIS_PENDING", "HYPOTHESIS_CREATED",
                                        "VERIFICATION_PENDING", "CONFIRMED", "REFUTED", "INCONCLUSIVE", "DIRECT_REPORT"}
    assert State.INCONCLUSIVE in REPORTABLE and State.REFUTED not in REPORTABLE and State.REFUTED in TERMINAL


def test_analysis_round_trips_with_its_model_routing():
    a = FindingAnalysis("f1", exploitable=True, routing=ModelRouting(hypothesis_model="luna", fallback_used=True))
    b = FindingAnalysis.from_dict(json.loads(json.dumps(a.as_dict())))
    assert b.routing.hypothesis_model == "luna" and b.routing.fallback_used is True and b.exploitable is True


# ---------------------------------------------------------------------------
# normalization of each scanner's own format
# ---------------------------------------------------------------------------

def test_semgrep_output_is_normalized_and_keeps_scanner_identity(repo):
    f = S.parse_semgrep(repo, SEMGREP_DOC)[0]
    assert (f.scanner, f.severity, f.confidence, f.category) == ("semgrep", "high", "high", "command-injection")
    assert f.rule_id.endswith("subprocess-shell-true") and f.normalized_location == "app/util.py:5-5"
    assert f.metadata["cwe"] == ["CWE-78: OS Command Injection"] and len(f.metadata["references"]) == 3
    assert "shell=True" in f.snippet and f.snippet != "requires login"      # the snippet is read from the file, not trusted from semgrep


def test_bandit_output_is_normalized(repo):
    f = S.parse_bandit(repo, BANDIT_DOC)[0]
    assert (f.scanner, f.rule_id, f.severity, f.confidence, f.category) == ("bandit", "B608", "medium", "low", "sql-injection")
    assert f.metadata["cwe"] == ["CWE-89"] and "SELECT" in f.snippet


def test_gitleaks_output_never_carries_the_secret_value_and_keeps_only_its_shape(repo):
    line = (repo / "app/config.py").read_text("utf-8").splitlines()[0]
    sc = line.encode().index(b"sk-live") + 1
    ec = line.encode().index(b"ABCDEF") + 6
    doc = [{**GITLEAKS_DOC[0], "StartColumn": sc, "EndColumn": ec}]
    f = S.parse_gitleaks(repo, doc)[0]
    blob = json.dumps(f.as_dict())
    assert "sk-live-abcdef1234567890ABCDEF" not in blob and "abcdef1234567890" not in blob
    assert REDACTED in f.snippet and f.category == "secret" and f.confidence == "high"
    assert f.metadata["secret_shape"]["length"] == 30 and f.metadata["secret_shape"]["provider_shape"] is True


def test_the_bullet_before_a_secret_does_not_shift_the_redaction_span():
    line = "  • JWT Secret: SuperSecretValue123abc tail"
    raw = line.encode()
    sc = raw.index(b"SuperSecret") + 1
    ec = sc + len("SuperSecretValue123abc") - 1
    assert span_text(line, sc, ec) == "SuperSecretValue123abc"
    out = redact_span(line, sc, ec)
    assert "SuperSecret" not in out and out.endswith(f"{REDACTED} tail") and "JWT Secret: " in out


def test_categories_come_from_rule_id_cwe_and_message_not_a_single_word():
    assert S.categorize("B104", "hardcoded_bind_all_interfaces", "Possible binding to all interfaces.") == "configuration"
    assert S.categorize("B105", "hardcoded_password_string") == "secret"
    assert S.categorize("x", "CWE-89") == "sql-injection" and S.categorize("python.pickle.loads") == "deserialization"
    assert S.categorize("totally.unknown.rule") == "other"


def test_real_semgrep_rule_ids_are_categorized_from_the_rule_not_from_stray_words_in_the_message():
    """Four real misses from a live DonkAI run: each was filed under the wrong category by matching free text."""
    cases = [("yaml.github-actions.security.github-actions-mutable-action-tag", "CWE-1357 CWE-353", "Pin the action to a commit SHA, "
             "an attacker could execute code", "dependency"),
             ("python.fastapi.security.wildcard-cors.wildcard-cors", "CWE-942", "Wildcard origin allows any site; may allow injection of requests", "configuration"),
             ("dockerfile.security.missing-user.missing-user", "CWE-250", "By not specifying a USER, a program in the container may run as root; CMD exec form", "configuration"),
             ("python.lang.security.audit.non-literal-import.non-literal-import", "CWE-706", "Untrusted user input in importlib.import_module()", "injection"),
             ("python.lang.security.audit.subprocess-shell-true", "CWE-78", "Found subprocess with shell=True", "command-injection")]
    for rule, cwe, msg, want in cases:
        assert S.categorize(rule, cwe, weak=msg) == want, rule
    assert S.categorize("totally.unknown", weak="mentions sql in passing") == "sql-injection"       # the message is only a tiebreaker
    assert S.categorize("totally.unknown") == "other"


def test_paths_outside_the_repository_are_never_read_for_a_snippet(repo, tmp_path_factory):
    outside = tmp_path_factory.mktemp("elsewhere") / "secret.py"
    outside.write_text("api_key = 'leak-me-please-1234567890'\n", encoding="utf-8")
    assert S._snippet(repo, str(outside), 1, 1) == "" and S._snippet(repo, "../" + outside.name, 1, 1) == ""


def test_snippets_redact_secrets_that_sit_next_to_the_finding(repo):
    assert "AKIAABCDEFGHIJKLMNOP" not in S._snippet(repo, "app/config.py", 1, 2)
    assert contains_secret("password = 'hunter2hunter2'") and not contains_secret("x = compute(y)")


# ---------------------------------------------------------------------------
# orchestration and failure handling
# ---------------------------------------------------------------------------

def test_run_scanners_merges_all_three_and_counts_per_scanner(repo):
    runner = fake_runner({"semgrep": (1, json.dumps(SEMGREP_DOC)), "bandit": (1, json.dumps(BANDIT_DOC)),
                          "gitleaks": (0, json.dumps(GITLEAKS_DOC))})
    rep = S.run_scanners(repo, ("semgrep", "bandit", "gitleaks"), runner=runner, semgrep_config=("local.yml",))
    assert rep.raw_counts == {"semgrep": 1, "bandit": 1, "gitleaks": 1} and rep.errors == {}
    assert sorted(f.scanner for f in rep.findings) == ["bandit", "gitleaks", "semgrep"]
    assert all(f.repository == repo.name for f in rep.findings)
    argvs = {Path(c[0]).stem: c for c in runner.calls}
    assert "--metrics" in argvs["semgrep"] and "off" in argvs["semgrep"] and "local.yml" in argvs["semgrep"]
    assert "--redact=100" in argvs["gitleaks"]                          # secret values never reach the report file


def test_two_scanners_on_one_line_are_both_kept_but_an_exact_repeat_is_dropped(repo):
    twin = {"results": [BANDIT_DOC["results"][0], BANDIT_DOC["results"][0]]}
    sem_same_line = json.loads(json.dumps(SEMGREP_DOC))
    sem_same_line["results"][0].update(path="app/db.py", start={"line": 6, "col": 1}, end={"line": 6, "col": 9})
    rep = S.run_scanners(repo, which=("semgrep", "bandit"), semgrep_config=("c",),
                         runner=fake_runner({"semgrep": (1, json.dumps(sem_same_line)), "bandit": (1, json.dumps(twin))}))
    assert rep.raw_counts["bandit"] == 2 and rep.unique["bandit"] == 1 and rep.duplicates_removed == 1
    assert len(rep.findings) == 2 and {f.scanner for f in rep.findings} == {"semgrep", "bandit"}


def test_a_missing_scanner_is_reported_not_fatal(repo):
    rep = S.run_scanners(repo, ("semgrep", "bandit", "gitleaks"), runner=fake_runner({"semgrep": FileNotFoundError(), "bandit": (1, json.dumps(BANDIT_DOC)),
                                                   "gitleaks": (0, "[]")}))
    assert "not installed" in rep.errors["semgrep"] and rep.raw_counts["bandit"] == 1 and rep.raw_counts["gitleaks"] == 0


def test_a_timeout_and_garbage_output_are_reported_per_scanner(repo):
    rep = S.run_scanners(repo, which=("semgrep", "bandit"), semgrep_config=("c",), runner=fake_runner({
        "semgrep": subprocess.TimeoutExpired("semgrep", 5), "bandit": (0, "this is not json")}))
    assert "timed out" in rep.errors["semgrep"] and "not JSON" in rep.errors["bandit"] and rep.findings == []


def test_a_scanner_that_crashes_without_output_is_an_error_not_an_empty_scan(repo):
    rep = S.run_scanners(repo, which=("bandit",), runner=fake_runner({"bandit": (2, "", "boom")}))
    assert "boom" in rep.errors["bandit"] and "bandit" not in rep.raw_counts


def test_semgrep_rules_come_from_arguments_then_environment_then_the_default(repo, monkeypatch):
    seen = []

    def runner(argv, timeout, cwd=None):
        seen.append(argv)
        return 0, json.dumps({"results": []}), ""
    S.run_scanners(repo, which=("semgrep",), runner=runner)
    assert "p/default" in seen[-1] and "p/owasp-top-ten" in seen[-1]
    monkeypatch.setenv("REPOMAP_SEMGREP_CONFIG", "p/a, p/b")
    S.run_scanners(repo, which=("semgrep",), runner=runner)
    assert "p/a" in seen[-1] and "p/b" in seen[-1] and "p/default" not in seen[-1]
    S.run_scanners(repo, which=("semgrep",), semgrep_config=("rules/",), runner=runner)
    assert "rules/" in seen[-1] and "p/a" not in seen[-1]


def test_enrichment_names_the_enclosing_function_from_repomap(repo, tmp_path):
    from repomap.core import analyze_repo
    from repomap.sast.context import SecurityContext
    ctx = SecurityContext(repo, analyze_repo(repo, tmp_path / "cache", security=False))
    f = S.parse_bandit(repo, BANDIT_DOC)[0]
    S.enrich_with_repomap([f], ctx)
    assert f.function_name.endswith("find")


# ---------------------------------------------------------------------------
# redaction helpers
# ---------------------------------------------------------------------------

def test_redaction_keeps_names_and_hides_values():
    t = redact_text("API_KEY = 'sk-live-abcdef1234567890ABCDEF'\nurl = 'postgresql://user:hunter2pw@db:5432/x'\nok = 1")
    assert "abcdef1234567890" not in t and "hunter2pw" not in t and "API_KEY" in t and "ok = 1" in t
    assert "-----BEGIN RSA PRIVATE KEY-----" not in redact_text("-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----")


def test_secret_shape_distinguishes_a_placeholder_from_a_real_looking_secret():
    assert secret_shape("changeme")["placeholder_like"] is True
    real = secret_shape("sk-live-9fA2kQ7zLm4Xv8Rt1Bc6")
    assert real["placeholder_like"] is False and real["entropy"] > 3.5 and real["char_classes"] >= 3
    assert shannon_entropy("aaaa") == 0.0


# ---------------------------------------------------------------------------
# the real scanners, when installed
# ---------------------------------------------------------------------------

@pytest.mark.skipif(shutil.which("bandit") is None, reason="bandit not installed")
def test_real_bandit_finds_the_shell_true_call_and_the_adapter_parses_it(repo):
    rep = S.run_scanners(repo, which=("bandit",))
    assert rep.errors == {} and any(f.rule_id in ("B602", "B604") and f.file == "app/util.py" for f in rep.findings)


@pytest.mark.skipif(shutil.which("gitleaks") is None, reason="gitleaks not installed")
def test_real_gitleaks_finds_the_key_and_nothing_secret_survives_normalization(repo):
    rep = S.run_scanners(repo, which=("gitleaks",))
    assert rep.errors == {} and rep.findings
    blob = json.dumps([f.as_dict() for f in rep.findings])
    assert "abcdef1234567890ABCDEF" not in blob and "AKIAABCDEFGHIJKLMNOP" not in blob


@pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep not installed")
def test_real_semgrep_with_a_local_rule_needs_no_network(repo, tmp_path):
    rule = tmp_path / "rule.yml"
    rule.write_text("rules:\n  - id: shell-true\n    languages: [python]\n    severity: ERROR\n"
                    "    message: shell true\n    pattern: subprocess.$F(..., shell=True, ...)\n", encoding="utf-8")
    rep = S.run_scanners(repo, which=("semgrep",), semgrep_config=(str(rule),))
    assert rep.errors == {} and [f.file for f in rep.findings] == ["app/util.py"] and rep.findings[0].severity == "high"


def test_word_boundaries_in_the_category_patterns_really_are_word_boundaries():
    """A `\b` that became a backspace character silently breaks a pattern; these only pass when the boundary works."""
    assert S.categorize("x.cors.y") == "configuration" and S.categorize("author-field") != "authentication"
    assert S.categorize("python.exec-used") == "command-injection" and S.categorize("subexecutor") == "other"
    assert S.categorize("random-source", "weak") in ("crypto", "other") and S.categorize("operandom") == "other"


def test_the_triage_sources_contain_no_stray_control_characters():
    from pathlib import Path
    import repomap.triage as T
    for p in Path(T.__file__).parent.rglob("*.py"):
        bad = [hex(ord(c)) for c in p.read_text("utf-8") if ord(c) < 32 and c not in "\n\t\r"]
        assert not bad, (p.name, bad[:3])
