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


# -- Flask insecure .run() config (native, not delegated to Bandit) ------

def test_flask_debug_and_bind_all_catch_what_bandit_alone_misses(tmp_path):
    """Reproduces a real coverage gap found comparing repomap against a
    manual review of a real multi-app repo: Bandit's own B201 needs the
    `.run()` receiver to resolve to a locally visible `Flask(...)`
    instantiation in that same file, so an app that imports its `app`
    object from another module (`imported_app.py`/`pkg/__init__.py` here)
    silently never trips B201 at all, even though the exact same
    `debug=True` sits right there. This rule is source-text based, not
    Bandit-delegated, so it doesn't share that blind spot."""
    s = _scan(tmp_path, "python/flask_insecure_run")
    debug_hits = {(f["file"], f["line"]) for f in s["findings"]
                 if f["rule_id"] == "flask-debug-enabled" and f["status"] == "reported"}
    bind_hits = {(f["file"], f["line"]) for f in s["findings"]
                if f["rule_id"] == "flask-bind-all-interfaces" and f["status"] == "reported"}
    assert debug_hits == {
        ("single_line.py", 4), ("multi_line.py", 4),
        ("positional.py", 4), ("imported_app.py", 4),
    }
    assert bind_hits == debug_hits   # every vulnerable fixture here sets both
    # neither rule fires on safe.py (127.0.0.1, debug=False) or a same-named
    # but unrelated .run() method with no arguments at all
    hit_files = {f for f, _ in debug_hits | bind_hits}
    assert "safe.py" not in hit_files
    assert "unrelated_run.py" not in hit_files


# -- Host-header sources (request.host/url/referrer/path) --------------

def test_host_header_reaches_both_ssrf_and_open_redirect(tmp_path):
    """Reproduces the real SR-04 shape found comparing repomap against a
    manual review: request.host (a header the client controls) reflected
    into a server-side outbound request and a redirect. catalog.py's
    Flask source pattern used to cover only request.args/form/values/json/
    data/files/cookies/headers/get_json -- request.host wasn't a
    recognised source at all, so this whole chain was invisible. Also
    exercises the inter-procedural call-resolution fix from earlier this
    session: the SSRF sink is one function away, inside
    wait_until_responsive(), reached only through a resolved call edge."""
    s = _scan(tmp_path, "python/host_header_ssrf")
    by_rule = {f["rule_id"]: f for f in s["findings"] if f["status"] == "reported"}
    assert "open-redirect" in by_rule
    assert "ssrf" in by_rule
    assert any("request.host" in e for e in by_rule["open-redirect"]["evidence"])
    assert any("request.host" in e for e in by_rule["ssrf"]["evidence"])
    # the SSRF sink is genuinely one hop away, inside wait_until_responsive
    assert by_rule["ssrf"]["file"] == "main.py" and by_rule["ssrf"]["line"] == 9
    assert by_rule["open-redirect"]["line"] == 21


# -- path-traversal: Path(x) construction is not itself a sink ----------

def test_path_name_accessor_suppressed_but_path_open_still_reported(tmp_path):
    """Reproduces a real false positive found comparing repomap against a
    manual review of a real repo: `Path(x)` alone performs no I/O, but the
    catalog's `sink.path` pattern still matches bare `Path\\b` (needed to
    catch `Path(x).open()`, since sink-matching only inspects a call's own
    args -- the tainted value is an argument to the *inner* `Path(...)`
    call, not to `.open()`). `Path(x).name` strips every directory
    component and was the project's own verified-safe fix; it must be
    suppressed, while a real `Path(x).open()` a few lines away must not be
    swept up by the same change."""
    s = _scan(tmp_path, "python/path_accessor_fp")
    by_status = {(f["file"], f["line"]): f["status"] for f in s["findings"]
                if f["rule_id"] == "path-traversal"}
    assert by_status.get(("safe.py", 11)) == "suppressed"
    assert by_status.get(("vulnerable.py", 11)) == "reported"


# -- Jinja `| safe` output (cross-file, directory-scoped correlation) ----

def test_jinja_safe_traces_source_and_stays_scoped_to_its_own_app(tmp_path):
    """Reproduces the real SR-07 shape (an LLM/request-derived value reaches
    a template with `| safe`, disabling Jinja's autoescaping) end to end:
    appA's `index.html` traces `response_text` back through two same-
    function assignments to `request.form['message']` and is reported at
    high confidence. appB has its OWN unrelated `index.html` (same
    filename, different app, different directory) with a `| safe` value
    that can't be traced to a request source and is reported at lower
    confidence. Also guards a real cross-app correlation bug found while
    building this: a basename-only filename match let appB's own
    render_template() call get picked up as "the" renderer of appA's
    template (or vice versa) purely because both templates are named
    index.html -- fixed by requiring the calling file's directory to be an
    ancestor of the template's directory."""
    s = _scan(tmp_path, "python/jinja_unsafe_output")
    hits = {(f["file"], f["line"]): f for f in s["findings"]
           if f["rule_id"] == "jinja-unsafe-output"}
    a = hits[("appA/templates/index.html", 4)]
    assert a["severity"] == "high" and a["confidence"] >= 0.7
    assert any("appA/app.py" in e for e in a["evidence"])
    assert not any("appB" in e for e in a["evidence"])

    b = hits[("appB/templates/index.html", 2)]
    assert b["severity"] in ("low", "medium") and b["confidence"] < 0.7
    assert any("appB/app.py" in e for e in b["evidence"])
    assert not any("appA" in e for e in b["evidence"])


# -- no fabrication ------------------------------------------------

def test_no_fabricated_locations(tmp_path):
    s = _scan(tmp_path, "python/vulnerable")
    src = (FX / "python/vulnerable/app.py").read_text().splitlines()
    for p in s["data_flow_paths"]:
        for step in p["steps"]:
            assert 1 <= step["line"] <= len(src), f"bad line {step}"
    for f in s["findings"]:
        assert 1 <= f["line"] <= len(src) or f["file"] != "app.py"


def test_same_named_functions_in_different_files_are_not_conflated(tmp_path):
    """Two unrelated files (no import relationship) each define a top-level
    route handler named `handle` -- the same qualified_name, since Python's
    own __qualname__ convention (mirrored by the analyzer) doesn't include
    the module. `a/app.py`'s `handle(name)` takes a path param and feeds it
    into a real command injection; `b/app.py`'s `handle()` takes no params
    and does nothing with input. Command injection has no taint-free
    structural fallback (unlike SQL's `_dynamic_query_flows`), so this only
    passes when the taint engine's own endpoint-seeding and fixpoint tracing
    get it right.

    Reproduces a real bug found comparing repomap against a manual review of
    a multi-app repo: the taint engine's function index used to be keyed by
    qualified_name alone, so whichever file was indexed last silently won
    the dict slot. Here that was `b/app.py`'s paramless handler, which
    starved the real vulnerability in `a/app.py` of its seeded parameter --
    confirmed by reverting this fix locally: the finding disappears
    entirely (0 findings, 0 data-flow paths), it doesn't just move file."""
    s = _scan(tmp_path, "python/name_collision")
    hits = [f for f in s["findings"]
            if f["rule_id"] == "command-injection" and f["status"] == "reported"]
    assert len(hits) == 1
    assert hits[0]["file"] == "a/app.py"
    assert len(s["data_flow_paths"]) == 1
    for p in s["data_flow_paths"]:
        for step in p["steps"]:
            assert step["file"] == "a/app.py", f"step attributed to the wrong file: {step}"


def test_determinism(tmp_path):
    a = _scan(tmp_path / "a", "python/vulnerable")
    b = _scan(tmp_path / "b", "python/vulnerable")
    fa = sorted((f["rule_id"], f["file"], f["line"], f["confidence"]) for f in a["findings"])
    fb = sorted((f["rule_id"], f["file"], f["line"], f["confidence"]) for f in b["findings"])
    assert fa == fb


def test_dynamic_sql_ignores_bound_parameters(tmp_path):
    """Only the query text decides whether SQL was built: arithmetic in a bound parameter is not concatenation."""
    (tmp_path / "db.py").write_text(
        "def search(conn, qv, k, name):\n"
        "    conn.execute('SELECT * FROM t WHERE e MATCH ? AND k = ?', (qv, max(k * 10, 100)))\n"
        "    conn.execute('SELECT * FROM t WHERE name = ' + name)\n", "utf-8")
    model = analyze_repo(tmp_path, tmp_path / ".cache", security=True)
    lines = {f["line"] for f in model["security"]["findings"] if f["rule_id"] == "sqli"}
    assert lines == {3}


def test_a_spec_only_services_endpoints_are_merged_and_resolved_to_source(tmp_path):
    """A connexion-style service whose routes live only in a shipped OpenAPI
    document (no @app.route in source) used to present zero endpoints, so the
    access-control rules and the attack-surface pass had nothing to audit. The
    spec's operations are now merged and each operationId resolved back to its
    handler's source line. A JSON spec keeps this hermetic (no PyYAML)."""
    src = tmp_path / "svc"
    (src / "api_views").mkdir(parents=True)
    (src / "api_views" / "__init__.py").write_text("", encoding="utf-8")
    (src / "api_views" / "users.py").write_text(
        "def get_by_username(username):\n"
        "    return User.get(username)\n", encoding="utf-8")
    import json as _json
    (src / "openapi.json").write_text(_json.dumps({
        "openapi": "3.0.1", "info": {"title": "t", "version": "1"},
        "paths": {"/users/v1/{username}": {"get": {
            "operationId": "api_views.users.get_by_username"}}},
    }), encoding="utf-8")
    sec = analyze_repo(src, tmp_path / "out", security=True)["security"]
    info = sec.get("openapi") or {}
    assert info.get("added", 0) >= 1 and info.get("resolved", 0) >= 1
    eps = sec["endpoints"]
    ep = next((e for e in eps if e["handler"] == "get_by_username"), None)
    assert ep is not None, [e.get("handler") for e in eps]
    assert ep["file"] == "api_views/users.py" and ep["language"] == "python"
