"""Dependency inventory: declared versus resolved, lockfile parsing, OSV matching on exact versions only, and the agentic pipeline's use of it.

No test makes a network call: the OSV HTTP layer is mocked.
"""
import json
import tempfile
from pathlib import Path

import pytest
from test_triage_cost_and_surface import write
from test_triage_pipeline import ClefStub, Model, clients

from repomap import lockfiles as L
from repomap import osv
from repomap.core import analyze_repo
from repomap.deps import parse as parse_manifest
from repomap.triage import native as N
from repomap.triage import pipeline as PL
from repomap.triage.config import Thresholds, TriageConfig
from repomap.triage.scanners import ScanReport, run_scanners


def scan(files: dict) -> dict:
    root = write(Path(tempfile.mkdtemp()) / "r", files)
    return analyze_repo(root, Path(tempfile.mkdtemp()), security=True, use_cache=False)["security"]


def by_name(sec):
    return {(d["ecosystem"], d["name"]): d for d in sec["dependencies"]}


# ---------------------------------------------------------------------------
# exact, range, unspecified
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("eco,declared,kind,exact", [
    ("pypi", "==2.3.2", "exact", "2.3.2"), ("pypi", ">=2.0", "range", None), ("pypi", "~=1.4", "range", None), ("pypi", "==2.*", "range", None),
    ("pypi", "", "unspecified", None), ("pypi", None, "unspecified", None),
    ("npm", "1.2.3", "exact", "1.2.3"), ("npm", "=1.2.3", "exact", "1.2.3"), ("npm", "^4.17.0", "range", None), ("npm", "~1.2", "range", None),
    ("npm", "*", "range", None), ("npm", "latest", "range", None),
    ("cargo", "1.2.3", "range", None), ("cargo", "=1.2.3", "exact", "1.2.3"),               # in Cargo a bare version is a caret range
    ("go", "v1.9.0", "exact", "v1.9.0"), ("maven", "5.3.20", "exact", "5.3.20"), ("maven", "${spring.version}", "range", None),
    ("composer", "^2.0", "range", None), ("composer", "2.1.0", "exact", "2.1.0"),
])
def test_a_declared_version_is_exact_only_when_it_names_one_version(eco, declared, kind, exact):
    assert L.classify(eco, declared) == (kind, exact)


# ---------------------------------------------------------------------------
# the lockfile parsers
# ---------------------------------------------------------------------------

def test_package_lock_v3_gives_direct_transitive_and_dev():
    lock = {"lockfileVersion": 3, "packages": {"": {"dependencies": {"a": "^1"}, "devDependencies": {"d": "^2"}},
                                                "node_modules/a": {"version": "1.2.3"}, "node_modules/d": {"version": "2.0.0", "dev": True},
                                                "node_modules/a/node_modules/t": {"version": "0.1.0"}, "node_modules/@s/pkg": {"version": "3.0.0"}}}
    got = {x.name: x for x in L.parse_lockfile("package-lock.json", json.dumps(lock).encode())}
    assert got["a"].version == "1.2.3" and got["a"].direct and got["t"].direct is False and got["@s/pkg"].version == "3.0.0" and got["d"].scope == "dev"


def test_package_lock_v1_nested_dependencies():
    lock = {"lockfileVersion": 1, "dependencies": {"a": {"version": "1.0.0", "dependencies": {"b": {"version": "2.0.0"}}}}}
    assert {(x.name, x.version) for x in L.parse_lockfile("package-lock.json", json.dumps(lock).encode())} == {("a", "1.0.0"), ("b", "2.0.0")}


def test_toml_lockfiles_poetry_uv_and_cargo():
    toml = '[[package]]\nname = "Flask"\nversion = "2.3.2"\n\n[package.dependencies]\nwerkzeug = ">=2"\n\n[[package]]\nname = "werkzeug"\nversion = "2.3.7"\n'
    for name, eco in (("poetry.lock", "pypi"), ("uv.lock", "pypi"), ("Cargo.lock", "cargo")):
        got = {(x.ecosystem, x.name, x.version) for x in L.parse_lockfile(name, toml.encode())}
        assert got == {(eco, "Flask", "2.3.2"), (eco, "werkzeug", "2.3.7")}


def test_pipfile_composer_yarn_pnpm_and_nuget_lockfiles():
    pip = {"default": {"requests": {"version": "==2.31.0"}, "loose": {}}, "develop": {"pytest": {"version": "==7.4.0"}}}
    assert {(x.name, x.version, x.scope) for x in L.parse_lockfile("Pipfile.lock", json.dumps(pip).encode())} == {("requests", "2.31.0", "runtime"), ("pytest", "7.4.0", "dev")}
    comp = {"packages": [{"name": "monolog/monolog", "version": "v3.4.0"}], "packages-dev": [{"name": "phpunit/phpunit", "version": "10.0.1"}]}
    assert {(x.name, x.version) for x in L.parse_lockfile("composer.lock", json.dumps(comp).encode())} == {("monolog/monolog", "3.4.0"), ("phpunit/phpunit", "10.0.1")}
    yarn = '# yarn lockfile v1\n\nlodash@^4.17.0, lodash@^4.17.15:\n  version "4.17.21"\n  resolved "https://x"\n\n"@babel/core@^7.0.0":\n  version "7.22.5"\n'
    assert {(x.name, x.version) for x in L.parse_lockfile("yarn.lock", yarn.encode())} == {("lodash", "4.17.21"), ("@babel/core", "7.22.5")}
    pnpm = "lockfileVersion: 6.0\n\npackages:\n\n  /lodash@4.17.21:\n    resolution: {integrity: x}\n  /@babel/core@7.22.5:\n    resolution: {integrity: y}\n"
    assert {(x.name, x.version) for x in L.parse_lockfile("pnpm-lock.yaml", pnpm.encode())} == {("lodash", "4.17.21"), ("@babel/core", "7.22.5")}
    nuget = {"version": 1, "dependencies": {"net8.0": {"Newtonsoft.Json": {"type": "Direct", "resolved": "13.0.1"}, "Dep": {"type": "Transitive", "resolved": "1.0.0"}}}}
    got = {x.name: x for x in L.parse_lockfile("packages.lock.json", json.dumps(nuget).encode())}
    assert got["Newtonsoft.Json"].direct and got["Dep"].direct is False


def test_a_malformed_or_unknown_lockfile_yields_nothing_instead_of_raising():
    assert L.parse_lockfile("package-lock.json", b"{not json") == [] and L.parse_lockfile("go.sum", b"x v1.0.0 h1:abc") == []
    assert L.parse_lockfile("composer.lock", b'{"packages": "oops"}') == []


# ---------------------------------------------------------------------------
# resolution on a real scan
# ---------------------------------------------------------------------------

REPO = {
    "requirements.txt": "flask>=2.0\nrequests==2.31.0\nclick\n",
    "poetry.lock": '[[package]]\nname = "Flask"\nversion = "2.3.2"\n\n[[package]]\nname = "werkzeug"\nversion = "2.3.7"\n',
    "web/package.json": '{"dependencies": {"lodash": "^4.17.0", "left-pad": "1.3.0"}}',
    "web/package-lock.json": json.dumps({"lockfileVersion": 3, "packages": {"": {"dependencies": {"lodash": "^4.17.0", "left-pad": "1.3.0"}},
                                          "node_modules/lodash": {"version": "4.17.21"}, "node_modules/left-pad": {"version": "1.3.0"},
                                          "node_modules/dep-x": {"version": "0.1.0"}}}),
    "app.py": "import flask\n",
}


def test_a_range_is_resolved_from_the_lockfile_and_never_guessed_without_one():
    d = by_name(scan(REPO))
    flask = d[("pypi", "flask")]
    assert (flask["declared"], flask["resolved_version"], flask["version_kind"], flask["version_source"]) == (">=2.0", "2.3.2", "resolved", "poetry.lock")
    req = d[("pypi", "requests")]
    assert (req["resolved_version"], req["version_kind"], req["version_source"]) == ("2.31.0", "exact", "requirements.txt")
    click = d[("pypi", "click")]
    assert click["resolved_version"] is None and click["version_kind"] == "unspecified" and click["version_source"] is None
    assert d[("npm", "lodash")]["resolved_version"] == "4.17.21" and d[("npm", "lodash")]["version_source"] == "web/package-lock.json"


def test_lockfile_only_packages_are_added_as_transitive_dependencies():
    d = by_name(scan(REPO))
    assert d[("pypi", "werkzeug")]["direct"] is False and d[("pypi", "werkzeug")]["resolved_version"] == "2.3.7"
    assert d[("npm", "dep-x")]["direct"] is False and d[("npm", "dep-x")]["version_source"] == "web/package-lock.json"


def test_a_lockfile_in_a_parent_directory_covers_a_manifest_below_it():
    sec = scan({"package-lock.json": json.dumps({"lockfileVersion": 3, "packages": {"": {}, "node_modules/lodash": {"version": "4.17.21"}}}),
                "svc/package.json": '{"dependencies": {"lodash": "^4"}}'})
    assert by_name(sec)[("npm", "lodash")]["resolved_version"] == "4.17.21"


def test_the_inventory_counts_what_could_not_be_resolved_and_which_manifests_have_no_lockfile():
    inv = scan(REPO)["dependency_inventory"]
    assert inv["packages"] == 7 and inv["transitive"] == 2 and inv["unresolved"] == 1 and inv["by_version_kind"]["unspecified"] == 1
    assert inv["lockfiles"] == ["poetry.lock", "web/package-lock.json"] and inv["manifests_without_lockfile"] == []
    nolock = scan({"requirements.txt": "flask>=2\n", "go.mod": "module x\n\nrequire github.com/a/b v1.0.0\n"})["dependency_inventory"]
    assert nolock["manifests_without_lockfile"] == ["requirements.txt"]            # go.mod pins exact versions itself; go.sum is not a lockfile here


def test_an_empty_repository_has_an_empty_inventory():
    assert scan({"a.py": "x = 1\n"})["dependency_inventory"]["packages"] == 0


# ---------------------------------------------------------------------------
# OSV: exact versions only
# ---------------------------------------------------------------------------

def test_osv_queries_only_resolved_or_exactly_pinned_versions_and_reports_what_it_skipped(monkeypatch):
    posted = {}

    def fake_post(url, body, timeout):
        posted["q"] = body["queries"]
        return {"results": [{"vulns": [{"id": "GHSA-1"}]} for _ in body["queries"]]}
    monkeypatch.setattr(osv, "_post_json", fake_post)
    monkeypatch.setattr(osv, "_get_json", lambda url, timeout: {"aliases": ["CVE-2023-1"], "summary": "bad", "severity": []})
    deps = scan(REPO)["dependencies"]
    findings, diag = osv.check(deps)
    sent = {(q["package"]["name"], q["version"]) for q in posted["q"]}
    assert ("flask", "2.3.2") in sent and ("requests", "2.31.0") in sent and ("lodash", "4.17.21") in sent and ("werkzeug", "2.3.7") in sent
    assert not any(v.startswith((">", "^", "~", "=")) for _n, v in sent)                    # never a range, never an operator
    assert diag["skipped_no_version"] == 1 and diag["unresolved"] == ["click (pypi) no version"]
    assert diag["from_lockfile"] >= 4 and diag["from_manifest_pin"] == 1
    flask = next(f for f in findings if f.rule_id == "osv:flask")
    assert "declared '>=2.0'" in flask.message and "poetry.lock" in flask.message and "reachable" in flask.message and flask.confidence == 0.9


def test_a_transitive_package_is_labelled_and_a_manifest_pin_has_lower_confidence(monkeypatch):
    monkeypatch.setattr(osv, "_post_json", lambda u, b, t: {"results": [{"vulns": [{"id": "X-1"}]} for _ in b["queries"]]})
    monkeypatch.setattr(osv, "_get_json", lambda u, t: {"aliases": [], "summary": "s"})
    findings, _ = osv.check(scan(REPO)["dependencies"])
    assert "transitive dependency" in next(f for f in findings if f.rule_id == "osv:werkzeug").message
    assert next(f for f in findings if f.rule_id == "osv:requests").confidence == 0.8


def test_two_advisories_for_one_cve_are_one_row(monkeypatch):
    monkeypatch.setattr(osv, "_post_json", lambda u, b, t: {"results": [{"vulns": [{"id": "GHSA-a"}, {"id": "PYSEC-b"}]}]})
    monkeypatch.setattr(osv, "_get_json", lambda u, t: {"aliases": ["CVE-2024-9"], "summary": "same"})
    findings, _ = osv.check([{"name": "x", "ecosystem": "pypi", "version": "1.0", "resolved_version": "1.0", "version_kind": "resolved", "manifest": "m", "line": 0}])
    assert len(findings) == 1 and len(findings[0].evidence) == 1


# ---------------------------------------------------------------------------
# the agentic pipeline
# ---------------------------------------------------------------------------

def test_osv_is_an_opt_in_scanner_not_in_the_default_set():
    assert "osv" not in TriageConfig().scanners and "osv" in __import__("repomap.triage.scanners", fromlist=["SCANNERS"]).SCANNERS


def test_the_osv_scanner_converts_to_canonical_findings_and_reports_what_it_could_not_check(monkeypatch):
    monkeypatch.setattr(osv, "_post_json", lambda u, b, t: {"results": [{"vulns": [{"id": "G-1"}]} for _ in b["queries"]]})
    monkeypatch.setattr(osv, "_get_json", lambda u, t: {"aliases": ["CVE-1"], "summary": "s"})
    root = write(Path(tempfile.mkdtemp()) / "r", REPO)
    model = {"security": analyze_repo(root, Path(tempfile.mkdtemp()), security=True, use_cache=False)["security"]}
    found, diag = N.osv_findings(model, root)
    assert diag.status == "ok" and found and all(f.scanner == "osv" and f.category == "dependency" for f in found)
    assert any("NOT checked" in n and "click" in n for n in diag.notes)
    assert diag.mode.startswith("osv.dev lookup") and "name and exact version only" in diag.mode


def test_an_osv_outage_is_a_scanner_failure_not_a_clean_result(monkeypatch):
    import urllib.error

    def boom(*a, **k):
        raise urllib.error.URLError("offline")
    monkeypatch.setattr(osv, "_post_json", boom)
    root = write(Path(tempfile.mkdtemp()) / "r", REPO)
    model = {"security": analyze_repo(root, Path(tempfile.mkdtemp()), security=True, use_cache=False)["security"]}
    found, diag = N.osv_findings(model, root)
    assert found == [] and diag.status == "failed" and "offline" in diag.error


def test_a_known_vulnerable_dependency_is_reported_with_no_model_call(monkeypatch, tmp_path):
    monkeypatch.setattr(osv, "_post_json", lambda u, b, t: {"results": [{"vulns": [{"id": "G-1"}]} for _ in b["queries"]]})
    monkeypatch.setattr(osv, "_get_json", lambda u, t: {"aliases": ["CVE-1"], "summary": "s"})
    root = write(tmp_path / "proj", REPO)
    luna, sol = Model([], name="luna"), Model([], name="sol")
    cl, *_ = clients(luna=luna, sol=sol, clef=ClefStub(err=AssertionError("Clef must not score a database fact")))
    cfg = TriageConfig(thresholds=Thresholds(clef_low=0.3, clef_high=0.85), scanners=("osv",), history=False)
    res = PL.Pipeline(cfg, cl, tmp_path / "runs").run(root, run_id="dep1")
    osv_rows = [r for r in res.verified if r["scanner"] == "osv"]
    assert osv_rows and all(r["status"] == "DIRECT_REPORT" for r in osv_rows) and not luna.calls and not sol.calls
    assert "reachable" in osv_rows[0]["verifier_reasoning"] and osv_rows[0]["remediation"]
    assert res.metrics["dependencies"]["unresolved"] == 1 and any("no exact version" in n for n in res.notes)


def test_the_report_states_the_dependency_inventory():
    from repomap.triage.report import render
    m = {"final": {}, "dependencies": {"packages": 7, "direct": 5, "transitive": 2, "resolved_exactly": 6, "unresolved": 1}}
    assert "Dependencies: 7 packages (5 direct, 2 transitive); 6 at an exact version, 1 unresolved" in render("md", [], m, {"run_id": "r"})


def test_thousands_of_packages_are_sent_in_batches_of_at_most_1000(monkeypatch):
    sizes = []
    monkeypatch.setattr(osv, "_post_json", lambda url, body, timeout: sizes.append(len(body["queries"])) or {"results": [{} for _ in body["queries"]]})
    deps = [{"name": f"p{i}", "ecosystem": "npm", "version": "1.0.0", "resolved_version": "1.0.0", "version_kind": "resolved", "manifest": "l", "line": 0}
            for i in range(2300)]
    findings, diag = osv.check(deps)
    assert sizes == [1000, 1000, 300] and diag["queried"] == 2300 and findings == []


# ---------------------------------------------------------------------------
# batching: errors and partial failures
# ---------------------------------------------------------------------------

def _many(n):
    return [{"name": f"p{i}", "ecosystem": "npm", "version": "1.0.0", "resolved_version": "1.0.0", "version_kind": "resolved", "manifest": "l", "line": 0}
            for i in range(n)]


def test_a_failure_in_a_later_batch_keeps_the_earlier_answers_and_counts_what_was_not_checked(monkeypatch):
    import urllib.error
    calls = []

    def post(url, body, timeout):
        calls.append(len(body["queries"]))
        if len(calls) == 2:
            raise urllib.error.URLError("connection reset")
        return {"results": [{"vulns": [{"id": "X-1"}]} if q["package"]["name"] == "p3" else {} for q in body["queries"]]}
    monkeypatch.setattr(osv, "_post_json", post)
    monkeypatch.setattr(osv, "_get_json", lambda u, t: {"aliases": [], "summary": "s"})
    findings, diag = osv.check(_many(2300))
    assert calls == [1000, 1000] and [f.rule_id for f in findings] == ["osv:p3"]
    assert diag["queried"] == 1000 and diag["not_checked"] == 1300 and "connection reset" in diag["error"]


def test_a_failure_in_the_first_batch_is_a_failure_with_no_findings(monkeypatch):
    import urllib.error
    monkeypatch.setattr(osv, "_post_json", lambda *a: (_ for _ in ()).throw(urllib.error.URLError("dns")))
    findings, diag = osv.check(_many(1500))
    assert findings == [] and diag["queried"] == 0 and "dns" in diag["error"]


def test_a_short_answer_is_rejected_instead_of_being_aligned_by_guesswork(monkeypatch):
    monkeypatch.setattr(osv, "_post_json", lambda u, b, t: {"results": [{}] * (len(b["queries"]) - 1)})
    findings, diag = osv.check(_many(10))
    assert findings == [] and "answered 9 results for 10 queries" in diag["error"]


def test_a_partial_osv_failure_is_reported_as_unchecked_not_as_clean(monkeypatch):
    import urllib.error
    n = []

    def post(u, b, t):
        n.append(1)
        if len(n) == 2:
            raise urllib.error.URLError("boom")
        return {"results": [{} for _ in b["queries"]]}
    monkeypatch.setattr(osv, "_post_json", post)
    model = {"security": {"dependencies": _many(1500)}}
    found, diag = N.osv_findings(model, Path("."))
    assert diag.status == "ok" and any("FAILED part-way" in x and "500 package(s) with an exact version were NOT checked" in x for x in diag.notes)


# ---------------------------------------------------------------------------
# lockfile-only transitive packages and manifest/lockfile conflicts
# ---------------------------------------------------------------------------

def test_a_manifest_pin_that_disagrees_with_the_lockfile_resolves_to_the_lockfile_and_is_flagged():
    sec = scan({"requirements.txt": "requests==2.31.0\n", "poetry.lock": '[[package]]\nname = "requests"\nversion = "2.30.0"\n'})
    d = by_name(sec)[("pypi", "requests")]
    assert d["resolved_version"] == "2.30.0" and d["version_source"] == "poetry.lock" and d["version_kind"] == "resolved"
    assert d["version_note"] == "requirements.txt pins 2.31.0 but poetry.lock resolves 2.30.0"
    assert sec["dependency_inventory"]["version_conflicts"] == ["requests: requirements.txt pins 2.31.0 but poetry.lock resolves 2.30.0"]


def test_agreeing_versions_and_ranges_are_not_conflicts():
    sec = scan({"requirements.txt": "requests==2.31.0\nflask>=2\n", "poetry.lock": '[[package]]\nname = "requests"\nversion = "2.31.0"\n\n[[package]]\nname = "flask"\nversion = "2.3.2"\n'})
    assert sec["dependency_inventory"]["version_conflicts"] == []


def test_a_transitive_package_that_is_also_listed_directly_elsewhere_is_not_duplicated():
    sec = scan({"package.json": '{"dependencies": {"a": "^1"}}',
                "package-lock.json": json.dumps({"lockfileVersion": 3, "packages": {"": {"dependencies": {"a": "^1"}}, "node_modules/a": {"version": "1.0.0"},
                                                                                      "node_modules/b": {"version": "2.0.0"}, "node_modules/x/node_modules/b": {"version": "2.1.0"}}})})
    names = [(d["name"], d["resolved_version"], d["direct"]) for d in sec["dependencies"]]
    assert ("a", "1.0.0", True) in names and ("b", "2.0.0", False) in names and sum(1 for n in names if n[0] == "a") == 1


# ---------------------------------------------------------------------------
# reporting: clean versus not checked versus not run
# ---------------------------------------------------------------------------

def _line(osv_state, **inv_extra):
    from repomap.triage.report import render
    inv = {"packages": 7, "direct": 5, "transitive": 2, "resolved_exactly": 6, "unresolved": 1, "osv": osv_state, **inv_extra}
    return render("md", [], {"final": {}, "dependencies": inv}, {"run_id": "r"})


def test_the_report_distinguishes_not_run_failed_and_ran():
    assert "Advisory check (osv.dev): not run (opt in with --osv)" in _line({"state": "not_run"})
    assert "FAILED (offline)" in _line({"state": "failed", "error": "offline"})
    ran = _line({"state": "ran", "notes": ["queried 6 packages (5 at a lockfile version, 1 at an exact manifest pin); 0 vulnerable",
                                           "1 package(s) NOT checked because their exact version is unknown"]})
    assert "queried 6 packages" in ran and "NOT checked" in ran and "cannot be checked against advisories" in ran


def test_version_conflicts_are_counted_in_the_report_line():
    assert "Version conflicts: 1." in _line({"state": "not_run"}, version_conflicts=["requests: a pins 1 but b resolves 2"])


def test_osv_status_is_derived_from_the_scanner_diagnostics():
    assert PL._osv_status({}) == {"state": "not_run"}
    assert PL._osv_status({"diagnostics": {"osv": {"status": "failed", "error": "dns"}}}) == {"state": "failed", "error": "dns"}
    assert PL._osv_status({"diagnostics": {"osv": {"status": "ok", "notes": ["n"], "findings_normalized": 2}}}) == {"state": "ran", "notes": ["n"], "findings": 2}


def test_severity_comes_from_the_advisory_rating_when_it_has_one():
    assert osv._severity_of({"database_specific": {"severity": "HIGH"}}) == "high"
    assert osv._severity_of({"database_specific": {"severity": "MODERATE"}}) == "medium"
    assert osv._severity_of({"database_specific": {"severity": "critical"}}) == "critical"
    assert osv._severity_of({"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}) == "medium"          # unscored: not over-stated
    assert osv._severity_of({"severity": [{"score": "9.8"}]}) == "critical" and osv._severity_of({}) == "medium"


def test_an_advisory_shared_by_many_packages_is_fetched_once(monkeypatch):
    got = []
    monkeypatch.setattr(osv, "_post_json", lambda u, b, t: {"results": [{"vulns": [{"id": "GHSA-shared"}]} for _ in b["queries"]]})
    monkeypatch.setattr(osv, "_get_json", lambda u, t: got.append(u) or {"aliases": ["CVE-1"], "summary": "s", "database_specific": {"severity": "HIGH"}})
    findings, diag = osv.check(_many(5))
    assert len(findings) == 5 and len(got) == 1 and diag["detail_lookups"] == 1 and all(f.severity == "high" for f in findings)


def test_the_same_model_generating_and_verifying_is_reported_as_a_limitation(tmp_path):
    from repomap.triage.config import ModelSpec
    cl, *_ = clients(luna=Model([], name="m"), sol=Model([], name="m"))
    same = TriageConfig(hypothesis=ModelSpec("gemini", "g"), verification=ModelSpec("gemini", "g"), thresholds=Thresholds(clef_low=0.3, clef_high=0.85), history=False)
    res = PL.Pipeline(same, cl, tmp_path / "a").run(write(tmp_path / "p", {"a.py": "x = 1\n"}), run_id="i1", scan_report=ScanReport())
    assert any(n.startswith("INDEPENDENCE LIMITATION") and "gemini:g" in n for n in res.notes)
    diff = TriageConfig(hypothesis=ModelSpec("gemini", "g"), verification=ModelSpec("anthropic", "c"), thresholds=Thresholds(clef_low=0.3, clef_high=0.85), history=False)
    res2 = PL.Pipeline(diff, cl, tmp_path / "b").run(tmp_path / "p", run_id="i2", scan_report=ScanReport())
    assert not any("INDEPENDENCE" in n for n in res2.notes)
