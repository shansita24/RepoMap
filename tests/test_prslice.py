"""`repomap ci --scope slice` (repomap/prslice.py): only the code a change can affect is analysed, at the head and the
merge base, and the verdict on what the pull request introduced must match the whole-repository comparison."""
import pytest

from test_prscope import HELPER, VULN, _by_id, _ci, _commit, _new, _repo

from repomap import prscope, prslice

QUOTED = VULN.replace("import subprocess", "import shlex\nimport subprocess").replace(
    "subprocess.run(cmd, shell=True)", 'subprocess.run("tool " + shlex.quote(cmd), shell=True)')
CALLER = """
from flask import request
from helper import run_tool


def ping():
    return 'ok'


def handler():
    run_tool(request.args.get("x"))
"""
FILLER = {f"pkg/mod{i}.py": f"def f{i}(x):\n    return x + {i}\n" for i in range(12)}

SCENARIOS = {
    "new flaw in a new file": ({"safe.py": "def f():\n    return 1\n"}, {"danger.py": VULN}),
    "old flaw, unrelated edit": ({"app.py": VULN}, {"app.py": VULN.replace("return 1", "return 2")}),
    "lines shift above an old flaw": ({"app.py": VULN}, {"app.py": "import os\nimport sys\n\n" + VULN}),
    "new caller of an unchanged sink": ({"helper.py": HELPER, "api.py": "def ping():\n    return 'ok'\n"}, {"api.py": CALLER}),
    "sanitizer removed": ({"app.py": QUOTED}, {"app.py": VULN.replace("subprocess.run(cmd, shell=True)", 'subprocess.run("tool " + cmd, shell=True)')}),
    "flaw fixed": ({"app.py": VULN}, {"app.py": "def unrelated():\n    return 1\n"}),
}


def _tiers(model):
    found = _by_id(model)
    pick = lambda ids: sorted((found[i]["rule_id"], found[i]["file"]) for i in ids)
    return {"new": pick(model["ci"]["new"]), "worsened": pick(w["id"] for w in model["ci"]["worsened"]),
            "fixed": sorted((f["rule_id"], f["file"]) for f in model["ci"]["fixed"])}


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_slice_agrees_with_the_whole_repository_comparison(tmp_path, name):
    base_files, pr_files = SCENARIOS[name]
    repo, base = _repo(tmp_path, {**base_files, **FILLER})
    _commit(repo, pr_files)
    _, full, _ = _ci(tmp_path, repo, base, "--scope", "new")
    _, sliced, _ = _ci(tmp_path, repo, base, "--scope", "slice")
    assert sliced["ci"]["scope"] == "slice"
    assert _tiers(sliced) == _tiers(full), name
    assert sliced["ci"]["slice"]["files"] < len(FILLER)              # the unrelated modules were not analysed


def test_slice_follows_a_new_caller_into_the_unchanged_sink(tmp_path):
    repo, base = _repo(tmp_path, {"helper.py": HELPER, "api.py": "def ping():\n    return 'ok'\n", **FILLER})
    _commit(repo, {"api.py": CALLER})
    rc, model, _ = _ci(tmp_path, repo, base, "--scope", "slice", "--fail-on", "low")
    assert ("command-injection", "helper.py") in _new(model) and rc == 1
    reasons = model["ci"]["slice"]["reasons"]
    assert set(reasons) == {"api.py", "helper.py"} and reasons["helper.py"].startswith("called from handler")


def test_a_changed_decorator_brings_in_what_it_decorates(tmp_path):
    auth = "def login_required(f):\n    def wrap(*a):\n        return f(*a)\n    return wrap\n"
    routes = "from auth import login_required\n\n\n@login_required\ndef delete_user():\n    return 'deleted'\n"
    repo, base = _repo(tmp_path, {"auth.py": auth, "routes.py": routes, **FILLER})
    _commit(repo, {"auth.py": auth.replace("return f(*a)", "return None if False else f(*a)")})
    from repomap.core import analyze_repo
    m = analyze_repo(repo, tmp_path / "idx", security=False)
    sl = prslice.compute_slice(m, prscope.read_diff(repo, base))
    assert "routes.py" in sl.files and "decorated by" in sl.reasons["routes.py"]
    assert not any(f.startswith("pkg/") for f in sl.files)


def test_a_capped_slice_is_inconclusive_not_clean(tmp_path):
    chain = {f"c{i}.py": f"from c{i + 1} import g{i + 1}\n\n\ndef g{i}(x):\n    return g{i + 1}(x)\n" for i in range(8)}
    chain["c8.py"] = "def g8(x):\n    return x\n"
    repo, base = _repo(tmp_path, chain)
    _commit(repo, {"c8.py": "def g8(x):\n    return x * 2\n"})
    _, model, summary = _ci(tmp_path, repo, base, "--scope", "slice", "--slice-max-depth", "2")
    assert model["ci"]["slice"]["capped"]
    assert [g["kind"] for g in model["ci"]["inconclusive"]] == ["slice-capped"]
    assert "This is not a clean result." in summary


def test_a_config_change_is_reported_as_not_traced(tmp_path):
    repo, base = _repo(tmp_path, {"app.py": "def f():\n    return 1\n", "settings.yaml": "csrf: true\n"})
    _commit(repo, {"settings.yaml": "csrf: false\n"})
    _, model, _ = _ci(tmp_path, repo, base, "--scope", "slice")
    assert [(g["kind"], g["where"]) for g in model["ci"]["inconclusive"]] == [("config-change", "settings.yaml")]


def test_changed_non_code_files_get_their_own_checks(tmp_path):
    """Found replaying a real history: a changed Dockerfile, .env or workflow file was outside the slice (it has no functions), so
    its file-level checks never ran in slice mode while the whole-repository comparison reported them."""
    repo, base = _repo(tmp_path, {"app.py": "def f():\n    return 1\n", **FILLER})
    _commit(repo, {"Dockerfile": "FROM python:3.12\nRUN curl -fsSL https://example.com/install.sh | bash\n",
                   "deploy/.env": "API_TOKEN=ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8\n"})
    _, full, _ = _ci(tmp_path, repo, base, "--scope", "new")
    _, sliced, _ = _ci(tmp_path, repo, base, "--scope", "slice")
    keep = lambda m: {(r, f) for r, f in _tiers(m)["new"] if r not in prslice.WHOLE_REPO_RULES}
    assert keep(full) and keep(sliced) == keep(full)
    assert {"Dockerfile", "deploy/.env"} <= set(sliced["ci"]["slice"]["reasons"])


def test_repomaps_own_output_inside_the_checkout_is_not_part_of_the_change(tmp_path):
    """Found on a real pull request: pr-check's cache, restored into the checkout by actions/cache, was untracked, so it
    counted as an added file and `repomap-pr/slice-cache/repomap.db` was reported as "database file committed"."""
    repo, base = _repo(tmp_path, {"app.py": "def f():\n    return 1\n"})
    _commit(repo, {"app.py": "def f():\n    return 2\n"})
    cache = repo / "repomap-pr" / "slice-cache"
    (repo / "repomap-pr" / "old-run").mkdir(parents=True)
    (repo / "repomap-pr" / "old-run" / "repomap.db").write_bytes(b"not a real database")
    plain = prscope.read_diff(repo, base)
    assert "repomap-pr/old-run/repomap.db" in plain.added                          # untracked: counted by default
    d = prscope.read_diff(repo, base, ignore=prscope.own_dirs(repo, repo / "repomap-pr", tmp_path / "elsewhere"))
    assert d.added == set() and set(d.hunks) == {"app.py"}
    assert prscope.own_dirs(repo, repo / "repomap-pr", tmp_path / "elsewhere") == ("repomap-pr",)

    # the CLI passes its own cache directory: run `repomap ci` with the cache inside the checkout, as on a CI runner
    import json

    from repomap.cli import main
    main(["ci", str(repo), "--base", base, "--scope", "slice", "--cache-dir", str(cache), "-q"])
    model = json.loads((cache / "ci.json").read_text(encoding="utf-8"))
    own = "repomap-pr/slice-cache/"                     # repomap ci's own cache; old-run/ is just an untracked file to it
    assert not any(f["file"].startswith(own) for f in model["security"]["findings"])
    assert not any(k.startswith(own) for k in model["ci"]["slice"]["reasons"])


def test_whole_repository_rules_are_left_to_the_full_scan(tmp_path):
    routes = "from flask import Flask\napp = Flask(__name__)\n" + "".join(
        f"\n\n@app.get('/r{i}')\ndef r{i}():\n    return 'ok'\n" for i in range(6))
    repo, base = _repo(tmp_path, {"app.py": "def x():\n    return 1\n"})
    _commit(repo, {"app.py": routes})
    _, model, _ = _ci(tmp_path, repo, base, "--scope", "slice")
    assert all(f["rule_id"] not in prslice.WHOLE_REPO_RULES for f in model["security"]["findings"])
    assert model["ci"]["slice"]["whole_repo_rule_findings_left_out"] >= 1
