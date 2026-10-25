"""A guard present at the merge base and gone at the head is reported as worsened, even when no rule fires on the head
alone (prscope.removed_controls). Covers `repomap ci --scope new`, `--scope slice` and the pr-check comment."""
import pytest

from test_prscope import _by_id, _ci, _commit, _repo

from repomap import pr_check, prscope

GUARDED = """
from flask import Flask
from flask_login import login_required

app = Flask(__name__)


@app.post('/users/<id>/delete')
@login_required
def delete_user(id):
    return 'deleted'


@app.get('/health')
def health():
    return 'ok'
"""
UNGUARDED = GUARDED.replace("@login_required\n", "")


@pytest.mark.parametrize("scope", ["new", "slice"])
def test_removing_login_required_is_reported_and_gates(tmp_path, scope):
    repo, base = _repo(tmp_path, {"app.py": GUARDED})
    _commit(repo, {"app.py": UNGUARDED})
    rc, model, summary = _ci(tmp_path, repo, base, "--scope", scope, "--fail-on", "high")
    found = _by_id(model)
    removed = [found[w["id"]] for w in model["ci"]["worsened"]]
    assert [(f["rule_id"], f["endpoint"], f["cwe"]) for f in removed] == [("security-control-removed", "POST /users/<id>/delete", "CWE-306")]
    assert "login_required" in model["ci"]["worsened"][0]["reason"]
    assert rc == 1 and "Authentication check removed" in summary


def test_an_unchanged_guard_and_a_never_guarded_route_are_not_reported(tmp_path):
    repo, base = _repo(tmp_path, {"app.py": GUARDED})
    _commit(repo, {"app.py": GUARDED.replace("return 'ok'", "return 'fine'")})
    _, model, _ = _ci(tmp_path, repo, base)
    assert model["ci"]["worsened"] == []


def test_a_removed_route_is_not_a_removed_guard():
    base = {"security": {"auth_points": [{"endpoint": "POST /x", "kind": "authentication", "evidence": "@login_required", "file": "a.py", "line": 3}],
                         "endpoints": [{"method": "POST", "path": "/x", "file": "a.py", "line": 3}]}}
    head = {"security": {"auth_points": [], "endpoints": []}}
    assert prscope.removed_controls(head, base) == []


def test_the_pr_comment_leads_with_a_removed_check():
    notes = ["CONTROL REMOVED: app.py:7: at the merge base POST /users/<id>/delete was protected by `@login_required` (decorator); "
             "this pull request leaves it with no authentication guard"]
    text = pr_check._with_baseline("", notes)
    assert text.startswith("**Security check removed by this change (1):** app.py:7")
