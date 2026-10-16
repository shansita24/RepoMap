"""Detection-coverage work: the labelled fixture harness (`repomap eval coverage`) and the detectors it drove.

The harness itself is tested here on the native engine only (fast, offline). Every positive fixture must be detected and no safe variant may
be: a regression in any detector fails this test with the case id, which is the point of having labelled fixtures.
"""
from __future__ import annotations

import json
import subprocess
import tempfile
from pathlib import Path

import pytest

from repomap import coverage_eval as CE
from repomap.core import analyze_repo

FIXTURES = Path(__file__).parent / "fixtures" / "coverage"


def _scan(files: dict[str, str], *, git: bool = False) -> list[dict]:
    root = Path(tempfile.mkdtemp())
    for name, text in files.items():
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    if git:
        subprocess.run(["git", "-C", str(root), "init", "-q"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(root), "add", "-A"], check=True, capture_output=True)
    return analyze_repo(root, Path(tempfile.mkdtemp()), security=True, use_cache=False)["security"]["findings"]


def _rules(findings: list[dict]) -> set[str]:
    return {f["rule_id"] for f in findings}


def _serious(findings: list[dict], rule: str) -> bool:
    """The rule fired at more than the demoted level a recognised sanitiser leaves it at (a sanitised flow is kept, as low/0.3)."""
    return any(f["rule_id"] == rule and f["severity"] in ("medium", "high", "critical") for f in findings)


# ---------------------------------------------------------------------------
# the harness
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def native_run():
    return CE.run(FIXTURES, external=False)


def test_every_positive_fixture_is_detected_and_no_safe_variant_is(native_run):
    assert native_run["false_positives"] == [], native_run["false_positives"]
    assert native_run["scanner_errors"] == []
    missed = [m for m in native_run["missed"]]
    # the only positives the native engine is allowed to miss are IaC cases that Checkov (an external engine, covered by the full run) owns
    assert set(missed) <= {"K8S-001"}, missed
    assert native_run["recall"] >= 0.95


def test_report_names_recall_categories_and_responsible_detector(native_run):
    text = CE.format_report(native_run)
    for needle in ("Detection Coverage", "Recall:", "By category:", "repository-hygiene", "False positives on safe variants", "Per case"):
        assert needle in text
    assert any(c["id"] == "HYG-006" and "private-key-file-committed" in " ".join(c["detectors"]) for c in native_run["cases"])


def test_a_crashing_detector_is_reported_not_silently_zero(monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("detector exploded")
    monkeypatch.setattr(CE, "detect", boom)
    m = CE.run(FIXTURES, external=False, only={"SQLI-001"})
    assert m["detected"] == 0 and m["scanner_errors"] and "detector exploded" in m["scanner_errors"][0]["error"]
    assert "DETECTOR ERROR" in m["cases"][0]["note"]


def test_manifest_labels_are_well_formed():
    cases = json.loads((FIXTURES / "manifest.json").read_text("utf-8"))["cases"]
    ids = [c["id"] for c in cases]
    assert len(ids) == len(set(ids))
    for c in cases:
        assert (FIXTURES / c["id"]).is_dir(), c["id"]
        assert c["category"] and c["match"] and isinstance(c["expected"], bool)
    assert sum(c["expected"] for c in cases) >= 25 and sum(not c["expected"] for c in cases) >= 10


# ---------------------------------------------------------------------------
# SQL injection: a placeholder is not parameterisation when the value is spliced into the string
# ---------------------------------------------------------------------------

PY_FLASK = "from flask import Flask, request\nimport sqlite3\napp = Flask(__name__)\n\n@app.route('/u')\ndef u():\n    name = request.args['name']\n    cur = sqlite3.connect('x.db').cursor()\n"


@pytest.mark.parametrize("call", [
    "    cur.execute(\"SELECT * FROM t WHERE n = '%s'\" % name)\n",
    "    cur.execute(\"SELECT * FROM t WHERE n = '{}'\".format(name))\n",
    "    cur.execute(f\"SELECT * FROM t WHERE n = '{name}'\")\n",
    "    q = \"SELECT * FROM t WHERE n = '%s'\" % name\n    cur.execute(q)\n",
])
def test_percent_format_format_and_fstring_queries_are_not_treated_as_parameterised(call):
    assert _serious(_scan({"app.py": PY_FLASK + call + "    return 'x'\n"}), "sqli")


@pytest.mark.parametrize("call", [
    "    cur.execute(\"SELECT * FROM t WHERE n = %s\", (name,))\n",
    "    cur.execute(\"SELECT * FROM t WHERE n = ?\", (name,))\n",
])
def test_genuinely_parameterised_queries_still_count_as_sanitised(call):
    assert not _serious(_scan({"app.py": PY_FLASK + call + "    return 'x'\n"}), "sqli")


# ---------------------------------------------------------------------------
# reflected XSS through a response body
# ---------------------------------------------------------------------------

def test_tainted_value_spliced_into_html_sent_with_res_send_is_xss():
    js = "const app = require('express')();\napp.get('/h', (req, res) => {\n  res.send('<p>' + req.query.q + '</p>');\n});\n"
    assert _serious(_scan({"server.js": js}), "xss")


def test_res_send_of_json_or_of_a_non_markup_string_is_not_xss():
    js = ("const app = require('express')();\napp.get('/j', (req, res) => {\n  res.send(req.query.q);\n});\n"
          "app.get('/k', (req, res) => {\n  res.send({ q: req.query.q });\n});\n")
    assert not _serious(_scan({"server.js": js}), "xss")


def test_escaped_value_in_html_is_demoted():
    js = "const app = require('express')();\napp.get('/h', (req, res) => {\n  res.send('<p>' + escapeHtml(req.query.q) + '</p>');\n});\n"
    assert not _serious(_scan({"server.js": js}), "xss")


def test_destructured_child_process_exec_is_command_injection_not_generic_eval():
    js = "const { exec } = require('child_process');\nconst app = require('express')();\napp.get('/ls', (req, res) => {\n  exec('ls ' + req.query.d, () => {});\n});\n"
    assert "command-injection" in _rules(_scan({"server.js": js}))


# ---------------------------------------------------------------------------
# access control
# ---------------------------------------------------------------------------

AUTHED = "from flask import Flask, jsonify\nfrom flask_login import login_required, current_user\nfrom models import Order\napp = Flask(__name__)\n\n"


def test_authenticated_lookup_by_id_with_no_ownership_check_is_an_idor_lead():
    src = AUTHED + "@app.route('/orders/<int:order_id>')\n@login_required\ndef get_order(order_id):\n    return jsonify(Order.query.get(order_id).to_dict())\n"
    f = [x for x in _scan({"app.py": src}) if x["rule_id"] == "idor-missing-ownership-check"]
    assert len(f) == 1 and f[0]["cwe"] == "CWE-639" and f[0]["severity"] == "medium" and f[0]["confidence"] < 0.5


@pytest.mark.parametrize("body", [
    "    o = Order.query.get(order_id)\n    if o.user_id != current_user.id:\n        abort(403)\n    return jsonify(o.to_dict())\n",
    "    return jsonify(Order.query.filter_by(id=order_id, owner=current_user).first().to_dict())\n",
])
def test_an_ownership_comparison_or_scoped_lookup_silences_the_idor_lead(body):
    src = AUTHED + "@app.route('/orders/<int:order_id>')\n@login_required\ndef get_order(order_id):\n" + body
    assert "idor-missing-ownership-check" not in _rules(_scan({"app.py": src}))


def test_an_unauthenticated_lookup_is_not_called_idor():
    src = AUTHED + "@app.route('/orders/<int:order_id>')\ndef get_order(order_id):\n    return jsonify(Order.query.get(order_id).to_dict())\n"
    assert "idor-missing-ownership-check" not in _rules(_scan({"app.py": src}))


def test_privileged_route_without_a_guard_is_flagged_only_when_siblings_are_guarded():
    guarded = ("from flask import Flask\nfrom flask_login import login_required\napp = Flask(__name__)\n\n@app.route('/me')\n@login_required\ndef me():\n    return 'm'\n\n"
               "@app.route('/admin/purge_users')\ndef purge():\n    return 'x'\n")
    assert "privileged-route-unguarded" in _rules(_scan({"app.py": guarded}))
    no_convention = "from flask import Flask\napp = Flask(__name__)\n\n@app.route('/admin/purge_users')\ndef purge():\n    return 'x'\n"
    assert "privileged-route-unguarded" not in _rules(_scan({"app.py": no_convention}))
    ordinary = guarded.replace("/admin/purge_users", "/public/about")
    assert "privileged-route-unguarded" not in _rules(_scan({"app.py": ordinary}))
