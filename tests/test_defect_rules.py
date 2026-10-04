"""defect_rules.py and docker_rules.py: each rule fires on its shape and stays quiet on the near-misses."""
from pathlib import Path

import pytest

from repomap import docker_rules
from repomap.defect_rules import scan


def _scan(tmp_path: Path, files: dict[str, str]):
    for rel, body in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
    return scan(tmp_path, list(files))


def _ids(findings):
    return sorted((f.rule_id, f.line) for f in findings)








# -- swallowed-exception --------------------------------------------------------------------

def test_exception_swallowed_around_a_database_call(tmp_path):
    fs = _scan(tmp_path, {"d.py": (
        "def log_attempt(uid):\n    try:\n        db.log_exploit_attempt(uid)\n"
        "    except Exception:\n        pass\n")})
    assert _ids(fs) == [("swallowed-exception", 4)]


def test_swallowed_exception_around_harmless_code_is_not_reported(tmp_path):
    assert _scan(tmp_path, {"d.py": (
        "def f(s):\n    try:\n        n = int(s)\n    except Exception:\n        pass\n")}) == []


def test_handled_exception_is_not_swallowed(tmp_path):
    assert _scan(tmp_path, {"d.py": (
        "try:\n    db.commit()\nexcept Exception:\n    logger.exception('x')\n")}) == []


def test_js_empty_catch_after_a_sensitive_call(tmp_path):
    fs = _scan(tmp_path, {"a.js": "try { await fetch(url); await verifyToken(t); } catch {}\n"})
    assert [f.rule_id for f in fs] == ["swallowed-exception"]


# -- CORS -----------------------------------------------------------------------------------

def test_cors_wildcard_with_credentials(tmp_path):
    fs = _scan(tmp_path, {"app.py": (
        "app.add_middleware(\n    CORSMiddleware,\n    allow_origins=[\"*\"],\n"
        "    allow_credentials=True,\n    allow_methods=[\"*\"],\n)\n")})
    assert [f.rule_id for f in fs] == ["cors-credentials-wildcard"]
