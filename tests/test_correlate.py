"""Cross-finding correlation (repomap/correlate.py): a secret-shaped env var
the repo's own template leaks, read as `VAR || generate()` elsewhere — the
SR-01 shape (an LLM asked about the line in isolation concluded it was safe;
see docs/roadmap.md). Two independently-unremarkable facts, correlated.
"""
from __future__ import annotations

from pathlib import Path

from repomap.correlate import leaked_secret_kept_on_fallback


def _repo(tmp_path: Path, files: dict[str, str]) -> Path:
    repo = tmp_path / "repo"
    for name, body in files.items():
        p = repo / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
    return repo


def test_the_correlated_shape_fires_only_when_both_facts_hold(tmp_path):
    repo = _repo(tmp_path, {
        ".env.example": "JWT_SECRET=my-random-string-for-seeding\nSERVER_PORT=3001\n",
        "server/endpoints/system.js": (
            'await updateENV({\n  JWTSecret: process.env.JWT_SECRET || v4(),\n}, true);\n'),
    })
    out = leaked_secret_kept_on_fallback(repo)
    assert len(out) == 1
    f = out[0]
    assert f.rule_id == "leaked-secret-preferred-over-fresh"
    assert f.severity == "critical" and f.file == "server/endpoints/system.js" and f.line == 2
    assert "JWT_SECRET" in f.message and ".env.example" in f.message
    assert "my-random-string-for-seeding" not in f.message + " ".join(f.evidence)


def test_no_finding_when_the_template_never_leaked_that_variable(tmp_path):
    repo = _repo(tmp_path, {
        ".env.example": "JWT_SECRET=\n",     # commented/empty: not leaked
        "a.js": "const s = process.env.JWT_SECRET || v4();\n",
    })
    assert leaked_secret_kept_on_fallback(repo) == []


def test_no_finding_when_the_variable_is_not_secret_shaped(tmp_path):
    repo = _repo(tmp_path, {
        ".env.example": "SERVER_PORT=3001\n",
        "a.js": "const port = process.env.SERVER_PORT || getDefaultPort();\n",
    })
    assert leaked_secret_kept_on_fallback(repo) == []


def test_no_finding_when_the_fallback_is_a_literal_not_a_call(tmp_path):
    # a literal fallback is hardcoded-secret's job, not this rule's
    repo = _repo(tmp_path, {
        ".env.example": "JWT_SECRET=my-random-string-for-seeding\n",
        "a.js": 'const s = process.env.JWT_SECRET || "fallback-literal";\n',
    })
    assert leaked_secret_kept_on_fallback(repo) == []


def test_no_finding_when_the_call_site_generates_fresh_with_no_fallback_at_all(tmp_path):
    repo = _repo(tmp_path, {
        ".env.example": "JWT_SECRET=my-random-string-for-seeding\n",
        "a.js": "const s = v4(); // always fresh, no env read at all\n",
    })
    assert leaked_secret_kept_on_fallback(repo) == []


def test_python_or_fallback_shape(tmp_path):
    repo = _repo(tmp_path, {
        ".env.example": "SECRET_KEY=my-random-string-for-seeding\n",
        "app.py": 'import os, secrets\nkey = os.environ.get("SECRET_KEY") or secrets.token_hex(32)\n',
    })
    out = leaked_secret_kept_on_fallback(repo)
    assert len(out) == 1 and out[0].language == "python" and out[0].file == "app.py"


def test_template_and_example_files_are_not_scanned_as_call_sites(tmp_path):
    # a second template that happens to also assign the var via `||` (unlikely,
    # but the template-file glob must not treat itself as a call site)
    repo = _repo(tmp_path, {
        ".env.example": "JWT_SECRET=my-random-string-for-seeding\n",
        ".env.sample": 'JWT_SECRET=process.env.JWT_SECRET || v4()\n',
    })
    assert leaked_secret_kept_on_fallback(repo) == []


def test_non_prod_files_are_excluded(tmp_path):
    repo = _repo(tmp_path, {
        ".env.example": "JWT_SECRET=my-random-string-for-seeding\n",
        "__tests__/a.test.js": "const s = process.env.JWT_SECRET || v4();\n",
    })
    assert leaked_secret_kept_on_fallback(repo) == []


def test_secret_values_are_never_echoed_in_evidence_or_message(tmp_path):
    repo = _repo(tmp_path, {
        ".env.example": "SIG_KEY=super-secret-leaked-literal-value\n",
        "a.js": "const k = process.env.SIG_KEY || generateKey();\n",
    })
    out = leaked_secret_kept_on_fallback(repo)
    assert out and "super-secret-leaked-literal-value" not in (
        out[0].message + out[0].reasoning + " ".join(out[0].evidence))
