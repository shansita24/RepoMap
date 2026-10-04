"""Parser corners and rarely-hit branches of redos.py, defect_rules.py and docker_rules.py."""
from pathlib import Path

import pytest

from repomap import docker_rules, redos
from repomap.defect_rules import scan


def _scan(tmp_path: Path, files: dict[str, str]):
    for rel, body in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
    return scan(tmp_path, list(files))


# ---------------------------------------------------------------------------
# regex syntax the analyzer must read without choking
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("pattern,flagged", [
    (r"a{2,5}b{3,}c{4}", False),                     # counted quantifiers
    (r"a{,5}", False),
    (r"x{}y{,}", False),                             # not quantifiers in either dialect
    (r"\p{L}+\p{N}+\p{L}+", True),                   # unicode classes overlap: three unbounded atoms
    (r"\x41+\u0042+", False),
    (r"(a)\1+", False),
    (r"(?P<n>a+)(?P=n)", False),
    (r"(?<n>a+)\k<n>", False),
    (r"(?:a+)+", True),
    (r"(?>a+)+b", False),                            # atomic group: still a loop, but no re-entry into a+
    (r"(?i)(?:a+)+$", True),
    (r"(?i:a+)+$", True),
    (r"[\x41-\x5a]+[A-Z]+[\u0041-\u005a]+", True),   # ranges written with escapes
    (r"[^\s]+\s+[^\s]+", False),
    (r"[a-]+x+", False),
    (r"\bfoo\B\d+", False),
    (r"(?<=a)b+(?!c)", False),
])
def test_regex_syntax_is_parsed(pattern, flagged):
    assert bool(redos.analyze(pattern)) is flagged


def test_trailing_backslash_and_lone_brace_do_not_crash():
    for p in ("abc\\", "a{", "a{1", "[abc", "(?", "(?P<x"):
        assert isinstance(redos.analyze(p), list)


# ---------------------------------------------------------------------------
# finding regexes in source
# ---------------------------------------------------------------------------

def _regexes(src: str):
    return [p for _, p in redos._js_regexes(src)]


def test_js_scanner_ignores_comments_strings_division_and_finds_class_slashes():
    src = ("// /(a+)+$/ in a comment\n"
           "/* /(b+)+$/ in a block */\n"
           "const s = '/(c+)+$/';\n"
           "const t = `/(d+)+$/ ${x}`;\n"
           "const q = a / b / c;\n"
           "const r = /[/]+(e+)+$/;\n"
           "if (x) return /(f+)+$/.test(y);\n")
    assert _regexes(src) == ["[/]+(e+)+$", "(f+)+$"]


def test_js_regexp_constructor_needs_a_long_enough_literal_and_handles_escapes():
    src = ("new RegExp('ab');\n"                         # too short to analyse
           "new RegExp(\"(a+)+\\\\d$\");\n"
           "RegExp(`^(${x}+)+$`);\n"
           "new RegExp(variable);\n")
    assert _regexes(src) == ["(a+)+\\d$", "^(x+)+$"]


def test_python_scanner_handles_escaped_quotes_and_triple_quotes(tmp_path):
    src = ("import re\n"
           "A = re.compile('(a+)+\\\\\"x')\n"
           "B = re.compile('''(b+)+$''')\n"
           "C = re.sub(r'(c+)+$', '', s)\n"
           "D = re.compile(r'''unterminated\n")
    assert [p for _, p in redos._py_regexes(src)][:3] == ['(a+)+\\"x', "(b+)+$", "(c+)+$"]


def test_scan_skips_minified_huge_and_non_source_files(tmp_path):
    (tmp_path / "app.min.js").write_text("var x=/(a+)+$/;")
    (tmp_path / "big.js").write_text("var x=/(a+)+$/;" + "\n" * 700_000)
    (tmp_path / "notes.txt").write_text("/(a+)+$/")
    (tmp_path / "plain.js").write_text("const answer = 42;\n")
    assert redos.scan(tmp_path, ["app.min.js", "big.js", "notes.txt", "plain.js"]) == []


def test_one_finding_per_line_and_overlong_patterns_are_skipped(tmp_path):
    (tmp_path / "a.js").write_text("const a = /(x+)+$/, b = /(y+)+$/;\nconst c = new RegExp('" + "a" * 2100 + "');\n")
    fs = redos.scan(tmp_path, ["a.js"])
    assert [f.line for f in fs] == [1]


# ---------------------------------------------------------------------------
# defect_rules corners
# ---------------------------------------------------------------------------

def test_fail_open_ignores_error_shaped_first_values(tmp_path):
    assert _scan(tmp_path, {"a.py": (
        "err, msg = validate(x)\nif not err and msg:\n    raise E\n")}) == []


def test_unbounded_field_ignores_files_without_models_and_routes_without_a_def(tmp_path):
    assert _scan(tmp_path, {"a.py": "class Plain:\n    message: str\n"}) == []
    assert _scan(tmp_path, {"b.py": (
        "from pydantic import BaseModel\nclass Chat(BaseModel):\n    message: str\n\n"
        "@router.post('/x')\n" + "\n" * 8 + "async def far(request: Chat):\n    db.save(request.message)\n")}) == []


def test_swallowed_exception_needs_a_matching_try_at_the_same_indent(tmp_path):
    ok = _scan(tmp_path, {"a.py": (
        "def f():\n    try:\n\n        db.commit()\n\n    except Exception:\n        pass\n")})
    assert [f.rule_id for f in ok] == ["swallowed-exception"]
    assert _scan(tmp_path / "x", {"b.py": (
        "def f():\n    if x:\n        db.commit()\n    except_marker = 1\n")}) == []
    # a deeper-indented try that closes before the except belongs to something else
    assert _scan(tmp_path / "y", {"c.py": (
        "def f():\n    try:\n        db.commit()\n    finally:\n        x = 1\n"
        "    try:\n        n = int(s)\n    except Exception:\n        pass\n")}) == []


def test_js_empty_catch_without_a_sensitive_try_is_quiet(tmp_path):
    assert _scan(tmp_path, {"a.js": "try { JSON.parse(s); } catch {}\n"}) == []
    assert _scan(tmp_path / "x", {"b.js": "function f() {}\ncatch {}\n"}) == []


def test_flask_cors_with_credentials_and_no_origin_list(tmp_path):
    fs = _scan(tmp_path, {"app.py": ("from flask_cors import CORS\napp = Flask(__name__)\n"
                                     "CORS(app, supports_credentials=True)\n")})
    assert [f.rule_id for f in fs] == ["cors-credentials-wildcard"]
    assert _scan(tmp_path / "x", {"app.py": ("from flask_cors import CORS\n"
                                             "CORS(app, supports_credentials=True, origins=['https://a.example.com'])\n")}) == []


def test_jwt_expiry_expressions_that_do_not_parse_are_ignored(tmp_path):
    assert [f for f in _scan(tmp_path, {"a.js": "jwt.sign(p, s, { expiresIn: 60 * x * 24 });\n"})
            if f.rule_id == "jwt-long-lived-token"] == []


def test_health_handler_shapes(tmp_path):
    far = "@app.get('/health')\n" + "\n" * 6 + "def health():\n    return {'database': 'connected'}\n"
    assert _scan(tmp_path, {"a.py": far}) == []
    other_key = "@app.get('/health')\ndef health():\n    return {'version': 'connected'}\n"
    assert _scan(tmp_path / "x", {"b.py": other_key}) == []


# ---------------------------------------------------------------------------
# docker corners
# ---------------------------------------------------------------------------

def test_dockerfile_continuations_and_missing_from():
    text = "FROM python:3.11\nRUN apt-get update && \\\n    apt-get install -y curl\nCMD [\"python\", \"app.py\"]\n"
    fs = docker_rules.docker_user("Dockerfile", text)
    assert [f.line for f in fs] == [1]
    assert docker_rules.docker_user("Dockerfile", "RUN echo hi\nCMD [\"x\"]\n") == []
    assert docker_rules.docker_user("Dockerfile", "# FROM python\nFROM python:3\n") == []        # no CMD: build stage


def test_compose_port_forms_ranges_and_non_service_sections():
    text = ("version: '3'\nnetworks:\n  front:\n    driver: bridge\nservices:\n  db:\n    image: postgres:15\n"
            "    ports:\n      - 5432\n      - \"6000-6005:5432\"\n      - \"nonsense\"\n"
            "volumes:\n  data: {}\n")
    fs = docker_rules.compose_ports("docker-compose.yml", text)
    assert [f.line for f in fs] == [9, 10]
    assert docker_rules.compose_ports("c.yml", "services:\n") == []
    assert docker_rules.compose_ports("c.yml", "image: x\nports:\n  - 5432:5432\n") == []         # no `services:`
