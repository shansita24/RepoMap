"""Static ReDoS analysis: super-linear shapes are found, linear ones are left alone."""
from pathlib import Path

import pytest

from repomap.redos import analyze, scan


def _worst(pattern):
    issues = analyze(pattern)
    if not issues:
        return None
    if any(i.kind == "exponential" for i in issues):
        return "exponential"
    return f"poly{max(i.degree for i in issues)}"


@pytest.mark.parametrize("pattern,expected", [
    # exponential
    ("(a+)+", "exponential"),
    ("(a*)*", "exponential"),
    (r"(\w+\s?)*", "exponential"),
    (r"(\d+)*x", "exponential"),
    (r"(\w|\d)+", "exponential"),
    (r"^(([a-z])+.)+[A-Z]([a-z])+$", "exponential"),
    # polynomial, degree >= 3 (the anything-llm thinking-tag regex)
    (r"<k\s*(?:[^>]*?)?\s*>[\s\S]*?<\/k\s*(?:[^>]*?)?>", "poly3"),
    ("x*x*x*y", "poly3"),
    # linear / not reported
    ("^(a|b)+$", None),
    (r"(?:\d+,)*\d+", None),                 # a mandatory delimiter inside the loop
    (r"\d+,\d+", None),
    ("(.*)foo", None),
    ("a.*b.*c", None),                       # unbounded atoms separated by literals
    (r"^\s*(.*?)\s*$", None),                # the trim regex: quadratic at worst, below the bar
    (r"\s*\S*\s*", None),                    # disjoint classes
    (r"(?i)(reveal|show).*(api_key|secret)", None),
    ("(.|\\n)*", None),                      # `.` does not match \n: the alternatives are disjoint
    ("a?a?a?", None),                        # bounded
    (r"\[Http(Get|Post)\(\s*(?:\"([^\"]*)\")?\s*\)", None),           # optional group carries its own quotes
    (r"^\s*(?:-\s*)?(?:export\s+)?([A-Z]+)\s*=\s*(.*?)\s*$", None),   # literals delimit the optional groups
    (r"(?:^|\n)((?:\|[^\n]+\|(?:\n|$))+)", None),                     # each iteration ends in a newline
])
def test_pattern_shapes(pattern, expected):
    assert _worst(pattern) == expected


def test_possessive_and_lookaround_are_not_backtracking_hazards():
    assert analyze(r"(?=a+a+a+)b") == []
    assert analyze(r"a*+a*+a*+b") == []


def test_unparseable_patterns_are_ignored_not_fatal():
    assert analyze("(unclosed") == [] or isinstance(analyze("(unclosed"), list)
    assert analyze("[") == [] or isinstance(analyze("["), list)


def _repo(tmp_path: Path, files: dict[str, str]) -> Path:
    for rel, body in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
    return tmp_path


def test_scan_finds_js_literals_and_new_regexp_with_template_interpolation(tmp_path):
    repo = _repo(tmp_path, {
        "a.js": ("const KW = ['think', 'thought'];\n"
                 "const RX = new RegExp(\n"
                 "  KW.map((k) => `<${k}\\\\s*(?:[^>]*?)?\\\\s*>[\\\\s\\\\S]*?<\\\\/${k}\\\\s*(?:[^>]*?)?>`).join('|'),\n"
                 "  'gi');\n"
                 "const BAD = /(\\w+\\s?)*$/;\n"
                 "const OK = /^[a-z]+\\d+$/;\n"
                 "const url = a / b / c;\n"),
    })
    found = {(f.line, f.rule_id) for f in scan(repo, ["a.js"])}
    assert (2, "redos") in found            # the template-literal RegExp, reported at its `new RegExp(`
    assert (5, "redos") in found            # the literal
    assert not any(line in (6, 7) for line, _ in found)


def test_scan_finds_python_re_calls_raw_and_plain_strings(tmp_path):
    repo = _repo(tmp_path, {"m.py": ("import re\n"
                                     "A = re.compile(r'(a+)+$')\n"
                                     "B = re.search('(\\\\w+\\\\s?)*$', s)\n"
                                     "C = re.compile(r'^[a-z]+$')\n")})
    assert {f.line for f in scan(repo, ["m.py"])} == {2, 3}


def test_scan_skips_tests_and_names_the_limit_in_the_finding(tmp_path):
    repo = _repo(tmp_path, {"tests/test_x.py": "import re\nre.compile(r'(a+)+$')\n",
                            "src/x.py": "import re\nre.compile(r'(a+)+$')\n"})
    fs = scan(repo, ["tests/test_x.py", "src/x.py"])
    assert [f.file for f in fs] == ["src/x.py"]
    assert "not checked" in fs[0].reasoning and fs[0].cwe == "CWE-1333"
