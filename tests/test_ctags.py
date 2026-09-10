"""Tier-B breadth fallback (Universal Ctags).

The wire-format parsing and kind mapping are tested directly (no binary needed).
An end-to-end test runs only when a real Universal Ctags is on PATH.
"""
from __future__ import annotations

import shutil
import subprocess

import pytest

from repomap.analyzers import ctags as C
from repomap.analyzers.ctags import CtagsAnalyzer, _parse_tag_line, _to_symbol


def _has_universal_ctags() -> bool:
    path = shutil.which("ctags")
    if not path:
        return False
    try:
        out = subprocess.run([path, "--version"], capture_output=True, text=True,
                             timeout=10)
    except (OSError, subprocess.SubprocessError):
        return False
    return "Universal Ctags" in (out.stdout + out.stderr)


# -- pure mapping -------------------------------------------------------------

def test_kind_mapping_and_scope():
    s = _to_symbol(
        {"name": "connect", "kind": "method", "line": 12, "end": 20,
         "scope": "Net::Client", "signature": "(host, port)"},
        "lib/net.rb", "ruby")
    assert s.kind == "method"
    assert s.qualified_name == "Net.Client.connect"
    assert s.parent == "Net.Client"
    assert (s.line, s.end_line) == (12, 20)
    assert s.signature == "connect(host, port)"


def test_unmapped_kind_dropped():
    assert _to_symbol({"name": "x", "kind": "localvar", "line": 3}, "a.rb", "ruby") is None
    assert _to_symbol({"name": "", "kind": "function", "line": 3}, "a.rb", "ruby") is None


def test_private_visibility_heuristic():
    s = _to_symbol({"name": "_helper", "kind": "function", "line": 1}, "a.lua", "lua")
    assert s.visibility == "private"


def test_parse_plain_tag_line():
    line = 'greet\tsrc/main.rb\t/^def greet$/;"\tkind:method\tline:5\tscope:App\tend:7'
    d = _parse_tag_line(line)
    assert d["name"] == "greet" and d["kind"] == "method"
    assert d["line"] == 5 and d["end"] == 7 and d["scope"] == "App"


# -- analyze() with ctags mocked out ---------------------------------------

def test_analyze_uses_run_ctags(monkeypatch):
    monkeypatch.setattr(C, "_ctags_bin", lambda: "/usr/bin/ctags")
    monkeypatch.setattr(C, "_run_ctags", lambda *a, **k: [
        {"_type": "tag", "name": "Widget", "kind": "class", "line": 1, "end": 30},
        {"_type": "tag", "name": "render", "kind": "method", "line": 4, "end": 9,
         "scope": "Widget"},
        {"_type": "tag", "name": "TMP", "kind": "localvar", "line": 5},  # dropped
    ])
    fa = CtagsAnalyzer().analyze("ui/widget.kt", b"class Widget {}\n", "kotlin", "sha", 15)
    assert fa.status == "analyzed" and fa.analyzer == "ctags"
    names = {s.qualified_name: s.kind for s in fa.symbols}
    assert names == {"Widget": "class", "Widget.render": "method"}


def test_analyze_degrades_without_binary(monkeypatch):
    monkeypatch.setattr(C, "_ctags_bin", lambda: None)
    fa = CtagsAnalyzer().analyze("a.kt", b"class A", "kotlin", "sha", 7)
    assert fa.status == "unsupported" and fa.analyzer is None


def test_languages_empty_without_binary(monkeypatch):
    monkeypatch.setattr(C, "_ctags_bin", lambda: None)
    assert CtagsAnalyzer().languages() == set()


# -- real binary (skipped unless installed) --------------------------------

@pytest.mark.skipif(not _has_universal_ctags(), reason="Universal Ctags not installed")
def test_end_to_end_ruby(tmp_path):
    C._ctags_bin.cache_clear()
    C._has_json.cache_clear()
    src = b"module Acme\n  class Greeter\n    def hello(name)\n      name\n    end\n  end\nend\n"
    fa = CtagsAnalyzer().analyze("greeter.rb", src, "ruby", "sha", len(src))
    assert fa.status == "analyzed"
    quals = {s.qualified_name for s in fa.symbols}
    assert any(q.endswith("Greeter") for q in quals)
    assert any("hello" in q for q in quals)
