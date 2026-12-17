"""`FileAnalysis.dedupe_symbol_ids` — distinct symbols that hash to the same
id must be disambiguated so indexing never trips the symbols(repo_id, id)
primary key.

A symbol id is make_id("sym", file, kind, qualified_name, line). Minified /
single-line sources (e.g. a bundled `.js`) make a tree-sitter grammar report
many unqualified members on line 1, so several genuinely different symbols
collide on all four inputs. The dedupe pass keeps the first occurrence's id
(so existing references still resolve) and re-hashes the rest, deterministically.
"""
from __future__ import annotations

from repomap.model import FileAnalysis, Symbol


def _sym(file: str, qual: str, kind: str = "method", line: int = 1) -> Symbol:
    return Symbol(name=qual.split(".")[-1], qualified_name=qual, kind=kind,
                  language="javascript", file=file, line=line, end_line=line).finalize()


def _fa(*symbols: Symbol) -> FileAnalysis:
    return FileAnalysis(
        path="static/app.js", language="javascript", analyzer="tree-sitter",
        analyzer_version=1, status="analyzed", sha256="x", size=1, lines=1,
        symbols=list(symbols),
    )


def test_colliding_symbol_ids_are_made_unique():
    # three distinct methods all reported as `connectedCallback` on line 1,
    # exactly the minified-bundle shape that crashed a real scan.
    a = _sym("static/app.js", "connectedCallback")
    b = _sym("static/app.js", "connectedCallback")
    c = _sym("static/app.js", "connectedCallback")
    assert a.id == b.id == c.id  # same inputs -> same make_id

    fa = _fa(a, b, c)
    fa.dedupe_symbol_ids()
    ids = [s.id for s in fa.symbols]
    assert len(set(ids)) == 3, ids


def test_first_occurrence_keeps_its_id():
    a = _sym("static/app.js", "render")
    original = a.id
    b = _sym("static/app.js", "render")
    fa = _fa(a, b)
    fa.dedupe_symbol_ids()
    assert fa.symbols[0].id == original
    assert fa.symbols[1].id != original


def test_non_colliding_ids_are_untouched():
    a = _sym("static/app.js", "render")
    b = _sym("static/app.js", "update")
    ids_before = [a.id, b.id]
    fa = _fa(a, b)
    fa.dedupe_symbol_ids()
    assert [s.id for s in fa.symbols] == ids_before


def test_dedupe_is_deterministic():
    def build():
        fa = _fa(*[_sym("static/app.js", "cb") for _ in range(4)])
        fa.dedupe_symbol_ids()
        return [s.id for s in fa.symbols]

    assert build() == build()
