"""Tier-C precise overlay.

The SCIP protobuf reader and the ingestion logic are tested against a
hand-encoded ``index.scip`` (no external indexer needed). A real-indexer test
runs only when ``scip-python`` is installed.
"""
from __future__ import annotations

import shutil

import pytest

from repomap import _scip_proto as P
from repomap._scip_proto import (ROLE_DEFINITION, ROLE_IMPORT, descriptor_name,
                                 parse_index)
from repomap.scip import ScipResult, _ingest


# -- encoder helpers (mirror the subset the reader understands) -------------

def _occ(rng, symbol, roles=0, enclosing=None):
    b = P.enc_packed_varints(1, rng) + P.enc_field_str(2, symbol) \
        + P.enc_field_varint(3, roles)
    if enclosing:
        b += P.enc_packed_varints(9, enclosing)
    return b


def _sym_info(symbol, kind, name):
    return P.enc_field_str(1, symbol) + P.enc_field_varint(5, kind) \
        + P.enc_field_str(6, name)


def _document(path, language, occs, syms):
    b = P.enc_field_str(1, path) + P.enc_field_str(4, language)
    for o in occs:
        b += P.enc_field_bytes(2, o)
    for s in syms:
        b += P.enc_field_bytes(3, s)
    return b


def _index(docs, root="/repo"):
    meta = P.enc_field_str(3, root) + P.enc_field_bytes(2, P.enc_field_str(1, "scip-test"))
    b = P.enc_field_bytes(1, meta)
    for d in docs:
        b += P.enc_field_bytes(2, d)
    return b


GREET = "scip-python python pkg 1.0.0 app/greet()."
MAIN = "scip-python python pkg 1.0.0 app/main()."
OSJOIN = "scip-python python os 3.11 os/path/join()."


def _sample() -> bytes:
    occs = [
        _occ([0, 0, 15], OSJOIN, ROLE_IMPORT),
        _occ([2, 4, 9], GREET, ROLE_DEFINITION, enclosing=[2, 0, 3, 0]),
        _occ([5, 4, 8], MAIN, ROLE_DEFINITION, enclosing=[5, 0, 7, 0]),
        _occ([6, 8, 13], GREET, 0),                       # call greet() inside main
    ]
    syms = [_sym_info(GREET, 17, "greet"), _sym_info(MAIN, 17, "main")]
    return _index([_document("app.py", "python", occs, syms)])


# -- reader ---------------------------------------------------------------

def test_parse_index_roundtrip():
    idx = parse_index(_sample())
    assert idx.project_root == "/repo" and idx.tool_name == "scip-test"
    assert len(idx.documents) == 1
    doc = idx.documents[0]
    assert doc.relative_path == "app.py" and doc.language == "python"
    assert len(doc.occurrences) == 4 and len(doc.symbols) == 2
    imp = [o for o in doc.occurrences if o.is_import()]
    assert len(imp) == 1 and imp[0].symbol == OSJOIN


def test_descriptor_name():
    assert descriptor_name(GREET) == "app.greet"
    assert descriptor_name(OSJOIN) == "os.path.join"
    assert descriptor_name("local 4") is None
    assert descriptor_name("") is None


# -- ingestion ----------------------------------------------------------

def test_ingest_symbols_calls_imports():
    res = ScipResult()
    _ingest(parse_index(_sample()), res)

    syms = {s.qualified_name: s for s in res.symbols}
    assert syms["app.greet"].kind == "function"
    assert syms["app.main"].file == "app.py" and syms["app.main"].line == 6

    assert len(res.calls) == 1
    c = res.calls[0]
    assert (c.caller, c.callee) == ("app.main", "app.greet")
    assert c.callee_file == "app.py" and c.line == 7

    assert len(res.imports) == 1
    assert res.imports[0].module == "os.path.join"


def test_ingest_dedups_calls():
    idx = parse_index(_sample())
    res = ScipResult()
    _ingest(idx, res)
    _ingest(idx, res)          # same doc twice
    # symbols accumulate, but identical (file,line,caller,callee) call edges don't
    assert len(res.calls) == 1


# -- real indexer (skipped unless installed) --------------------------

@pytest.mark.skipif(not shutil.which("scip-python"), reason="scip-python not installed")
def test_scip_python_end_to_end(tmp_path):
    from repomap.scip import run as run_scip
    (tmp_path / "m.py").write_text("def a():\n    return 1\n\ndef b():\n    return a()\n")
    res = run_scip(tmp_path, {"python"})
    assert "scip-python" in res.indexers
    assert any(s.qualified_name.endswith("a") for s in res.symbols)
