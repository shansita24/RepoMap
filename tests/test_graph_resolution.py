"""`graph._resolve_calls` — cross-file call resolution must never conflate
two different files' same-named functions. Python's own __qualname__
convention (mirrored by the analyzers) doesn't include the module, so a
top-level `chat()` in one file and a top-level `chat()` in an unrelated file
share the exact same qualified_name. Resolution must pick the right one
using the caller's own import graph, and say "ambiguous" rather than guess
when it can't.
"""
from __future__ import annotations

from repomap.graph import build
from repomap.model import Call, FileAnalysis, Import, Symbol


def _fa(path: str, *, symbols=(), imports=(), calls=()) -> FileAnalysis:
    return FileAnalysis(
        path=path, language="python", analyzer="python-ast", analyzer_version=1,
        status="analyzed", sha256="x", size=1, lines=1,
        symbols=list(symbols), imports=list(imports), calls=list(calls),
    )


def _fn(file: str, qual: str, line: int = 1) -> Symbol:
    return Symbol(name=qual.split(".")[-1], qualified_name=qual, kind="function",
                  language="python", file=file, line=line, end_line=line).finalize()


def _call(file: str, expr: str, caller: str | None, line: int = 5) -> Call:
    return Call(file=file, language="python", callee_expr=expr,
                callee_name=expr.split(".")[-1], line=line, caller=caller).finalize()


def test_same_qualname_in_two_files_resolves_via_the_caller_own_import():
    # a.py imports b.py (and only b.py) and calls a bare `target()` -- both
    # b.py and c.py define a top-level `target`, but only b.py is reachable
    # from a.py's own imports.
    a = _fa("a.py", calls=[_call("a.py", "target", caller="<module>:a.py")],
            imports=[Import(file="a.py", language="python", raw="from b import target",
                            module="b", names=["target"]).finalize()])
    b = _fa("b.py", symbols=[_fn("b.py", "target")])
    c = _fa("c.py", symbols=[_fn("c.py", "target")])

    build([a, b, c])

    call = a.calls[0]
    assert call.status == "resolved"
    assert call.callee_file == "b.py"


def test_same_qualname_with_no_import_link_is_ambiguous_not_guessed():
    # a.py calls a bare `target()` but imports neither b.py nor c.py, both of
    # which define a top-level `target`. There is nothing to disambiguate
    # with, so this must be reported honestly rather than picked arbitrarily.
    a = _fa("a.py", calls=[_call("a.py", "target", caller="<module>:a.py")])
    b = _fa("b.py", symbols=[_fn("b.py", "target")])
    c = _fa("c.py", symbols=[_fn("c.py", "target")])

    build([a, b, c])

    assert a.calls[0].status == "ambiguous"
    assert a.calls[0].callee_file is None


def test_unique_qualname_still_resolves_without_needing_reachability():
    a = _fa("a.py", calls=[_call("a.py", "only_one", caller="<module>:a.py")])
    b = _fa("b.py", symbols=[_fn("b.py", "only_one")])

    build([a, b])

    assert a.calls[0].status == "resolved"
    assert a.calls[0].callee_file == "b.py"


def test_suffix_match_is_on_whole_segments_only():
    # step 2 of resolution: `obj.Cart.total` must reach `shop.Cart.total`; `obj.art.total` must not, although
    # "art.total" is a raw suffix of it (the tail index replaced a scan of every name with
    # `q.endswith("." + suffix)`; same contract)
    lib = _fa("lib.py", symbols=[_fn("lib.py", "shop.Cart.total")])
    app = _fa("app.py", calls=[_call("app.py", "obj.Cart.total", caller="main"),
                               _call("app.py", "obj.art.total", caller="main", line=6)])
    build([lib, app])
    whole, partial = app.calls
    assert (whole.status, whole.callee_symbol) == ("resolved", "shop.Cart.total")
    assert partial.status != "resolved"


def test_suffix_match_with_two_candidates_is_not_resolved():
    lib = _fa("lib.py", symbols=[_fn("lib.py", "a.Cart.total"), _fn("lib.py", "b.Cart.total", line=9)])
    app = _fa("app.py", calls=[_call("app.py", "x.Cart.total", caller="main")])
    build([lib, app])
    assert app.calls[0].status != "resolved"


def test_a_call_through_an_imported_module_resolves_to_that_module():
    # `from pkg import store` then `store.report(...)`: the import says which file `store` is
    app = _fa("pkg/app.py", calls=[_call("pkg/app.py", "store.report", caller="handler")],
              imports=[Import(file="pkg/app.py", language="python", raw="from pkg import store", module="pkg", names=["store"],
                              kind="internal", resolved_file="pkg/store.py").finalize()])
    store = _fa("pkg/store.py", symbols=[_fn("pkg/store.py", "report")])
    other = _fa("pkg/other.py", symbols=[_fn("pkg/other.py", "report")])
    build([app, store, other])
    assert (app.calls[0].status, app.calls[0].callee_file) == ("resolved", "pkg/store.py")


def test_a_function_imported_by_name_is_not_taken_for_a_module():
    # `from pkg.store import report` binds a function, not the module: `report.x(...)` must not resolve into store.py
    app = _fa("pkg/app.py", calls=[_call("pkg/app.py", "report.x", caller="handler")],
              imports=[Import(file="pkg/app.py", language="python", raw="from pkg.store import report", module="pkg.store",
                              names=["report"], kind="internal", resolved_file="pkg/store.py").finalize()])
    store = _fa("pkg/store.py", symbols=[_fn("pkg/store.py", "x")])
    build([app, store])
    assert app.calls[0].callee_file != "pkg/store.py"
