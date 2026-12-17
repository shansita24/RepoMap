"""Deterministic static data-flow / taint engine.

Conservative by construction:

* Intra-procedural: tainted **identifiers** are propagated through assignments to
  a fixpoint. A source (endpoint parameter, or an assignment RHS matching a
  source pattern) seeds taint; a call whose ``callee_expr`` matches a sink
  pattern and whose arguments reference a tainted identifier is a hit.
* Inter-procedural: shallow (default ≤3 hops), **only** across ``resolved`` call
  edges, mapping arguments to callee parameters *by position*. Anything less
  certain is reported with lower ``certainty`` — never dropped, never upgraded to
  "proven".
* Sanitizers: a value derived through a sanitizer pattern is still tracked, but
  any path flowing through it is marked ``sanitized=True`` (the rule engine then
  down-weights or suppresses it — it is not silently discarded).

Nothing here fabricates a location: every step points at a real ``file:line``
from the IR.
"""
from __future__ import annotations

import builtins as _builtins
import re
from dataclasses import asdict

from .catalog import Catalog, MARKUP_SINKS, source_scopes
from .model import DataFlowPath, DataFlowStep, FileAnalysis

_IDENT = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")
_SELFISH = {"self", "this", "cls", "me"}
_MAX_PATHS = 2000
# Blowup guards. The cap that matters is PER ROOT: a single global visit budget lets the
# first files' inter-procedural exploration starve every later file of analysis — silently,
# and worse the better the call graph gets (confirmed: 8000 global visits dropped every
# flow in later directories once ~40% of calls resolved). Hitting any cap is reported in
# the stats as `truncated` instead of just returning.
_MAX_VISITS = 400000      # global safety net
_ROOT_VISITS = 400        # inter-procedural visits allowed below one root function
_MAX_FN_ASSIGNS = 400     # skip taint for pathologically large functions


#: names a bare Python call can resolve to without being repository code (len, str, print, ...): not a gap
_PY_BUILTINS = frozenset(dir(_builtins))


def _idents(text: str) -> set[str]:
    return set(_IDENT.findall(text or ""))


def _pick(names, tainted: dict[str, tuple]) -> str:
    """Which of several tainted identifiers an expression's taint is taken from.

    Was `next(iter(set))`: Python randomises str hashes per process, so the choice -- and with it the reported
    path and even the `sanitized` flag (`clean + raw` came out sanitised or not depending on the run) -- changed
    between runs of the same code on the same tree. Unsanitised first, because one raw input reaching a sink is
    enough; then by name, so the result is reproducible."""
    return min(names, key=lambda n: (bool(tainted[n][2]), n))


class _Fn:
    __slots__ = ("qual", "file", "language", "params", "assigns", "calls", "line")

    def __init__(self, qual, file, language, params, line):
        self.qual = qual
        self.file = file
        self.language = language
        self.params = params or []
        self.assigns = []      # Assign
        self.calls = []        # Call
        self.line = line


def run(files: list[FileAnalysis], endpoints, catalog: Catalog | None = None,
        *, max_hops: int = 3) -> dict:
    cat = catalog or Catalog()
    scopes = source_scopes(files)

    # -- index functions by (file, qualified name) ----------------------
    # Python's own __qualname__ convention (which the analyzers mirror) does
    # NOT include the module: a top-level function's qualified_name is just
    # its bare name. Two independent files that each define e.g. a Flask
    # `def chat(): ...` route handler collide on that name. Keying `fns` by
    # qualified_name alone -- as this used to -- let whichever file's symbol
    # was indexed last silently win the dict slot, so an EARLIER file's own
    # assigns/calls got appended onto that winner's (wrong) `_Fn.file`, and
    # every taint step for the earlier file's function was then reported
    # against the wrong file (real line numbers, wrong file — a fabricated
    # *location*, contradicting this module's own guarantee). Confirmed live
    # against a real multi-app repo where two unrelated route handlers named
    # `chat()` in different directories caused exactly this.
    fns: dict[tuple[str, str], _Fn] = {}
    for fa in files:
        for s in fa.symbols:
            if s.kind in ("function", "method", "constructor"):
                fns[(s.file, s.qualified_name)] = _Fn(
                    s.qualified_name, s.file, s.language, _clean_params(s.params), s.line)
        # a synthetic module-scope function per file catches inline / anonymous
        # handlers (e.g. Express `app.get("/x", (req,res)=>{...})`) whose bodies
        # are not named declarations.
        mkey = f"<module>:{fa.path}"
        fns[(fa.path, mkey)] = _Fn(mkey, fa.path, fa.language or "", [], 1)

    for fa in files:
        mkey = f"<module>:{fa.path}"
        for a in fa.assigns:
            fn = fns.get((fa.path, a.func or "")) or fns[(fa.path, mkey)]
            fn.assigns.append(a)
        for c in fa.calls:
            fn = fns.get((fa.path, c.caller or "")) or fns[(fa.path, mkey)]
            fn.calls.append(c)

    # (file, endpoint handler qualified-name) -> endpoint (for param seeding)
    # -- same file-qualification for the same reason: two same-named route
    # handlers in different files must not seed each other's parameters.
    ep_by_handler: dict[tuple[str, str], object] = {}
    for e in endpoints:
        ep_by_handler[(e.file, e.handler)] = e
        ep_by_handler[(e.file, e.handler.split(".")[-1])] = e

    paths: list[DataFlowPath] = []
    seen_ids: set[str] = set()
    visits = [0]
    root_visits = [0]
    truncated: set[str] = set()
    skipped_large = [0]
    dead_ends: dict[tuple, dict] = {}

    # work item: (fn_qual, {tainted_ident: (source_cat, [steps], sanitized)}, hops)
    def analyse(fn: _Fn, seed: dict[str, tuple], hops: int, visiting: frozenset):
        if hops > max_hops:
            return
        if len(fn.assigns) > _MAX_FN_ASSIGNS:
            skipped_large[0] += 1
            return
        if len(paths) >= _MAX_PATHS:
            truncated.add("paths")
            return
        if visits[0] >= _MAX_VISITS:
            truncated.add("global-visits")
            return
        if root_visits[0] >= _ROOT_VISITS:
            truncated.add("root-visits")
            return
        visits[0] += 1
        root_visits[0] += 1
        tainted: dict[str, tuple] = dict(seed)

        # fixpoint over assignments (bounded)
        for _ in range(len(fn.assigns) + 1):
            changed = False
            for a in fn.assigns:
                src_pat = cat.match_source(a.rhs, fn.language, scopes.get(fn.file))
                rhs_ids = set(a.rhs_names) | _idents(a.rhs)
                hit = rhs_ids & tainted.keys()
                if not src_pat and not hit:
                    continue
                if hit:
                    base_cat, steps, san = tainted[_pick(hit, tainted)]
                else:
                    base_cat, steps, san = src_pat.subcategory, [], False
                san_pat = (_real_sanitizer(cat.match_sanitizer(a.rhs_call or "", fn.language), a.rhs)
                           or _real_sanitizer(cat.match_sanitizer(a.rhs, fn.language), a.rhs))
                new_steps = list(steps)
                if not steps and src_pat:
                    new_steps.append(DataFlowStep("source", a.rhs[:120], fn.file,
                                                  a.line, fn.qual, src_pat.id))
                this_step = DataFlowStep(
                    "sanitizer" if san_pat else "assign",
                    f"{a.target} = {a.rhs}"[:120], fn.file, a.line, fn.qual,
                    san_pat.id if san_pat else None)
                if not any(s.file == this_step.file and s.line == this_step.line
                           and s.kind == this_step.kind for s in new_steps):
                    new_steps.append(this_step)
                rec = (base_cat, new_steps, san or bool(san_pat))
                if tainted.get(a.target) != rec:
                    tainted[a.target] = rec
                    changed = True
            if not changed:
                break

        # sink checks
        for c in fn.calls:
            sink_pat = cat.match_sink(c.callee_expr, fn.language)
            if not sink_pat:
                continue
            if sink_pat.id in MARKUP_SINKS and not any(_MARKUP.search(arg) for arg in c.args):
                continue
            arg_ids: set[str] = set()
            for arg in c.args:
                arg_ids |= _idents(arg)
            hit_vars = [v for v in arg_ids if v in tainted]
            # also: a source used directly as an argument
            direct_src = None
            for arg in c.args:
                p = cat.match_source(arg, fn.language, scopes.get(fn.file))
                if p:
                    direct_src = p
                    break
            if not hit_vars and not direct_src:
                continue
            # a sanitiser applied *at the call site* (e.g. execute("... ?", (int(x),)))
            arg_sanitizer = None
            for arg in c.args:
                sp = _real_sanitizer(cat.match_sanitizer(arg, fn.language), arg)
                if sp:
                    arg_sanitizer = sp
                    break
            if hit_vars:
                base_cat, steps, san = tainted[_pick(hit_vars, tainted)]
            else:
                base_cat, steps, san = direct_src.subcategory, [
                    DataFlowStep("source", c.args[0][:120], fn.file, c.line,
                                 fn.qual, direct_src.id)], False
            if arg_sanitizer:
                san = True
                steps = list(steps) + [DataFlowStep(
                    "sanitizer", f"{c.callee_expr}(…sanitised…)"[:120], fn.file,
                    c.line, fn.qual, arg_sanitizer.id)]
            full = list(steps) + [DataFlowStep(
                "sink", c.callee_expr[:120], fn.file, c.line, fn.qual, sink_pat.id)]
            certainty = ("likely" if hops == 0 and any(s.kind == "assign" for s in steps)
                         else "likely" if hops == 0 and steps and steps[0].kind == "source"
                         else "possible")
            dfp = DataFlowPath(
                source_category=base_cat, sink_category=sink_pat.subcategory,
                steps=full, certainty=certainty, sanitized=san,
                sanitizer=next((s.note for s in steps if s.kind == "sanitizer"), None),
                hops=hops).finalize()
            if dfp.id not in seen_ids:
                seen_ids.add(dfp.id)
                paths.append(dfp)

        # where tainted data leaves what the engine can follow: an argument to a call it could not resolve to repository
        # code or a known library. Not a finding -- the path may well end safely -- but a gap: a sink behind that call
        # would be invisible, so a pull-request review must not read "no finding" there as "safe".
        for c in fn.calls:
            if c.status not in ("unresolved", "ambiguous") or cat.match_sink(c.callee_expr, fn.language):
                continue
            expr = (c.callee_expr or c.callee_name or "").split("(")[0]
            if fn.language == "python" and "." not in expr and expr in _PY_BUILTINS:
                continue
            if "." not in expr and any(a.target == expr for a in fn.assigns):
                continue                     # a local alias (`w = lines.append`), not code the engine failed to find
            arg_ids: set[str] = set()
            for arg in c.args:
                arg_ids |= _idents(arg)
            hit = arg_ids & tainted.keys()
            if hit:
                key = (fn.file, c.line, expr)
                if key not in dead_ends:
                    base_cat, steps, san = tainted[_pick(hit, tainted)]
                    origin = steps[0].note if steps and steps[0].kind in ("source", "param") else None
                    dead_ends[key] = {"file": fn.file, "line": c.line, "callee": expr[:120], "status": c.status,
                                      "function": fn.qual, "source": base_cat, "source_rule": origin,
                                      "sanitized": bool(san), "hops": hops}
                elif hops < dead_ends[key]["hops"]:
                    dead_ends[key]["hops"] = hops                    # the shortest route from a source is what counts

        # inter-procedural: pass tainted args into resolved callees
        if hops < max_hops:
            for c in fn.calls:
                if c.status != "resolved" or not c.callee_symbol or not c.callee_file:
                    continue
                callee = fns.get((c.callee_file, c.callee_symbol))
                if callee is None or (callee.file, callee.qual) in visiting:
                    continue
                arg_map = _map_args(c.args, callee.params)
                new_seed: dict[str, tuple] = {}
                for pname, arg_text in arg_map.items():
                    ids = _idents(arg_text)
                    hit = ids & tainted.keys()
                    if hit:
                        base_cat, steps, san = tainted[_pick(hit, tainted)]
                        new_seed[pname] = (
                            base_cat,
                            list(steps) + [DataFlowStep(
                                "arg", f"{c.callee_expr}({arg_text})"[:120],
                                fn.file, c.line, fn.qual,
                                f"-> param {pname}")],
                            san)
                    else:
                        sp = cat.match_source(arg_text, fn.language, scopes.get(fn.file))
                        if sp:
                            new_seed[pname] = (sp.subcategory, [DataFlowStep(
                                "source", arg_text[:120], fn.file, c.line, fn.qual,
                                sp.id)], False)
                if new_seed:
                    analyse(callee, new_seed, hops + 1,
                            visiting | {(fn.file, fn.qual)})

    # -- seed from endpoint handler parameters ----------------------
    for key, fn in fns.items():
        ep = (ep_by_handler.get((fn.file, fn.qual))
              or ep_by_handler.get((fn.file, fn.qual.split(".")[-1])))
        seed: dict[str, tuple] = {}
        if ep is not None:
            for p in fn.params:
                seed[p] = ("http-request", [DataFlowStep(
                    "param", f"{ep.method} {ep.path} :: {p}", fn.file, fn.line,
                    fn.qual, f"framework:{ep.framework}")], False)
        root_visits[0] = 0
        analyse(fn, seed, 0, frozenset({key}))

    return {
        "data_flow_paths": [_p2d(p) for p in paths],
        "unresolved_tainted_calls": sorted(dead_ends.values(), key=lambda d: (d["file"], d["line"], d["callee"])),
        "stats": {
            "visits": visits[0],
            "truncated": sorted(truncated),
            "skipped_large_functions": skipped_large[0],
            "paths": len(paths),
            "by_sink": _count(p.sink_category for p in paths),
            "sanitized": sum(1 for p in paths if p.sanitized),
            "inter_procedural": sum(1 for p in paths if p.hops > 0),
            "unresolved_tainted_calls": len(dead_ends),
        },
    }


# A "placeholder" (`?`, `%s`, `:name`) only parameterises a query when the VALUES travel separately. `"... '%s'" % name`, `"...{}".format(name)`
# and an f-string contain the same placeholder text yet splice the value into the SQL, which is the classic injection.
_MARKUP = re.compile(r"""<\s*[A-Za-z!/][^<>]{0,200}>|<\s*[A-Za-z]+\s*["'`]""")
_SPLICED = re.compile(r"""["']\s*%\s*[\w(\[{]|\.format\s*\(|(?<![\w])[fF]["']|["']\s*\+|\+\s*["']""")


def _spliced(text: str) -> bool:
    return bool(_SPLICED.search(text or ""))


def _real_sanitizer(pat, text: str):
    """A sanitizer match, discarding a SQL sanitizer when the text builds the query by string formatting.

    Both `san.sql-param` (placeholder markers) and `san.sql-expr` (an ORM query
    builder) mean "parameterised" -- but neither holds if the same text also
    splices a string (f-string / % / + / .format), e.g. `text(f"... {x}")`
    handed to `.where(...)` or `execute(..., [raw])`. In that case the raw SQL,
    not the binding, is what reaches the database, so the flow stays dangerous.
    """
    if pat is not None and pat.id in ("san.sql-param", "san.sql-expr") and _spliced(text):
        return None
    return pat


def _clean_params(params) -> list[str]:
    out = []
    for p in params or []:
        name = p.split(":")[0].strip().lstrip("*").split("=")[0].strip()
        name = name.split()[-1] if " " in name else name   # "long id" -> "id"
        if name and name not in _SELFISH and name not in ("/", ""):
            out.append(name)
    return out


def _map_args(args: list[str], params: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for i, arg in enumerate(args):
        if i < len(params):
            out[params[i]] = arg
    return out


def _p2d(p: DataFlowPath) -> dict:
    d = asdict(p)
    d["steps"] = [asdict(s) for s in p.steps]
    return d


def _count(it):
    from collections import Counter
    return dict(Counter(it).most_common())
