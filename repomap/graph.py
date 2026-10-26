"""Language-neutral graphs built from the IR: imports, dependencies, calls, cycles.

Resolution is conservative. An import edge or a call edge is only recorded when
a concrete repo file / symbol is identified. Everything else is reported with an
honest status (``external`` / ``unresolved`` / ``ambiguous``) — never guessed.
"""
from __future__ import annotations

import posixpath
import sys
from collections import defaultdict
from typing import Any

from .model import FileAnalysis

_LANG_EXT = {
    "python": (".py",), "javascript": (".js", ".jsx", ".mjs", ".cjs"),
    "typescript": (".ts", ".tsx", ".mts", ".cts", ".d.ts"),
    "java": (".java",), "go": (".go",), "rust": (".rs",),
    "c": (".c", ".h"), "cpp": (".cpp", ".cc", ".cxx", ".hpp", ".hh", ".h"),
    "csharp": (".cs",), "php": (".php",),
}


def build(files: list[FileAnalysis], *, mermaid_limit: int = 60) -> dict[str, Any]:
    by_path = {fa.path: fa for fa in files}
    paths = set(by_path)

    _resolve_imports(files, paths)
    import_edges = _import_edges(files)
    _resolve_calls(files)
    call_edges = _call_edges(files)

    cycles = _cycles(import_edges)
    fan_in: dict[str, int] = defaultdict(int)
    for _src, dsts in import_edges.items():
        for d in dsts:
            fan_in[d] += 1

    return {
        "import_edges": {k: sorted(v) for k, v in import_edges.items() if v},
        "call_edges": call_edges,
        "cycles": cycles,
        "most_depended_on": sorted(fan_in.items(), key=lambda kv: (-kv[1], kv[0]))[:20],
        "fan_out": {k: len(v) for k, v in import_edges.items() if v},
        "mermaid_import": _mermaid(import_edges, mermaid_limit),
    }


# ---------------------------------------------------------------------------
# Imports
# ---------------------------------------------------------------------------

def _module_index(paths: set[str]) -> dict[str, set[str]]:
    """Map a bunch of lookup keys -> the repo files they could denote."""
    idx: dict[str, set[str]] = defaultdict(set)
    for p in paths:
        stem = posixpath.splitext(p)[0]
        parts = stem.split("/")
        # python dotted module
        idx[".".join(parts)].add(p)
        if parts[-1] == "index" or parts[-1] == "__init__":
            idx[".".join(parts[:-1])].add(p)
            idx["/".join(parts[:-1])].add(p)
        # progressively shorter path suffixes: "a/b/c", "b/c", "c"
        for i in range(len(parts)):
            idx["/".join(parts[i:])].add(p)
        idx[parts[-1]].add(p)
    return idx


def _resolve_imports(files: list[FileAnalysis], paths: set[str]) -> None:
    idx = _module_index(paths)

    for fa in files:
        here = posixpath.dirname(fa.path)
        for imp in fa.imports:
            mod = imp.module or ""
            target = _resolve_one(mod, imp.names, here, idx, paths, fa.language)
            if target:
                imp.resolved_file = target
                imp.kind = "internal"
            elif imp.kind not in ("stdlib", "internal"):
                imp.kind = "external"


def _resolve_one(mod: str, names: list[str], here: str, idx: dict[str, set[str]],
                 paths: set[str], language: str | None) -> str | None:
    if not mod:
        return None
    exts = _LANG_EXT.get(language or "", ())

    # relative imports: ./  ../  or python-style leading dots
    if mod.startswith((".", "./", "../")):
        if language == "python":
            up = len(mod) - len(mod.lstrip("."))
            base = here
            for _ in range(max(up - 1, 0)):
                base = posixpath.dirname(base)
            tail = mod[up:].replace(".", "/")
            cand_base = posixpath.normpath(posixpath.join(base, tail)) if tail else base
            cands = [f"{cand_base}.py", f"{cand_base}/__init__.py"]
            for n in names:
                cands += [f"{cand_base}/{n}.py", f"{cand_base}/{n}/__init__.py"]
            return next((c for c in cands if c in paths), None)
        cand = posixpath.normpath(posixpath.join(here, mod))
        for c in (cand, *(f"{cand}{e}" for e in exts),
                  *(f"{cand}/index{e}" for e in exts)):
            if c in paths:
                return c
        return None

    # absolute: try most-specific keys first (module + imported name),
    # then the bare module, then path-suffixes, then the trailing type name.
    keys: list[str] = []
    for n in names:
        keys += [f"{mod}.{n}", f"{mod}/{n}"]
    keys += [mod, mod.replace(".", "/"), mod.replace("::", "/")]
    if "/" in mod:
        segs = mod.split("/")
        keys += ["/".join(segs[i:]) for i in range(len(segs))]
    keys.append(mod.replace("::", ".").split(".")[-1])
    for k in keys:
        hits = idx.get(k)
        if hits and len(hits) == 1:
            return next(iter(hits))
    return None


def _import_edges(files: list[FileAnalysis]) -> dict[str, set[str]]:
    edges: dict[str, set[str]] = {fa.path: set() for fa in files}
    for fa in files:
        for imp in fa.imports:
            if imp.resolved_file and imp.resolved_file != fa.path:
                edges[fa.path].add(imp.resolved_file)
    return edges


# ---------------------------------------------------------------------------
# Calls
# ---------------------------------------------------------------------------

def _resolve_calls(files: list[FileAnalysis]) -> None:
    # Resolution is scoped per language — a call is never linked to a symbol in
    # another language (cross-language calls are only surfaced via endpoints).
    #
    # `qualified_name` is not globally unique: it mirrors Python's own
    # __qualname__ convention (and the equivalent shape for other languages
    # here), which does not include the module/file — two independent files
    # that each define e.g. a top-level `chat()` route handler share the
    # exact same qualified name. Every qual-name index below keeps a LIST of
    # candidate (file, lang) pairs rather than a single winner, and a
    # collision is narrowed using the caller's own import graph (already
    # resolved by `_resolve_imports`, which runs before this) before ever
    # being reported "resolved" — never picked arbitrarily. Confirmed live: a
    # last-writer-wins single-slot index here silently linked a call to
    # whichever same-named-function's file happened to be indexed last,
    # anywhere in the repo, corrupting the reported evidence file for every
    # caller of that name.
    by_qual: dict[str, dict[str, list[tuple[str, str]]]] = defaultdict(lambda: defaultdict(list))
    by_name: dict[str, dict[str, list[tuple[str, str]]]] = defaultdict(lambda: defaultdict(list))
    ext_prefixes: dict[str, set[str]] = defaultdict(set)

    for fa in files:
        for s in fa.symbols:
            if s.kind in ("function", "method", "constructor"):
                by_qual[s.language][s.qualified_name].append((s.file, s.language))
                by_name[s.language][s.name].append((s.qualified_name, s.file))
        for imp in fa.imports:
            if imp.kind in ("external", "stdlib"):
                ext_prefixes[fa.language or ""].add(
                    imp.module.split("/")[0].split(".")[0].split("::")[0])
                ext_prefixes[fa.language or ""].update(imp.names)

    # Step 2 below asks, per call, which qualified names `q` satisfy `q == suffix or q.endswith("." + suffix)`.
    # Scanning every name for every call was O(calls x names) and most of a scan's run time on a mid-sized
    # repository. That condition holds exactly when `suffix` is one of q's dot-aligned tails
    # (".".join(q.split(".")[i:]) for some i: the required "." puts the match on a segment boundary), so index
    # those tails once. Same result set; only a unique match is ever used, so order does not matter.
    tails: dict[str, dict[str, set[str]]] = {}
    for lang_key, quals in by_qual.items():
        idx: dict[str, set[str]] = defaultdict(set)
        for q in quals:
            parts = q.split(".")
            for i in range(len(parts)):
                idx[".".join(parts[i:])].add(q)
        tails[lang_key] = idx

    for fa in files:
        lang = fa.language or ""
        q_by_qual = by_qual.get(lang, {})
        q_by_name = by_name.get(lang, {})
        q_tails = tails.get(lang, {})
        # files this caller can plausibly reach: itself, plus whatever it imports.
        reachable = {imp.resolved_file for imp in fa.imports if imp.resolved_file}
        reachable.add(fa.path)
        # names this file binds to a repository module: `from pkg import mod` (names) / `import pkg.mod as m` (raw)
        module_alias: dict[str, str] = {}
        for imp in fa.imports:
            if not imp.resolved_file or imp.kind != "internal":
                continue
            stem = imp.resolved_file.rsplit("/", 1)[-1].rsplit(".", 1)[0]
            for n in imp.names or ():
                bound = str(n).split(" as ")[-1].strip()
                if str(n).split(" as ")[0].strip() == stem:          # the name imported IS the module file
                    module_alias[bound] = imp.resolved_file
            if " as " in (imp.raw or "") and not imp.names:
                module_alias[imp.raw.rsplit(" as ", 1)[1].strip()] = imp.resolved_file

        for c in fa.calls:
            name = c.callee_name
            expr = (c.callee_expr or name).split("(")[0]
            qualified = any(sep in expr for sep in (".", "::", "->"))

            # 0) `this.m()` inside class/namespace C -> C.m in the same file
            if expr.startswith("this.") and c.caller and "." in c.caller \
                    and "." not in expr[5:]:
                target = f"{c.caller.rsplit('.', 1)[0]}.{expr[5:]}"
                if any(f == fa.path for f, _ in q_by_qual.get(target, ())):
                    _mark(c, target, fa.path)
                    continue
            # 0b) `mod.f(...)` where this file imported `mod` as a module of the repository (`from pkg import mod`,
            #     `import pkg.mod as mod`): the import already says which file `mod` is, so `f` is that file's
            #     top-level `f`. Without this, every call through such a module stayed unresolved and the taint
            #     engine stopped at it (found by the PR-scope demo: request input into store.export_rows(...)).
            if qualified and expr.count(".") == 1:
                mod, fn = expr.split(".")
                tgt = module_alias.get(mod)
                if tgt and any(f == tgt for f, _ in q_by_qual.get(fn, ())):
                    _mark(c, fn, tgt)
                    continue
            # 1) exact qualified match (same language)
            if expr in q_by_qual:
                picked = _narrow([(expr, f) for f, _ in q_by_qual[expr]], reachable)
                if picked:
                    _mark(c, *picked)
                else:
                    c.status = "ambiguous"
                continue
            # 2) suffix qualified match, e.g. "Class.method"
            norm = expr.replace("::", ".").replace("->", ".")
            suffix = ".".join(norm.split(".")[-2:])
            qmatch = list(q_tails.get(suffix, ()))
            if len(qmatch) == 1:
                picked = _narrow([(qmatch[0], f) for f, _ in q_by_qual[qmatch[0]]], reachable)
                if picked:
                    _mark(c, *picked)
                else:
                    c.status = "ambiguous"
                continue
            # 3) unique simple-name match — ONLY for unqualified calls
            if not qualified:
                cands = q_by_name.get(name, [])
                if cands:
                    picked = _narrow(cands, reachable)
                    if picked:
                        _mark(c, *picked)
                    else:
                        c.status = "ambiguous"
                    continue
            # 4) from an imported / stdlib module?
            head = norm.split(".")[0]
            if head in ext_prefixes.get(lang, ()) or name in ext_prefixes.get(lang, ()):
                c.status = "external"
                continue
            # 5) language runtime / platform builtin — not repo code, so it must not
            #    count as an internal call the analyzer failed to resolve
            if lang in ("javascript", "typescript") and _js_builtin(expr, head, name, qualified):
                c.status = "external"
                continue
            c.status = "unresolved"


_JS_GLOBAL_OBJECTS = frozenset({
    "console", "JSON", "Object", "Array", "Math", "Date", "Promise", "Number", "String",
    "Boolean", "Buffer", "process", "Symbol", "Map", "Set", "WeakMap", "WeakSet", "Error",
    "RegExp", "Reflect", "Intl", "URL", "URLSearchParams", "globalThis", "window",
    "document", "localStorage", "sessionStorage", "navigator", "location", "history",
    "BigInt", "Uint8Array", "ArrayBuffer", "TextEncoder", "TextDecoder", "AbortController",
    "crypto", "performance", "structuredClone",
})
_JS_GLOBAL_FUNCS = frozenset({
    "require", "setTimeout", "setInterval", "clearTimeout", "clearInterval", "setImmediate",
    "parseInt", "parseFloat", "isNaN", "isFinite", "fetch", "alert", "confirm", "prompt",
    "encodeURIComponent", "decodeURIComponent", "encodeURI", "decodeURI", "queueMicrotask",
    "atob", "btoa", "Number", "String", "Boolean", "Symbol", "BigInt", "Error", "Array",
    "Object", "Date", "RegExp", "Promise", "Map", "Set", "structuredClone", "requestAnimationFrame",
    "cancelAnimationFrame",
})
# Prototype methods of Array / String / Promise / Map: called on a receiver whose type
# the analyzer cannot know. Only consulted after every repo symbol has been tried.
_JS_PROTO_METHODS = frozenset({
    "map", "filter", "forEach", "reduce", "reduceRight", "find", "findIndex", "some", "every",
    "push", "pop", "shift", "unshift", "slice", "splice", "concat", "join", "split", "includes",
    "indexOf", "lastIndexOf", "flat", "flatMap", "sort", "reverse", "keys", "values", "entries",
    "then", "catch", "finally", "trim", "trimStart", "trimEnd", "toString", "toLowerCase",
    "toUpperCase", "replace", "replaceAll", "startsWith", "endsWith", "padStart", "padEnd",
    "substring", "substr", "charAt", "match", "matchAll", "test", "repeat", "toFixed",
    "hasOwnProperty", "has", "add", "delete", "clear", "toISOString", "getTime",
    "addEventListener", "removeEventListener", "preventDefault", "stopPropagation",
})


def _js_builtin(expr: str, head: str, name: str, qualified: bool) -> bool:
    if not qualified:
        return name in _JS_GLOBAL_FUNCS
    return head in _JS_GLOBAL_OBJECTS or (name in _JS_PROTO_METHODS and head != "this")


def _narrow(cands: list[tuple[str, str]], reachable: set[str]) -> tuple[str, str] | None:
    """`cands`: (qualified_name, file) pairs a call name matched against.
    Returns the single one to resolve to, or None when it can't be narrowed
    to exactly one file — never guessed."""
    files = {f for _, f in cands}
    if len(files) == 1:
        return cands[0]
    in_reach = [t for t in cands if t[1] in reachable]
    if len({f for _, f in in_reach}) == 1:
        return in_reach[0]
    return None


def _mark(call, qual: str, file: str) -> None:
    call.status = "resolved"
    call.callee_symbol = qual
    call.callee_file = file


def _call_edges(files: list[FileAnalysis]) -> list[dict[str, Any]]:
    edges: list[dict[str, Any]] = []
    for fa in files:
        for c in fa.calls:
            if c.status == "resolved" and c.caller and c.callee_symbol:
                edges.append({
                    "caller": c.caller, "callee": c.callee_symbol,
                    "file": c.file, "line": c.line, "language": c.language,
                })
    return edges


# ---------------------------------------------------------------------------
# Cycles (on the file-level import graph)
# ---------------------------------------------------------------------------

def _cycles(edges: dict[str, set[str]]) -> list[list[str]]:
    sys.setrecursionlimit(max(sys.getrecursionlimit(), 20_000))
    WHITE, GREY, BLACK = 0, 1, 2
    color = defaultdict(int)
    stack: list[str] = []
    out: list[list[str]] = []

    def dfs(n: str) -> None:
        color[n] = GREY
        stack.append(n)
        for m in edges.get(n, ()):
            if color[m] == GREY:
                out.append(stack[stack.index(m):] + [m])
            elif color[m] == WHITE:
                dfs(m)
        stack.pop()
        color[n] = BLACK

    for n in list(edges):
        if color[n] == WHITE:
            dfs(n)

    uniq, seen = [], set()
    for c in out:
        k = frozenset(c)
        if k not in seen:
            seen.add(k)
            uniq.append(c)
    return uniq


# ---------------------------------------------------------------------------

def _mermaid(edges: dict[str, set[str]], limit: int) -> str:
    flat = [(s, d) for s, ds in edges.items() for d in ds]
    if not flat:
        return ""
    truncated = len(flat) > limit
    flat = flat[:limit]
    lines = ["graph LR"]
    for s, d in flat:
        lines.append(f"    {_nid(s)}[{_lbl(s)}] --> {_nid(d)}[{_lbl(d)}]")
    if truncated:
        lines.append(f"    %% ... {len(flat)} of many edges shown")
    return "\n".join(lines)


def _nid(p: str) -> str:
    return "n" + "".join(ch if ch.isalnum() else "_" for ch in p)


def _lbl(p: str) -> str:
    base = posixpath.basename(p)
    return base if base not in ("__init__.py", "index.ts", "index.js", "mod.rs") \
        else posixpath.basename(posixpath.dirname(p)) + "/" + base
