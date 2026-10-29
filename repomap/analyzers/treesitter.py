"""Generic tree-sitter analyzer, driven by one :class:`LangSpec` per language.

Adding a language = adding a ``LangSpec`` (queries + a couple of small hooks).
No core code changes.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable

from ..model import Assign, Call, Endpoint, FileAnalysis, Import, Symbol
from .base import LanguageAnalyzer

try:
    from tree_sitter import Query, QueryCursor
    from tree_sitter_language_pack import get_language, get_parser
    _TS_OK = True
except Exception:  # pragma: no cover - import guard
    _TS_OK = False

# capture-name  ->  IR symbol kind
_KINDS = {
    "func": "function", "function": "function",
    "method": "method", "constructor": "constructor",
    "class": "class", "interface": "interface", "struct": "struct",
    "enum": "enum", "trait": "trait", "record": "record",
    "namespace": "namespace", "package": "package",
    # container-only: used for nesting/qualified names, no symbol emitted
    "nest": "__nest__",
}

_HTTP = {"get", "post", "put", "delete", "patch", "head", "options", "all", "use"}

# receivers that *send* requests: `axios.get("/x")` is an outbound call, not a route.
_CLIENT_NAMES = frozenset({"axios", "got", "ky", "superagent", "request", "$http", "http", "https",
                           "fetch", "needle", "undici", "wretch"})
_CLIENT_ASSIGN = re.compile(
    r"(?<![\w$.])([\w$]+)\s*(?::[^=\n]+)?=\s*(?:await\s+)?"
    r"(?:(?:axios|ky|got|superagent|wretch|needle)\s*\.\s*(?:create|extend|default)\b|"
    r"new\s+(?:Axios|HttpClient|ApiClient|RestClient)\b|ky\s*\(|got\s*\(|wretch\s*\()")


@dataclass
class LangSpec:
    name: str                       # repomap language id
    ts_name: str                    # tree-sitter grammar name
    defs_query: str
    import_query: str = ""
    call_query: str = ""
    assign_query: str = ""          # captures: @target @rhs  (for taint)
    ns_capture: str = "package"     # capture used as qualified-name prefix
    stdlib: frozenset[str] = frozenset()
    strip_import: Callable[[str], str] = lambda s: s.strip('"\'<> ')
    endpoints: Callable[["_Ctx"], None] | None = None

    _q: dict = field(default_factory=dict, repr=False)


def check_grammars(specs: list[LangSpec] | None = None) -> dict[str, str]:
    """Load (downloading if needed) every tree-sitter grammar RepoMap uses: {language: "ok" | error}. A grammar that cannot
    load makes its files `unsupported`, which a scan would otherwise only report as coverage, so CI runs this up front
    (`repomap preflight --grammars`)."""
    if not _TS_OK:
        return {"tree-sitter": "tree_sitter_language_pack is not importable"}
    if specs is None:
        from .specs import build_specs
        specs = build_specs()
    out: dict[str, str] = {}
    for spec in specs:
        try:
            get_language(spec.ts_name)
            get_parser(spec.ts_name)
            out[spec.name] = "ok"
        except Exception as exc:  # noqa: BLE001
            out[spec.name] = f"{type(exc).__name__}: {exc}"[:200]
    return out


class TreeSitterAnalyzer(LanguageAnalyzer):
    name = "tree-sitter"
    version = 10  # v10: Next.js route files are endpoints; v9: a one-argument `x.get('/p')` is not a route; v8: HTTP-client receivers (axios.create) are not routes; v7: Spring method-level @RequestMapping + ASP.NET [controller]; v4: Call.args + Assign facts; v5: routes must start with "/" or "*",
                  #     and Endpoint.handler keeps 160 chars (middleware arrays like
                  #     `[validatedRequest, flexUserRoleValid([...])]` were cut at 60)

    def __init__(self, specs: list[LangSpec]):
        self._specs = {s.name: s for s in specs}
        self._ready: dict[str, bool] = {}

    def languages(self) -> set[str]:
        return set(self._specs)

    # -- lazy per-language setup (compiles queries, loads grammar) -------
    def _prepare(self, spec: LangSpec) -> bool:
        if spec.name in self._ready:
            return self._ready[spec.name]
        ok = False
        if _TS_OK:
            try:
                lang = get_language(spec.ts_name)
                get_parser(spec.ts_name)
                # Compile each query independently: a broken *optional* query
                # (e.g. assigns) must not disable the whole language.
                spec._q = {}
                for key, text in (("defs", spec.defs_query),
                                  ("imports", spec.import_query),
                                  ("calls", spec.call_query),
                                  ("assigns", spec.assign_query)):
                    if not text:
                        spec._q[key] = None
                        continue
                    try:
                        spec._q[key] = Query(lang, text)
                    except Exception:
                        spec._q[key] = None
                ok = spec._q.get("defs") is not None
            except Exception:
                ok = False
        self._ready[spec.name] = ok
        return ok

    def analyze(self, path, source, language, sha256, size) -> FileAnalysis:
        lines = source.count(b"\n") + 1
        fa = FileAnalysis(
            path=path, language=language, analyzer=self.name,
            analyzer_version=self.version, status="analyzed",
            sha256=sha256, size=size, lines=lines,
        )
        spec = self._specs.get(language)
        if spec is None or not self._prepare(spec):
            fa.status = "unsupported"
            fa.analyzer = None
            return fa
        try:
            parser = get_parser(spec.ts_name)
            tree = parser.parse(source)
            _Ctx(fa, spec, tree, source).run()
        except Exception as exc:  # never crash the scan
            fa.status = "error"
            fa.error = f"{type(exc).__name__}: {exc}"[:300]
        return fa


# ---------------------------------------------------------------------------


_IDENT_TAIL = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\s*$")


class _Ctx:
    """Per-file extraction state, passed to endpoint hooks."""

    def __init__(self, fa: FileAnalysis, spec: LangSpec, tree, source: bytes):
        self.fa = fa
        self.spec = spec
        self.tree = tree
        self.src = source
        self.ns = ""
        self.defs: list[tuple[Symbol, object]] = []   # (symbol, def_node)

    # -- helpers -----------------------------------------------------
    @staticmethod
    def _txt(node) -> str:
        return node.text.decode("utf-8", "replace") if node is not None else ""

    def _matches(self, key: str):
        q = self.spec._q.get(key)
        if q is None:
            return []
        return QueryCursor(q).matches(self.tree.root_node)

    def _enclosing(self, node) -> Symbol | None:
        best: Symbol | None = None
        best_span = 1 << 62
        for sym, dnode in self.defs:
            if dnode.start_byte <= node.start_byte and node.end_byte <= dnode.end_byte:
                span = dnode.end_byte - dnode.start_byte
                if span < best_span:
                    best, best_span = sym, span
        return best

    # -- main --------------------------------------------------------
    def run(self) -> None:
        self._namespace()
        self._symbols()
        self._imports()
        self._calls()
        self._assigns()
        if self.spec.endpoints:
            self.spec.endpoints(self)

    def _namespace(self) -> None:
        for _pat, caps in self._matches("defs"):
            for cap_name, nodes in caps.items():
                if cap_name == self.spec.ns_capture:
                    self.ns = self._txt(nodes[0]).strip()
                    return

    def _symbols(self) -> None:
        raw = []  # (kind, defnode, namenode, paramnode, receivernode)
        for _pat, caps in self._matches("defs"):
            kind_cap = next((c for c in caps if c in _KINDS and c != self.spec.ns_capture), None)
            if not kind_cap:
                continue
            defnode = caps[kind_cap][0]
            namenode = caps.get("name", [None])[0]
            paramnode = caps.get("params", [None])[0]
            recvnode = caps.get("receiver", [None])[0]
            if namenode is None:
                continue
            raw.append((_KINDS[kind_cap], defnode, namenode, paramnode, recvnode, None))
        if self.spec.name in ("javascript", "typescript"):
            raw += _js_shapes(self)

        # outermost first, so a parent is always placed before its children
        raw.sort(key=lambda r: (r[1].start_byte, -(r[1].end_byte)))
        placed: list[tuple[Symbol, object]] = []
        for kind, defnode, namenode, paramnode, recvnode, qual_override in raw:
            name = self._txt(namenode)
            parent = None
            for psym, pnode in reversed(placed):
                if pnode.start_byte <= defnode.start_byte and defnode.end_byte <= pnode.end_byte:
                    parent = psym
                    break
            if kind == "method" and name == "constructor":
                kind = "constructor"

            recv = _receiver_type(self._txt(recvnode)) if recvnode is not None else ""
            if qual_override:
                qual = qual_override
            elif parent is not None:
                qual = f"{parent.qualified_name}.{name}"
            elif recv:
                qual = f"{self.ns}.{recv}.{name}" if self.ns else f"{recv}.{name}"
            elif self.ns:
                qual = f"{self.ns}.{name}"
            else:
                qual = name

            if kind == "__nest__":
                # container only (e.g. Rust `impl X`) — record for nesting, no symbol
                stub = Symbol(name=name, qualified_name=qual, kind="__nest__",
                              language=self.spec.name, file=self.fa.path,
                              line=namenode.start_point[0] + 1,
                              end_line=defnode.end_point[0] + 1,
                              parent=parent.qualified_name if parent else None).finalize()
                placed.append((stub, defnode))
                continue

            params = None
            if paramnode is not None:
                inner = self._txt(paramnode).strip("()")
                params = [p.strip() for p in _split_params(inner)] if inner.strip() else []
            vis = "private" if name.startswith("_") else None
            sym = Symbol(
                name=name, qualified_name=qual, kind=kind, language=self.spec.name,
                file=self.fa.path, line=namenode.start_point[0] + 1,
                end_line=defnode.end_point[0] + 1,
                parent=parent.qualified_name if parent else None,
                visibility=vis, params=params,
                signature=(name + "(" + ", ".join(params) + ")") if params is not None else name,
            ).finalize()
            placed.append((sym, defnode))
            self.fa.symbols.append(sym)
        self.defs = placed

    def _imports(self) -> None:
        for _pat, caps in self._matches("imports"):
            node = (caps.get("import") or caps.get("src") or [None])[0]
            if node is None:
                continue
            raw = self._txt(node)
            module = self.spec.strip_import(raw)
            if not module:
                continue
            top = module.lstrip(".").split("/")[0].split(".")[0].split("::")[0]
            if module.startswith((".", "./", "../")):
                kind = "internal"
            elif top in self.spec.stdlib:
                kind = "stdlib"
            else:
                kind = "unknown"   # core resolves against the repo layout
            names_nodes = caps.get("name") or []
            names = [self._txt(n) for n in names_nodes]
            if not names and self.spec.name in ("javascript", "typescript"):
                names = _js_import_names(self, node)
            self.fa.imports.append(
                Import(file=self.fa.path, language=self.spec.name, raw=raw.strip(),
                       module=module, names=names,
                       line=node.start_point[0] + 1, kind=kind).finalize()
            )

    def _calls(self) -> None:
        for _pat, caps in self._matches("calls"):
            callnode = (caps.get("call") or [None])[0]
            if callnode is None:
                continue
            calleenode = (caps.get("callee") or [None])[0]
            scopenode = (caps.get("scope") or [None])[0]
            if calleenode is not None and scopenode is not None:
                expr = f"{self._txt(scopenode)}::{self._txt(calleenode)}"
            elif calleenode is not None:
                expr = self._txt(calleenode)
            else:
                expr = self._txt(callnode).split("(", 1)[0]
            expr = expr.strip()
            name = re.split(r"[.:>-]+", expr)[-1].strip() or expr
            caller = self._enclosing(callnode)
            self.fa.calls.append(
                Call(file=self.fa.path, language=self.spec.name, callee_expr=expr,
                     callee_name=name, line=callnode.start_point[0] + 1,
                     caller=caller.qualified_name if caller else None,
                     args=_arg_texts(callnode)).finalize()
            )

    def _assigns(self) -> None:
        for _pat, caps in self._matches("assigns"):
            tgt = (caps.get("target") or [None])[0]
            rhs = (caps.get("rhs") or [None])[0]
            if tgt is None or rhs is None:
                continue
            func = self._enclosing(tgt)
            rhs_txt = self._txt(rhs)
            rcall = None
            if "call" in rhs.type or rhs.type.endswith("_expression"):
                fn = rhs.child_by_field_name("function")
                if fn is not None:
                    rcall = self._txt(fn)
            self.fa.assigns.append(
                Assign(file=self.fa.path, language=self.spec.name,
                       func=func.qualified_name if func else None,
                       target=self._txt(tgt), rhs=rhs_txt[:200],
                       line=tgt.start_point[0] + 1,
                       rhs_names=_idents(rhs_txt), rhs_call=rcall).finalize()
            )


def _js_import_names(ctx: "_Ctx", src_node) -> list[str]:
    """The names an import/require binds: `const {A, B: C} = require(..)` -> [A, B],
    `const X = require(..)` -> [X], `import D, {E as F} from ..` -> [D, E]."""
    names: list[str] = []
    p = src_node.parent
    if p is not None and p.type == "import_statement":
        for n in _walk(p):
            if n.type == "import_specifier":
                nm = n.child_by_field_name("name")
                if nm is not None:
                    names.append(ctx._txt(nm))
            elif n.type in ("identifier", "namespace_import") and n.parent is not None \
                    and n.parent.type == "import_clause":
                names.append(ctx._txt(n).replace("* as ", ""))
        return names
    call = p.parent if p is not None and p.type == "arguments" else None
    decl = call.parent if call is not None else None
    if decl is None or decl.type != "variable_declarator":
        return names
    target = decl.child_by_field_name("name")
    if target is None:
        return names
    if target.type == "identifier":
        return [ctx._txt(target)]
    for ch in target.children:
        if ch.type == "shorthand_property_identifier_pattern":
            names.append(ctx._txt(ch))
        elif ch.type == "pair_pattern":
            key = ch.child_by_field_name("key")
            if key is not None:
                names.append(ctx._txt(key))
    return names


_FUNC_VALUES = ("function_expression", "arrow_function", "generator_function")


def _walk(node):
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        stack.extend(reversed(n.children))


def _js_shapes(ctx: "_Ctx") -> list[tuple]:
    """Function definitions the declarative queries cannot see because they are
    not `function f(){}` / `class`: the *namespace-object* idiom
    (`const Workspace = { get: async function(){…}, del(x){…} }`, the whole data
    layer of many Express apps), `X.prototype.m = function(){}` and
    `exports.f = function(){}`. Without these symbols the call graph has no target
    for `Workspace.get(...)`, so nothing that goes through the object is traceable.

    Returns raw symbol tuples in `_symbols`' shape:
    (kind, def_node, name_node, params_node, receiver_node, qualified_name_override).
    """
    out: list[tuple] = []
    for n in _walk(ctx.tree.root_node):
        if n.type == "variable_declarator":
            name, val = n.child_by_field_name("name"), n.child_by_field_name("value")
            if name is None or val is None or name.type != "identifier" or val.type != "object":
                continue
            decl = n.parent.parent if n.parent is not None else None
            if decl is None or decl.type not in ("program", "export_statement"):
                continue        # module-level only; a local object is not a namespace
            members = []
            for ch in val.children:
                if ch.type == "method_definition":
                    members.append(ch)            # already found by the defs query
                elif ch.type == "pair":
                    key, v = ch.child_by_field_name("key"), ch.child_by_field_name("value")
                    if key is not None and v is not None and key.type == "property_identifier" \
                            and v.type in _FUNC_VALUES:
                        members.append(ch)
                        out.append(("method", ch, key, v.child_by_field_name("parameters"),
                                    None, None))
            if members:
                out.append(("namespace", n, name, None, None, None))
        elif n.type == "assignment_expression":
            left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
            if left is None or right is None or left.type != "member_expression" \
                    or right.type not in _FUNC_VALUES:
                continue
            prop = left.child_by_field_name("property")
            obj = ctx._txt(left.child_by_field_name("object")).strip()
            if prop is None or prop.type != "property_identifier":
                continue
            params = right.child_by_field_name("parameters")
            if obj.endswith(".prototype") and obj[:-10].isidentifier():
                out.append(("method", n, prop, params, None, f"{obj[:-10]}.{ctx._txt(prop)}"))
            elif obj in ("exports", "module.exports"):
                out.append(("function", n, prop, params, None, ctx._txt(prop)))
    return out


_IDENT_RE = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")


def _idents(text: str) -> list[str]:
    seen: set[str] = set()
    return [t for t in _IDENT_RE.findall(text) if not (t in seen or seen.add(t))]


def _arg_texts(callnode) -> list[str]:
    args = callnode.child_by_field_name("arguments")
    if args is None:
        for c in callnode.children:
            if c.type in ("arguments", "argument_list"):
                args = c
                break
    if args is None:
        return []
    return [c.text.decode("utf-8", "replace")[:200]
            for c in args.named_children if c.type not in ("comment",)]


def _receiver_type(text: str) -> str:
    """`(u *User)` / `(User)` -> `User`."""
    m = re.search(r"\*?\s*([A-Za-z_]\w*)\s*\)?\s*$", text.strip().rstrip(")"))
    return m.group(1) if m else ""


def _split_params(inner: str) -> list[str]:
    out, depth, cur = [], 0, ""
    for ch in inner:
        if ch in "([{<":
            depth += 1
        elif ch in ")]}>":
            depth -= 1
        if ch == "," and depth <= 0:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur)
    return out


# ===========================================================================
# Endpoint hooks
# ===========================================================================

def _routes_from_calls(ctx: _Ctx, frameworks: dict[str, str], lang_default: str = "") -> None:
    """Express/Koa/Fastify/Gin/Echo/Fiber style: `<obj>.<method>("<path>", handler)`.

    Single pass over the call query (not per-call re-scanning).
    """
    q = ctx.spec._q.get("calls")
    if q is None:
        return
    verb_re = re.compile(r"(?:([\w$]+)\.)?([a-zA-Z]+)$")
    clients = set(_CLIENT_NAMES)
    clients.update(m.group(1) for m in _CLIENT_ASSIGN.finditer(ctx.src.decode("utf-8", "replace")))
    for _pat, caps in QueryCursor(q).matches(ctx.tree.root_node):
        node = (caps.get("call") or [None])[0]
        callee = (caps.get("callee") or [None])[0]
        if node is None or callee is None:
            continue
        m = verb_re.match(ctx._txt(callee))
        if not m:
            continue
        obj, verb = m.group(1), m.group(2).lower()
        if verb not in _HTTP or (obj and obj in clients):
            continue
        path = _first_string_arg(ctx, node)
        if path is None:
            continue
        # a route path starts with "/" (or is a "*" wildcard); anything else
        # is a settings/config getter (`app.get("settings")`) or an unrelated
        # `.get("key")` on some object — confirmed live: ~166 of 518
        # "endpoints" on a real Express repo were `.get("page")`-style noise.
        if not (path.startswith("/") or path.startswith("*")):
            continue
        # a route registration always has a handler after the path; `client.get("/x")` with a
        # single argument is an outbound request (and `use`/`all` mounts carry a router)
        if _second_arg_text(ctx, node) == "?":
            continue
        fw = frameworks.get(obj or "", frameworks.get("*", lang_default or "http"))
        ctx.fa.endpoints.append(
            Endpoint(method="ALL" if verb in ("use", "all") else verb.upper(),
                     path=path, framework=fw, handler=_second_arg_text(ctx, node) or "?",
                     file=ctx.fa.path, line=node.start_point[0] + 1,
                     language=ctx.spec.name).finalize()
        )


def _first_string_arg(ctx: _Ctx, callnode):
    if callnode is None:
        return None
    args = callnode.child_by_field_name("arguments")
    if args is None:
        return None
    for child in args.named_children:
        if "string" in child.type:
            return ctx._txt(child).strip('"\'`')
    return None


def _second_arg_text(ctx: _Ctx, callnode):
    if callnode is None:
        return "?"
    args = callnode.child_by_field_name("arguments")
    if args is None:
        return "?"
    named = [c for c in args.named_children]
    if len(named) >= 2:
        return ctx._txt(named[1]).split("\n")[0][:160]
    return "?"
