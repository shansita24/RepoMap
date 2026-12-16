"""Python analyzer built on the standard library ``ast`` module.

Preferred over tree-sitter for Python: real signatures, decorators, docstrings,
nested scopes and accurate qualified names.
"""
from __future__ import annotations

import ast
import warnings

from ..model import Assign, Call, Endpoint, FileAnalysis, Import, Symbol
from .base import LanguageAnalyzer

_HTTP_METHODS = {"get", "post", "put", "delete", "patch", "head", "options", "trace"}
#: LangChain / LangChain-core constructors that register a function as an
#: LLM-agent-callable tool — see `_agent_tool_call` / `_endpoints`'s `@tool` case.
_AGENT_TOOL_CTORS = {"Tool", "StructuredTool"}

_PY_STDLIB = frozenset("""
    abc argparse asyncio base64 collections contextlib copy csv dataclasses datetime
    decimal enum functools glob gzip hashlib hmac html http io itertools json logging
    math multiprocessing os pathlib pickle queue random re secrets shutil signal socket
    sqlite3 ssl string struct subprocess sys tempfile textwrap threading time traceback
    types typing unittest urllib uuid warnings weakref xml zipfile zlib inspect ast
    importlib platform shlex email calendar bisect heapq array configparser functools
""".split())


class PythonAstAnalyzer(LanguageAnalyzer):
    name = "python-ast"
    # v3: Assign + Call.args; v4: f-string interpolation markers kept;
    # v5: LangChain/agent `Tool(...)`/`StructuredTool(...)`/`@tool` -> Endpoint
    # v6: `@router.websocket(...)` and FastAPI `@router.api_route(...)` are endpoints
    version = 6

    def languages(self) -> set[str]:
        return {"python"}

    def analyze(self, path, source, language, sha256, size) -> FileAnalysis:
        text = source.decode("utf-8", "replace")
        fa = FileAnalysis(
            path=path, language="python", analyzer=self.name,
            analyzer_version=self.version, status="analyzed",
            sha256=sha256, size=size, lines=text.count("\n") + 1,
        )
        try:
            with warnings.catch_warnings():               # an invalid escape in the scanned code is its warning, not ours
                warnings.simplefilter("ignore", SyntaxWarning)
                tree = ast.parse(text, filename=path)
        except SyntaxError as exc:
            fa.status = "error"
            fa.error = f"syntax error: {exc}"
            return fa

        module_qual = _module_qual(path)
        if module_qual:
            fa.symbols.append(
                Symbol(name=module_qual.split(".")[-1], qualified_name=module_qual,
                       kind="module", language="python", file=path,
                       line=1, end_line=text.count("\n") + 1).finalize()
            )
        _Walker(fa, module_qual).run(tree)
        return fa


def _module_qual(path: str) -> str:
    parts = path.replace("\\", "/").split("/")
    if not parts or not parts[-1].endswith(".py"):
        return ""
    parts[-1] = parts[-1][:-3]
    if parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(p for p in parts if p and p not in (".", ".."))


class _Walker:
    """Single manual traversal that keeps an explicit (name, is_class) scope."""

    def __init__(self, fa: FileAnalysis, module_qual: str):
        self.fa = fa
        self.module = module_qual or "<module>"
        self.stack: list[tuple[str, bool]] = []

    def run(self, tree: ast.Module) -> None:
        for node in tree.body:
            self._top(node)

    # -- dispatch -----------------------------------------------------
    def _top(self, node: ast.AST) -> None:
        if isinstance(node, ast.Import):
            self._import(node)
        elif isinstance(node, ast.ImportFrom):
            self._import_from(node)
        elif isinstance(node, ast.ClassDef):
            self._class(node)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            self._function(node, isinstance(node, ast.AsyncFunctionDef))
        else:
            self._calls(node, caller=self._qual(None))
            self._assigns(node, func=self._qual(None) if self.stack else None)

    def _qual(self, name: str | None) -> str:
        base = ".".join(n for n, _ in self.stack)
        if name is None:
            return base or self.module
        return f"{base}.{name}" if base else name

    # -- imports ----------------------------------------------------
    def _import(self, node: ast.Import) -> None:
        for alias in node.names:
            self.fa.imports.append(
                Import(file=self.fa.path, language="python",
                       raw=f"import {alias.name}", module=alias.name,
                       line=node.lineno,
                       kind="stdlib" if is_stdlib(alias.name) else "unknown").finalize()
            )

    def _import_from(self, node: ast.ImportFrom) -> None:
        mod = ("." * (node.level or 0)) + (node.module or "")
        names = [a.name for a in node.names]
        kind = "internal" if node.level else ("stdlib" if is_stdlib(mod) else "unknown")
        self.fa.imports.append(
            Import(file=self.fa.path, language="python",
                   raw=f"from {mod} import {', '.join(names)}",
                   module=mod, names=names, line=node.lineno, kind=kind).finalize()
        )

    # -- class / function ----------------------------------------
    def _class(self, node: ast.ClassDef) -> None:
        qual = self._qual(node.name)
        self.fa.symbols.append(
            Symbol(name=node.name, qualified_name=qual, kind="class",
                   language="python", file=self.fa.path, line=node.lineno,
                   end_line=getattr(node, "end_lineno", node.lineno),
                   parent=self._qual(None) if self.stack else None,
                   decorators=[_expr(d) for d in node.decorator_list],
                   signature="class " + node.name + "("
                             + ", ".join(_expr(b) for b in node.bases) + ")",
                   doc=_docline(node)).finalize()
        )
        self.stack.append((node.name, True))
        for child in node.body:
            self._top(child)
        self.stack.pop()

    def _function(self, node, is_async: bool) -> None:
        in_class = bool(self.stack) and self.stack[-1][1]
        kind = "method" if in_class else "function"
        if in_class and node.name in ("__init__", "__new__"):
            kind = "constructor"
        qual = self._qual(node.name)
        params = _params(node.args)
        self.fa.symbols.append(
            Symbol(name=node.name, qualified_name=qual, kind=kind,
                   language="python", file=self.fa.path, line=node.lineno,
                   end_line=getattr(node, "end_lineno", node.lineno),
                   parent=self._qual(None) if self.stack else None,
                   visibility="private" if node.name.startswith("_") else "public",
                   params=params,
                   return_type=_expr(node.returns) if node.returns else None,
                   decorators=[_expr(d) for d in node.decorator_list],
                   signature=("async " if is_async else "")
                             + node.name + "(" + ", ".join(params) + ")",
                   doc=_docline(node)).finalize()
        )
        self._endpoints(node)
        self.stack.append((node.name, False))
        for child in node.body:
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                self._top(child)
            else:
                self._calls(child, caller=qual)
                self._assigns(child, func=qual)
        self.stack.pop()

    # -- calls ----------------------------------------------------
    def _calls(self, node: ast.AST, caller: str) -> None:
        for sub in ast.walk(node):
            if isinstance(sub, ast.Call):
                expr = _expr(sub.func)
                self.fa.calls.append(
                    Call(file=self.fa.path, language="python", callee_expr=expr,
                         callee_name=expr.split(".")[-1],
                         line=getattr(sub, "lineno", 0), caller=caller,
                         args=[_argtext(a) for a in sub.args]
                              + [_argtext(k.value) for k in sub.keywords]).finalize()
                )
                if isinstance(sub.func, ast.Name) and sub.func.id in {
                    "path", "re_path", "url"
                }:
                    self._django_route(sub)
                elif (isinstance(sub.func, ast.Name) and sub.func.id in _AGENT_TOOL_CTORS) or \
                        (isinstance(sub.func, ast.Attribute) and sub.func.attr == "from_function"):
                    self._agent_tool_call(sub)

    # -- assignments (for taint) --------------------------------
    def _assigns(self, node: ast.AST, func: str | None) -> None:
        for sub in ast.walk(node):
            targets: list[ast.expr] = []
            value: ast.expr | None = None
            if isinstance(sub, ast.Assign):
                targets, value = list(sub.targets), sub.value
            elif isinstance(sub, ast.AnnAssign) and sub.value is not None:
                targets, value = [sub.target], sub.value
            elif isinstance(sub, ast.AugAssign):
                targets, value = [sub.target], sub.value
            elif isinstance(sub, ast.NamedExpr):
                targets, value = [sub.target], sub.value
            if value is None:
                continue
            for tgt in _flatten_targets(targets):
                self.fa.assigns.append(
                    Assign(file=self.fa.path, language="python", func=func,
                           target=tgt, rhs=_argtext(value),
                           line=getattr(sub, "lineno", 0),
                           rhs_names=_names_in(value),
                           rhs_call=_expr(value.func) if isinstance(value, ast.Call)
                           else None).finalize()
                )

    # -- endpoints ------------------------------------------------
    def _endpoints(self, node) -> None:
        for dec in node.decorator_list:
            if not isinstance(dec, ast.Call) or not isinstance(dec.func, ast.Attribute):
                continue
            attr = dec.func.attr
            path = _first_str(dec)
            if attr in _HTTP_METHODS:
                self.fa.endpoints.append(
                    Endpoint(method=attr.upper(), path=path or "?",
                             framework="fastapi/starlette", handler=node.name,
                             file=self.fa.path, line=node.lineno,
                             language="python").finalize()
                )
            elif attr in ("websocket", "websocket_route"):
                self.fa.endpoints.append(
                    Endpoint(method="WEBSOCKET", path=path or "?", framework="fastapi/starlette",
                             handler=node.name, file=self.fa.path, line=node.lineno,
                             language="python").finalize()
                )
            elif attr == "route" or attr == "api_route":
                for m in _methods_kw(dec) or ["GET"]:
                    self.fa.endpoints.append(
                        Endpoint(method=m.upper(), path=path or "?",
                                 framework="flask", handler=node.name,
                                 file=self.fa.path, line=node.lineno,
                                 language="python").finalize()
                    )
        for dec in node.decorator_list:
            # LangChain / LangChain-core `@tool` — decorates the function that
            # becomes an LLM-agent-callable tool, same attack-surface concept as
            # an HTTP endpoint (see model.py Endpoint + rules.py llm-excessive-agency).
            dec_name = (dec.func.id if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Name)
                       else dec.id if isinstance(dec, ast.Name) else None)
            if dec_name == "tool":
                name = (_first_str(dec) if isinstance(dec, ast.Call) else None) or node.name
                self.fa.endpoints.append(
                    Endpoint(method="TOOL", path=name, framework="langchain-tool",
                             handler=node.name, file=self.fa.path, line=node.lineno,
                             language="python").finalize()
                )

    # -- LLM agent tools: `Tool(name=..., func=<handler>, ...)` /
    # `StructuredTool.from_function(func=<handler>, name=..., ...)`. Modelled as
    # an Endpoint (framework="langchain-tool") so every endpoint-consuming rule
    # and view (attack surface, missing-authorization-style checks, `ask`) gets
    # LLM tool call sites for free instead of needing a parallel concept.
    def _agent_tool_call(self, call: ast.Call) -> None:
        name = func_ref = None
        for kw in call.keywords:
            if kw.arg == "name" and isinstance(kw.value, ast.Constant) \
                    and isinstance(kw.value.value, str):
                name = kw.value.value
            elif kw.arg == "func" and isinstance(kw.value, ast.Name):
                func_ref = kw.value.id
        if name is None and call.args and isinstance(call.args[0], ast.Constant) \
                and isinstance(call.args[0].value, str):
            name = call.args[0].value
        if func_ref is None:
            for a in call.args:
                if isinstance(a, ast.Name):
                    func_ref = a.id
                    break
        if not func_ref:
            return
        self.fa.endpoints.append(
            Endpoint(method="TOOL", path=name or func_ref, framework="langchain-tool",
                     handler=func_ref, file=self.fa.path, line=call.lineno,
                     language="python").finalize()
        )

    def _django_route(self, call: ast.Call) -> None:
        route = _first_str(call)
        if route is None:
            return
        handler = _expr(call.args[1]) if len(call.args) >= 2 else "?"
        self.fa.endpoints.append(
            Endpoint(method="*", path=route, framework="django", handler=handler,
                     file=self.fa.path, line=call.lineno, language="python").finalize()
        )


# -- small helpers -----------------------------------------------------


def _params(a: ast.arguments) -> list[str]:
    out: list[str] = [x.arg for x in getattr(a, "posonlyargs", [])]
    if getattr(a, "posonlyargs", []):
        out.append("/")
    out += [x.arg for x in a.args]
    if a.vararg:
        out.append("*" + a.vararg.arg)
    elif a.kwonlyargs:
        out.append("*")
    out += [x.arg for x in a.kwonlyargs]
    if a.kwarg:
        out.append("**" + a.kwarg.arg)
    return out


def _docline(node) -> str | None:
    d = ast.get_docstring(node)
    return d.split("\n")[0][:200] if d else None


def _expr(node: ast.AST | None) -> str:
    if node is None:
        return "?"
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{_expr(node.value)}.{node.attr}"
    if isinstance(node, ast.Call):
        return f"{_expr(node.func)}(...)"
    if isinstance(node, ast.Constant):
        return repr(node.value)
    if isinstance(node, ast.Subscript):
        return f"{_expr(node.value)}[...]"
    return type(node).__name__


def _argtext(node: ast.AST | None, _depth: int = 0) -> str:
    """Compact but identifier-preserving rendering of an expression."""
    if node is None or _depth > 6:
        return "?"
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{_argtext(node.value, _depth + 1)}.{node.attr}"
    if isinstance(node, ast.Call):
        inner = ", ".join(_argtext(a, _depth + 1) for a in node.args)
        return f"{_argtext(node.func, _depth + 1)}({inner})"
    if isinstance(node, ast.Constant):
        return repr(node.value)
    if isinstance(node, ast.Subscript):
        return f"{_argtext(node.value, _depth + 1)}[{_argtext(node.slice, _depth + 1)}]"
    if isinstance(node, (ast.BinOp,)):
        return f"{_argtext(node.left, _depth + 1)} + {_argtext(node.right, _depth + 1)}"
    if isinstance(node, ast.JoinedStr):  # f-string — keep interpolation markers
        return "f'" + "".join(
            "{" + _argtext(v.value, _depth + 1) + "}" if isinstance(v, ast.FormattedValue)
            else (str(v.value) if isinstance(v, ast.Constant) else "")
            for v in node.values
        ) + "'"
    if isinstance(node, ast.BoolOp):
        return " op ".join(_argtext(v, _depth + 1) for v in node.values)
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return "[" + ", ".join(_argtext(e, _depth + 1) for e in node.elts) + "]"
    if isinstance(node, ast.Starred):
        return "*" + _argtext(node.value, _depth + 1)
    if isinstance(node, ast.IfExp):
        return f"{_argtext(node.body, _depth + 1)} if _ else {_argtext(node.orelse, _depth + 1)}"
    return type(node).__name__


def _names_in(node: ast.AST) -> list[str]:
    out: list[str] = []
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name):
            out.append(sub.id)
        elif isinstance(sub, ast.Attribute):
            out.append(sub.attr)
    # de-dupe, keep order
    seen: set[str] = set()
    return [n for n in out if not (n in seen or seen.add(n))]


def _flatten_targets(targets: list[ast.expr]) -> list[str]:
    out: list[str] = []
    for t in targets:
        if isinstance(t, ast.Name):
            out.append(t.id)
        elif isinstance(t, ast.Attribute):
            out.append(_argtext(t))
        elif isinstance(t, ast.Subscript):
            out.append(_argtext(t.value))
        elif isinstance(t, (ast.Tuple, ast.List)):
            out.extend(_flatten_targets(list(t.elts)))
    return out


def _first_str(call: ast.Call) -> str | None:
    for a in call.args:
        if isinstance(a, ast.Constant) and isinstance(a.value, str):
            return a.value
    return None


def _methods_kw(call: ast.Call) -> list[str] | None:
    for kw in call.keywords:
        if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple, ast.Set)):
            vals = [e.value for e in kw.value.elts
                    if isinstance(e, ast.Constant) and isinstance(e.value, str)]
            return vals or None
    return None


def is_stdlib(module: str) -> bool:
    return module.split(".")[0].lstrip(".") in _PY_STDLIB
