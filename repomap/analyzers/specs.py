"""One :class:`LangSpec` per tree-sitter language. Add a language here only."""
from __future__ import annotations

import re

from .treesitter import LangSpec, _Ctx, _routes_from_calls

# --- stdlib prefix sets (best-effort, used only to tag imports) ------------
_GO_STD = frozenset("""
 fmt os io bufio bytes strings strconv errors time context sync math sort net http
 encoding json regexp path filepath log flag reflect runtime unicode container
""".split())
_RUST_STD = frozenset({"std", "core", "alloc"})
_JAVA_STD = frozenset({"java", "javax", "jdk", "sun"})
_CS_STD = frozenset({"System", "Microsoft"})
_NODE_STD = frozenset("""
 fs path os http https net crypto stream events util url querystring child_process
 zlib buffer assert process cluster dns tls readline
""".split())
_PHP_STD: frozenset[str] = frozenset()


# =========================================================================
# JavaScript / TypeScript
# =========================================================================
_JS_DEFS = r"""
(function_declaration name:(identifier) @name parameters:(formal_parameters) @params) @func
(generator_function_declaration name:(identifier) @name parameters:(formal_parameters) @params) @func
(lexical_declaration (variable_declarator
    name:(identifier) @name
    value:[(arrow_function parameters:(formal_parameters) @params)
           (function_expression parameters:(formal_parameters) @params)])) @func
(class_declaration name:(identifier) @name) @class
(method_definition name:(property_identifier) @name parameters:(formal_parameters) @params) @method
(method_definition name:(private_property_identifier) @name parameters:(formal_parameters) @params) @method
"""
_TS_DEFS = _JS_DEFS.replace(
    "(class_declaration name:(identifier) @name) @class",
    "(class_declaration name:(type_identifier) @name) @class\n"
    "(abstract_class_declaration name:(type_identifier) @name) @class\n"
    "(interface_declaration name:(type_identifier) @name) @interface\n"
    "(enum_declaration name:(identifier) @name) @enum\n"
    "(type_alias_declaration name:(type_identifier) @name) @type_alias",
)
_JS_IMPORTS = r"""
(import_statement source:(string) @import)
(call_expression function:(identifier) @_r arguments:(arguments (string) @import)
    (#eq? @_r "require"))
"""
_JS_CALLS = r"""
(call_expression function:(identifier) @callee) @call
(call_expression function:(member_expression) @callee) @call
"""


def _js_endpoints(ctx: _Ctx) -> None:
    _routes_from_calls(ctx, frameworks={"app": "express", "router": "express",
                                        "fastify": "fastify", "*": "express/koa/fastify"})
    _decorator_endpoints_ts(ctx)
    _next_route_file(ctx)


def _next_route_file(ctx: _Ctx) -> None:
    """Next.js `app/**/route.ts` and `pages/api/**` files are HTTP handlers by their path alone."""
    from ..nextroutes import exported_methods, route_file
    rf = route_file(ctx.fa.path)
    if rf is None:
        return
    kind, url, _root = rf
    text = ctx.src.decode("utf-8", "replace")
    for method, line in exported_methods(text, kind):
        ctx.fa.endpoints.append(_mk_endpoint(ctx, method, url, "nextjs", "route" if kind == "app" else "handler",
                                             line))


def _decorator_endpoints_ts(ctx: _Ctx) -> None:
    """NestJS: @Controller('x') on a class + @Get(':id') on methods."""
    src = ctx.src
    text = src.decode("utf-8", "replace")
    ctrl = ""
    for m in re.finditer(r"@Controller\(\s*['\"]([^'\"]*)['\"]", text):
        ctrl = m.group(1)
        break
    for m in re.finditer(r"@(Get|Post|Put|Delete|Patch|All)\(\s*(?:['\"]([^'\"]*)['\"])?\s*\)",
                         text):
        verb, sub = m.group(1).upper(), m.group(2) or ""
        line = text.count("\n", 0, m.start()) + 1
        # handler = next method name after the decorator
        after = text[m.end():m.end() + 200]
        hm = re.search(r"(?:async\s+)?([A-Za-z_]\w*)\s*\(", after)
        handler = hm.group(1) if hm else "?"
        path = "/".join(p for p in (ctrl.strip("/"), sub.strip("/")) if p)
        ctx.fa.endpoints.append(
            _mk_endpoint(ctx, verb, "/" + path, "nestjs", handler, line))


# =========================================================================
# Java
# =========================================================================
_JAVA_DEFS = r"""
(package_declaration [(scoped_identifier) (identifier)] @package)
(class_declaration name:(identifier) @name) @class
(interface_declaration name:(identifier) @name) @interface
(enum_declaration name:(identifier) @name) @enum
(record_declaration name:(identifier) @name) @record
(method_declaration name:(identifier) @name parameters:(formal_parameters) @params) @method
(constructor_declaration name:(identifier) @name parameters:(formal_parameters) @params) @constructor
"""
_JAVA_IMPORTS = r"""
(import_declaration [(scoped_identifier) (identifier)] @import)
"""
_JAVA_CALLS = r"""
(method_invocation) @call
(object_creation_expression type:(_) @callee) @call
"""


def _java_endpoints(ctx: _Ctx) -> None:
    text = ctx.src.decode("utf-8", "replace")
    base = ""
    # only a class-level @RequestMapping is a prefix; one sitting on a method is an endpoint
    bm = re.search(
        r"@RequestMapping\(\s*(?:(?:path|value)\s*=\s*)?['\"]([^'\"]*)['\"][^)]*\)"
        r"(?:\s*@\w+(?:\([^)]*\))?)*\s*(?:(?:public|abstract|final)\s+)*(?:class|interface)\b", text)
    if bm:
        base = bm.group(1)
    for m in re.finditer(r"@RequestMapping\(\s*(?:(?:path|value)\s*=\s*)?['\"]([^'\"]*)['\"]([^)]*)\)", text):
        if bm and m.start() == bm.start():
            continue
        vm = re.search(r"RequestMethod\.(GET|POST|PUT|DELETE|PATCH)", m.group(2))
        line = text.count("\n", 0, m.start()) + 1
        hm = re.search(r"\b([A-Za-z_]\w*)\s*\(", text[m.end():m.end() + 300])
        path = "/" + "/".join(p for p in (base.strip("/"), m.group(1).strip("/")) if p)
        ctx.fa.endpoints.append(_mk_endpoint(ctx, vm.group(1) if vm else "ALL", path, "spring",
                                             hm.group(1) if hm else "?", line))
    pat = re.compile(
        r"@(Get|Post|Put|Delete|Patch)Mapping\(\s*"
        r"(?:path\s*=\s*|value\s*=\s*)?['\"]([^'\"]*)['\"]")
    for m in pat.finditer(text):
        verb = m.group(1).upper()
        sub = m.group(2)
        line = text.count("\n", 0, m.start()) + 1
        after = text[m.end():m.end() + 300]
        hm = re.search(r"\b([A-Za-z_]\w*)\s*\(", after)
        handler = hm.group(1) if hm else "?"
        path = "/" + "/".join(p for p in (base.strip("/"), sub.strip("/")) if p)
        ctx.fa.endpoints.append(_mk_endpoint(ctx, verb, path, "spring", handler, line))
    # JAX-RS
    jm = {"@GET": "GET", "@POST": "POST", "@PUT": "PUT", "@DELETE": "DELETE"}
    pm = re.search(r'@Path\(\s*"([^"]*)"', text)
    jbase = pm.group(1) if pm else ""
    for m in re.finditer(r"@(GET|POST|PUT|DELETE|HEAD)\b", text):
        line = text.count("\n", 0, m.start()) + 1
        ctx.fa.endpoints.append(_mk_endpoint(ctx, m.group(1), "/" + jbase.strip("/"),
                                             "jax-rs", "?", line))


# =========================================================================
# Go
# =========================================================================
_GO_DEFS = r"""
(package_clause (package_identifier) @package)
(type_declaration (type_spec name:(type_identifier) @name type:(struct_type))) @struct
(type_declaration (type_spec name:(type_identifier) @name type:(interface_type))) @interface
(function_declaration name:(identifier) @name parameters:(parameter_list) @params) @func
(method_declaration receiver:(parameter_list) @receiver
    name:(field_identifier) @name parameters:(parameter_list) @params) @method
"""
_GO_IMPORTS = r"""
(import_spec path:(interpreted_string_literal) @import)
"""
_GO_CALLS = r"""
(call_expression function:(identifier) @callee) @call
(call_expression function:(selector_expression) @callee) @call
"""


def _go_endpoints(ctx: _Ctx) -> None:
    _routes_from_calls(ctx, frameworks={"*": "go-http/gin/echo/fiber"})
    # http.HandleFunc("/x", h) — already covered by _routes_from_calls via verb=?
    text = ctx.src.decode("utf-8", "replace")
    for m in re.finditer(r'\.HandleFunc\(\s*"([^"]*)"\s*,\s*([A-Za-z_.]\w*)', text):
        line = text.count("\n", 0, m.start()) + 1
        ctx.fa.endpoints.append(_mk_endpoint(ctx, "ALL", m.group(1), "net/http",
                                             m.group(2), line))


# =========================================================================
# Rust
# =========================================================================
_RUST_DEFS = r"""
(struct_item name:(type_identifier) @name) @struct
(enum_item name:(type_identifier) @name) @enum
(trait_item name:(type_identifier) @name) @trait
(impl_item type:(type_identifier) @name) @nest
(function_item name:(identifier) @name parameters:(parameters) @params) @func
"""
_RUST_IMPORTS = r"""
(use_declaration argument:(_) @import)
"""
_RUST_CALLS = r"""
(call_expression function:(identifier) @callee) @call
(call_expression function:(field_expression) @callee) @call
(call_expression function:(scoped_identifier) @callee) @call
(macro_invocation macro:(identifier) @callee) @call
"""


# =========================================================================
# C / C++
# =========================================================================
_C_DEFS = r"""
(struct_specifier name:(type_identifier) @name body:(_)) @struct
(enum_specifier name:(type_identifier) @name body:(_)) @enum
(union_specifier name:(type_identifier) @name body:(_)) @struct
(function_definition declarator:(function_declarator declarator:(identifier) @name
    parameters:(parameter_list) @params)) @func
(function_definition declarator:(pointer_declarator declarator:(function_declarator
    declarator:(identifier) @name parameters:(parameter_list) @params))) @func
"""
_C_IMPORTS = r"""
(preproc_include path:(system_lib_string) @import)
(preproc_include path:(string_literal) @import)
"""
_C_CALLS = r"""
(call_expression function:(identifier) @callee) @call
(call_expression function:(field_expression) @callee) @call
"""

_CPP_DEFS = _C_DEFS + r"""
(class_specifier name:(type_identifier) @name body:(_)) @class
(namespace_definition name:(namespace_identifier) @name) @namespace
(function_definition declarator:(function_declarator declarator:(field_identifier) @name
    parameters:(parameter_list) @params)) @method
(function_definition declarator:(function_declarator declarator:(qualified_identifier) @name
    parameters:(parameter_list) @params)) @method
(function_definition declarator:(reference_declarator (function_declarator
    declarator:(identifier) @name parameters:(parameter_list) @params))) @func
"""
_CPP_CALLS = _C_CALLS + r"""
(call_expression function:(qualified_identifier) @callee) @call
"""


# =========================================================================
# C#
# =========================================================================
_CS_DEFS = r"""
(namespace_declaration name:(_) @name) @namespace
(file_scoped_namespace_declaration name:(_) @name) @namespace
(class_declaration name:(identifier) @name) @class
(interface_declaration name:(identifier) @name) @interface
(struct_declaration name:(identifier) @name) @struct
(record_declaration name:(identifier) @name) @record
(enum_declaration name:(identifier) @name) @enum
(method_declaration name:(identifier) @name parameters:(parameter_list) @params) @method
(constructor_declaration name:(identifier) @name parameters:(parameter_list) @params) @constructor
"""
_CS_IMPORTS = r"""
(using_directive [(qualified_name) (identifier)] @import)
"""
_CS_CALLS = r"""
(invocation_expression function:(identifier) @callee) @call
(invocation_expression function:(member_access_expression) @callee) @call
(object_creation_expression type:(_) @callee) @call
"""


def _cs_endpoints(ctx: _Ctx) -> None:
    text = ctx.src.decode("utf-8", "replace")
    rm = re.search(r'\[Route\(\s*"([^"]*)"', text)
    cm = re.search(r"class\s+(\w+?)(?:Controller)?\s*(?::|\{|$)", text[rm.end():]) if rm else None
    base = rm.group(1).replace("[controller]", cm.group(1).lower() if cm else "").strip("/") if rm else ""
    for m in re.finditer(r'\[Http(Get|Post|Put|Delete|Patch)\(\s*(?:"([^"]*)")?\s*\)', text):
        verb, sub = m.group(1).upper(), (m.group(2) or "")
        line = text.count("\n", 0, m.start()) + 1
        after = text[m.end():m.end() + 300]
        hm = re.search(r"\b([A-Za-z_]\w*)\s*\(", after)
        path = "/" + "/".join(p for p in (base, sub.strip("/")) if p)
        ctx.fa.endpoints.append(_mk_endpoint(ctx, verb, path, "aspnet",
                                             hm.group(1) if hm else "?", line))


# =========================================================================
# PHP
# =========================================================================
_PHP_DEFS = r"""
(namespace_definition name:(namespace_name) @name) @namespace
(class_declaration name:(name) @name) @class
(interface_declaration name:(name) @name) @interface
(enum_declaration name:(name) @name) @enum
(trait_declaration name:(name) @name) @trait
(function_definition name:(name) @name parameters:(formal_parameters) @params) @func
(method_declaration name:(name) @name parameters:(formal_parameters) @params) @method
"""
_PHP_IMPORTS = r"""
(namespace_use_declaration (namespace_use_clause [(qualified_name) (name)] @import))
"""
_PHP_CALLS = r"""
(function_call_expression function:(_) @callee) @call
(scoped_call_expression scope:(_) @scope name:(_) @callee) @call
(member_call_expression name:(_) @callee) @call
"""


def _php_endpoints(ctx: _Ctx) -> None:
    text = ctx.src.decode("utf-8", "replace")
    for m in re.finditer(
        r'Route::(get|post|put|patch|delete|any)\(\s*[\'"]([^\'"]*)[\'"]', text):
        line = text.count("\n", 0, m.start()) + 1
        after = text[m.end():m.end() + 160]
        hm = re.search(r'[\'"]([A-Za-z_\\]+@?\w*)[\'"]|\[([\w\\]+)::class\s*,\s*[\'"](\w+)', after)
        handler = "?"
        if hm:
            handler = hm.group(1) or (f"{hm.group(2)}::{hm.group(3)}" if hm.group(2) else "?")
        ctx.fa.endpoints.append(_mk_endpoint(ctx, m.group(1).upper(), m.group(2),
                                             "laravel", handler, line))


# --- shared endpoint constructor ---------------------------------------
def _mk_endpoint(ctx: _Ctx, method, path, framework, handler, line):
    from ..model import Endpoint
    return Endpoint(method=method, path=path or "?", framework=framework,
                    handler=handler or "?", file=ctx.fa.path, line=line,
                    language=ctx.spec.name).finalize()


# =========================================================================
# Assignment queries (captures: @target @rhs) — feed the taint engine
# =========================================================================
_JS_ASSIGN = r"""
(variable_declarator name:(identifier) @target value:(_) @rhs)
(assignment_expression left:(identifier) @target right:(_) @rhs)
(assignment_expression left:(member_expression) @target right:(_) @rhs)
"""
_JAVA_ASSIGN = r"""
(local_variable_declaration declarator:(variable_declarator
    name:(identifier) @target value:(_) @rhs))
(assignment_expression left:(identifier) @target right:(_) @rhs)
(field_access) @_ (assignment_expression left:(field_access) @target right:(_) @rhs)
"""
_GO_ASSIGN = r"""
(short_var_declaration left:(expression_list (identifier) @target)
    right:(expression_list (_) @rhs))
(assignment_statement left:(expression_list (identifier) @target)
    right:(expression_list (_) @rhs))
(var_spec name:(identifier) @target value:(expression_list (_) @rhs))
"""
_RUST_ASSIGN = r"""
(let_declaration pattern:(identifier) @target value:(_) @rhs)
(assignment_expression left:(identifier) @target right:(_) @rhs)
"""
_C_ASSIGN = r"""
(init_declarator declarator:(identifier) @target value:(_) @rhs)
(assignment_expression left:(identifier) @target right:(_) @rhs)
"""
_CS_ASSIGN = r"""
(variable_declarator name:(identifier) @target (_) @rhs)
(assignment_expression left:(identifier) @target right:(_) @rhs)
"""
_PHP_ASSIGN = r"""
(assignment_expression left:(variable_name) @target right:(_) @rhs)
(assignment_expression left:(member_access_expression) @target right:(_) @rhs)
"""


def build_specs() -> list[LangSpec]:
    js_strip = lambda s: s.strip('"\'` ')
    return [
        LangSpec("javascript", "javascript", _JS_DEFS, _JS_IMPORTS, _JS_CALLS,
                 assign_query=_JS_ASSIGN, ns_capture="package", stdlib=_NODE_STD,
                 strip_import=js_strip, endpoints=_js_endpoints),
        LangSpec("typescript", "typescript", _TS_DEFS, _JS_IMPORTS, _JS_CALLS,
                 assign_query=_JS_ASSIGN, stdlib=_NODE_STD, strip_import=js_strip,
                 endpoints=_js_endpoints),
        LangSpec("java", "java", _JAVA_DEFS, _JAVA_IMPORTS, _JAVA_CALLS,
                 assign_query=_JAVA_ASSIGN, stdlib=_JAVA_STD,
                 strip_import=lambda s: s.strip(), endpoints=_java_endpoints),
        LangSpec("go", "go", _GO_DEFS, _GO_IMPORTS, _GO_CALLS,
                 assign_query=_GO_ASSIGN, stdlib=_GO_STD,
                 strip_import=lambda s: s.strip('"'), endpoints=_go_endpoints),
        LangSpec("rust", "rust", _RUST_DEFS, _RUST_IMPORTS, _RUST_CALLS,
                 assign_query=_RUST_ASSIGN, ns_capture="package", stdlib=_RUST_STD,
                 strip_import=lambda s: s.strip()),
        LangSpec("c", "c", _C_DEFS, _C_IMPORTS, _C_CALLS,
                 assign_query=_C_ASSIGN, strip_import=lambda s: s.strip('"<> ')),
        LangSpec("cpp", "cpp", _CPP_DEFS, _C_IMPORTS, _CPP_CALLS,
                 assign_query=_C_ASSIGN, strip_import=lambda s: s.strip('"<> ')),
        LangSpec("csharp", "csharp", _CS_DEFS, _CS_IMPORTS, _CS_CALLS,
                 assign_query=_CS_ASSIGN, stdlib=_CS_STD,
                 strip_import=lambda s: s.strip(), endpoints=_cs_endpoints),
        LangSpec("php", "php", _PHP_DEFS, _PHP_IMPORTS, _PHP_CALLS,
                 assign_query=_PHP_ASSIGN, strip_import=lambda s: s.strip("\\ "),
                 endpoints=_php_endpoints),
    ]
