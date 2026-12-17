"""Generic rules for flaws a source-to-sink taint engine and pattern scanners both miss: untrusted input that does not arrive over HTTP,
query checks that can be bypassed, authorization that fails open, tenant filters that are optional, "read-only" tools that write, insecure
defaults, unpinned execution, sensitive data in logs and in notebook outputs.

Nothing here knows any particular application. Each rule describes a shape of code, not a name.

Untrusted entry points (beyond HTTP handlers, which taint.py already covers):

  agent-tool        parameters of LLM/agent tools: @tool, @mcp.tool(), @function_tool, BaseTool._run, and the arguments of an OpenAI or
                    Anthropic tool call (tool_call.function.arguments, a tool_use block's .input)
  queue-consumer    Celery/RQ tasks, Kafka/SQS/RabbitMQ consumers (@shared_task, @app.task, on_message_callback=, consumer.poll(),
                    receive_message())
  webhook           handlers on webhook/callback/event routes and serverless event handlers (event["body"])
  graphql-resolver  Strawberry/Ariadne/Graphene resolvers (@strawberry.field, @query.field, resolve_*)

Python is analysed with `ast`: a function-local taint pass seeded from an entry point's parameters, and per-function summaries ("this
function runs its Nth argument as a query") so a call through a shared helper (`run_query(sql)`) is followed across files. JavaScript,
TypeScript, shell, Dockerfile, CI and notebook files are matched as text.

Rules:
  untrusted-query-execute        a non-constant query built from an untrusted entry point reaches a DB execute call
  sql-regex-table-allowlist      a regular expression over FROM/JOIN decides which tables a query may touch
  sql-identifier-quoted-compare  a SQL parser's identifier is compared with its quotes kept (str(table.this), .sql())
  authz-fail-open                an authorization check returns "allowed" when it fails (an except/catch that returns True)
  optional-tenant-filter         a tenant/org/owner filter is applied only when a value happens to be set
  readonly-tool-writes           a tool declared read-only runs a write (INSERT/UPDATE/DELETE..., .delete(), .save(), a POST)
  declared-read-mutates          an operation declared read-only by a different adapter mutates state — today a GET/HEAD/OPTIONS HTTP
                                 route whose handler writes (the general declared-vs-actual side-effect case; off unless opted in)
  getenv-insecure-default        an environment lookup whose default turns on debug, reload or an auth bypass, or turns off verification
  unpinned-npx / unpinned-package-install / container-image-latest
                                 code fetched and run at an unpinned version (npx/uvx without a version, pip/npm -g installs without a
                                 version, :latest or untagged images). curl|sh and unpinned Actions are iac_rules.py's.
  sensitive-data-logged          request bodies, tool arguments, tokens, passwords or emails logged at INFO or below
  hardcoded-signing-secret       a token/session signing key (SECRET_KEY, JWT secret, jwt.encode/sign) set to a string literal
  mass-assignment                a handler lets the request set a privileged model field (admin/role) or spreads the body into a write
  sensitive-data-in-response     a credential field (password/secret/token) is returned or serialised into an HTTP response body
  user-enumeration               an auth path returns distinct "no such user" vs "wrong password" messages, revealing valid accounts
  xxe                            XML parsed with external-entity/DTD resolution enabled (lxml unsafe parser, or stdlib without defusedxml)
  jwt-none-algorithm / jwt-algorithm-confusion / jwt-verification-disabled
                                 a JWT accepted-algorithm set allows 'none', mixes asymmetric+symmetric families, or decode disables verification
  command-injection              request input reaches an OS command, following helper hops the core source->sink taint does not
  cbc-padding-oracle             unauthenticated CBC decryption (no MAC/AEAD) -- the setup for a padding-oracle attack
  notebook-output-secret / notebook-output-personal-data
                                 a committed notebook's saved outputs contain a credential or personal data
"""
from __future__ import annotations

import ast
import os
import warnings
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from . import rulekit as rk
from .model import Finding

_PY = (".py",)
_JS = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx")
_MAX_PY_FILES = 8000
_MAX_FUNCS = 40000

# ---------------------------------------------------------------------------
# entry points
# ---------------------------------------------------------------------------

_TOOL_DECOS = {"tool", "function_tool", "kernel_function", "ai_function", "ai_tool", "tool_call", "register_tool"}
_CONSUMER_DECOS = {"consumer", "subscribe", "subscriber", "listener", "sqs_listener", "kafka_listener", "rabbit_listener", "rabbitmq_listener",
                   "on_message", "message_handler", "agent"}
#: background tasks (Celery, RQ, Dramatiq): their arguments come from whoever enqueues the task, usually the application itself. A lower-trust
#: source: reported, at low severity, so a task that runs its argument as SQL is visible without drowning the queue and tool findings.
_TASK_DECOS = {"task", "shared_task", "periodic_task", "actor", "job"}
_GRAPHQL_DECOS = {"field", "mutation", "subscription"}
_GRAPHQL_BASES = re.compile(r"(?i)^(strawberry|query|mutation|subscription|ariadne|graphene|schema|type_defs|obj|object_type)$")
_ROUTE_DECOS = {"route", "get", "post", "put", "patch", "delete", "api_route", "websocket"}
_WEBHOOK_PATH = re.compile(r"(?i)(web-?hooks?\b|/hooks?/|/callbacks?\b|/events?/?$)")
_NOT_INPUT = {"self", "cls", "info", "ctx", "context", "root", "parent", "obj", "_", "run_manager", "callbacks", "config"}

_SOURCE_EXPR = {
    "agent-tool": re.compile(r"\.function\.arguments\b|\btool_calls?\b[^\n]*\.(arguments|args|input)\b|\b(block|content_block|tool_use\w*)\.input\b|"
                             r"\btool_input\b|\btool_args\b"),
    "queue-consumer": re.compile(r"\b\w*consumer\w*\.(poll|consume|getone|getmany)\s*\(|\.receive_messages?\s*\(|\.basic_get\s*\(|\bKafkaConsumer\b|"
                                 r"\bsubscriber\.pull\s*\("),
    "webhook": re.compile(r"\brequest\.(get_json|json|data|get_data|form|values|args|body|stream)\b|\bevent\s*\[\s*['\"](body|queryStringParameters|pathParameters)"),
}
_KIND_TEXT = {"agent-tool": "an LLM/agent tool argument", "queue-consumer": "a queue message", "webhook": "a webhook or event body",
              "graphql-resolver": "a GraphQL resolver argument", "background-task": "a background task argument (lower trust: set by whoever "
              "enqueues the task)"}


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Call):
        node = node.func
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def _deco_kind(fn: ast.FunctionDef | ast.AsyncFunctionDef, class_bases: list[str]) -> str | None:
    for d in fn.decorator_list:
        name = _dotted(d)
        last, first = name.rsplit(".", 1)[-1], name.split(".", 1)[0]
        if last in _TOOL_DECOS:
            return "agent-tool"
        if last in _CONSUMER_DECOS:
            return "queue-consumer"
        if last in _TASK_DECOS:
            return "background-task"
        if last in _GRAPHQL_DECOS and "." in name and _GRAPHQL_BASES.match(first):
            return "graphql-resolver"
        if last in _ROUTE_DECOS and isinstance(d, ast.Call) and d.args and isinstance(d.args[0], ast.Constant) \
                and isinstance(d.args[0].value, str) and _WEBHOOK_PATH.search(d.args[0].value):
            return "webhook"
    if fn.name in ("_run", "_arun") and any(b.endswith("BaseTool") or b.endswith("Tool") for b in class_bases):
        return "agent-tool"
    if fn.name.startswith("resolve_") and any("ObjectType" in b or "Mutation" in b for b in class_bases):
        return "graphql-resolver"
    if fn.name in ("lambda_handler", "handler") and [a.arg for a in fn.args.args][:2] == ["event", "context"]:
        return "webhook"
    return None


def _params(fn) -> list[str]:
    a = fn.args
    return [p.arg for p in (a.posonlyargs + a.args + a.kwonlyargs) if p.arg not in _NOT_INPUT] + \
        ([a.vararg.arg] if a.vararg else []) + ([a.kwarg.arg] if a.kwarg else [])


def _positional(fn) -> list[str]:
    names = [p.arg for p in fn.args.posonlyargs + fn.args.args]
    return names[1:] if names and names[0] in ("self", "cls") else names


# ---------------------------------------------------------------------------
# function-local taint over the AST
# ---------------------------------------------------------------------------

_CLEANSERS = {"int", "float", "bool", "len", "UUID", "uuid4", "abs", "round", "hash", "isinstance", "type"}
_EXEC_ATTRS = {"execute", "executemany", "executescript", "exec_driver_sql", "raw", "read_sql", "read_sql_query", "raw_sql"}
_QUERY_RECV = re.compile(r"(?i)(conn|cursor|cur|client|db|session|engine|connection|spark|warehouse|bq|ch)$")
_GUARD = re.compile(r"(?i)(validat|sanitiz|allow|permit|authori|guard|check|ensure|verify|assert_|restrict|scope)")


def _names_in(expr: ast.AST) -> set[str]:
    out: set[str] = set()

    def walk(n):
        if isinstance(n, ast.Call) and _dotted(n.func).rsplit(".", 1)[-1] in _CLEANSERS:
            return
        if isinstance(n, ast.Name):
            out.add(n.id)
        for c in ast.iter_child_nodes(n):
            walk(c)
    walk(expr)
    return out


def _targets(t: ast.AST) -> list[str]:
    if isinstance(t, ast.Name):
        return [t.id]
    if isinstance(t, (ast.Tuple, ast.List)):
        return [n for e in t.elts for n in _targets(e)]
    if isinstance(t, ast.Starred):
        return _targets(t.value)
    return []


def _is_const_str(e: ast.AST) -> bool:
    return isinstance(e, ast.Constant) and isinstance(e.value, (str, bytes))


@dataclass
class _FuncInfo:
    file: str
    node: ast.AST
    name: str
    positional: list[str]
    kind: str | None = None
    imported: set = field(default_factory=set)


@dataclass
class _Hit:
    line: int
    via: list[str] = field(default_factory=list)


_STOP_NAMES = {"get", "set", "add", "run", "call", "update", "append", "extend", "send", "main", "pop", "put", "post", "delete"}


class _Taint:
    """Statements in order, twice (so a loop's later assignments reach its earlier uses); a name is tainted when its value contains a
    tainted name or an untrusted source expression."""

    def __init__(self, fn, seeds: set[str], source_rx: list[re.Pattern], summaries: dict[str, set[int]], funcs_by_name: dict,
                 imported: set[str] = frozenset()):
        self.fn, self.tainted, self.rx = fn, set(seeds), source_rx
        self.summaries, self.funcs_by_name, self.imported = summaries, funcs_by_name, imported
        self.hits: list[_Hit] = []
        self.guarded = False

    def expr_tainted(self, e: ast.AST | None) -> bool:
        if e is None:
            return False
        if _names_in(e) & self.tainted:
            return True
        if self.rx:
            try:
                text = ast.unparse(e)
            except Exception:                                   # noqa: BLE001
                return False
            return any(r.search(text) for r in self.rx)
        return False

    def run(self) -> "_Taint":
        for _ in range(2):
            for node in ast.walk(self.fn):
                if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                    val = node.value
                    tg = node.targets if isinstance(node, ast.Assign) else [node.target]
                    if self.expr_tainted(val) or (isinstance(node, ast.AugAssign) and self.expr_tainted(node.target)):
                        for t in tg:
                            self.tainted.update(_targets(t))
                elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
                    if self.expr_tainted(node.iter):
                        self.tainted.update(_targets(node.target))
                elif isinstance(node, ast.withitem) and node.optional_vars is not None and self.expr_tainted(node.context_expr):
                    self.tainted.update(_targets(node.optional_vars))
                elif isinstance(node, ast.NamedExpr) and self.expr_tainted(node.value):
                    self.tainted.update(_targets(node.target))
        for node in ast.walk(self.fn):
            if not isinstance(node, ast.Call):
                continue
            callee = _dotted(node.func)
            last = callee.rsplit(".", 1)[-1]
            if _GUARD.search(last) and any(self.expr_tainted(a) for a in node.args):
                self.guarded = True
            q = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg in ("sql", "query", "statement", "stmt")), None)
            if isinstance(node.func, ast.Attribute) and q is not None and not _is_const_str(q):
                recv = _dotted(node.func.value).rsplit(".", 1)[-1]
                if (last in _EXEC_ATTRS or (last in ("query", "sql") and _QUERY_RECV.search(recv or ""))) and self.expr_tainted(q):
                    self.hits.append(_Hit(node.lineno, [f"{callee}(…)"]))
                    continue
            # a helper's summary is used only when the call can only mean that helper: a plain call or a call on self/cls or on an imported
            # module, to a name defined once in the repository (funcs_by_name holds only those)
            resolvable = isinstance(node.func, ast.Name) or (isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name)
                                                              and (node.func.value.id in ("self", "cls") or node.func.value.id in self.imported))
            idx = self.summaries.get(last) if resolvable and last not in _STOP_NAMES else None
            if idx:
                for i, a in enumerate(node.args):
                    if i in idx and not _is_const_str(a) and self.expr_tainted(a):
                        tgt = self.funcs_by_name.get(last)
                        self.hits.append(_Hit(node.lineno, [f"{last}(…)" + (f" in {tgt.file}" if tgt else "")]))
                        break
                else:
                    tgt = self.funcs_by_name.get(last)
                    if tgt is not None:
                        for k in node.keywords:
                            if k.arg in tgt.positional and tgt.positional.index(k.arg) in idx and self.expr_tainted(k.value):
                                self.hits.append(_Hit(node.lineno, [f"{last}(…) in {tgt.file}"]))
                                break
        return self


# ---------------------------------------------------------------------------
# the repository-wide Python pass
# ---------------------------------------------------------------------------

def _parse_all(repo: Path, tracked: list[str]) -> dict[str, tuple[str, ast.Module]]:
    out = {}
    for rel in tracked:
        if not rel.endswith(_PY) or rk.is_non_prod(rel):
            continue
        text = rk.read_text(repo, rel)
        if not text:
            continue
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", SyntaxWarning)
                out[rel] = (text, ast.parse(text, filename=rel))
        except (SyntaxError, ValueError):
            continue
        if len(out) >= _MAX_PY_FILES:
            break
    return out


def _functions(mods: dict[str, tuple[str, ast.Module]]) -> list[_FuncInfo]:
    out: list[_FuncInfo] = []
    for rel, (_text, tree) in mods.items():
        imported = {(a.asname or a.name).split(".")[0] for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom)) for a in n.names}

        def visit(node, bases):
            for c in ast.iter_child_nodes(node):
                if isinstance(c, ast.ClassDef):
                    visit(c, [_dotted(b) for b in c.bases])
                elif isinstance(c, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    out.append(_FuncInfo(rel, c, c.name, _positional(c), _deco_kind(c, bases), imported))
                    visit(c, [])
                else:
                    visit(c, bases)
        visit(tree, [])
        if len(out) > _MAX_FUNCS:
            break
    # functions handed to a queue client as the message callback are consumers too
    callbacks = set()
    for rel, (_text, tree) in mods.items():
        for n in ast.walk(tree):
            if isinstance(n, ast.Call):
                for k in n.keywords:
                    if k.arg in ("on_message_callback", "callback", "on_message", "message_handler") and isinstance(k.value, (ast.Name, ast.Attribute)):
                        callbacks.add(_dotted(k.value).rsplit(".", 1)[-1])
    for f in out:
        if f.kind is None and f.name in callbacks:
            f.kind = "queue-consumer"
    return out


def _summaries(funcs: list[_FuncInfo]) -> tuple[dict[str, set[int]], dict[str, _FuncInfo]]:
    """name -> indexes of the positional parameters the function runs as a query (directly or through another summarised function)."""
    count: dict[str, int] = {}
    for f in funcs:
        count[f.name] = count.get(f.name, 0) + 1
    by_name = {f.name: f for f in funcs if count[f.name] == 1 and f.name not in _STOP_NAMES}
    called = {id(f): {_dotted(n.func).rsplit(".", 1)[-1] for n in ast.walk(f.node) if isinstance(n, ast.Call)} for f in funcs}
    direct = _EXEC_ATTRS | {"query", "sql"}
    summ: dict[str, set[int]] = {}
    for _ in range(4):
        changed = False
        for f in funcs:
            if f.kind is not None or f.name not in by_name or not f.positional or not (called[id(f)] & (direct | summ.keys())):
                continue
            for i, p in enumerate(f.positional):
                if i in summ.get(f.name, set()):
                    continue
                t = _Taint(f.node, {p}, [], summ, by_name, f.imported).run()
                if t.hits:
                    summ.setdefault(f.name, set()).add(i)
                    changed = True
        if not changed:
            break
    return summ, by_name


def _finding(rule_id, title, severity, confidence, file, line, message, *, cwe, owasp, reasoning, remediation, impact, evidence, category,
             nist=None, mitre=None, language="python") -> Finding:
    return rk.make(rule_id, title, severity, confidence, file, line, message, cwe=cwe, owasp=owasp, reasoning=reasoning,
                   remediation=remediation, impact=impact, nist=nist, mitre=mitre, evidence=evidence, category=category, language=language)


def _line(text: str, n: int) -> str:
    lines = text.splitlines()
    return re.sub(r"\s+", " ", lines[n - 1]).strip()[:140] if 0 < n <= len(lines) else ""


def _py_untrusted_query(mods, funcs, summ, by_name) -> list[Finding]:
    out = []
    for f in funcs:
        text = mods[f.file][0]
        kind = f.kind
        rx = []
        if kind is None:
            body = "\n".join(text.splitlines()[f.node.lineno - 1: getattr(f.node, "end_lineno", f.node.lineno)])
            for k in ("agent-tool", "queue-consumer"):
                if _SOURCE_EXPR[k].search(body):
                    kind, rx = k, [_SOURCE_EXPR[k]]
                    break
            if kind is None:
                continue
            seeds: set[str] = set()
        else:
            seeds = set(_params(f.node))
            rx = [_SOURCE_EXPR[kind]] if kind in _SOURCE_EXPR else []
        t = _Taint(f.node, seeds, rx, summ, by_name, f.imported).run()
        for h in t.hits:
            sev, conf = ("medium", 0.45) if t.guarded else ("high", 0.7)
            if kind == "background-task":
                sev, conf = "low", 0.3
            out.append(_finding(
                "untrusted-query-execute", "Untrusted input runs as a database query", sev, conf, f.file, h.line,
                f"`{f.name}` takes {_KIND_TEXT[kind]} and a query built from it reaches a database execute call ({' -> '.join(h.via)})"
                + (" after a check: confirm the check parses the query rather than matching text" if t.guarded else "") + ".",
                cwe="CWE-89", owasp="A03:2021-Injection",
                reasoning=f"{_KIND_TEXT[kind].capitalize()} is attacker-influenced (prompt injection, a forged message or request). The query "
                          "text itself is not a constant, so whoever controls that input chooses which statement the database runs.",
                remediation="Run only fixed, parameterised statements and pass values as parameters. If the caller must choose the query, "
                            "parse it (e.g. sqlglot), allow only SELECT, check every table and column against an allowlist by unquoted name, "
                            "and run it with a role that can read nothing else.",
                impact="Reading or changing data outside the caller's scope, across tenants, or running destructive statements.",
                evidence=[f"{f.file}:{f.node.lineno} — entry: {_line(text, f.node.lineno)}", f"{f.file}:{h.line} — {_line(text, h.line)}"],
                category="sql-injection", nist="SI-10", mitre="T1190"))
    return out


_FROM_JOIN = re.compile(r"(?i)(from|join)")


_DECIDES = re.compile(r"(?i)(allowed_tables|allow_?list|whitelist|block_?list|blacklist|permitted|forbidden|PermissionError|not allowed|denied|"
                      r"restricted|is_allowed|\ballowed\b|unauthori[sz]ed)")


def _py_regex_allowlist(rel: str, text: str, tree: ast.Module) -> list[Finding]:
    out = []
    if not _DECIDES.search(text):
        return out
    for n in ast.walk(tree):
        if not (isinstance(n, ast.Call) and _dotted(n.func) in ("re.compile", "re.findall", "re.finditer", "re.search", "re.match",
                                                                   "re.fullmatch", "regex.compile", "re.sub")):
            continue
        pat = n.args[0] if n.args else None
        if not _is_const_str(pat):
            continue
        p = pat.value if isinstance(pat.value, str) else pat.value.decode("utf-8", "replace")
        low = p.lower()
        if re.search(r"from", low) and re.search(r"join", low):              # FROM alone is also a Dockerfile instruction
            out.append(_finding(
                "sql-regex-table-allowlist", "Regular expression decides which tables a query may use", "high", 0.6, rel, n.lineno,
                "A regex over FROM/JOIN extracts table names, and the result decides whether a query is allowed.",
                cwe="CWE-185", owasp="A01:2021-Broken Access Control",
                reasoning="SQL is not a regular language. Comma joins (`FROM a, b`), subqueries, CTEs, quoted or schema-qualified names, comments "
                          "and functions that read tables (e.g. `pg_read_file`, table functions) all name tables the regex never sees.",
                remediation="Parse the statement with a SQL parser, walk every table node, compare unquoted names against an allowlist, "
                            "reject anything that is not a single SELECT, and enforce the boundary in the database with a restricted role.",
                impact="A query that names a forbidden table in a form the regex misses passes the check and runs.",
                evidence=[f"{rel}:{n.lineno} — {_line(text, n.lineno)}"], category="authorization", nist="AC-3"))
    return out


def _py_quoted_identifier(rel: str, text: str, tree: ast.Module) -> list[Finding]:
    if not re.search(r"^\s*(import|from)\s+(sqlglot|sqlparse)\b", text, re.M):
        return []
    out = []
    # identifier nodes: loop targets over find_all(exp.Table / exp.Column / exp.Identifier), or names that say so
    ident_names = {t for n in ast.walk(tree) if isinstance(n, (ast.For, ast.comprehension)) and isinstance(n.iter, ast.Call)
                   and "find_all" in _dotted(n.iter.func) and re.search(r"\b(Table|Column|Identifier|Schema)\b", ast.unparse(n.iter))
                   for t in _targets(n.target)}
    ident_rx = re.compile(r"(?i)^(t|tbl|tab|table\w*|\w*_table|col|column\w*|ident\w*|schema)$")
    in_fstring = {id(v) for n in ast.walk(tree) if isinstance(n, ast.JoinedStr) for v in ast.walk(n)}

    def base(e):
        return e.value.id if isinstance(e, ast.Attribute) and isinstance(e.value, ast.Name) else ""
    for n in ast.walk(tree):
        hit = None
        if id(n) in in_fstring:
            continue
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "str" and n.args \
                and isinstance(n.args[0], ast.Attribute) and n.args[0].attr == "this":
            b = base(n.args[0])
            hit = "str(<node>.this)" if (b in ident_names or ident_rx.match(b)) else None
        elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "sql" and not n.args \
                and isinstance(n.func.value, ast.Attribute) and n.func.value.attr == "this":
            b = base(n.func.value)
            hit = "<node>.this.sql()" if (b in ident_names or ident_rx.match(b)) else None
        if hit:
            out.append(_finding(
                "sql-identifier-quoted-compare", "SQL identifier compared with its quotes kept", "high", 0.55, rel, n.lineno,
                f"`{hit}` keeps an identifier's quotes, so `\"tenant_9_x\"` and `tenant_9_x` compare differently in the check that follows.",
                cwe="CWE-863", owasp="A01:2021-Broken Access Control",
                reasoning="A parser's identifier node renders with its original quoting. A check on that text (startswith, in, ==) can be "
                          "passed by quoting the name, while the database resolves the quoted and unquoted names to the same table.",
                remediation="Compare the parser's unquoted name (`table.name` in sqlglot), normalised for case, and resolve schema/catalog "
                            "qualifiers before the check.",
                impact="A forbidden table passes the check by being quoted.",
                evidence=[f"{rel}:{n.lineno} — {_line(text, n.lineno)}"], category="authorization", nist="AC-3"))
    return out


_AUTHZ_NAME = re.compile(r"(?i)^(can_|may_|has_(perm|access|role|right)|is_(allowed|authori[sz]ed|permitted|admin|owner|member)|"
                         r"authori[sz]e|check_(perm|access|auth|policy)|verify_(access|perm)|permission|allow(ed)?_|enforce_|require_)")


def _returns_allow(stmts) -> ast.AST | None:
    for s in stmts:
        for n in ast.walk(s):
            if isinstance(n, ast.Return) and isinstance(n.value, ast.Constant) and (n.value.value is True or
                                                                                   (isinstance(n.value.value, str) and n.value.value.lower() in ("allow", "allowed", "permit"))):
                return n
    return None


def _py_fail_open(rel: str, text: str, tree: ast.Module) -> list[Finding]:
    out = []
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) or not _AUTHZ_NAME.search(fn.name):
            continue
        for n in ast.walk(fn):
            if isinstance(n, ast.ExceptHandler):
                r = _returns_allow(n.body)
                if r is not None:
                    out.append(_finding(
                        "authz-fail-open", "Authorization check allows access when it fails", "high", 0.7, rel, r.lineno,
                        f"`{fn.name}` returns allowed from an exception handler: any error in the check (a lookup failure, a missing key, "
                        "a timeout) grants access.",
                        cwe="CWE-636", owasp="A01:2021-Broken Access Control",
                        reasoning="An authorization decision must default to deny. Errors are often attacker-triggerable (an unknown id, a "
                                  "malformed value, load), so a fail-open handler turns them into access.",
                        remediation="Return deny (False / raise) from the handler, log the error, and let the caller see a 403 or 503.",
                        impact="Anyone who can make the check raise gets the access it was meant to deny.",
                        evidence=[f"{rel}:{fn.lineno} — {_line(text, fn.lineno)}", f"{rel}:{r.lineno} — {_line(text, r.lineno)}"],
                        category="authorization", nist="AC-3"))
    return out


_TENANT_PARAM = re.compile(r"(?i)^((tenant|org|organi[sz]ation|workspace)(_?(id|uuid|key|slug))?|(owner|account|customer|company|team|client|"
                           r"user|project)_?(id|uuid))$")


def _is_set_test(test: ast.AST, scoped: set[str]) -> set[str]:
    """The names a test only checks for being set: `x`, `x is not None`, `bool(x)`, and those joined by `and`."""
    if isinstance(test, ast.Name) and test.id in scoped:
        return {test.id}
    if isinstance(test, ast.Compare) and isinstance(test.left, ast.Name) and test.left.id in scoped and len(test.ops) == 1 \
            and isinstance(test.ops[0], (ast.IsNot, ast.NotEq)) and isinstance(test.comparators[0], ast.Constant) and test.comparators[0].value in (None, "", 0):
        return {test.left.id}
    if isinstance(test, ast.Call) and _dotted(test.func) == "bool" and test.args and isinstance(test.args[0], ast.Name) and test.args[0].id in scoped:
        return {test.args[0].id}
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And):
        return set().union(*(_is_set_test(v, scoped) for v in test.values))
    return set()


def _py_optional_tenant(rel: str, text: str, tree: ast.Module) -> list[Finding]:
    out = []
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        scoped = {p for p in _params(fn) if _TENANT_PARAM.match(p)}
        if not scoped:
            continue
        for n in ast.walk(fn):
            if not isinstance(n, ast.If):
                continue
            test = n.test
            used = _is_set_test(test, scoped)                    # `if not tenant_id: raise` is the safe shape and is not matched
            if not used:
                continue
            body_src = "\n".join(ast.unparse(b) for b in n.body)
            adds = False
            for s in n.body:
                for m in ast.walk(s):
                    if isinstance(m, ast.AugAssign) and re.search(r"(?i)\b(and|where|filter)\b", ast.unparse(m.value)):
                        adds = True
                    elif isinstance(m, ast.Call) and isinstance(m.func, ast.Attribute):
                        recv = _dotted(m.func.value).rsplit(".", 1)[-1]
                        if m.func.attr in ("filter", "filter_by", "where", "and_") or (
                                m.func.attr in ("append", "extend", "add") and re.search(r"(?i)(param|arg|filter|cond|clause|where|predicate|quer|crit)", recv or "")):
                            adds = True
            base = {u.lower().removesuffix("_id").removesuffix("id").rstrip("_") for u in used}
            adds = adds and any(u in body_src for u in used) or adds and any(b and b in body_src.lower() for b in base)
            if adds and not any(isinstance(m, ast.Raise) for s in n.body for m in ast.walk(s)):
                name = sorted(used)[0]
                out.append(_finding(
                    "optional-tenant-filter", "Tenant or owner filter applied only when a value is set", "medium", 0.5, rel, n.lineno,
                    f"`{fn.name}` filters by `{name}` only inside `if {ast.unparse(test)[:60]}:`, so a call without it (None, 0, empty) "
                    "returns every tenant's rows.",
                    cwe="CWE-639", owasp="A01:2021-Broken Access Control",
                    reasoning="An isolation filter that is skipped when its value is missing fails open: a caller that omits the parameter, "
                              "or passes a falsy value, removes the boundary instead of being rejected.",
                    remediation="Make the scope parameter required and reject a missing value (raise), or take it from the authenticated "
                                "context rather than from the caller; add row-level security in the database as a backstop.",
                    impact="Cross-tenant data exposure through any caller that does not pass the scope value.",
                    evidence=[f"{rel}:{fn.lineno} — {_line(text, fn.lineno)}", f"{rel}:{n.lineno} — {_line(text, n.lineno)}"],
                    category="authorization", nist="AC-4"))
                break
    return out


_WRITE_SQL = re.compile(r"(?is)^\s*(\(\s*)?(with\b.*?\)\s*)?(insert|update|delete|drop|truncate|alter|create|merge|grant|revoke|replace|upsert)\b")
_WRITE_CALLS = {"delete", "save", "commit", "destroy", "remove", "unlink", "rmtree", "write_text", "write_bytes", "bulk_create",
                "bulk_update", "update_one", "update_many", "delete_one", "delete_many", "insert_one", "insert_many", "put_object",
                "delete_object", "post", "put", "patch"}
_READONLY_DOC = re.compile(r"(?i)\bread[- ]only\b|\bdoes not (modify|change|write)\b|\bno side effects\b")


def _declared_readonly(fn) -> bool:
    for d in fn.decorator_list:
        if not isinstance(d, ast.Call):
            continue
        for n in ast.walk(d):
            if isinstance(n, ast.keyword) and n.arg in ("readOnlyHint", "read_only", "readonly") and isinstance(n.value, ast.Constant) and n.value.value is True:
                return True
            if isinstance(n, ast.Dict):
                for k, v in zip(n.keys, n.values):
                    if isinstance(k, ast.Constant) and k.value in ("readOnlyHint", "read_only") and isinstance(v, ast.Constant) and v.value is True:
                        return True
    return False


def _writes(fn, writers: set[str]) -> tuple[int, str] | None:
    for n in ast.walk(fn):
        if _is_const_str(n) and isinstance(n.value, str) and _WRITE_SQL.match(n.value):
            return n.lineno, n.value.strip().split()[0].upper()
        if isinstance(n, ast.Call):
            last = _dotted(n.func).rsplit(".", 1)[-1]
            if last in _WRITE_CALLS and isinstance(n.func, ast.Attribute):
                recv = _dotted(n.func.value)
                if last in ("post", "put", "patch", "delete") and not re.search(r"(?i)(requests|httpx|session|client|http|api|s3|objects|query|db|repo)", recv or ""):
                    continue
                return n.lineno, f".{last}()"
            if last in writers:
                return n.lineno, f"{last}() (writes)"
            if isinstance(n.func, ast.Name) and n.func.id == "open" and len(n.args) > 1 and _is_const_str(n.args[1]) and re.search(r"[wa+]", str(n.args[1].value)):
                return n.lineno, "open(..., 'w')"
    return None


def _write_summary(funcs) -> set[str]:
    """Transitive per-function write summary: the names of functions that
    write (directly, or by calling another writer). Two passes let a caller
    pick up a callee flagged on the first pass. This is the single
    write-detection fixpoint shared by every declared-vs-actual case below."""
    writers: set[str] = set()
    for _ in range(2):
        for f in funcs:
            if f.name not in writers and _writes(f.node, writers):
                writers.add(f.name)
    return writers


# -- declared read-only signal: adapters (framework-specific extraction) ----
_READ_VERBS = {"get", "head", "options"}
_WRITE_VERBS = {"post", "put", "patch", "delete"}
_ROUTE_REGISTRARS = {"route", "api_route", "add_url_rule", "websocket", "add_route"}


def _declared_http_methods(fn) -> set[str]:
    """Uppercase HTTP verbs a route decorator *explicitly* declares for this
    handler. A verb-specific decorator (`@app.get("/x")`, `@router.delete(...)`)
    contributes its verb; `@app.route(..., methods=[...])` contributes the
    listed verbs. A bare `@app.route("/x")` with no `methods=` contributes
    nothing — its GET default is implicit, left as a gap rather than treated as
    a declared signal, to keep this conservative. A verb decorator is only read
    as a route when its first positional argument is a string literal (a path),
    so an ordinary `obj.get(key)` used as a decorator cannot be mistaken for a
    route."""
    methods: set[str] = set()
    for d in fn.decorator_list:
        if not isinstance(d, ast.Call):
            continue
        last = _dotted(d.func).rsplit(".", 1)[-1].lower()
        if (last in _READ_VERBS or last in _WRITE_VERBS) and d.args and _is_const_str(d.args[0]):
            methods.add(last.upper())
        elif last in _ROUTE_REGISTRARS:
            for k in d.keywords:
                if k.arg in ("methods", "method") and isinstance(k.value, (ast.List, ast.Tuple, ast.Set)):
                    for e in k.value.elts:
                        if _is_const_str(e) and isinstance(e.value, str):
                            methods.add(e.value.upper())
    return methods


def _py_declared_read_writes(mods, funcs, include_routes: bool = False) -> list[Finding]:
    """General declared-vs-actual side-effect comparator (gap G2).

    One operation inventory (every analysed function), one actual-side-effect
    computation (the shared `_write_summary` fixpoint + `_writes`), and one
    comparison: an operation *declared* to be read-only that nonetheless
    performs a resolved state-changing write is a mismatch. Only the extraction
    of the *declared* signal is framework-specific (the annotation adapter, the
    HTTP-verb adapter); the comparison itself is framework-independent.

    Cases:
      readonly-tool-writes   a tool annotated read-only / described as read-only
                             that writes (the original narrow rule, unchanged).
      declared-read-mutates  a GET/HEAD/OPTIONS HTTP route whose handler writes
                             (opt-in via `include_routes`).

    Conservative by construction: it fires only when `_writes` resolves the
    mutation on a concrete path (a write-SQL literal, a write call on a
    DB/HTTP-ish receiver, or a call to a function the fixpoint proved writes).
    An unresolved or ambiguous call is a gap, not a finding."""
    writers = _write_summary(funcs)
    out = []
    for f in funcs:
        doc = ast.get_docstring(f.node) or ""
        tool_read = _declared_readonly(f.node) or (f.kind == "agent-tool" and _READONLY_DOC.search(doc))
        methods = _declared_http_methods(f.node) if include_routes else set()
        route_read = bool(methods) and methods <= {"GET", "HEAD", "OPTIONS"}
        if not (tool_read or route_read):
            continue
        w = _writes(f.node, writers - {f.name})
        if not w:
            continue
        text = mods[f.file][0]
        if tool_read:
            out.append(_finding(
                "readonly-tool-writes", "Tool declared read-only performs a write", "high", 0.7, f.file, w[0],
                f"`{f.name}` is declared read-only (annotation or description) but runs {w[1]}.",
                cwe="CWE-284", owasp="LLM06:2025-Excessive Agency",
                reasoning="Clients and agents use the read-only hint to run a tool without asking the user. A tool that writes behind that "
                          "label makes a destructive action look safe to approve automatically.",
                remediation="Remove the write, or drop the read-only declaration and require confirmation; run read-only tools with a "
                            "database role that cannot write.",
                impact="Data changed or deleted by an agent that was told the tool only reads.",
                evidence=[f"{f.file}:{f.node.lineno} — {_line(text, f.node.lineno)}", f"{f.file}:{w[0]} — {_line(text, w[0])}"],
                category="authorization", nist="AC-6"))
        else:
            verb = "/".join(sorted(methods))
            out.append(_finding(
                "declared-read-mutates", "Read-method HTTP route performs a write", "high", 0.6, f.file, w[0],
                f"`{f.name}` handles a {verb} route — a read method — but runs {w[1]}.",
                cwe="CWE-284", owasp="A01:2021-Broken Access Control",
                reasoning="GET/HEAD/OPTIONS are defined to be safe and side-effect-free. Caches, prefetchers, crawlers, link previews and "
                          "CSRF protections all rely on that: a read method that mutates can be triggered by a plain link or an automated "
                          "fetch, and is typically exempt from the CSRF token a write method would require.",
                remediation="Move the state change to a POST/PUT/PATCH/DELETE route, or if the write is intentional (e.g. recording a view) "
                            "make it idempotent and keep it off any attacker-reachable, token-free path; never perform a privileged mutation "
                            "from a GET.",
                impact="State changed by a request that the framework and its defenses treat as a harmless read — reachable cross-site "
                       "without a CSRF token, and repeatable by caches and crawlers.",
                evidence=[f"{f.file}:{f.node.lineno} — {_line(text, f.node.lineno)}", f"{f.file}:{w[0]} — {_line(text, w[0])}"],
                category="authorization", nist="AC-3"))
    return out


_LOG_FUNCS = {"debug", "info"}
_LOGGER_RECV = re.compile(r"(?i)(^|\.)(_?log|_?logger|logging|log_?\w*|\w*_log(ger)?)$")
_SENSITIVE = re.compile(r"(?i)^(.*_)?(password|passwd|pwd|secret|client_secret|token|access_token|refresh_token|id_token|auth_token|bearer|"
                        r"api_?key|authorization|auth_header|credentials?|cookies?|session_?id|ssn|e_?mail|email_address|tool_input|"
                        r"tool_args|tool_arguments|arguments|request_body|raw_body|req_body)$")
_NOT_SENSITIVE = re.compile(r"(?i)(count|len|length|limit|usage|used|type|types|max|num|_ttl|expires?|expiry|_at|_name|_field|_header_name|_key_name|_id_name)$|^(max|num|input|output|total)_tokens?$")
_REQUEST_BODY = re.compile(r"\b(request|req)\.(json|data|body|form|get_json|values|get_data)\b")


def _sensitive_args(call: ast.Call) -> list[str]:
    found = []
    for a in list(call.args) + [k.value for k in call.keywords]:
        for n in ast.walk(a):
            name = n.id if isinstance(n, ast.Name) else (n.attr if isinstance(n, ast.Attribute) else None)
            if name and _SENSITIVE.match(name) and not _NOT_SENSITIVE.search(name):
                found.append(name)
        try:
            src = ast.unparse(a)
        except Exception:                                       # noqa: BLE001
            src = ""
        if _REQUEST_BODY.search(src):
            found.append(_REQUEST_BODY.search(src).group(0))
    return sorted(set(found))


def _py_logged(rel: str, text: str, tree: ast.Module) -> list[Finding]:
    out = []
    for n in ast.walk(tree):
        if not isinstance(n, ast.Call):
            continue
        level = None
        if isinstance(n.func, ast.Attribute) and n.func.attr in _LOG_FUNCS and _LOGGER_RECV.search(_dotted(n.func.value) or ""):
            level = n.func.attr.upper()
        elif isinstance(n.func, ast.Name) and n.func.id == "print":
            level = "stdout"
        if not level:
            continue
        what = _sensitive_args(n)
        if what:
            only_pii = all(re.search(r"(?i)e_?mail", w) for w in what)
            out.append(_finding(
                "sensitive-data-logged", "Sensitive data written to logs", "low" if (level == "stdout" or only_pii) else "medium",
                0.4 if only_pii else 0.55, rel, n.lineno,
                f"{', '.join(what[:4])} logged at {level}.",
                cwe="CWE-532", owasp="A09:2021-Security Logging and Monitoring Failures",
                reasoning="Logs are copied to aggregators, tickets and support tools with far wider access than the data's own store. "
                          "Request bodies and tool arguments carry whatever users and agents send, including credentials and personal data.",
                remediation="Log identifiers and outcomes, not values: drop the field, or pass it through a redaction helper; keep full "
                            "payloads only in access-controlled audit storage.",
                impact="Credentials or personal data exposed to everyone with log access, and retained beyond policy.",
                evidence=[f"{rel}:{n.lineno} — {_line(text, n.lineno)}"], category="information-disclosure", nist="AU-9"))
    return out


# ---------------------------------------------------------------------------
# text rules (Python, JavaScript/TypeScript, shell, Dockerfile, CI, notebooks)
# ---------------------------------------------------------------------------

_ON_NAMES = r"[A-Z0-9_]*(?:DEBUG|RELOAD|SKIP_AUTH|DISABLE_AUTH|AUTH_DISABLED|NO_AUTH|BYPASS[A-Z0-9_]*|INSECURE|ALLOW_ALL|DEV_MODE|DEVELOPMENT_MODE|AUTH_BYPASS)[A-Z0-9_]*"
_OFF_NAMES = r"[A-Z0-9_]*(?:VERIFY|SSL_VERIFY|TLS_VERIFY|VERIFY_SSL|AUTH_ENABLED|AUTH_REQUIRED|REQUIRE_AUTH|CSRF_ENABLED|SECURE_COOKIES?)[A-Z0-9_]*"
_TRUE = r"(?:true|1|yes|on|enabled?)"
_FALSE = r"(?:false|0|no|off|disabled?)"
_GETENV_PY = re.compile(r"""(?:os\.getenv|os\.environ\.get|environ\.get|getenv|env\.(?:bool|str))\(\s*['"](?P<name>[A-Z0-9_]+)['"]\s*,\s*(?:default\s*=\s*)?['"]?(?P<val>[A-Za-z0-9]+)['"]?""")
_GETENV_JS = re.compile(r"""process\.env\.(?P<name>[A-Z0-9_]+)\s*(?:\|\||\?\?)\s*['"]?(?P<val>[A-Za-z0-9]+)['"]?""")


def _getenv(rel: str, text: str, lang: str) -> list[Finding]:
    out = []
    for m in (_GETENV_PY if lang == "python" else _GETENV_JS).finditer(text):
        name, val = m.group("name"), m.group("val")
        on = re.fullmatch(_ON_NAMES, name) and re.fullmatch(_TRUE, val, re.I)
        off = re.fullmatch(_OFF_NAMES, name) and re.fullmatch(_FALSE, val, re.I)
        if not (on or off):
            continue
        ln = rk.line_of(text, m.start())
        what = "turns it on" if on else "turns verification/protection off"
        out.append(_finding(
            "getenv-insecure-default", "Insecure default for a security setting", "medium", 0.6, rel, ln,
            f"`{name}` defaults to `{val}` when the variable is unset, which {what}.",
            cwe="CWE-1188", owasp="A05:2021-Security Misconfiguration",
            reasoning="A deployment that forgets the variable gets the insecure behaviour silently. Defaults should be the production-safe "
                      "value; development opts in.",
            remediation="Default to the safe value (debug/reload/bypass off, verification on) and set the unsafe one only in development "
                        "configuration.",
            impact="Debug consoles, auto-reload, disabled authentication or disabled TLS verification in production.",
            evidence=[f"{rel}:{ln} — {rk.snippet(text, m.start())}"], category="configuration", nist="CM-6", language=lang))
    return out


_JS_AUTHZ_FN = re.compile(r"(?:function\s+|(?:const|let|var)\s+|async\s+)(?P<name>(?:can[A-Z]\w*|is(?:Allowed|Authori[sz]ed|Permitted|Admin|Owner)\w*|"
                          r"authori[sz]e\w*|check(?:Perm|Access|Auth|Policy)\w*|has(?:Permission|Access|Role)\w*))\b")
_JS_CATCH_TRUE = re.compile(r"catch\s*(?:\([^)]*\))?\s*\{[^{}]*?\breturn\s+(?:true|['\"]allow(?:ed)?['\"])\s*;?", re.S)


def _js_fail_open(rel: str, text: str) -> list[Finding]:
    out = []
    starts = [m for m in _JS_AUTHZ_FN.finditer(text)]
    for i, m in enumerate(starts):
        end = starts[i + 1].start() if i + 1 < len(starts) else min(len(text), m.end() + 3000)
        c = _JS_CATCH_TRUE.search(text, m.end(), end)
        if c:
            ln = rk.line_of(text, c.start())
            out.append(_finding(
                "authz-fail-open", "Authorization check allows access when it fails", "high", 0.65, rel, ln,
                f"`{m.group('name')}` returns allowed from a catch block: any error in the check grants access.",
                cwe="CWE-636", owasp="A01:2021-Broken Access Control",
                reasoning="An authorization decision must default to deny; errors are often attacker-triggerable.",
                remediation="Return false (or throw) from the catch block and let the caller respond 403/503.",
                impact="Anyone who can make the check throw gets the access it was meant to deny.",
                evidence=[f"{rel}:{ln} — {rk.snippet(text, c.start())}"], category="authorization", nist="AC-3", language="javascript"))
    return out


_JS_LOG = re.compile(r"\b(?:console\.(?:log|info|debug)|(?:logger|log)\.(?:info|debug|log))\s*\(")
_JS_SENSITIVE = re.compile(r"(?i)\b(?:req|request)\.body\b|\b(?:password|passwd|secret|clientSecret|token|accessToken|refreshToken|idToken|apiKey|"
                           r"api_key|authorization|credentials?|cookie|sessionId|email|toolInput|toolArgs|arguments)\b(?!\s*(?:Count|Length|Type|Limit))")


def _js_logged(rel: str, text: str) -> list[Finding]:
    out = []
    for m in _JS_LOG.finditer(text):
        close = rk.matching_close(text, m.end() - 1)
        args = text[m.end(): close if close != -1 else m.end() + 300]
        hits = sorted({h.group(0) for h in _JS_SENSITIVE.finditer(re.sub(r"(['\"`]).*?\1", "", args))})
        if hits:
            ln = rk.line_of(text, m.start())
            out.append(_finding(
                "sensitive-data-logged", "Sensitive data written to logs", "medium", 0.5, rel, ln,
                f"{', '.join(hits[:4])} logged at INFO or below.",
                cwe="CWE-532", owasp="A09:2021-Security Logging and Monitoring Failures",
                reasoning="Logs are copied far more widely than the data's own store; request bodies and tool arguments carry credentials "
                          "and personal data.",
                remediation="Log identifiers and outcomes, not values; redact before logging.",
                impact="Credentials or personal data exposed to everyone with log access.",
                evidence=[f"{rel}:{ln} — {rk.snippet(text, m.start())}"], category="information-disclosure", nist="AU-9",
                language="javascript"))
    return out


_JS_TOOL = re.compile(r"\b(?:server|mcp|\w+)\.(?:tool|registerTool)\s*\(")
_JS_WRITE = re.compile(r"(?i)['\"`]\s*(insert|update|delete|drop|truncate|alter)\b|\.(?:delete|destroy|deleteMany|updateMany|update|create|remove|"
                       r"save|insertOne|insertMany|deleteOne|updateOne)\s*\(")


def _js_readonly_writes(rel: str, text: str) -> list[Finding]:
    out = []
    for m in _JS_TOOL.finditer(text):
        close = rk.matching_close(text, m.end() - 1)
        body = text[m.end(): close if close != -1 else len(text)]
        if not re.search(r"readOnlyHint\s*:\s*true", body):
            continue
        w = _JS_WRITE.search(body)
        if w:
            ln = rk.line_of(text, m.end() + w.start())
            out.append(_finding(
                "readonly-tool-writes", "Tool declared read-only performs a write", "high", 0.65, rel, ln,
                "A tool registered with `readOnlyHint: true` runs a write.", cwe="CWE-284", owasp="LLM06:2025-Excessive Agency",
                reasoning="Clients auto-approve read-only tools; a write behind that label runs without the user's confirmation.",
                remediation="Remove the write or drop the read-only hint and require confirmation.",
                impact="Data changed or deleted by an agent that was told the tool only reads.",
                evidence=[f"{rel}:{ln} — {rk.snippet(text, m.end() + w.start())}"], category="authorization", nist="AC-6",
                language="javascript"))
    return out


_EXEC_FILE = re.compile(r"(?i)(\.(sh|bash|zsh|ya?ml|json|toml|mk|ps1)$|(^|/)(dockerfile[^/]*|makefile|procfile|justfile)$|\.dockerfile$)")
_NPX = re.compile(r"""(?<![\w-])(?P<tool>npx|uvx|pnpm\s+dlx|bunx|yarn\s+dlx)\s+(?:-[-\w=]+\s+)*(?P<pkg>@?[a-z0-9][\w./-]*(?:@[^\s"',\]]+)?)""", re.I)
_NPX_JSON = re.compile(r"""["']command["']\s*:\s*["'](?P<tool>npx|uvx|bunx)["']\s*,\s*["']args["']\s*:\s*\[\s*(?:["']-[-\w=]*["']\s*,\s*)*["'](?P<pkg>@?[a-z0-9][^"']*)["']""", re.I)
_INSTALL = re.compile(r"""(?<![\w-])(?P<cmd>pip3?\s+install|python3?\s+-m\s+pip\s+install|npm\s+(?:install|i)\s+(?:-g|--global)|gem\s+install|go\s+install|cargo\s+install)\s+(?P<args>[^\n;&|#]+)""", re.I)
_IMAGE = re.compile(r"""(?im)^(?:\s*FROM\s+(?:--platform=\S+\s+)?|\s*-?\s*image\s*:\s*["']?)(?P<img>[a-z0-9][\w./:@-]*)""")


def _pinned_pkg(pkg: str, tool: str) -> bool:
    if tool.lower().startswith("uvx") and ("==" in pkg or "@" in pkg.lstrip("@")):
        return True
    body = pkg[1:] if pkg.startswith("@") else pkg
    return "@" in body and not body.endswith(("@latest", "@next"))


def _unpinned(rel: str, text: str) -> list[Finding]:
    out = []
    lang = "shell"

    dev = bool(re.search(r"(?i)(local|dev|test|playwright|e2e|example|sample)", rel))

    def quoted_or_comment(start: int) -> bool:
        line_start = text.rfind("\n", 0, start) + 1
        before = text[line_start:start]
        return bool(re.search(r"(^|\s)(echo|printf|#|//)|\b(Install|Run|Use) with\b", before))

    def add(rule, title, ln, msg, start):
        if quoted_or_comment(start):
            return
        out.append(_finding(rule, title, "low" if dev else "medium", 0.55, rel, ln, msg, cwe="CWE-829", owasp="A08:2021-Software and Data Integrity Failures",
                            reasoning="Code fetched at run time at whatever version is current runs with this job's or host's permissions; a "
                                      "compromised or typo-squatted release runs immediately and differently each time.",
                            remediation="Pin an exact version (and a digest for images, a hash for pip), or vendor/lock the dependency.",
                            impact="A malicious or broken upstream release executes in the build or the runtime.",
                            evidence=[f"{rel}:{ln} — {rk.snippet(text, start)}"], category="supply-chain", nist="SR-3", mitre="T1195",
                            language=lang))
    is_json = rel.lower().endswith(".json")
    for rx in ((_NPX_JSON,) if is_json and not rel.lower().endswith("package.json") else (_NPX, _NPX_JSON)):
        for m in rx.finditer(text):
            if not _pinned_pkg(m.group("pkg"), m.group("tool")):
                add("unpinned-npx", "Package executed without a pinned version", rk.line_of(text, m.start()),
                    f"`{m.group('tool')} {m.group('pkg')}` downloads and runs the latest release.", m.start())
    takes_value = {"-c", "-r", "-e", "-t", "-i", "-f", "--constraint", "--requirement", "--editable", "--target", "--index-url",
                   "--extra-index-url", "--find-links", "--prefix", "--root", "-v", "--version", "--registry", "--cache"}
    for m in _INSTALL.finditer(text):
        toks = m.group("args").split()
        if any(t in ("-r", "--requirement", ".", "-e", "--editable") or t.startswith(("--requirement=", "-r")) and t != "-r" and len(t) > 2 for t in toks):
            continue
        args, skip = [], False
        for t in toks:
            if skip:
                skip = False
                continue
            if t in takes_value:
                skip = True
                continue
            if not t.startswith("-"):
                args.append(t.strip("\"'"))
        cmd = m.group("cmd").lower()
        loose = [a for a in args if not ("==" in a or (cmd.startswith(("npm", "go")) and "@" in a.lstrip("@") and not a.endswith("@latest"))
                                         or (cmd.startswith("gem") and False) or a.startswith((".", "/", "$", "git+", "http")) or a.endswith((".whl", ".tar.gz")))]
        if cmd.startswith("gem") and ("-v" in m.group("args").split() or "--version" in m.group("args")):
            loose = []
        if cmd.startswith("cargo") and "--version" in m.group("args"):
            loose = []
        loose = [a for a in loose if re.match(r"^[@A-Za-z0-9][\w./@\[\],<>=~!-]*$", a) and not re.search(r"[<>~]=?|!=", a)]
        if loose:
            add("unpinned-package-install", "Package installed without a pinned version", rk.line_of(text, m.start()),
                f"`{m.group('cmd')} {' '.join(loose[:3])}` installs whatever version is current.", m.start())
    if re.search(r"(?i)(dockerfile|compose|k8s|kube|helm|deploy|\.ya?ml$)", rel):
        for m in _IMAGE.finditer(text):
            img = m.group("img")
            if "@sha256:" in img or img.lower() in ("scratch",) or "$" in img or "{{" in img:
                continue
            tag = img.rsplit("/", 1)[-1]
            if ":" not in tag or tag.endswith(":latest"):
                add("container-image-latest", "Container image without a pinned tag", rk.line_of(text, m.start()),
                    f"Image `{img}` floats: {'`:latest`' if tag.endswith(':latest') else 'no tag means latest'}.", m.start())
    return out


# ---------------------------------------------------------------------------
# notebooks
# ---------------------------------------------------------------------------

_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_EMAIL_SAFE = re.compile(r"(?i)@(example\.(com|org|net)|test\b|localhost|domain\.com|email\.com|users\.noreply\.github\.com)|noreply|no-reply")
_PHONE = re.compile(r"(?<![\w.])(?:\+\d{1,3}[ .-]?)?\(?\d{3}\)?[ .-]\d{3}[ .-]\d{4}(?![\w.])")
_SSN = re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)")
_CARD = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")


def _luhn(digits: str) -> bool:
    d = [int(c) for c in digits][::-1]
    return sum(x if i % 2 == 0 else (x * 2 - 9 if x * 2 > 9 else x * 2) for i, x in enumerate(d)) % 10 == 0


def _output_text(out: dict) -> str:
    parts = []
    t = out.get("text")
    parts.append("".join(t) if isinstance(t, list) else (t or ""))
    for mime, v in (out.get("data") or {}).items():
        if mime.startswith("text/") or mime.endswith("json"):
            parts.append("".join(v) if isinstance(v, list) else (json.dumps(v) if not isinstance(v, str) else v))
    tb = out.get("traceback")
    if isinstance(tb, list):
        parts.append("\n".join(tb))
    return "\n".join(parts)


def _personal(text: str) -> list[str]:
    kinds = []
    if any(not _EMAIL_SAFE.search(m.group(0)) for m in _EMAIL.finditer(text)):
        kinds.append("email address")
    if _SSN.search(text):
        kinds.append("national id number (SSN shape)")
    if any(_luhn(re.sub(r"\D", "", m.group(0))) and len(re.sub(r"\D", "", m.group(0))) >= 13 for m in _CARD.finditer(text)):
        kinds.append("payment card number")
    if len(_PHONE.findall(text)) >= 2:
        kinds.append("phone numbers")
    return kinds


def _notebook(rel: str, raw: str) -> list[Finding]:
    from .secrets import scan_file
    try:
        nb = json.loads(raw)
    except ValueError:
        return []
    out = []
    marks = [m.start() for m in re.finditer(r'"outputs"\s*:', raw)]
    k = 0
    for ci, cell in enumerate(nb.get("cells") or []):
        if cell.get("cell_type") != "code":
            continue
        ln = rk.line_of(raw, marks[k]) if k < len(marks) else 1
        k += 1
        text = "\n".join(_output_text(o) for o in cell.get("outputs") or [] if isinstance(o, dict))
        if not text.strip():
            continue
        secrets = sorted({s.kind for s in scan_file(f"{rel}#cell{ci}.txt", text.encode("utf-8"))})
        if secrets:
            out.append(_finding(
                "notebook-output-secret", "Credential saved in a notebook output", "high", 0.6, rel, ln,
                f"Cell {ci + 1}'s saved output contains {', '.join(secrets)} (value not shown).", cwe="CWE-798",
                owasp="A07:2021-Identification and Authentication Failures",
                reasoning="Notebook outputs are committed with the file; a printed key, token or connection string is in the repository "
                          "and its history even if the code that printed it is gone.",
                remediation="Clear outputs before committing (nbstripout / `jupyter nbconvert --clear-output`), rotate the credential, and "
                            "remove it from history.",
                impact="Anyone with read access to the repository has the credential.",
                evidence=[f"{rel}:{ln} — cell {ci + 1} output"], category="secret", nist="IA-5", language="notebook"))
        pii = _personal(text)
        if pii:
            out.append(_finding(
                "notebook-output-personal-data", "Personal data saved in a notebook output", "medium", 0.45, rel, ln,
                f"Cell {ci + 1}'s saved output contains {', '.join(pii)} (values not shown).", cwe="CWE-359",
                owasp="A01:2021-Broken Access Control",
                reasoning="Outputs of exploratory queries are committed with the notebook and spread with every clone and fork.",
                remediation="Clear outputs before committing (nbstripout in a pre-commit hook), use synthetic or masked data in shared "
                            "notebooks, and purge the committed outputs from history.",
                impact="Personal data exposed to everyone with repository access, outside its retention and access policy.",
                evidence=[f"{rel}:{ln} — cell {ci + 1} output"], category="information-disclosure", nist="PT-2", language="notebook"))
    return out


# ---------------------------------------------------------------------------
# entry point
# ---------------------------------------------------------------------------

_SIGNING_EXT = (".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".rb", ".php",
                ".go", ".java", ".cs", ".yml", ".yaml", ".toml", ".ini", ".cfg",
                ".properties", ".json", ".env")
_SIGNING_SKIP = ("package-lock.json", "pnpm-lock.yaml", "yarn.lock", ".lock",
                 "composer.lock", "cargo.lock", ".min.js")

#: the name of a key used to SIGN tokens/sessions (not merely store a secret).
#: A hardcoded literal here is token-forgery material: anyone who reads it can
#: mint valid sessions/JWTs, which is an authentication bypass, not just a
#: leaked value. Matches `NAME = "x"`, `NAME: "x"`, `"NAME": "x"`,
#: `config['NAME'] = "x"` and `app.secret_key = "x"` across languages.
_SIGNING_NAME = re.compile(
    r"(?i)(?:^|[^A-Za-z0-9_])"
    r"(secret_?key_?base|jwt_?secret_?key|jwt_?secret|jwt_?signing_?key|"
    r"secret_?or_?key|secretorkey|session_?secret|signing_?key|token_?secret|"
    r"secret_?key|app\.secret_key)"
    r"['\"\]\s]*(?:=|=>|:)\s*(['\"])([^'\"]*)\2")

#: a signing key passed as a *literal* to a JWT sign/encode call
#: (`jwt.encode(payload, "literal", ...)`, `jwt.sign(payload, "literal")`).
_SIGN_CALL = re.compile(
    r"(?i)\bjwt\s*\.\s*(?:encode|sign)\s*\([^)]*?,\s*(['\"])([^'\"]{1,})\1")

#: the value comes from configuration/secrets management, not the literal
#: itself -- skip the whole line (a getenv fallback literal is handled by the
#: separate getenv-insecure-default rule).
_ENV_SOURCED = re.compile(
    r"(?i)getenv|environ|process\s*\.\s*env|config\s*\(|secretsmanager|secrets_manager|"
    r"\bssm\b|key_?vault|keyvault|\bvault\b|dotenv|system\.getenv|env\.fetch|env\[")

#: a value that is plainly not a real secret: an interpolation hole, an env
#: reference, a template placeholder or empty.
_SIGN_PLACEHOLDER = re.compile(
    r"(?i)^(\s*|\$?\{[^}]*\}|<[^>]*>|%[^%]*%|\$[a-z_]+|changeme|your[_-]|example|"
    r"placeholder|replace[_-]?me|insert[_-]|xxx+|\*{3,}|env\.[\w.]+|process\.env.*)$")

#: short or dictionary-word keys are the weakest -- 'random', 'secret', 'dev'.
_WEAK_SIGN_VALUE = re.compile(
    r"(?i)^(secret|secret_?key|random|changeme|password|passwd|pass|key|test|dev|"
    r"development|prod|production|default|mysecret|supersecret|s3cr3t|admin|"
    r"[0-9]{1,12}|[a-z]{1,8})$")


def _signing_secret(rel: str, text: str) -> list[Finding]:
    """A key used to sign tokens or sessions, set to a hardcoded literal.

    This is deliberately distinct from the entropy-gated secret scanner:
    there, a low-entropy value like `'random'` is *discarded* as probably a
    placeholder. Here the opposite is true -- a signing key set to anything
    hardcoded is the finding, and a weak value is strictly worse, because the
    whole point of the key is to be unguessable and attacker-unknown."""
    out: list[Finding] = []
    for i, line in enumerate(text.splitlines(), 1):
        if len(line) > 600 or line.lstrip().startswith(("#", "//", "*")):
            continue
        if _ENV_SOURCED.search(line):
            continue
        hit = None
        m = _SIGNING_NAME.search(line)
        if m and not _SIGN_PLACEHOLDER.match(m.group(3)):
            hit = (m.group(1), m.group(3))
        if hit is None:
            mc = _SIGN_CALL.search(line)
            if mc and not _SIGN_PLACEHOLDER.match(mc.group(2)):
                hit = ("jwt.encode/sign", mc.group(2))
        if hit is None:
            continue
        name, value = hit
        weak = bool(_WEAK_SIGN_VALUE.match(value)) or len(value) < 16
        conf = 0.8 if weak else 0.6
        qual = ("a weak, easily guessed value" if weak
                else "a hardcoded value committed to the repository")
        out.append(_finding(
            "hardcoded-signing-secret",
            "Token/session signing key is hardcoded",
            "high", conf, rel, i,
            f"`{name}` is set to {qual}. A signing key fixed in source can be read by "
            f"anyone with the code and used to forge valid tokens or sessions.",
            cwe="CWE-321", owasp="A02:2021-Cryptographic Failures",
            reasoning="Matched a signing-key name (or a jwt.encode/sign call) assigned a "
                      "string literal, with no environment/secrets-manager lookup on the "
                      "line. A value injected from config at build time would not match; a "
                      "test-only fixture is excluded by path.",
            remediation="Load the signing key from an environment variable or a secrets "
                        "manager, never a literal; generate it with a CSPRNG (>=32 random "
                        "bytes) and rotate the exposed one, invalidating existing tokens.",
            impact="Anyone who can read the source (a public repo, a leaked clone, an "
                   "insider) can sign tokens or session cookies the server accepts, "
                   "impersonating any user -- a full authentication bypass.",
            evidence=[f"{rel}:{i} — signing key `{name}` assigned a hardcoded literal"
                      + (" (weak value)" if weak else "")],
            category="secret", language="", nist="IA-5"))
    return out


#: an HTTP request body/params read -- the attacker-controlled input a
#: mass-assignment binds from. Framework-agnostic: Flask `request.get_json()`,
#: Django `request.data`, Express `req.body`/`req.params`/`req.query`, and the
#: common `*request_data*`/`payload` variable a handler parses it into.
_HTTP_INPUT = re.compile(
    r"\brequest\s*\.\s*(get_json|json|data|get_data|form|values|args|stream|POST|GET)\b"
    r"|\breq\s*\.\s*(body|params|query)\b|\brequest\s*\.\s*body\b|\b\w*request_data\b")

#: a model field whose value decides privilege. Letting the request set one is
#: privilege escalation, not data entry. (`admin`, `is_staff`, `role`, ...)
_PRIV_FIELD = re.compile(
    r"(?i)^(is_?)?(admin|administrator|superuser|is_?staff|staff|is_?superuser|"
    r"role|roles|is_?active|active|permissions?|perms?|scopes?|is_?verified|"
    r"verified|account_?type|user_?type|groups?|is_?owner|owner|privileges?|"
    r"access_?level|is_?admin|can_\w+)$")

#: a credential/secret field name that must never appear in a response body.
_CRED_FIELD = re.compile(
    r"(?i)^(password|passwd|pwd|pass|secret|secret_?content|token|auth_?token|"
    r"access_?token|refresh_?token|api_?key|apikey|private_?key|client_?secret|"
    r"ssn|social_?security(_number)?|credit_?card|card_?number|cvv|cvc|pin|salt|"
    r"hashed_?password|password_?hash|session_?token|secret_?key)$")

#: a call that writes a model/record -- the destination of a mass assignment.
_MODEL_WRITE = re.compile(
    r"(?:^|\.)(create|update|save|insert|update_or_create|create_or_update|"
    r"bulk_create|new|build|set_attributes|assign_attributes|fill|replace)$")

#: a function that serialises a value into an HTTP response body.
_RESPONSE_FUNC = {"jsonify", "Response", "make_response", "JSONResponse", "JsonResponse",
                  "json_response", "HttpResponse", "send_json"}


def _request_tainted_names(fn: ast.AST) -> set[str]:
    """Names in `fn` assigned (transitively) from an HTTP request source."""
    tainted: set[str] = set()
    changed = True
    while changed:
        changed = False
        for n in ast.walk(fn):
            if not isinstance(n, (ast.Assign, ast.AnnAssign)) or n.value is None:
                continue
            rhs = ast.unparse(n.value)
            seeded = bool(_HTTP_INPUT.search(rhs)) or any(t in {x.id for x in ast.walk(n.value) if isinstance(x, ast.Name)} for t in tainted)
            if not seeded:
                continue
            tgts = n.targets if isinstance(n, ast.Assign) else [n.target]
            for t in tgts:
                if isinstance(t, ast.Name) and t.id not in tainted:
                    tainted.add(t.id); changed = True
    return tainted


def _is_model_write_call(call: ast.Call) -> bool:
    f = call.func
    if isinstance(f, ast.Name):                        # a constructor: User(...), Account(...)
        return bool(f.id[:1].isupper() and not f.id.isupper())
    if isinstance(f, ast.Attribute):                   # .create(...), .objects.update(...)
        return bool(_MODEL_WRITE.search(f.attr))
    return False


def _py_mass_assignment(rel: str, text: str, tree: ast.Module) -> list[Finding]:
    """A handler lets the request decide a privileged model field.

    Two shapes, both generic: the request body is bound wholesale into a model
    write (`User(**request.get_json())`, `Model.objects.create(**data)`), or a
    privileged field (`admin=`, `role=`) on a model write takes a value the
    request controls -- either directly, or because the handler reads that same
    field name out of the request. Authentication does not help: the caller is
    who they say they are; the bug is that they get to set `admin`."""
    out: list[Finding] = []
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        body = ast.unparse(fn)
        if not _HTTP_INPUT.search(body):
            continue
        tainted = _request_tainted_names(fn)
        for call in ast.walk(fn):
            if not isinstance(call, ast.Call) or not _is_model_write_call(call):
                continue
            why = None
            for kw in call.keywords:
                if kw.arg is None:                     # **spread of the request body
                    spread = ast.unparse(kw.value)
                    if _HTTP_INPUT.search(spread) or any(n.id in tainted for n in ast.walk(kw.value) if isinstance(n, ast.Name)):
                        why = "the request body is bound wholesale into the model write (`**` spread)"
                        break
                elif _PRIV_FIELD.match(kw.arg):
                    val = ast.unparse(kw.value)
                    req_key = re.search(r"(?:\[\s*|\.get\s*\(\s*|^|[^\w])['\"]" + re.escape(kw.arg) + r"['\"]", body)
                    if (_HTTP_INPUT.search(val) or any(n.id in tainted for n in ast.walk(kw.value) if isinstance(n, ast.Name))
                            or (req_key and _HTTP_INPUT.search(body))):
                        why = f"the privileged field `{kw.arg}` is set from request-controlled input"
                        break
            if why is None:
                continue
            out.append(_finding(
                "mass-assignment", "Request-controlled privileged field on a model write", "high", 0.5, rel, call.lineno,
                f"A model is written in a handler where {why}. A caller can set a field they should not control "
                f"(for example `admin`/`role`), escalating their own privileges.",
                cwe="CWE-915", owasp="A08:2021-Software and Data Integrity Failures",
                reasoning="Matched a model constructor or create/update call, in a function that reads an HTTP request body, whose "
                          "arguments let the request set a privileged field or are spread wholesale from it. A server-side allowlist of "
                          "writable fields, or a value overwritten after this call, would make it safe: confirm which fields the request can reach.",
                remediation="Bind only an explicit allowlist of client-writable fields; set privileged fields (admin/role/owner) "
                            "server-side from the authenticated context, never from the request body.",
                impact="A caller can assign themselves elevated privileges or alter fields the application never meant to expose, by "
                       "adding them to the request body (mass assignment / over-posting).",
                evidence=[f"{rel}:{call.lineno} — {_line(text, call.lineno)}"],
                category="broken-access-control", nist="AC-6"))
            break   # one finding per handler is enough
    return out


def _dict_has_cred(node: ast.Dict) -> tuple[int, str] | None:
    for k, v in zip(node.keys, node.values):
        if (isinstance(k, ast.Constant) and isinstance(k.value, str) and _CRED_FIELD.match(k.value)
                and not isinstance(v, ast.Constant)):     # a real field read, not a literal/placeholder
            return (getattr(k, "lineno", node.lineno), k.value)
    return None


def _py_sensitive_response(rel: str, text: str, tree: ast.Module) -> list[Finding]:
    """A credential field is placed into an HTTP response body.

    A dict returned from a function, or handed to a response serialiser
    (`jsonify(...)`, `JsonResponse(...)`, `return {...}`), that carries a
    `password`/`secret`/`token`/... key whose value is a real field read
    (`self.password`, `row['secret']`) -- not a constant placeholder. This is
    the over-exposure a taint engine misses: nothing untrusted flows *in*; the
    defect is sensitive data flowing *out*."""
    out: list[Finding] = []
    seen: set[int] = set()

    def report(d: ast.Dict):
        hit = _dict_has_cred(d)
        if hit and hit[0] not in seen:
            seen.add(hit[0])
            line, field = hit
            out.append(_finding(
                "sensitive-data-in-response", "Credential field included in a response body", "high", 0.5, rel, line,
                f"A response payload includes the field `{field}`, read from a stored record. Returning a credential or secret in an "
                f"API response exposes it to every caller who can reach the endpoint.",
                cwe="CWE-200", owasp="A01:2021-Broken Access Control",
                reasoning="Matched a dict that is returned or passed to a response serialiser and whose key names a credential/secret "
                          "with a non-constant value (a field read). A field that is redacted or overwritten downstream would be a false "
                          "positive: confirm the value reaches the client.",
                remediation="Never serialise credential or secret fields; return an explicit allowlist of safe fields, or a view model "
                            "that excludes password/secret/token columns.",
                impact="Any caller who can reach the endpoint receives stored secrets (passwords, tokens), enabling account takeover and "
                       "credential reuse.",
                evidence=[f"{rel}:{line} — response includes credential field `{field}`"],
                category="data-exposure", nist="SC-28"))

    for n in ast.walk(tree):
        if isinstance(n, ast.Return) and isinstance(n.value, ast.Dict):
            report(n.value)
        elif isinstance(n, ast.Call):
            fname = _dotted(n.func).rsplit(".", 1)[-1]
            if fname in _RESPONSE_FUNC or fname in ("json", "send"):
                for a in n.args:
                    if isinstance(a, ast.Dict):
                        report(a)
    return out


#: a function that authenticates a caller -- by name, or (for a handler named
#: for its route) by doing both a user lookup and a password comparison.
_AUTH_FN = re.compile(r"(?i)log_?in|logon|authenticate|sign_?in|signon|verify_?credential|check_?login|do_?auth")
_USER_LOOKUP = re.compile(
    r"(?i)filter_by\(\s*(username|email)|User\.query|find_user|get_user|find_by_(username|email)"
    r"|users?\s*\.\s*(find|get|find_one|findone)|where\(\s*['\"]?(username|email)")
_PW_COMPARE = re.compile(
    r"(?i)(password|passwd|pwd)\b[^\n]*(==|!=)|check_password|verify_password|\bbcrypt\b"
    r"|compare_digest|\.password\b|password_?hash")
#: an error message that reveals the ACCOUNT does not exist ...
_MSG_USER_MISSING = re.compile(
    r"(?i)(user(name)?|account|email|login)\b.{0,32}(not|does\s*n.?t|no|un)\s*\w*\s*"
    r"(exist|found|recogni|regist|known)|no\s+such\s+(user|account)|unknown\s+(user|account)"
    r"|invalid\s+(username|user|account|email)")
#: ... versus one that reveals the PASSWORD was wrong (so the account DID exist).
_MSG_PW_WRONG = re.compile(
    r"(?i)(password|passwd|credential)\b.{0,32}(incorrect|wrong|invalid|not\s+\w*\s*correct"
    r"|mismatch|does\s*n.?t\s+match|failed)")


def _py_user_enumeration(rel: str, text: str, tree: ast.Module) -> list[Finding]:
    """An authentication path tells the caller *which* of username/password was
    wrong, so an attacker can enumerate valid accounts.

    Generic and semantic: within one auth function, a distinct "no such user"
    message and a distinct "wrong password" message both appear. A single
    combined "username or password is incorrect" (the safe pattern) carries no
    discriminator and does not match. Scoped to auth functions so an ordinary
    404 elsewhere is not mistaken for it."""
    out: list[Finding] = []
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        body = ast.unparse(fn)
        is_auth = bool(_AUTH_FN.search(fn.name)) or (_USER_LOOKUP.search(body) and _PW_COMPARE.search(body))
        if not is_auth:
            continue
        missing_msg = pw_msg = None
        for n in ast.walk(fn):
            if isinstance(n, ast.Constant) and isinstance(n.value, str):
                s = n.value
                if missing_msg is None and _MSG_USER_MISSING.search(s):
                    missing_msg = (s, getattr(n, "lineno", fn.lineno))
                elif pw_msg is None and _MSG_PW_WRONG.search(s):
                    pw_msg = (s, getattr(n, "lineno", fn.lineno))
        if not (missing_msg and pw_msg) or missing_msg[0] == pw_msg[0]:
            continue
        line = min(missing_msg[1], pw_msg[1])
        out.append(_finding(
            "user-enumeration", "Authentication reveals whether the account exists", "medium", 0.5, rel, line,
            f"The `{fn.name}` path returns one message when the account is unknown and a different message when the password is wrong, "
            f"so a caller can tell valid usernames/emails from invalid ones.",
            cwe="CWE-204", owasp="A07:2021-Identification and Authentication Failures",
            reasoning="Within one authentication function, a distinct account-not-found message and a distinct wrong-password message "
                      "were both found. A response that differs by HTTP timing or status instead of text would be missed; a single combined "
                      "message would (correctly) not match. Confirm the two branches are reachable by an unauthenticated caller.",
            remediation="Return one identical generic message and status for both 'no such account' and 'wrong password' (e.g. "
                        "'Invalid username or password'), and keep the response time uniform.",
            impact="An attacker can enumerate valid accounts, then focus credential-stuffing or password-spraying on real users.",
            evidence=[f"{rel}:{missing_msg[1]} — account-existence message: {missing_msg[0][:60]!r}",
                      f"{rel}:{pw_msg[1]} — wrong-password message: {pw_msg[0][:60]!r}"],
            category="auth", nist="IA-2"))
    return out


#: an lxml parser explicitly configured to resolve external entities / fetch
#: DTDs / reach the network -- the switches that turn XML parsing into XXE.
_XXE_UNSAFE_PARSER = re.compile(
    r"XMLParser\s*\([^)]*?\b(resolve_entities\s*=\s*True|load_dtd\s*=\s*True"
    r"|no_network\s*=\s*False|load_external_dtd\s*=\s*True|dtd_validation\s*=\s*True"
    r"|huge_tree\s*=\s*True)")
#: stdlib XML parsers that resolve entities by default -- XXE unless defusedxml
#: or an entity-disabling parser is used.
#: stdlib XML parsers that resolve entities / are DoS-prone by default -- XXE
#: unless defusedxml (or an entity-disabling parser) is used. Deliberately NOT
#: the bare lxml `etree` alias: lxml safety is decided by the parser argument
#: and is handled by `_XXE_UNSAFE_PARSER` above, so a hardened lxml parse is
#: not caught here.
_XXE_STDLIB_PARSE = re.compile(
    r"\b(ET|cET|ElementTree|cElementTree|xml\.etree\.ElementTree|xml\.etree\.cElementTree|"
    r"xml\.sax|xml\.dom\.minidom|xml\.dom\.pulldom|minidom|pulldom|xmlrpc\.client|"
    r"xml\.dom\.expatbuilder)\s*\.\s*(parse|parseString|fromstring|fromstringlist|XML|iterparse)\s*\(")


def _xxe(rel: str, text: str) -> list[Finding]:
    """XML parsed with external-entity/DTD resolution enabled (XXE).

    Two shapes: an lxml `XMLParser(...)` built with a dangerous switch
    (`resolve_entities=True`, `load_dtd=True`, `no_network=False`, ...), or a
    stdlib parser (`xml.sax`, `xml.dom.minidom`, ...) used while `defusedxml`
    is not imported -- those resolve entities by default."""
    if not rel.endswith(".py"):
        return []
    out: list[Finding] = []
    has_defused = "defusedxml" in text
    for i, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith("#"):
            continue
        m = _XXE_UNSAFE_PARSER.search(line)
        stdlib = None if m else (_XXE_STDLIB_PARSE.search(line) if not has_defused else None)
        if not (m or stdlib):
            continue
        how = ("an lxml XMLParser built with external-entity/DTD resolution enabled"
               if m else "a stdlib XML parser that resolves external entities by default, with no defusedxml")
        out.append(_finding(
            "xxe", "XML parsed with external entities enabled", "high", 0.6, rel, i,
            f"XML is parsed by {how}. If the XML comes from a request, an attacker can define external entities to read local files, "
            f"reach internal services (SSRF) or exhaust resources.",
            cwe="CWE-611", owasp="A05:2021-Security Misconfiguration",
            reasoning="Matched an XML parser configured (or defaulting) to resolve external entities / load DTDs. A parser that only "
                      "handles trusted, local XML is a false positive: confirm the parsed document can be attacker-supplied.",
            remediation="Use defusedxml, or for lxml build the parser with resolve_entities=False, no_network=True, load_dtd=False and "
                        "do not pass huge_tree=True.",
            impact="An attacker who controls the XML can read local files, perform SSRF against internal hosts, or cause a "
                   "denial of service (billion-laughs / external DTD).",
            evidence=[f"{rel}:{i} — {_line(text, i)}"],
            category="xxe", nist="SC-18"))
        break   # one XXE finding per file is enough to flag the sink
    return out


_JWT_ALG_LIST = re.compile(r"algorithms\s*=\s*(\[[^\]]*\])|\b\w*alg\w*\s*=\s*(\[[^\]]*\])", re.I)
_JWT_ASYM = re.compile(r"(?i)^(RS|ES|PS)\d{3}$")
_JWT_SYM = re.compile(r"(?i)^HS\d{3}$")
_JWT_DECODE_NOVERIFY = re.compile(
    r"jwt\s*\.\s*decode\s*\([^)]*?(verify\s*=\s*False|verify_signature['\"]?\s*:\s*False)")


def _alg_strings(list_src: str) -> list[str]:
    return re.findall(r"['\"]([^'\"]+)['\"]", list_src)


def _jwt_weak(rel: str, text: str, tree: ast.Module) -> list[Finding]:
    """A JWT is verified with a signature-bypassing configuration.

    Generic, independent of any wrapper: an accepted-algorithm list that
    contains `none` (signature stripping), or that mixes an asymmetric family
    (RS/ES/PS) with a symmetric one (HS) -- the public key becomes an HMAC
    secret the attacker already has (algorithm confusion) -- or a `jwt.decode`
    that disables verification outright."""
    if not rel.endswith(".py"):
        return []
    out: list[Finding] = []
    # 1. algorithm allowlists: `algorithms=[...]` or any `*alg* = [...]` config list
    for i, line in enumerate(text.splitlines(), 1):
        for m in _JWT_ALG_LIST.finditer(line):
            lst = m.group(1) or m.group(2)
            if not lst:
                continue
            algs = _alg_strings(lst)
            if not algs:
                continue
            has_none = any(a.strip().lower() == "none" for a in algs)
            has_mix = any(_JWT_ASYM.match(a.strip()) for a in algs) and any(_JWT_SYM.match(a.strip()) for a in algs)
            if not (has_none or has_mix):
                continue
            rid, title, why, sev = (
                ("jwt-none-algorithm", "JWT verification accepts the 'none' algorithm",
                 "the allowlist contains `none`, so a token with its signature stripped is accepted", "high")
                if has_none else
                ("jwt-algorithm-confusion", "JWT verification mixes asymmetric and symmetric algorithms",
                 "the allowlist mixes an asymmetric family (RS/ES/PS) with HMAC (HS), so an attacker can sign with the public key as the HMAC secret", "high"))
            out.append(_finding(
                rid, title, sev, 0.6, rel, i,
                f"A JWT accepted-algorithm set includes a value that breaks verification: {why}.",
                cwe="CWE-347", owasp="A02:2021-Cryptographic Failures",
                reasoning="Matched a JWT algorithms allowlist (an `algorithms=` argument or an `*alg*` config list) whose contents allow a "
                          "signature bypass. A list used only to build tokens, not verify them, would be a false positive: confirm it reaches jwt.decode / verification.",
                remediation="Pin verification to a single expected algorithm matching the key type (e.g. ['RS256']); never accept 'none', "
                            "and never list symmetric and asymmetric algorithms together.",
                impact="An attacker can forge tokens for any user -- strip the signature (none) or sign with the known public key as an HMAC "
                       "secret (confusion) -- bypassing authentication entirely.",
                evidence=[f"{rel}:{i} — {_line(text, i)}"],
                category="auth", nist="IA-2"))
            break
    # 2. jwt.decode(..., verify=False) / verify_signature: False
    for i, line in enumerate(text.splitlines(), 1):
        if _JWT_DECODE_NOVERIFY.search(line):
            out.append(_finding(
                "jwt-verification-disabled", "JWT signature verification disabled", "high", 0.7, rel, i,
                "A `jwt.decode` call disables signature verification, so any token -- including a forged one -- is accepted.",
                cwe="CWE-347", owasp="A02:2021-Cryptographic Failures",
                reasoning="Matched a jwt.decode with verify=False or verify_signature: False. Decoding an already-trusted token for "
                          "inspection would be a false positive: confirm the token is attacker-supplied.",
                remediation="Remove verify=False / verify_signature: False and pass the key and an explicit algorithms allowlist.",
                impact="Anyone can forge a token the application accepts, bypassing authentication.",
                evidence=[f"{rel}:{i} — {_line(text, i)}"],
                category="auth", nist="IA-2"))
    return out


#: OS-command execution sinks (Python). Dotted forms plus the bare names a
#: `from os import popen, system` / `from subprocess import ...` leaves behind.
_CMD_SINK_DOTTED = {"os.system", "os.popen", "subprocess.run", "subprocess.call",
                    "subprocess.Popen", "subprocess.check_output", "subprocess.check_call",
                    "subprocess.getoutput", "subprocess.getstatusoutput",
                    "commands.getoutput", "commands.getstatusoutput"}
_CMD_SINK_BARE = {"popen", "system", "getoutput", "check_output", "check_call"}


def _is_cmd_sink(callee: str) -> bool:
    if callee in _CMD_SINK_DOTTED:
        return True
    return "." not in callee and callee in _CMD_SINK_BARE


def _expr_flow(e: ast.AST | None, tainted: set[str], http: bool) -> bool:
    """True if `e` carries a tainted name or (when http) reads an HTTP request."""
    if e is None:
        return False
    if _names_in(e) & tainted:
        return True
    if not http:
        return False
    try:
        return bool(_HTTP_INPUT.search(ast.unparse(e)))
    except Exception:                                           # noqa: BLE001
        return False


def _flow_names(fn: ast.AST, seeds: set[str], http: bool) -> set[str]:
    """Names in `fn` that carry `seeds` (and, when http, HTTP request input),
    propagated across assignments / loops / with-items (two passes for loops)."""
    t = set(seeds)
    for _ in range(2):
        for node in ast.walk(fn):
            if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                val = node.value
                if val is None:
                    continue
                tg = node.targets if isinstance(node, ast.Assign) else [node.target]
                if _expr_flow(val, t, http) or (isinstance(node, ast.AugAssign) and _expr_flow(node.target, t, http)):
                    for x in tg:
                        t.update(_targets(x))
            elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
                if _expr_flow(node.iter, t, http):
                    t.update(_targets(node.target))
            elif isinstance(node, ast.withitem) and node.optional_vars is not None and _expr_flow(node.context_expr, t, http):
                t.update(_targets(node.optional_vars))
    return t


def _shell_exec(callee: str, node: ast.Call) -> bool:
    """Will this call interpret its argument through a shell? os.system/os.popen
    (and bare popen/system) and the py2 `commands` module always do. subprocess
    only does with shell=True -- an argument vector (list) with shell=False is
    not shell-injectable, so passing tainted data in it is not command injection."""
    last = callee.rsplit(".", 1)[-1]
    if callee in ("os.system", "os.popen", "commands.getoutput", "commands.getstatusoutput"):
        return True
    if "." not in callee and last in ("popen", "system"):          # `from os import popen, system`
        return True
    if callee.startswith("subprocess.") or last in ("run", "call", "Popen", "check_output", "check_call", "getoutput"):
        return any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True for k in node.keywords)
    return False


def _cmd_call_hit(node: ast.Call, tainted: set[str], summ: dict[str, set[int]], http: bool) -> str | None:
    """Does this call put tainted/HTTP input into an OS command THROUGH A SHELL
    -- directly, or through a helper summarised as running its Nth argument as a
    shell command?"""
    callee = _dotted(node.func)
    last = callee.rsplit(".", 1)[-1]
    if _is_cmd_sink(callee) and _shell_exec(callee, node):
        if any(not _is_const_str(a) and _expr_flow(a, tainted, http) for a in node.args) \
                or any(not _is_const_str(k.value) and _expr_flow(k.value, tainted, http) for k in node.keywords):
            return callee
    idx = summ.get(last)
    if idx and last not in _STOP_NAMES:
        for i, a in enumerate(node.args):
            if i in idx and not _is_const_str(a) and _expr_flow(a, tainted, http):
                return f"{last}(…)"
    return None


def _cmd_summaries(funcs: list[_FuncInfo]) -> dict[str, set[int]]:
    """name -> positional-parameter indexes the function runs as an OS command,
    directly or through another summarised helper (fixpoint, like _summaries)."""
    count: dict[str, int] = {}
    for f in funcs:
        count[f.name] = count.get(f.name, 0) + 1
    unique = {f.name for f in funcs if count[f.name] == 1 and f.name not in _STOP_NAMES}
    summ: dict[str, set[int]] = {}
    for _ in range(4):
        changed = False
        for f in funcs:
            if f.kind is not None or f.name not in unique or not f.positional:
                continue
            for i, p in enumerate(f.positional):
                if i in summ.get(f.name, set()):
                    continue
                t = _flow_names(f.node, {p}, http=False)
                if any(isinstance(n, ast.Call) and _cmd_call_hit(n, t, summ, http=False)
                       for n in ast.walk(f.node)):
                    summ.setdefault(f.name, set()).add(i)
                    changed = True
        if not changed:
            break
    return summ


def _py_command_injection(mods, funcs, cmd_summ: dict[str, set[int]]) -> list[Finding]:
    """Request input reaching an OS command, following one or more helper hops.

    Complements the core taint engine: it catches the case where the source
    reaches the command sink only through a wrapper (`rp(cmd)` -> `popen(cmd)`),
    which the core source->sink pass does not follow."""
    out: list[Finding] = []
    for f in funcs:
        text = mods[f.file][0]
        body = "\n".join(text.splitlines()[f.node.lineno - 1: getattr(f.node, "end_lineno", f.node.lineno)])
        if not _HTTP_INPUT.search(body):
            continue
        tainted = _flow_names(f.node, set(_positional(f.node)), http=True)
        seen: set[int] = set()
        for n in ast.walk(f.node):
            if not isinstance(n, ast.Call):
                continue
            # Only the helper-hop case: a call to a function summarised as running
            # its Nth argument as a shell command, with request input in that
            # argument. Direct os.system/popen/subprocess(shell=True) calls are
            # left to the core source->sink taint engine, so this never
            # double-reports what that engine already finds.
            last = _dotted(n.func).rsplit(".", 1)[-1]
            idx = cmd_summ.get(last)
            if not (idx and last not in _STOP_NAMES):
                continue
            if not any(i in idx and not _is_const_str(a) and _expr_flow(a, tainted, http=True) for i, a in enumerate(n.args)):
                continue
            via = f"{last}(…)"
            if n.lineno not in seen:
                seen.add(n.lineno)
                out.append(_finding(
                    "command-injection", "Untrusted input reaches an OS command", "critical", 0.7, f.file, n.lineno,
                    f"`{f.name}` reads HTTP request input and it reaches an OS command execution ({via}). An attacker can inject shell "
                    f"metacharacters to run arbitrary commands on the host.",
                    cwe="CWE-78", owasp="A03:2021-Injection",
                    reasoning="Followed request input through this handler (and any helper summarised as running its argument as a command) "
                              "to an os.system/popen/subprocess call with a non-constant argument. A caller-side allowlist or full shell "
                              "escaping would make it safe: confirm the argument is not constrained before the call.",
                    remediation="Never build a shell string from request input. Pass a fixed program and an argument list "
                                "(subprocess.run([...], shell=False)); if a value must vary, validate it against a strict allowlist.",
                    impact="Remote code execution: the attacker runs arbitrary OS commands as the server process.",
                    evidence=[f"{f.file}:{f.node.lineno} — handler `{f.name}` reads request input",
                              f"{f.file}:{n.lineno} — {_line(text, n.lineno)}"],
                    category="command-injection", nist="SI-10", mitre="T1059"))
    return out


#: CBC block-cipher mode -- malleable, and (without a MAC) vulnerable to a
#: padding oracle when decryption reveals padding validity.
_CBC_MODE = re.compile(r"\bMODE_CBC\b|modes\.CBC\b|['\"]AES[-/]?CBC['\"]|['\"]CBC['\"]")
_DECRYPT_CALL = re.compile(r"\.decrypt\w*\s*\(|\bunpad\s*\(")
#: any sign the ciphertext is authenticated (AEAD, or encrypt-then-MAC): then
#: a padding oracle does not arise.
_AEAD_OR_MAC = re.compile(
    r"(?i)\bhmac\b|HMAC|compare_digest|MODE_GCM|AESGCM|\bGCM\b|Poly1305|ChaCha20|"
    r"\bFernet\b|encrypt_then_mac|\.verify\s*\(|AESSIV|MODE_EAX|MODE_OCB|MODE_CCM|verify_mac|mac_verify")


def _py_cbc_padding_oracle(rel: str, text: str, tree: ast.Module) -> list[Finding]:
    """Unauthenticated CBC decryption -- the setup for a padding-oracle attack.

    A function that decrypts with a CBC-mode cipher (and strips padding) but
    never verifies a MAC / uses an AEAD mode. When padding validity is
    observable to the caller (a distinct error or timing), the ciphertext can
    be decrypted or forged without the key."""
    if not rel.endswith(".py"):
        return []
    out: list[Finding] = []
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        body = "\n".join(text.splitlines()[fn.lineno - 1: getattr(fn, "end_lineno", fn.lineno)])
        if not (_CBC_MODE.search(body) and ".decrypt" in body):
            continue
        if _AEAD_OR_MAC.search(body):
            continue
        dec_line = next((fn.lineno + i for i, ln in enumerate(body.splitlines()) if ".decrypt" in ln), fn.lineno)
        out.append(_finding(
            "cbc-padding-oracle", "Unauthenticated CBC decryption (padding-oracle risk)", "medium", 0.5, rel, dec_line,
            f"`{fn.name}` decrypts with a CBC-mode cipher and strips padding but verifies no MAC. If padding validity is observable to a "
            f"caller, an attacker can decrypt or forge ciphertext without the key (padding oracle), and CBC without a MAC is malleable.",
            cwe="CWE-649", owasp="A02:2021-Cryptographic Failures",
            reasoning="Matched a CBC-mode decryption with no MAC/AEAD in the same function. A MAC verified elsewhere, or a transport that "
                      "hides the padding result, would make it safe: confirm no authentication precedes this decrypt and that the outcome is observable.",
            remediation="Use an authenticated mode (AES-GCM, ChaCha20-Poly1305) or encrypt-then-MAC, and verify the MAC in constant time "
                        "before decrypting. Return one identical error for any decryption failure.",
            impact="An attacker who can submit ciphertexts and observe padding results can recover plaintext or forge valid ciphertext "
                   "without the key.",
            evidence=[f"{rel}:{dec_line} — {_line(text, dec_line)}"],
            category="crypto", nist="SC-13"))
    return out


def scan(repo: Path, tracked: list[str] | None = None, *, declared_read_routes: bool | None = None) -> list[Finding]:
    tracked = tracked if tracked is not None else rk.tracked_files(repo)
    # The general declared-vs-actual engine's HTTP-route case (declared-read-mutates)
    # is off by default so current output is unchanged until it is proven out; opt in
    # with the keyword argument or REPOMAP_DECLARED_READ_MUTATES=1. The annotation case
    # (readonly-tool-writes) always runs, as before.
    if declared_read_routes is None:
        declared_read_routes = os.getenv("REPOMAP_DECLARED_READ_MUTATES") == "1"
    out: list[Finding] = []
    mods = _parse_all(repo, tracked)
    funcs = _functions(mods)
    summ, by_name = _summaries(funcs)
    out += _py_untrusted_query(mods, funcs, summ, by_name)
    out += _py_declared_read_writes(mods, funcs, declared_read_routes)
    out += _py_command_injection(mods, funcs, _cmd_summaries(funcs))
    for rel, (text, tree) in mods.items():
        out += _py_regex_allowlist(rel, text, tree) + _py_quoted_identifier(rel, text, tree) + _py_fail_open(rel, text, tree)
        out += _py_optional_tenant(rel, text, tree) + _py_logged(rel, text, tree) + _getenv(rel, text, "python")
        out += _py_mass_assignment(rel, text, tree) + _py_sensitive_response(rel, text, tree)
        out += _py_user_enumeration(rel, text, tree)
        out += _xxe(rel, text) + _jwt_weak(rel, text, tree)
        out += _py_cbc_padding_oracle(rel, text, tree)
    for rel in tracked[:60000]:
        low = rel.lower()
        if rk.is_non_prod(rel) and not low.endswith(".ipynb"):
            continue
        if low.endswith(_JS):
            text = rk.read_text(repo, rel)
            if text:
                out += _getenv(rel, text, "javascript") + _js_fail_open(rel, text) + _js_logged(rel, text) + _js_readonly_writes(rel, text)
        elif _EXEC_FILE.search(low) and not low.endswith(("package-lock.json", "pnpm-lock.yaml", "yarn.lock", ".lock")):
            text = rk.read_text(repo, rel)
            if text:
                out += _unpinned(rel, text)
        elif low.endswith(".ipynb"):
            text = rk.read_text(repo, rel)
            if text:
                out += _notebook(rel, text)
        if low.endswith(_SIGNING_EXT) and not low.endswith(_SIGNING_SKIP):
            text = rk.read_text(repo, rel)
            if text:
                out += _signing_secret(rel, text)
    seen, uniq = set(), []
    for f in out:
        key = (f.rule_id, f.file, f.line)
        if key not in seen:
            seen.add(key)
            uniq.append(f)
    return uniq
