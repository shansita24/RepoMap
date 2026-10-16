"""Security surface enumeration: a map of everything in the repository that carries a security property,
built from RepoMap's facts before any model reasons about it.

The agent used to decide what to look at; a model that finds something interesting tends to stop, and code it
never opens (a counter, an exception handler) is never examined. The map fixes the other half: a lead agent
enumerates the surfaces first, assigns them to specialists, and a coverage ledger records which were actually
read and judged. Enumeration states *facts about location and shape* ("handler at deps.py:36 swallows
the exception around a database call"); it never states a verdict.

Each surface belongs to one ledger category (`CATEGORIES`) and one owning analyst.
"""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field

from .context import SecurityContext, redact

CATEGORIES = (
    "authentication", "authorization", "session_token", "input_validation", "injection", "ssrf", "file_path", "secrets",
    "cryptography", "sensitive_data", "exception_handling", "configuration", "docker_compose", "kubernetes_iac",
    "dependencies", "business_logic", "race_conditions", "webhooks", "oauth", "graphql", "websockets", "llm_agent",
    "multi_tenant", "cross_service_trust", "privilege_escalation", "sql", "command_injection", "xss", "deserialization",
    "rate_limits", "logging", "cors_csrf")

#: which specialist is responsible for a category (candidates from the rule engine are routed the same way)
OWNER = {
    "authentication": "authentication", "session_token": "authentication", "webhooks": "authentication",
    "oauth": "authentication", "authorization": "authorization", "privilege_escalation": "authorization",
    "multi_tenant": "authorization", "input_validation": "injection", "injection": "injection", "ssrf": "injection",
    "file_path": "injection", "secrets": "dataflow", "cryptography": "dataflow", "sensitive_data": "dataflow",
    "exception_handling": "error_handling", "configuration": "configuration", "docker_compose": "configuration",
    "kubernetes_iac": "configuration", "dependencies": "supply_chain", "business_logic": "business_logic",
    "race_conditions": "business_logic", "graphql": "injection", "websockets": "authentication",
    "llm_agent": "llm", "cross_service_trust": "multi_repo", "sql": "injection", "command_injection": "injection",
    "xss": "injection", "deserialization": "injection", "rate_limits": "injection", "logging": "dataflow",
    "cors_csrf": "configuration"}

_SINK_CATEGORY = {"sql-execution": "sql", "command-execution": "command_injection", "code-eval": "command_injection",
                  "insecure-deserialization": "deserialization", "template-render": "xss", "network-request": "ssrf",
                  "http-request": "ssrf", "file-read": "file_path", "file-write": "file_path", "file-system": "file_path",
                  "path": "file_path", "xss": "xss", "html": "xss", "crypto": "cryptography",
                  "hash": "cryptography"}
_SENSITIVE_EP = re.compile(r"(?i)admin|role|permission|token|key|secret|config|setting|export|import|delete|reset|"
                           r"password|invite|impersonat|promote|grant|sudo|billing|payment")
_TENANT = re.compile(r"(?i)tenant|organi[sz]ation|workspace|\borg_?id|account_?id|team_?id")
_LIMIT_NAME = re.compile(r"(?i)rate|limit|quota|throttle|counter|count\b|_count|max_|min_|page_?size|per_?page|offset|"
                         r"attempts|retries|ttl|expire|timeout|size")
_CRYPTO_CALL = re.compile(r"(?i)\b(hashlib\.(md5|sha1|sha256|sha512)|bcrypt|argon2|scrypt|pbkdf2|jwt\.(encode|decode|sign|verify)|"
                          r"createHash|createCipher|createCipheriv|randomBytes|Math\.random|random\.random|crypto\.|"
                          r"Fernet|AES|RSA|HMAC|secrets\.token)")
_LOG_SENSITIVE = re.compile(r"(?i)(print|log\w*(?:\.\w+)?|console\.\w+|logger\.\w+)\s*\(.*(password|passwd|token|secret|api[_-]?key|credential|ssn)")
_CORS_CSRF = re.compile(r"(?i)CORSMiddleware|allow_origins|Access-Control-Allow|\bcors\s*\(|csrf|xsrf|SameSite|helmet\(")
_LLM_CALL = re.compile(r"(?i)chat\.completions|messages\.create|ollama|langchain|openai|anthropic|\.invoke\(|llm\w*\(|"
                       r"tool_call|function_call|agent\.(run|execute)|aibitat|requestToolApproval|approve")
_SENSITIVE_CALL = re.compile(
    r"(?i)\b(?:db|session|conn|cursor|engine|repo|store|redis|cache)\b\s*\.|\.(?:execute|commit|insert|save|delete|update|"
    r"create|log_\w+|audit\w*|record\w*)\s*\(|requests\.|httpx\.|urlopen|socket|\.send\w*\(|login|authent|password|"
    r"token|decrypt|verify|signature|jwt|crypt|permission|authori[sz]")

_PY_EXCEPT = re.compile(r"(?m)^([ \t]*)except\b([^\n:]*):[ \t]*(#[^\n]*)?$")
_JS_CATCH = re.compile(r"\bcatch\s*(?:\(\s*(\w*)\s*\))?\s*\{")
_JVM_CATCH = re.compile(r"\bcatch\s*\(([^)]*)\)\s*\{")
_PY_MUTABLE = re.compile(r"(?m)^([A-Za-z_]\w*)\s*(?::[^=\n]+)?=\s*(\{\}|\[\]|dict\(\)|list\(\)|set\(\)|defaultdict\([^)]*\)|Counter\(\)|OrderedDict\(\))")
_JS_MUTABLE = re.compile(r"(?m)^(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(\{\}|\[\]|new\s+(?:Map|Set|WeakMap)\(\))")


@dataclass
class Surface:
    id: str
    category: str
    kind: str
    file: str
    line: int
    label: str
    snippet: str = ""
    symbol: str = ""
    risk: int = 1                       # 0..5, how much attention it deserves first
    owner: str = ""
    service: str = ""
    facts: dict = field(default_factory=dict)

    def brief(self) -> str:
        return f"{self.id} [{self.kind}] {self.file}:{self.line} {self.label}"[:230]


@dataclass
class Candidate:
    """A finding from the deterministic engine, offered to the agent as a lead to investigate."""
    id: str
    rule: str
    title: str
    severity: str
    file: str
    line: int
    message: str
    category: str
    owner: str
    service: str = ""

    def brief(self) -> str:
        return f"{self.id} [rule:{self.rule}] {self.file}:{self.line} {self.title} ({self.severity})"[:230]


_RULE_CATEGORY = [
    (r"auth|login|session|jwt|token", "authentication"), (r"authoriz|idor|ownership|access-control|privilege", "authorization"),
    (r"inject|sqli|xss|command|code-eval|deserial|template|redos|regex", "injection"), (r"ssrf|request-forg", "ssrf"),
    (r"path|traversal|file-upload|upload", "file_path"), (r"secret|credential|key-in|leak", "secrets"),
    (r"crypto|hash|random", "cryptography"), (r"cors|header|csrf|bind|debug|insecure-default|permissive", "configuration"),
    (r"docker|container|compose", "docker_compose"), (r"k8s|kube|helm|terraform|iac|ingress", "kubernetes_iac"),
    (r"depend|supply|unpinned|gha-|git-dep|lockfile|curl-pipe", "dependencies"),
    (r"swallow|except|error|fail-open", "exception_handling"), (r"rate|limit|counter|throttle|quota", "rate_limits"),
    (r"llm|prompt|agent|tool|approval", "llm_agent"), (r"sibling", "authorization"), (r"tenant", "multi_tenant")]


def candidate_category(rule: str, cwe: str | None = None) -> str:
    for pat, cat in _RULE_CATEGORY:
        if re.search(pat, rule.lower()):
            return cat
    return "configuration"


def _snip(ctx: SecurityContext, file: str, start: int, end: int | None = None, width: int = 3) -> str:
    text = ctx.text(file)               # reading the text does not count as an investigator having examined it
    if text is None:
        return ""
    ls = text.splitlines()
    a, b = max(start, 1), min(len(ls), end or start + width)
    return "\n".join(f"{n}: {redact(ls[n - 1].rstrip()[:140])}" for n in range(a, b + 1))[:520]


def _classify_handler(body: str) -> str:
    b = re.sub(r"(?m)^\s*(#|//).*$", "", body).strip()
    if not b or re.fullmatch(r"(pass|\.\.\.|continue|return( None| false| null| undefined)?;?)", b, re.I):
        return "swallow"
    if re.search(r"\b(raise|throw)\b", b):
        return "reraise"
    if re.search(r"(?i)\b(log|logger|logging|print|console|warn|error)\w*\b", b) and not re.search(r"\breturn\b", b):
        return "log-only"
    if re.search(r"(?i)return\b[^\n]*(true|ok|success|\{\}|\[\]|none|null)", b):
        return "returns-default"
    return "other"


def _exception_handlers(ctx: SecurityContext, add) -> None:
    for rel, text in ctx.iter_text_files():
        low = rel.lower()
        if low.endswith(".py"):
            lines = text.splitlines()
            for m in _PY_EXCEPT.finditer(text):
                ln = text.count("\n", 0, m.start()) + 1
                indent = len(m.group(1).expandtabs(4))
                body, i = [], ln
                while i < len(lines):
                    raw = lines[i]
                    if raw.strip() and len(raw) - len(raw.lstrip()) <= indent:
                        break
                    body.append(raw)
                    i += 1
                    if len(body) >= 12:
                        break
                # the try body above
                tb, j = [], ln - 2
                while j >= 0 and len(tb) < 40:
                    raw = lines[j]
                    if raw.strip():
                        ind = len(raw) - len(raw.lstrip())
                        if ind == indent and re.match(r"\s*try\s*:", raw):
                            break
                        if ind <= indent:
                            tb = []
                            break
                        tb.append(raw)
                    j -= 1
                add_handler(add, ctx, rel, ln, "except" + (m.group(2) or ""), "\n".join(body), "\n".join(tb))
        elif low.endswith((".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".java", ".cs", ".kt", ".php")):
            rx = _JVM_CATCH if low.endswith((".java", ".cs", ".kt", ".php")) else _JS_CATCH
            for m in rx.finditer(text):
                close = _match_brace(text, m.end() - 1)
                body = text[m.end(): close] if close != -1 else ""
                ln = text.count("\n", 0, m.start()) + 1
                before = text[max(0, m.start() - 700): m.start()]
                t = before.rfind("try")
                add_handler(add, ctx, rel, ln, "catch " + (m.group(1) or ""), body, before[t:] if t != -1 else "")


_VALIDATOR_NAME = re.compile(r"(?i)^(?:validate|verify|sanitize|sanitise|detect|check|is_?valid|is_?safe|is_?allowed|is_?authori[sz]ed|"
                             r"authori[sz]e|filter|scan|guard|screen|moderate|classify)\w*$|\w*(?:validator|detector|sanitizer|filter)$")
_BOUND_RETURN = re.compile(r"(?m)^\s*(?:if|elif)\s+[^\n]*(?:len\(|\.length|size|max_|limit|not\s+\w+|==\s*(?:0|None|null|''|\"\"))[^\n]*:?\s*\{?\s*$")
_BASEMODEL = re.compile(r"(?m)^class\s+(\w+)\s*\(\s*(?:[\w.]*BaseModel|[\w.]*Schema)\s*\)\s*:")
_FIELD = re.compile(r"(?m)^[ \t]+(\w+)\s*:\s*([^=\n#]+?)\s*(=\s*([^\n#]+))?\s*(?:#.*)?$")
_BOUNDED = re.compile(r"(?i)max_length|maxlength|max_items|maxitems|constr\(|conlist\(|conint\(|Literal\[|Enum|le\s*=|lt\s*=|StringConstraints")


def _validators(ctx: SecurityContext, add) -> None:
    """Functions that make a security decision about input (validate/detect/sanitize/check...). What matters is what
    they return for empty, oversized or malformed input and how the caller treats that result."""
    for s in ctx.symbols:
        if s["kind"] not in ("function", "method") or not _VALIDATOR_NAME.match(s["name"]):
            continue
        if re.search(r"(?i)(^|/)(tests?|spec|__tests__)(/|$)|test_|\.test\.|\.spec\.", s["file"]):
            continue
        end = s.get("end_line") or s["line"] + 30
        text = ctx.text(s["file"]) or ""
        body = "\n".join(text.splitlines()[s["line"]: min(end, s["line"] + 80)])
        early = bool(_BOUND_RETURN.search(body)) and bool(re.search(r"\breturn\b", body))
        add("input_validation", "validator-function", s["file"], s["line"],
            f"validator `{s['qualified_name']}`" + (": returns early on a size/empty check (what does it return, and does the "
                                                    "caller treat that as pass or fail?)" if early else ""),
            snippet=_snip(ctx, s["file"], s["line"], s["line"] + 3), symbol=s["qualified_name"], risk=4 if early else 3,
            facts={"early_return_on_bound": early})


def _request_models(ctx: SecurityContext, add) -> None:
    """Pydantic-style request models used by endpoints, with the fields that carry no length/size constraint."""
    handler_defs = []
    for ep in ctx.endpoints:
        sym = ctx.handler_symbol(ep)
        if sym:
            t = ctx.text(sym["file"]) or ""
            handler_defs.append(" ".join(t.splitlines()[max(sym["line"] - 1, 0): sym["line"] + 3]))
    blob = "\n".join(handler_defs)
    for rel, text in ctx.iter_text_files():
        if not rel.endswith(".py"):
            continue
        for m in _BASEMODEL.finditer(text):
            name = m.group(1)
            if not re.search(rf"\b{re.escape(name)}\b", blob):
                continue
            start = text.count("\n", 0, m.start()) + 1
            body_lines = []
            for line in text[m.end():].splitlines()[1:40]:
                if line.strip() and not line.startswith((" ", "\t")):
                    break
                body_lines.append(line)
            unbounded = []
            for fm in _FIELD.finditer("\n".join(body_lines)):
                typ, default = fm.group(2), fm.group(4) or ""
                if re.search(r"\b(str|List|list|Dict|dict|bytes|Any)\b", typ) and not _BOUNDED.search(typ + " " + default):
                    unbounded.append(fm.group(1))
            if unbounded:
                add("input_validation", "request-model", rel, start,
                    f"request model `{name}` used by an endpoint: no length/size bound on {', '.join(unbounded[:6])}",
                    snippet=_snip(ctx, rel, start, start + 4), risk=3, facts={"unbounded_fields": unbounded})


def _match_brace(text: str, open_idx: int) -> int:
    depth = 0
    for i in range(open_idx, min(len(text), open_idx + 4000)):
        c = text[i]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i
    return -1


def add_handler(add, ctx, rel, ln, head, body, try_body) -> None:
    kind = _classify_handler(body)
    sensitive = sorted({m.group(0).strip(". (")[:24] for m in _SENSITIVE_CALL.finditer(try_body)})[:4]
    risk = {"swallow": 3, "returns-default": 3, "log-only": 1, "other": 1, "reraise": 0}[kind] + (1 if sensitive and kind in ("swallow", "returns-default") else 0)
    sym = ctx.symbol_at(rel, ln)
    add("exception_handling", "exception-handler", rel, ln,
        f"{head.strip()} -> {kind}" + (f" around {', '.join(sensitive)}" if sensitive else ""),
        snippet=_snip(ctx, rel, ln, ln + 4), symbol=(sym or {}).get("qualified_name", ""), risk=min(risk, 5),
        facts={"handler": kind, "try_touches": sensitive})


def build_surfaces(ctx: SecurityContext, *, max_per_category: int = 80) -> list[Surface]:
    items: list[Surface] = []
    counters: dict[str, int] = defaultdict(int)

    def add(category: str, kind: str, file: str, line: int, label: str, *, snippet: str = "", symbol: str = "",
            risk: int = 1, facts: dict | None = None) -> None:
        counters[category] += 1
        items.append(Surface(f"S-{category}-{counters[category]:03d}", category, kind, file, line, label, snippet, symbol,
                             risk, OWNER[category], ctx.name, facts or {}))

    # ---- endpoints: authentication per family, authorization per endpoint -------------------
    families: dict[tuple, list[dict]] = defaultdict(list)
    for ep in ctx.endpoints:
        segs = [s for s in ctx.effective_path(ep).split("/") if s][:2]
        families[(ep["file"], tuple(segs))].append(ep)
    for (file, segs), eps in families.items():
        first = eps[0]
        add("authentication", "endpoint-family", file, first["line"],
            f"{len(eps)} endpoint(s) under /{'/'.join(segs)}: " + ", ".join(ctx.endpoint_key(e) for e in eps[:4]),
            risk=3 if any(e["method"] not in ("GET", "HEAD", "OPTIONS") for e in eps) else 2,
            facts={"endpoints": [ctx.endpoint_key(e) for e in eps]})
    for ep in ctx.endpoints:
        key = ctx.endpoint_key(ep)
        params = bool(re.search(r"\{\w*\}|:\w+|<[^>]+>", ctx.effective_path(ep)))
        writes = ep["method"] not in ("GET", "HEAD", "OPTIONS")
        risk = (2 if params else 1) + (2 if writes else 0) + (1 if _SENSITIVE_EP.search(key) else 0)
        add("authorization", "endpoint", ep["file"], ep["line"], key, snippet=_snip(ctx, ep["file"], ep["line"], ep["line"] + 2),
            symbol=ep.get("handler", ""), risk=min(risk, 5), facts={"id_param": params, "state_changing": writes})
        if _SENSITIVE_EP.search(key):
            add("privilege_escalation", "privileged-endpoint", ep["file"], ep["line"], key, risk=3)
        if ep["method"] == "WEBSOCKET":
            add("websockets", "websocket-endpoint", ep["file"], ep["line"], key, risk=3)
        if re.search(r"(?i)webhook|callback|hook", key):
            add("webhooks", "callback-endpoint", ep["file"], ep["line"], key, risk=3)
        if re.search(r"(?i)oauth|authorize|openid|sso|saml", key):
            add("oauth", "oauth-endpoint", ep["file"], ep["line"], key, risk=3)
        if re.search(r"(?i)graphql", key):
            add("graphql", "graphql-endpoint", ep["file"], ep["line"], key, risk=3)
        if ep.get("framework") == "langchain-tool":
            add("llm_agent", "agent-tool", ep["file"], ep["line"], key, risk=4)
    # ---- authentication / token machinery ----------------------------------------------------
    for a in ctx.auth_points:
        cat = "session_token" if re.search(r"(?i)token|jwt|session|cookie", str(a.get("evidence")) + str(a.get("symbol"))) else "authentication"
        add(cat, "auth-point", a["file"], a["line"], f"{a['kind']} via {a.get('evidence')}", symbol=a.get("symbol") or "", risk=3)
    for s in ctx.symbols:
        if s["kind"] in ("function", "method") and re.search(r"(?i)(create|issue|generate|make|sign|verify|validate|decode|revoke|refresh).*(token|jwt|session)|"
                                                          r"(token|jwt|session).*(create|issue|generate|make|sign|verify|validate|decode|revoke)", s["name"]):
            add("session_token", "token-function", s["file"], s["line"], s["qualified_name"], symbol=s["qualified_name"], risk=4,
                snippet=_snip(ctx, s["file"], s["line"], s["line"] + 3))
    # ---- sinks, sources, database, filesystem -------------------------------------------------
    for l in ctx.security_locations:
        if l["category"] == "sink":
            cat = _SINK_CATEGORY.get(l["subcategory"], "injection")
            add(cat, f"sink:{l['subcategory']}", l["file"], l["line"], f"{l['subcategory']}: {str(l.get('evidence'))[:70]}",
                symbol=l.get("symbol") or "", snippet=_snip(ctx, l["file"], l["line"], l["line"] + 1), risk=3)
        elif l["category"] == "source" and l["subcategory"] not in ("environment",):
            add("input_validation", f"source:{l['subcategory']}", l["file"], l["line"],
                f"{l['subcategory']}: {str(l.get('evidence'))[:60]}", symbol=l.get("symbol") or "", risk=2)
    for d in ctx.db_ops:
        add("input_validation", "database-operation", d["file"], d["line"], f"{d['kind']} ({d['library']})" + (" raw SQL" if d.get("raw_sql") else ""),
            symbol=d.get("symbol") or "", risk=3 if d.get("raw_sql") else 2)
    for s in ctx.secrets:
        add("secrets", "secret-location", s["file"], s["line"], f"{s['kind']} (value withheld)", risk=4)
    # ---- exception handlers, counters/limits, mutable state, crypto, sensitive data -----------
    _exception_handlers(ctx, add)
    _validators(ctx, add)
    _request_models(ctx, add)
    for rel, text in ctx.iter_text_files():
        low = rel.lower()
        if low.endswith((".md", ".txt", ".json", ".lock", ".yml", ".yaml")) or ctx.syms_by_file.get(rel) is None and not low.endswith(
                (".py", ".js", ".ts", ".tsx", ".jsx", ".java", ".go", ".cs", ".php", ".rb")):
            continue
        rx = _PY_MUTABLE if low.endswith(".py") else _JS_MUTABLE if low.endswith((".js", ".jsx", ".ts", ".tsx", ".mjs")) else None
        if rx:
            for m in rx.finditer(text):
                name = m.group(1)
                writes = len(re.findall(rf"\b{re.escape(name)}\s*(?:\[[^\]]*\]\s*(?:=|\+=|-=)|\.(?:append|add|set|update|pop|clear|extend|push)\()", text))
                reads = len(re.findall(rf"\b{re.escape(name)}\b", text)) - 1 - writes
                if writes:
                    ln = text.count("\n", 0, m.start()) + 1
                    lim = bool(_LIMIT_NAME.search(name))
                    add("rate_limits" if lim else "race_conditions", "counter-or-limit" if lim else "mutable-state", rel, ln,
                        f"module state `{name}`: {writes} write(s), {max(reads, 0)} other reference(s)", snippet=_snip(ctx, rel, ln),
                        risk=4 if lim else 2, facts={"writes": writes, "other_refs": max(reads, 0)})
        for i, line in enumerate(text.splitlines(), 1):
            if _CRYPTO_CALL.search(line) and not line.lstrip().startswith(("#", "//", "import", "from", "const {", "require")):
                add("cryptography", "crypto-use", rel, i, line.strip()[:80], risk=2)
            if _CORS_CSRF.search(line) and not line.lstrip().startswith(("#", "//", "import", "from", "const {", "require")):
                add("cors_csrf", "cors-csrf-setting", rel, i, line.strip()[:80], risk=3)
            if _LOG_SENSITIVE.search(line):
                add("logging", "sensitive-logging", rel, i, line.strip()[:80], risk=3)
            if _LLM_CALL.search(line) and low.endswith((".py", ".js", ".ts", ".tsx", ".jsx", ".java", ".go")) \
                    and not line.lstrip().startswith(("#", "//", "import", "from", "const {")):
                add("llm_agent", "llm-or-tool-call", rel, i, line.strip()[:80], risk=3)
            if _TENANT.search(line) and re.search(r"(?i)\b(where|filter|query|find|select|get)\b", line):
                add("multi_tenant", "tenant-scoping", rel, i, line.strip()[:80], risk=2)
    # ---- configuration and deployment ----------------------------------------------------------
    dep = ctx.deployment_files()
    for p in dep.get("docker", []):
        add("docker_compose", "dockerfile", p, 1, f"Dockerfile {p}", snippet=_snip(ctx, p, 1, 40), risk=3)
    for p in dep.get("compose", []):
        text = ctx.text(p) or ""
        for sm in re.finditer(r"(?m)^  ([A-Za-z0-9_.-]+):\s*$", text):
            add("docker_compose", "compose-service", p, text.count("\n", 0, sm.start()) + 1, f"compose service {sm.group(1)}", risk=3)
    for p in dep.get("kubernetes", []) + dep.get("helm", [])[:6]:
        add("kubernetes_iac", "manifest", p, 1, f"manifest {p}", risk=2)
    for p in dep.get("terraform", []):
        add("kubernetes_iac", "terraform", p, 1, f"terraform {p}", risk=3)
    for p in dep.get("ci", []):
        add("dependencies", "ci-workflow", p, 1, f"CI workflow {p}", snippet=_snip(ctx, p, 1, 25), risk=3)
    for p in dep.get("env", []):
        add("configuration", "env-file", p, 1, f"environment file {p}", risk=2)
    for m in {d["manifest"] for d in ctx.dependencies}:
        add("dependencies", "dependency-manifest", m, 1, f"dependency manifest {m}", risk=2)
    for l in ctx.security_locations:
        if l["subcategory"] == "environment":
            add("configuration", "env-read", l["file"], l["line"], str(l.get("evidence"))[:60], risk=1)
    for hc in ctx.http_calls:
        cat = {"graphql": "graphql", "websocket": "websockets"}.get(hc.get("channel"), "cross_service_trust")
        add(cat, "outbound-call", hc["file"], hc["line"], f"{hc.get('method') or ''} {hc.get('path') or hc.get('url_expr', '')} via {hc['client']}",
            risk=3 if hc.get("host_envs") or hc.get("host_literal") else 2)

    # cap each category (highest risk first) and fold the rest into one summary item so nothing is silently dropped
    out: list[Surface] = []
    by_cat: dict[str, list[Surface]] = defaultdict(list)
    for s in items:
        by_cat[s.category].append(s)
    for cat, rows in by_cat.items():
        rows.sort(key=lambda s: (-s.risk, s.file, s.line))
        out.extend(rows[:max_per_category])
        if len(rows) > max_per_category:
            rest = rows[max_per_category:]
            out.append(Surface(f"S-{cat}-REST", cat, "overflow", rest[0].file, rest[0].line,
                               f"{len(rest)} lower-risk {cat} surfaces not itemised (see get_surface_map offset)", owner=OWNER[cat],
                               service=ctx.name, risk=0, facts={"count": len(rest)}))
    return out


def build_candidates(ctx: SecurityContext) -> list[Candidate]:
    out = []
    for i, f in enumerate(ctx.existing_findings(), 1):
        cat = candidate_category(f["rule_id"])
        out.append(Candidate(f"C{i:03d}", f["rule_id"], f["title"], f["severity"], f["file"], f["line"], f.get("message", "")[:300],
                             cat, OWNER.get(cat, "dataflow"), ctx.name))
    return out
