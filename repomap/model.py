"""Language-neutral Common Intermediate Representation (IR).

Every analyzer, regardless of language, emits these structures. The core
(discovery, store, graph, reports) only ever touches this model — it contains
no language-specific fields or branching.
"""
from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from typing import Any

# ---------------------------------------------------------------------------
# Vocabularies (open sets — analyzers may use a subset; unknown values are fine)
# ---------------------------------------------------------------------------

SYMBOL_KINDS = {
    "file", "module", "package", "namespace",
    "class", "interface", "struct", "enum", "trait", "record", "protocol",
    "function", "method", "constructor",
    "variable", "constant", "property", "field", "type_alias",
}

IMPORT_KINDS = {"internal", "external", "stdlib", "unknown"}

CALL_STATUS = {"resolved", "unresolved", "external", "ambiguous"}

SECURITY_CATEGORIES = {"source", "sink", "sanitizer"}

SEVERITY = {"info", "low", "medium", "high", "critical"}

#: how sure the engine is that a data-flow path is real
FLOW_CERTAINTY = {"proven", "likely", "possible"}

#: outcome of a hypothesis / finding validation
VALIDATION = {"validated", "refuted", "insufficient", "not-run"}


def make_id(*parts: Any) -> str:
    """Deterministic short id for an IR entity."""
    raw = "\x1f".join("" if p is None else str(p) for p in parts)
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:16]


@dataclass
class Symbol:
    name: str
    qualified_name: str
    kind: str
    language: str
    file: str
    line: int
    end_line: int
    parent: str | None = None          # qualified_name of the container symbol
    visibility: str | None = None      # public|private|protected|internal|...
    params: list[str] | None = None
    return_type: str | None = None
    decorators: list[str] = field(default_factory=list)
    signature: str | None = None
    doc: str | None = None
    id: str = ""

    def finalize(self) -> "Symbol":
        self.id = make_id("sym", self.file, self.kind, self.qualified_name, self.line)
        return self


@dataclass
class Import:
    file: str
    language: str
    raw: str
    module: str
    names: list[str] = field(default_factory=list)
    line: int = 0
    kind: str = "unknown"              # internal|external|stdlib|unknown
    resolved_file: str | None = None
    id: str = ""

    def finalize(self) -> "Import":
        self.id = make_id("imp", self.file, self.module, self.line)
        return self


@dataclass
class Call:
    file: str
    language: str
    callee_expr: str
    callee_name: str
    line: int
    caller: str | None = None          # qualified_name of the enclosing symbol
    status: str = "unresolved"         # resolved|unresolved|external|ambiguous
    callee_symbol: str | None = None   # qualified_name when resolved
    callee_file: str | None = None
    args: list[str] = field(default_factory=list)   # raw text, one per argument
    id: str = ""

    def finalize(self) -> "Call":
        self.id = make_id("call", self.file, self.caller, self.callee_expr, self.line)
        return self


@dataclass
class Assign:
    """One value definition inside a function: ``target = rhs``.

    Emitted by analyzers; consumed by the taint engine. Deliberately shallow —
    ``rhs`` is the verbatim expression text, ``rhs_names`` the identifiers it
    references, ``rhs_call`` the callee expression when the RHS is a call.
    """
    file: str
    language: str
    func: str | None            # enclosing symbol qualified_name (None = module scope)
    target: str
    rhs: str
    line: int
    rhs_names: list[str] = field(default_factory=list)
    rhs_call: str | None = None
    id: str = ""

    def finalize(self) -> "Assign":
        self.id = make_id("asg", self.file, self.func, self.target, self.line)
        return self


@dataclass
class Endpoint:
    method: str
    path: str
    framework: str
    handler: str
    file: str
    line: int
    language: str
    id: str = ""

    def finalize(self) -> "Endpoint":
        self.id = make_id("ep", self.file, self.method, self.path, self.line)
        return self


@dataclass
class SecurityLocation:
    file: str
    language: str
    line: int
    category: str                      # source|sink
    subcategory: str                   # sql-execution, subprocess, http-parameter, ...
    evidence: str
    symbol: str | None = None          # enclosing symbol qualified_name
    id: str = ""

    def finalize(self) -> "SecurityLocation":
        self.id = make_id("sec", self.file, self.line, self.subcategory, self.evidence)
        return self


# ===========================================================================
# Security-layer IR — derived by repomap/securityscan.py, not cached per file.
# Every entity is JSON-serialisable and has a deterministic id.
# ===========================================================================

@dataclass
class DataFlowStep:
    kind: str                          # source|param|assign|arg|return|sanitizer|sink
    expr: str
    file: str
    line: int
    symbol: str | None = None          # enclosing function qualified_name
    note: str | None = None


@dataclass
class DataFlowPath:
    source_category: str               # e.g. http-parameter
    sink_category: str                 # e.g. sql-execution
    steps: list[DataFlowStep]
    certainty: str = "possible"        # proven|likely|possible
    sanitized: bool = False
    sanitizer: str | None = None
    hops: int = 0                      # inter-procedural hops on the path
    file: str = ""
    line: int = 0
    id: str = ""

    def finalize(self) -> "DataFlowPath":
        sig = "|".join(f"{s.file}:{s.line}:{s.kind}" for s in self.steps)
        self.id = make_id("flow", self.source_category, self.sink_category, sig)
        if self.steps:
            self.file, self.line = self.steps[-1].file, self.steps[-1].line
        return self


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str                      # info|low|medium|high|critical
    confidence: float                  # 0.0 - 1.0
    cwe: str | None
    owasp: str | None
    file: str
    line: int
    language: str
    message: str
    evidence: list[str] = field(default_factory=list)   # "file:line — note"
    reasoning: str = ""
    endpoint: str | None = None
    source: str | None = None
    sink: str | None = None
    flow_id: str | None = None
    remediation: str = ""
    impact: str = ""                   # one sentence: concrete consequence if exploited
    nist: str | None = None            # NIST 800-53 control id, e.g. "SI-10"; None if no clean fit
    mitre: str | None = None           # MITRE ATT&CK technique id, e.g. "T1190"; None if no clean fit
    related_tests: list[str] = field(default_factory=list)
    validation: str = "not-run"        # validated|refuted|insufficient|not-run
    status: str = "reported"           # reported|suppressed
    # cross-engine correlation key (e.g. "command-injection", "hardcoded-secret").
    # Native rule-engine findings leave this unset — their `rule_id` already IS
    # the category. External-scanner findings set it explicitly so dedup can
    # match a Semgrep/Bandit hit against a RepoMap finding of the same kind
    # despite different rule_id namespaces.
    category: str | None = None
    #: which engine(s) produced/confirmed this finding, e.g. ["repomap"],
    #: ["semgrep"], or ["repomap", "bandit"] after dedup merges two hits.
    engines: list[str] = field(default_factory=lambda: ["repomap"])
    id: str = ""

    def finalize(self) -> "Finding":
        self.id = make_id("find", self.rule_id, self.file, self.line, self.sink or "")
        return self

    @property
    def band(self) -> str:
        c = self.confidence
        return ("very-high" if c >= 0.81 else "high" if c >= 0.61
                else "medium" if c >= 0.31 else "low")


@dataclass
class Dependency:
    ecosystem: str                     # pypi|npm|maven|go|cargo|nuget|composer
    name: str
    version: str | None
    manifest: str
    line: int = 0
    direct: bool = True
    scope: str | None = None           # runtime|dev|test|build
    id: str = ""
    # --- what the project asks for versus what it gets (see lockfiles.py). `version` stays the declared text for older consumers. ----------
    declared: str | None = None            # the requirement as written in the manifest ("flask>=2.0" -> ">=2.0")
    resolved_version: str | None = None    # an exact version from a lockfile or an exact pin; None when it cannot be established (never guessed)
    version_source: str | None = None      # the file the resolved version came from
    version_kind: str = "unspecified"      # resolved (lockfile) | exact (manifest pin) | range | unspecified
    version_note: str | None = None        # set when the manifest and the lockfile disagree about the exact version

    def finalize(self) -> "Dependency":
        self.id = make_id("dep", self.ecosystem, self.name, self.manifest)
        return self


@dataclass
class SecretLocation:
    file: str
    line: int
    kind: str                          # api-key|token|password|private-key|conn-string|...
    evidence: str                      # REDACTED
    entropy: float = 0.0
    id: str = ""

    def finalize(self) -> "SecretLocation":
        self.id = make_id("secret", self.file, self.line, self.kind)
        return self


@dataclass
class SensitiveColumn:
    """A `CREATE TABLE` schema declaration of a credential-shaped column
    (password/token/secret/...) — used to flag that a SQL injection sink
    elsewhere in the same codebase can plausibly be extended (e.g. a UNION
    SELECT) to read it, even when the vulnerable query never references this
    table. See :mod:`repomap.schema`."""
    file: str
    line: int
    table: str
    column: str
    id: str = ""

    def finalize(self) -> "SensitiveColumn":
        self.id = make_id("schemacol", self.file, self.line, self.table, self.column)
        return self


@dataclass
class AuthPoint:
    kind: str                          # authentication|authorization|guard|role-check|ownership-check
    mechanism: str                     # jwt|session|oauth|rbac|decorator|middleware|framework
    file: str
    line: int
    language: str
    symbol: str | None = None
    endpoint: str | None = None
    evidence: str = ""
    id: str = ""

    def finalize(self) -> "AuthPoint":
        self.id = make_id("auth", self.file, self.line, self.kind, self.mechanism)
        return self


@dataclass
class DbOperation:
    kind: str                          # query|exec|raw|orm-query|transaction|connection
    library: str
    file: str
    line: int
    language: str
    symbol: str | None = None
    raw_sql: bool = False
    evidence: str = ""
    id: str = ""

    def finalize(self) -> "DbOperation":
        self.id = make_id("dbop", self.file, self.line, self.kind)
        return self


@dataclass
class ExternalService:
    kind: str                          # http|graphql|queue|cloud|webhook|grpc
    file: str
    line: int
    language: str
    target: str | None = None          # url / host when statically available
    method: str | None = None
    symbol: str | None = None
    evidence: str = ""
    id: str = ""

    def finalize(self) -> "ExternalService":
        self.id = make_id("extsvc", self.file, self.line, self.kind, self.target or "")
        return self


#: how a service-to-service call travels. Only "http" is linked to endpoints today;
#: the others are recorded as an inventory so a multi-repo report can say which
#: communication it does NOT model, instead of silently drawing an incomplete graph.
CHANNELS = {"http", "graphql", "websocket", "supabase-realtime"}


@dataclass
class HttpCall:
    """An outbound request one repository makes — the *client half* of a
    cross-repo link (`Endpoint` is the server half).

    Derived, not parsed: `httpcalls.extract_http_calls` builds it from the IR
    (`Call` / `Assign` / `Import`) plus a source window where the IR loses
    information (Java builder chains), so it is never part of the per-file parse
    cache and adding it invalidates nothing.

    The target is deliberately kept as *evidence*, not a resolved service: in a
    real microservice system the host is an environment variable
    (`USER_AUTH_SERVICE_ADDRESS`) that only a deployment manifest binds to a
    service, so naming the callee is the linker's job (`linker.py`), which has
    the whole workspace in view.
    """
    file: str
    line: int
    language: str
    client: str                         # axios|fetch|okhttp|httpclient|requests|laravel-http|net/http|...
    method: str | None = None           # GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS; None = not statically known
    path: str | None = None             # normalised template, e.g. /users/{}/posts; None = host only / dynamic
    channel: str = "http"
    url_expr: str = ""                  # the raw expression the target was read from (evidence)
    host_literal: str | None = None     # a literal host in the URL (`http://user-auth-service:8080/..`)
    host_envs: list[str] = field(default_factory=list)       # env vars that supply host / base URL
    base_path_envs: list[str] = field(default_factory=list)  # env vars that supply a path prefix
    hints: list[str] = field(default_factory=list)           # lexical tokens (class / variable / file names)
    symbol: str | None = None           # qualified name of the enclosing function / method
    local: bool = False                 # target is localhost: the service itself or a sidecar
    dynamic: bool = False               # target is caller-supplied at runtime (cannot be linked)
    confidence: float = 0.0             # confidence this IS the described request (not link confidence)
    evidence: list[str] = field(default_factory=list)
    id: str = ""

    def finalize(self) -> "HttpCall":
        self.id = make_id("http", self.file, self.line, self.channel, self.method,
                          self.path, self.url_expr[:80])
        return self


@dataclass
class TestCase:
    kind: str                          # unit|integration|security|api|auth
    name: str
    file: str
    line: int
    language: str
    covers: list[str] = field(default_factory=list)   # symbol qualified_names / endpoint keys
    id: str = ""

    def finalize(self) -> "TestCase":
        self.id = make_id("test", self.file, self.name, self.line)
        return self


@dataclass
class FileAnalysis:
    """Everything one analyzer extracted from one file. Cached verbatim as JSON."""
    path: str
    language: str | None
    analyzer: str | None               # "python-ast" | "tree-sitter" | None
    analyzer_version: int
    status: str                        # analyzed|unsupported|error|ignored
    sha256: str
    size: int
    lines: int
    symbols: list[Symbol] = field(default_factory=list)
    imports: list[Import] = field(default_factory=list)
    calls: list[Call] = field(default_factory=list)
    endpoints: list[Endpoint] = field(default_factory=list)
    security: list[SecurityLocation] = field(default_factory=list)
    assigns: list[Assign] = field(default_factory=list)
    error: str | None = None

    # -- serialisation -----------------------------------------------------
    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "language": self.language,
            "analyzer": self.analyzer,
            "analyzer_version": self.analyzer_version,
            "status": self.status,
            "sha256": self.sha256,
            "size": self.size,
            "lines": self.lines,
            "error": self.error,
            "symbols": [asdict(s) for s in self.symbols],
            "imports": [asdict(i) for i in self.imports],
            "calls": [asdict(c) for c in self.calls],
            "endpoints": [asdict(e) for e in self.endpoints],
            "security": [asdict(s) for s in self.security],
            "assigns": [asdict(a) for a in self.assigns],
        }

    @staticmethod
    def from_dict(d: dict[str, Any]) -> "FileAnalysis":
        return FileAnalysis(
            path=d["path"],
            language=d["language"],
            analyzer=d["analyzer"],
            analyzer_version=d["analyzer_version"],
            status=d["status"],
            sha256=d["sha256"],
            size=d["size"],
            lines=d["lines"],
            error=d.get("error"),
            symbols=[Symbol(**s) for s in d.get("symbols", [])],
            imports=[Import(**i) for i in d.get("imports", [])],
            calls=[Call(**c) for c in d.get("calls", [])],
            endpoints=[Endpoint(**e) for e in d.get("endpoints", [])],
            security=[SecurityLocation(**s) for s in d.get("security", [])],
            assigns=[Assign(**a) for a in d.get("assigns", [])],
        )

    def dedupe_symbol_ids(self) -> "FileAnalysis":
        """Guarantee every symbol in this file carries a distinct `id`.

        A symbol id is `make_id("sym", file, kind, qualified_name, line)`. Two
        genuinely different symbols collide when all four inputs match -- most
        often in minified / single-line sources (e.g. a bundled `.js`) where a
        tree-sitter grammar reports many unqualified members on line 1. Such a
        collision is not a parse error, but it breaks the `symbols(repo_id, id)`
        primary key when the file is indexed. Re-hash the second and later
        occurrences with an ordinal so they stay unique and deterministic
        (emit order is stable), while the first occurrence keeps its id so
        existing references still resolve.
        """
        seen: dict[str, int] = {}
        for s in self.symbols:
            orig = s.id
            n = seen.get(orig, 0)
            if n:
                s.id = make_id("sym", s.file, s.kind, s.qualified_name, s.line, n)
            seen[orig] = n + 1
        return self
