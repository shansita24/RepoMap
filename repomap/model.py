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

SECURITY_CATEGORIES = {"source", "sink"}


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
    id: str = ""

    def finalize(self) -> "Call":
        self.id = make_id("call", self.file, self.caller, self.callee_expr, self.line)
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
        )
