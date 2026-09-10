"""Tier-C precise layer — opt-in, powered by external SCIP indexers.

Tree-sitter / ``ast`` give breadth; they resolve names heuristically. When a
real language indexer is installed, ``repomap analyze --scip`` runs it over the
repo, reads the emitted ``index.scip`` and adds a **precise** overlay:

* symbol definitions with exact kinds and locations,
* ``resolved`` call edges (a reference whose target is a function/method),
* ``resolved`` imports (occurrences flagged ``Import`` by the indexer).

The overlay is kept in its own ``scip_*`` tables and its own ``model["scip"]``
block — the heuristic graph is never mutated, so every existing query and report
is unchanged. Nothing here runs unless the user passes ``--scip`` *and* an
indexer binary is on ``PATH``; a missing indexer is reported, not an error.

Supported indexers (auto-detected):
    python      scip-python        (npm: @sourcegraph/scip-python)
    typescript  scip-typescript    (npm: @sourcegraph/scip-typescript)
    javascript  scip-typescript
    rust        rust-analyzer scip
    go          scip-go
"""
from __future__ import annotations

import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import SCIP_VERSION
from ._scip_proto import (ROLE_IMPORT, Index, descriptor_name, parse_index)

_CALLABLE = {"function", "method", "constructor"}


@dataclass
class Indexer:
    language: str
    binary: str
    argv: list[str]                      # run in the repo; must yield ``out``
    out: str = "index.scip"
    needs: tuple[str, ...] = ()          # extra binaries that must also exist

    def available(self) -> bool:
        return bool(shutil.which(self.binary)) and all(
            shutil.which(n) for n in self.needs)


INDEXERS: list[Indexer] = [
    Indexer("python", "scip-python",
            ["scip-python", "index", ".", "--output", "index.scip"]),
    Indexer("typescript", "scip-typescript",
            ["scip-typescript", "index", "--output", "index.scip",
             "--infer-tsconfig"]),
    Indexer("javascript", "scip-typescript",
            ["scip-typescript", "index", "--output", "index.scip",
             "--infer-tsconfig"]),
    Indexer("rust", "rust-analyzer",
            ["rust-analyzer", "scip", ".", "--output", "index.scip"]),
    Indexer("go", "scip-go",
            ["scip-go", "--output", "index.scip"]),
]


@dataclass
class ScipSymbol:
    symbol: str
    qualified_name: str
    kind: str
    language: str
    file: str
    line: int
    doc: str = ""


@dataclass
class ScipCall:
    file: str
    line: int
    caller: str | None
    callee: str
    callee_symbol: str
    callee_file: str
    language: str


@dataclass
class ScipImport:
    file: str
    line: int
    symbol: str
    module: str
    resolved_file: str | None
    language: str


@dataclass
class ScipResult:
    indexers: list[str] = field(default_factory=list)
    symbols: list[ScipSymbol] = field(default_factory=list)
    calls: list[ScipCall] = field(default_factory=list)
    imports: list[ScipImport] = field(default_factory=list)
    documents: int = 0
    errors: list[str] = field(default_factory=list)

    def summary(self) -> dict[str, Any]:
        by_lang: dict[str, int] = {}
        for s in self.symbols:
            by_lang[s.language] = by_lang.get(s.language, 0) + 1
        return {
            "scip_version": SCIP_VERSION,
            "indexers": self.indexers,
            "documents": self.documents,
            "symbols": len(self.symbols),
            "resolved_calls": len(self.calls),
            "resolved_imports": len(self.imports),
            "symbols_by_language": by_lang,
            "errors": self.errors,
        }


def run(repo: Path, languages: set[str], *,
        progress=lambda *_: None, timeout: int = 900) -> ScipResult:
    """Run every available indexer whose language occurs in the repo, ingest
    each ``index.scip``, and return the merged precise overlay."""
    res = ScipResult()
    wanted = [ix for ix in INDEXERS if ix.language in languages and ix.available()]
    if not wanted:
        missing = sorted({ix.binary for ix in INDEXERS if ix.language in languages})
        if missing:
            res.errors.append("no SCIP indexer on PATH for repo languages "
                              f"({', '.join(languages)}); tried: {', '.join(missing)}")
        return res

    for ix in wanted:
        progress("scip", ix.binary)
        try:
            idx = _run_indexer(ix, repo, timeout)
        except Exception as exc:                       # never crash the scan
            res.errors.append(f"{ix.binary}: {type(exc).__name__}: {exc}")
            continue
        if idx is None:
            res.errors.append(f"{ix.binary}: produced no index")
            continue
        res.indexers.append(ix.binary)
        _ingest(idx, res)
    return res


def _run_indexer(ix: Indexer, repo: Path, timeout: int) -> Index | None:
    with tempfile.TemporaryDirectory(prefix="repomap-scip-") as td:
        out_path = Path(td) / "index.scip"
        argv = list(ix.argv)
        for i, tok in enumerate(argv):
            if tok == "index.scip":
                argv[i] = str(out_path)
        proc = subprocess.run(argv, cwd=repo, capture_output=True, text=True,
                              timeout=timeout)
        if not out_path.exists():
            # some indexers only honour a cwd-relative output name
            alt = repo / ix.out
            if alt.exists():
                out_path = alt
            else:
                raise RuntimeError((proc.stderr or proc.stdout or "").strip()[:300]
                                   or f"exit {proc.returncode}")
        data = out_path.read_bytes()
        try:
            if (repo / ix.out).exists() and (repo / ix.out) != out_path:
                (repo / ix.out).unlink()
        except OSError:
            pass
    return parse_index(data)


# ---------------------------------------------------------------------------
# ingestion:  scip Index  ->  ScipResult overlay
# ---------------------------------------------------------------------------


def _norm(path: str) -> str:
    return path.replace("\\", "/").lstrip("./")


def _ingest(idx: Index, res: ScipResult) -> None:
    res.documents += len(idx.documents)

    # 1. definitions -> symbol table + a scip-symbol -> (qual, kind, file) map
    info: dict[str, tuple[str, str]] = {}     # symbol -> (display/qual, ir_kind)
    for si in list(idx.external_symbols) + [s for d in idx.documents for s in d.symbols]:
        q = descriptor_name(si.symbol) or si.display_name
        if q:
            info[si.symbol] = (q, si.ir_kind or "")

    defs: dict[str, ScipSymbol] = {}
    for doc in idx.documents:
        f = _norm(doc.relative_path)
        lang = doc.language.lower() or ""
        for occ in doc.occurrences:
            if not occ.is_definition() or not occ.symbol or occ.symbol.startswith("local "):
                continue
            qual, kind = info.get(occ.symbol, (descriptor_name(occ.symbol), ""))
            if not qual:
                continue
            sym = ScipSymbol(symbol=occ.symbol, qualified_name=qual,
                             kind=kind or "symbol", language=lang or _lang_of(f),
                             file=f, line=(occ.start_line + 1))
            defs[occ.symbol] = sym

    res.symbols.extend(defs.values())
    def_meta = {s.symbol: s for s in defs.values()}

    # 2. references -> resolved call edges;  imports -> resolved imports
    for doc in idx.documents:
        f = _norm(doc.relative_path)
        lang = doc.language.lower() or _lang_of(f)
        local_defs = sorted(
            ((o.start_line, (o.enclosing_range[2] if len(o.enclosing_range) >= 3
                             else o.range[2] if len(o.range) >= 3 else o.start_line),
              o.symbol)
             for o in doc.occurrences
             if o.is_definition() and o.symbol in def_meta
             and def_meta[o.symbol].kind in _CALLABLE),
            key=lambda t: t[0])

        for occ in doc.occurrences:
            if not occ.symbol or occ.is_definition():
                continue
            if occ.symbol_roles & ROLE_IMPORT:
                tgt = def_meta.get(occ.symbol)
                res.imports.append(ScipImport(
                    file=f, line=occ.start_line + 1, symbol=occ.symbol,
                    module=descriptor_name(occ.symbol) or "",
                    resolved_file=tgt.file if tgt else None, language=lang))
                continue
            tgt = def_meta.get(occ.symbol)
            if tgt is None or tgt.kind not in _CALLABLE:
                continue
            caller = _enclosing(occ.start_line, local_defs, def_meta)
            res.calls.append(ScipCall(
                file=f, line=occ.start_line + 1, caller=caller,
                callee=tgt.qualified_name, callee_symbol=occ.symbol,
                callee_file=tgt.file, language=lang))

    _dedup(res)


def _enclosing(line: int, local_defs, def_meta) -> str | None:
    best = None
    for start, end, sym in local_defs:
        if start <= line <= max(end, start):
            best = def_meta[sym].qualified_name
    return best


def _dedup(res: ScipResult) -> None:
    seen: set = set()
    calls = []
    for c in res.calls:
        k = (c.file, c.line, c.caller, c.callee)
        if k not in seen:
            seen.add(k)
            calls.append(c)
    res.calls = calls
    seen.clear()
    imps = []
    for i in res.imports:
        k = (i.file, i.line, i.symbol)
        if k not in seen:
            seen.add(k)
            imps.append(i)
    res.imports = imps


def _lang_of(path: str) -> str:
    from .languages import detect_language
    return detect_language(path) or ""
