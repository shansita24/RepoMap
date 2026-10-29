"""Assemble the language-neutral model and serialise it to JSON."""
from __future__ import annotations

import json
from collections import Counter, defaultdict
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .model import FileAnalysis, SecurityLocation

MODEL_SCHEMA = 4   # +coverage tiers, +optional "scip" overlay block
                    # v4: security.findings gain category/engines; +security.external block


def build_model(repo: Path, files: list[FileAnalysis], graphs: dict[str, Any],
                stats: dict[str, Any], security: list[SecurityLocation]) -> dict[str, Any]:
    symbols = [s for fa in files for s in fa.symbols]
    imports = [i for fa in files for i in fa.imports]
    calls = [c for fa in files for c in fa.calls]
    endpoints = [e for fa in files for e in fa.endpoints]

    # -- language breakdown -----------------------------------------
    lang_files: dict[str, list[FileAnalysis]] = defaultdict(list)
    for fa in files:
        lang_files[fa.language or "(unknown)"].append(fa)
    languages = []
    for lang, fas in sorted(lang_files.items(), key=lambda kv: -len(kv[1])):
        analyzed = sum(f.status == "analyzed" for f in fas)
        languages.append({
            "language": lang,
            "files": len(fas),
            "analyzed": analyzed,
            "unsupported": sum(f.status == "unsupported" for f in fas),
            "errors": sum(f.status == "error" for f in fas),
            "loc": sum(f.lines for f in fas),
            "symbols": sum(len(f.symbols) for f in fas),
            "analyzer": next((f.analyzer for f in fas if f.analyzer), None),
        })

    call_status = Counter(c.status for c in calls)
    import_kind = Counter(i.kind for i in imports)

    statistics = {
        "files": len(files),
        "files_analyzed": sum(f.status == "analyzed" for f in files),
        "files_unsupported": stats.get("files_unsupported", 0),
        "files_binary": stats.get("files_skipped_binary", 0),
        "files_skipped": stats.get("files_skipped", 0),
        "skip_reasons": stats.get("skip_reasons", {}),
        "loc": sum(f.lines for f in files),
        "symbols": len(symbols),
        "symbols_by_kind": dict(Counter(s.kind for s in symbols).most_common()),
        "imports": len(imports),
        "imports_by_kind": dict(import_kind),
        "calls": len(calls),
        "calls_by_status": dict(call_status),
        "call_edges": len(graphs.get("call_edges", [])),
        "endpoints": len(endpoints),
        "endpoints_by_method": dict(Counter(e.method for e in endpoints).most_common()),
        "security_locations": len(security),
        "security_by_subcategory": dict(
            Counter(s.subcategory for s in security).most_common()),
        "import_cycles": len(graphs.get("cycles", [])),
        "languages_detected": sorted(lang_files),
    }

    from .languages import CODE_LANGUAGES
    coverage = []
    cov_langs = (set(stats.get("supported_languages", []))
                 | {l for l in lang_files if l in CODE_LANGUAGES})
    for lang in sorted(cov_langs):
        fas = lang_files.get(lang, [])
        supported = lang in stats.get("supported_languages", [])
        coverage.append({
            "language": lang,
            "supported": supported,
            "analyzer": (next((f.analyzer for f in fas if f.analyzer), None)
                         or ("tree-sitter" if supported and lang != "python"
                             else "stdlib-ast" if lang == "python" else None)),
            "files": len(fas),
            "analyzed": sum(f.status == "analyzed" for f in fas),
            "status": ("working" if any(f.status == "analyzed" for f in fas)
                       else "supported (no files)" if supported
                       else "metadata-only"),
        })

    return {
        "schema": MODEL_SCHEMA,
        "repository": {
            "root": str(repo),
            "name": repo.name,
            "commit": stats.get("commit"),
        },
        "analysis": {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "pipeline_version": stats.get("pipeline_version"),
            "duration_sec": stats.get("duration_sec"),
            "analyzer_versions": stats.get("analyzer_versions", {}),
            "cache": {
                "files_total": stats.get("files_total"),
                "parsed": stats.get("files_parsed"),
                "cached": stats.get("files_cached"),
                "cached_by_content": stats.get("files_cached_by_content", 0),
                "pruned": stats.get("files_pruned"),
                "skipped": stats.get("files_skipped"),
            },
            "parallel_jobs": stats.get("parallel_jobs", 1),
            "since": stats.get("since"),
            "changed_files": stats.get("changed_files"),
        },
        "languages": languages,
        "coverage": coverage,
        "files": [_file_row(fa) for fa in sorted(files, key=lambda f: f.path)],
        "symbols": [_with(asdict(s)) for s in symbols],
        "imports": [asdict(i) for i in imports],
        "exports": [],  # not statically extracted yet
        "calls": [asdict(c) for c in calls],
        "call_edges": graphs.get("call_edges", []),
        "endpoints": [asdict(e) for e in endpoints],
        "security_locations": [asdict(s) for s in security],
        "import_graph": {
            "edges": graphs.get("import_edges", {}),
            "most_depended_on": graphs.get("most_depended_on", []),
        },
        "cycles": graphs.get("cycles", []),
        "mermaid": {"imports": graphs.get("mermaid_import", "")},
        "statistics": statistics,
    }


def _file_row(fa: FileAnalysis) -> dict[str, Any]:
    return {
        "path": fa.path, "language": fa.language, "analyzer": fa.analyzer,
        "status": fa.status, "lines": fa.lines, "size": fa.size,
        "sha256": fa.sha256, "error": fa.error,
        "counts": {
            "symbols": len(fa.symbols), "imports": len(fa.imports),
            "calls": len(fa.calls), "endpoints": len(fa.endpoints),
            "security": len(fa.security),
        },
    }


def _with(d: dict[str, Any]) -> dict[str, Any]:
    return d


def write_json(model: dict[str, Any], out: Path) -> None:
    out.write_text(json.dumps(model, indent=2), encoding="utf-8")
