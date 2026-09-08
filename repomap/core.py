"""Pipeline orchestration — language-neutral.

    discover -> detect language -> pick analyzer (registry)
             -> cache hit | analyze  -> IR
             -> graph (imports, calls, cycles) -> security pass
             -> knowledge store + model
"""
from __future__ import annotations

import subprocess
import time
from pathlib import Path
from typing import Any, Callable

from . import PIPELINE_VERSION
from .analyzers.registry import analyzer_versions, get_analyzer, supported_languages
from .discovery import discover_files
from .graph import build as build_graphs
from .hashing import sha256_file
from .languages import CODE_LANGUAGES, detect_language, looks_binary
from .model import FileAnalysis
from .report_json import build_model
from .security import scan as security_scan
from .store import Store

Progress = Callable[[str, str], None]


def analyze_repo(
    repo: Path,
    cache_dir: Path,
    *,
    use_cache: bool = True,
    rebuild: bool = False,
    since: str | None = None,
    extra_ignores: tuple[str, ...] = (),
    security: bool = False,
    progress: Progress = lambda *_: None,
) -> dict[str, Any]:
    started = time.time()
    repo = repo.resolve()
    store = Store(cache_dir / "repomap.db")
    repo_id = store.repo_id(str(repo))
    if rebuild:
        store.conn.execute("DELETE FROM files WHERE repo_id=?", (repo_id,))
        store.commit()

    rel_paths = discover_files(repo, extra_ignores=extra_ignores)
    all_paths = [p.as_posix() for p in rel_paths]
    keep = set(all_paths)

    changed: set[str] | None = None
    if since:
        changed = _changed_since(repo, since)

    supported = supported_languages()
    an_versions = analyzer_versions()

    results: list[FileAnalysis] = []
    n_parsed = n_cached = n_unsupported = n_skipped = 0

    for rel in rel_paths:
        rel_s = rel.as_posix()
        abs_p = repo / rel
        try:
            head = abs_p.open("rb").read(4096)
        except OSError as exc:
            results.append(_stub(rel_s, None, "error", "", 0, str(exc)))
            continue

        language = detect_language(rel_s, head)

        if looks_binary(head):
            results.append(_stub(rel_s, language, "binary", "", abs_p.stat().st_size))
            n_skipped += 1
            continue

        analyzer = get_analyzer(language)

        # --since fast path: trust cache row without re-hashing
        if (use_cache and changed is not None and rel_s not in changed
                and analyzer is not None):
            row = store.conn.execute(
                "SELECT facts_json, analyzer, analyzer_version, status FROM files "
                "WHERE repo_id=? AND path=?", (repo_id, rel_s)).fetchone()
            if (row and row["analyzer"] == analyzer.name
                    and row["analyzer_version"] == analyzer.version
                    and row["status"] != "error"):
                import json as _json
                results.append(FileAnalysis.from_dict(_json.loads(row["facts_json"])))
                n_cached += 1
                progress("cache", rel_s)
                continue

        try:
            digest = sha256_file(abs_p)
            size = abs_p.stat().st_size
        except OSError as exc:
            results.append(_stub(rel_s, language, "error", "", 0, str(exc)))
            continue

        if analyzer is None:
            is_code = language in CODE_LANGUAGES
            fa = _stub(rel_s, language,
                       "unsupported" if is_code else "ignored",
                       digest, size, lines=head.count(b"\n") + 1)
            results.append(fa)
            if use_cache:
                store.put_file(repo_id, fa)
            if is_code:
                n_unsupported += 1
            continue

        cached = (store.get_cached(repo_id, rel_s, digest, analyzer.name, analyzer.version)
                  if use_cache else None)
        if cached is not None:
            results.append(cached)
            n_cached += 1
            progress("cache", rel_s)
            continue

        source = abs_p.read_bytes()
        fa = analyzer.analyze(rel_s, source, language, digest, size)
        results.append(fa)
        if use_cache:
            store.put_file(repo_id, fa)
        n_parsed += 1
        progress("parse", rel_s)

    pruned = store.prune(repo_id, keep) if use_cache else 0

    analyzable = [fa for fa in results if fa.status in ("analyzed", "error")]
    graphs = build_graphs(analyzable)

    lang_by_file = {fa.path: (fa.language or "") for fa in results}
    all_calls = [c for fa in results for c in fa.calls]
    all_eps = [e for fa in results for e in fa.endpoints]
    sec = security_scan(all_calls, all_eps, {}, lang_by_file)
    # attach security locations back onto their files (for the store)
    by_file: dict[str, list] = {}
    for s in sec:
        by_file.setdefault(s.file, []).append(s)
    for fa in results:
        fa.security = by_file.get(fa.path, [])

    finished = time.time()
    run_info = {
        "started_at": started, "finished_at": finished,
        "duration_sec": round(finished - started, 3),
        "commit": _git(repo, "rev-parse", "--short", "HEAD"),
        "files_total": len(all_paths), "files_parsed": n_parsed,
        "files_cached": n_cached, "files_pruned": pruned,
        "pipeline_version": PIPELINE_VERSION,
    }

    if use_cache:
        store.rebuild_index(repo_id, results)
        store.record_run(repo_id, run_info)
        store.commit()

    security_model: dict[str, Any] | None = None
    if security:
        from .securityscan import run as run_security
        # pass ALL files: dependency/secret scanning needs manifests + config
        # files that carry no symbols (status "ignored").
        security_model = run_security(results, graphs, repo)
        if use_cache:
            store.write_security(repo_id, security_model)
            store.commit()

    stats = {
        **run_info,
        "files_unsupported": n_unsupported,
        "files_skipped_binary": n_skipped,
        "analyzer_versions": an_versions,
        "supported_languages": sorted(supported),
        "since": since,
        "changed_files": sorted(changed) if changed is not None else None,
    }
    model = build_model(repo, results, graphs, stats, sec)
    if security_model is not None:
        for k in ("_lang_by_file", "_handlers_reaching_db"):
            security_model.pop(k, None)
        model["security"] = security_model
    store.close()
    return model


# ---------------------------------------------------------------------------

def _stub(path: str, language: str | None, status: str, sha: str, size: int,
          error: str | None = None, lines: int = 0) -> FileAnalysis:
    return FileAnalysis(
        path=path, language=language, analyzer=None,
        analyzer_version=0, status=status, sha256=sha, size=size,
        lines=lines, error=error,
    )


def _git(repo: Path, *args: str) -> str | None:
    try:
        out = subprocess.run(["git", "-C", str(repo), *args],
                             capture_output=True, text=True, timeout=10)
    except (FileNotFoundError, subprocess.SubprocessError):
        return None
    return out.stdout.strip() or None if out.returncode == 0 else None


def _changed_since(repo: Path, ref: str) -> set[str]:
    changed: set[str] = set()
    for args in (["diff", "--name-only", f"{ref}...HEAD"],
                 ["diff", "--name-only"],
                 ["diff", "--name-only", "--cached"],
                 ["ls-files", "--others", "--exclude-standard"]):
        out = _git(repo, *args) or ""
        changed.update(line.strip() for line in out.splitlines() if line.strip())
    return changed
