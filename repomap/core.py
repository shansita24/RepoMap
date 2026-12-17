"""Pipeline orchestration — language-neutral.

    discover  -> TRIAGE (plan: analyze | skip | ignore, no content read)
              -> per planned file:  stat/mtime cache hit
                                  | content-hash cache hit  (single read)
                                  | parse                   (optionally parallel)
              -> graph (imports, calls, cycles) -> security pass
              -> knowledge store + model

Only files the plan marks ``analyze`` are ever opened. Everything else is
recorded from its path + one ``stat()`` and never read.
"""
from __future__ import annotations

import hashlib
import os
import subprocess
import time
from concurrent.futures import ProcessPoolExecutor
from dataclasses import asdict
from pathlib import Path
from typing import Any, Callable

from . import PIPELINE_VERSION
from .analyzers.registry import analyzer_versions, get_analyzer, supported_languages
from .discovery import discover_files
from .graph import build as build_graphs
from .model import FileAnalysis
from .plan import DEFAULT_MAX_BYTES, PlannedFile, build_plan
from .report_json import build_model
from .security import scan as security_scan
from .store import Store

Progress = Callable[[str, str], None]

#: below this many files to parse, a process pool costs more than it saves.
_PARALLEL_MIN = 200


def analyze_repo(
    repo: Path,
    cache_dir: Path,
    *,
    use_cache: bool = True,
    rebuild: bool = False,
    since: str | None = None,
    extra_ignores: tuple[str, ...] = (),
    security: bool = False,
    external: str | None = None,
    external_timeout: int = 120,
    semgrep_config: str | None = None,
    osv: bool = False,
    history: bool = False,
    scip: bool = False,
    memory: bool = False,
    embed_spec: str | None = None,
    jobs: int = 1,
    max_file_kb: int = DEFAULT_MAX_BYTES // 1024,
    include_vendored: bool = False,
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

    changed: set[str] | None = changed_since(repo, since) if since else None

    an_versions = analyzer_versions()

    # -- 1. TRIAGE: decide what to read, before reading anything ---------
    plan = build_plan(repo, rel_paths, extra_ignores=extra_ignores,
                      max_bytes=max_file_kb * 1024, include_vendored=include_vendored)

    results: list[FileAnalysis] = []

    # not-analysed files: recorded straight from the plan, never opened
    stub_fas = [_stub(s.path, s.language, s.status, "", s.size) for s in plan.stubs]
    results.extend(stub_fas)
    if use_cache and stub_fas:
        store.put_stubs(repo_id, stub_fas)

    # -- 2. resolve each planned file against the cache -----------------
    n_parsed = n_cached = n_shared = 0
    to_parse: list[tuple[PlannedFile, bytes, str]] = []

    for pf in plan.analyze:
        abs_p = repo / pf.path
        an = get_analyzer(pf.language)
        row = store.file_row(repo_id, pf.path) if use_cache else None
        fresh = (row is not None
                 and row["analyzer"] == an.name
                 and row["analyzer_version"] == an.version
                 and row["status"] != "error")

        # (a) --since fast path: git says this file did not change
        if fresh and changed is not None and pf.path not in changed:
            hit = store.get_cached(repo_id, pf.path, row["sha256"], an.name, an.version)
            if hit is not None:
                results.append(hit)
                n_cached += 1
                progress("cache", pf.path)
                continue

        # (b) stat fast path: same size + mtime + analyzer -> trust the blob,
        #     never hash, never read
        if fresh and row["sha256"] and row["size"] == pf.size \
                and row["mtime_ns"] == pf.mtime_ns:
            hit = store.get_cached(repo_id, pf.path, row["sha256"], an.name, an.version)
            if hit is not None:
                results.append(hit)
                n_cached += 1
                progress("cache", pf.path)
                continue

        # (c) read once; hash in memory (no second open)
        try:
            source = abs_p.read_bytes()
        except OSError as exc:
            results.append(_stub(pf.path, pf.language, "error", "", pf.size, str(exc)))
            continue
        digest = hashlib.sha256(source).hexdigest()

        cached = (store.get_cached(repo_id, pf.path, digest, an.name, an.version)
                  if use_cache else None)
        if cached is not None:
            results.append(cached)
            if use_cache and row is not None and row["mtime_ns"] != pf.mtime_ns:
                store.touch_mtime(repo_id, pf.path, pf.mtime_ns)
            n_cached += 1
            progress("cache", pf.path)
            continue

        # (d) same path + content already parsed in another checkout in this store (another root, e.g. the
        #     merge-base worktree `repomap ci` scans): parsing is pure, so the facts are identical
        cached = (store.get_cached_by_content(pf.path, digest, an.name, an.version)
                  if use_cache else None)
        if cached is not None:
            results.append(cached)
            store.put_file(repo_id, cached, mtime_ns=pf.mtime_ns)
            n_cached += 1
            n_shared += 1
            progress("cache", pf.path)
            continue

        to_parse.append((pf, source, digest))

    # -- 3. parse the remainder (optionally across processes) ----------
    for pf, fa in _run_parsers(to_parse, jobs):
        results.append(fa)
        if use_cache:
            store.put_file(repo_id, fa, mtime_ns=pf.mtime_ns)
        n_parsed += 1
        progress("parse", pf.path)

    pruned = store.prune(repo_id, keep) if use_cache else 0

    # Guarantee unique symbol ids per file before anything consumes them
    # (graphs, call resolution, the symbols(repo_id, id) index). Distinct
    # symbols collide when file/kind/qualified_name/line all match, which
    # happens in minified single-line sources; this keeps the first id and
    # disambiguates the rest deterministically.
    for fa in results:
        if fa.symbols:
            fa.dedupe_symbol_ids()

    # -- 4. graphs + security-relevant locations ----------------------
    analyzable = [fa for fa in results if fa.status in ("analyzed", "error")]
    graphs = build_graphs(analyzable)

    lang_by_file = {fa.path: (fa.language or "") for fa in results}
    all_calls = [c for fa in results for c in fa.calls]
    all_eps = [e for fa in results for e in fa.endpoints]
    sec = security_scan(all_calls, all_eps, {}, lang_by_file)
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
        "files_cached": n_cached, "files_cached_by_content": n_shared, "files_pruned": pruned,
        "pipeline_version": PIPELINE_VERSION,
    }

    if use_cache:
        store.rebuild_index(repo_id, results)
        store.record_run(repo_id, run_info)
        store.commit()

    security_model: dict[str, Any] | None = None
    if security:
        from .securityscan import run as run_security
        security_model = run_security(
            results, graphs, repo, external=external,
            external_timeout=external_timeout, semgrep_config=semgrep_config, osv=osv,
            history=history)
        if use_cache:
            store.write_security(repo_id, security_model)
            store.commit()

    stats = {
        **run_info,
        "files_unsupported": sum(f.status == "unsupported" for f in results),
        "files_skipped": plan.summary()["skipped"],
        "files_skipped_binary": (plan.reasons.get("binary-ext", 0)
                                 + plan.reasons.get("binary-sniff", 0)),
        "skip_reasons": dict(plan.reasons),
        "analyzer_versions": an_versions,
        "supported_languages": sorted(supported_languages()),
        "parallel_jobs": jobs if len(to_parse) >= _PARALLEL_MIN and jobs != 1 else 1,
        "since": since,
        "changed_files": sorted(changed) if changed is not None else None,
    }
    model = build_model(repo, results, graphs, stats, sec)
    # outbound HTTP requests: the client half of a cross-repo link (see linker.py).
    # Derived from the IR just built, never cached per file, never able to fail an analysis.
    from .httpcalls import extract_http_calls

    def _read(rel: str) -> str | None:
        try:
            return (repo / rel).read_text("utf-8", "replace")
        except OSError:
            return None

    model["http_calls"] = [asdict(h) for h in extract_http_calls(results, read_text=_read)]
    model["statistics"]["http_calls"] = len(model["http_calls"])
    from .mounts import extract_mounts
    model["mounts"] = extract_mounts(results, read_text=_read)      # route prefixes (see mounts.py)
    if security_model is not None:
        for k in ("_lang_by_file", "_handlers_reaching_db", "_handler_params",
                  "_agent_executors"):
            security_model.pop(k, None)
        model["security"] = security_model

    if scip:
        from .scip import run as run_scip
        langs = {fa.language for fa in results
                 if fa.status == "analyzed" and fa.language}
        sr = run_scip(repo, langs, progress=progress)
        scip_model = {
            "summary": sr.summary(),
            "symbols": [vars(x) for x in sr.symbols],
            "calls": [vars(x) for x in sr.calls],
            "imports": [vars(x) for x in sr.imports],
        }
        model["scip"] = scip_model
        if use_cache:
            store.write_scip(repo_id, scip_model)
            store.commit()

    store.close()

    if memory:
        from .memory import Memory, get_embedder
        mem = Memory.open(cache_dir, get_embedder(embed_spec))
        if mem is None:
            model["memory"] = {"available": False,
                               "reason": "sqlite-vec or an embedder is not installed"}
        else:
            try:
                progress("memory", "embedding symbols / endpoints / findings")
                model["memory"] = {"available": True, "embedder": mem.embedder.name,
                                   **mem.index_model(repo, model)}
            finally:
                mem.close()

    return model


def plan_repo(
    repo: Path,
    *,
    extra_ignores: tuple[str, ...] = (),
    max_file_kb: int = DEFAULT_MAX_BYTES // 1024,
    include_vendored: bool = False,
) -> dict[str, Any]:
    """Run only the triage phase — no file is read or parsed. Powers
    ``repomap plan`` so the read/skip decision is inspectable up front."""
    repo = repo.resolve()
    rel_paths = discover_files(repo, extra_ignores=extra_ignores)
    plan = build_plan(repo, rel_paths, extra_ignores=extra_ignores,
                      max_bytes=max_file_kb * 1024, include_vendored=include_vendored)
    return {
        "repository": str(repo),
        "summary": plan.summary(),
        "analyze": [
            {"path": p.path, "language": p.language, "analyzer": p.analyzer_name,
             "size": p.size}
            for p in sorted(plan.analyze, key=lambda p: p.path)
        ],
        "skipped": [
            {"path": s.path, "status": s.status, "reason": s.reason,
             "language": s.language, "size": s.size}
            for s in sorted(plan.stubs, key=lambda s: s.path)
        ],
    }


# ---------------------------------------------------------------------------

def _run_parsers(items: list[tuple[PlannedFile, bytes, str]],
                 jobs: int) -> list[tuple[PlannedFile, FileAnalysis]]:
    if not items:
        return []
    if jobs and jobs != 1 and len(items) >= _PARALLEL_MIN:
        workers = (os.cpu_count() or 1) if jobs <= 0 else jobs
        try:
            payload = [(pf.path, src, pf.language, dg, pf.size)
                       for pf, src, dg in items]
            done: dict[str, FileAnalysis] = {}
            with ProcessPoolExecutor(max_workers=workers) as ex:
                for path, d in ex.map(_parse_one, payload, chunksize=16):
                    done[path] = FileAnalysis.from_dict(d)
            if len(done) == len(items):
                return [(pf, done[pf.path]) for pf, _s, _d in items]
        except Exception:
            pass   # any pool failure -> deterministic serial fallback
    out: list[tuple[PlannedFile, FileAnalysis]] = []
    for pf, src, dg in items:
        an = get_analyzer(pf.language)
        out.append((pf, an.analyze(pf.path, src, pf.language, dg, pf.size)))
    return out


def _parse_one(job: tuple) -> tuple[str, dict]:
    """Process-pool worker: pure ``(path, bytes) -> IR dict``."""
    path, source, language, digest, size = job
    an = get_analyzer(language)
    return path, an.analyze(path, source, language, digest, size).to_dict()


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


def changed_since(repo: Path, ref: str) -> set[str]:
    """Files changed relative to ``ref``: the merge-base diff, uncommitted
    working-tree changes (staged or not), and untracked files. Public — also
    used by :mod:`repomap.ci` to scope PR-facing findings to the diff."""
    changed: set[str] = set()
    for args in (["diff", "--name-only", f"{ref}...HEAD"],
                 ["diff", "--name-only"],
                 ["diff", "--name-only", "--cached"],
                 ["ls-files", "--others", "--exclude-standard"]):
        out = _git(repo, *args) or ""
        changed.update(line.strip() for line in out.splitlines() if line.strip())
    return changed
