"""Command-line interface."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .core import analyze_repo
from .report_json import write_json
from .report_md import write_markdown
from .store import Store


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="repomap",
        description="Language-neutral repository intelligence: symbols, endpoints, "
                    "imports, call graph and security-relevant locations, with an "
                    "incremental SQLite knowledge store.",
    )
    p.add_argument("--version", action="version", version=f"repomap {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("analyze", help="analyze a repository")
    a.add_argument("path", type=Path)
    a.add_argument("-o", "--output", type=Path, default=None,
                   help="report file path (extension picks format) or directory")
    a.add_argument("--format", default="md,json",
                   help="comma list of md,json (default: md,json)")
    a.add_argument("--cache-dir", type=Path, default=None,
                   help="knowledge-store directory (default: <repo>/.repomap)")
    a.add_argument("--since", metavar="GIT_REF",
                   help="only re-analyze files changed since this ref (cache the rest)")
    a.add_argument("--ignore", action="append", default=[], metavar="DIR",
                   help="extra directory name to skip (repeatable)")
    a.add_argument("--rebuild", action="store_true", help="ignore & clear the cache")
    a.add_argument("--no-cache", action="store_true", help="do not read or write cache")
    a.add_argument("-q", "--quiet", action="store_true")

    for name, helptext in (("status", "show cache / last-run info"),
                           ("clean", "delete the knowledge store"),
                           ("languages", "language + analyzer coverage for a repo"),
                           ("symbols", "list extracted symbols"),
                           ("graph", "print the import graph (mermaid)")):
        sp = sub.add_parser(name, help=helptext)
        sp.add_argument("path", type=Path)
        sp.add_argument("--cache-dir", type=Path, default=None)
        if name == "symbols":
            sp.add_argument("--kind", default=None, help="filter by symbol kind")
            sp.add_argument("--language", default=None)

    args = p.parse_args(argv)
    repo = args.path.resolve()
    cache_dir = (args.cache_dir or (repo / ".repomap")).resolve()

    if args.cmd == "clean":
        db = cache_dir / "repomap.db"
        for f in (db, db.with_suffix(".db-wal"), db.with_suffix(".db-shm")):
            if f.exists():
                f.unlink()
        print(f"removed {db}" if not db.exists() else "")
        return 0

    if args.cmd in ("status", "languages", "symbols", "graph"):
        return _readonly(args, repo, cache_dir)

    # ---- analyze ----------------------------------------------------
    if not repo.is_dir():
        print(f"error: {repo} is not a directory", file=sys.stderr)
        return 2

    def progress(kind: str, path: str) -> None:
        if not args.quiet:
            print(f"  {'cache' if kind == 'cache' else 'parse'}  {path}", file=sys.stderr)

    model = analyze_repo(
        repo, cache_dir,
        use_cache=not args.no_cache, rebuild=args.rebuild, since=args.since,
        extra_ignores=tuple(args.ignore), progress=progress,
    )

    formats = {f.strip() for f in args.format.split(",") if f.strip()}
    out = args.output
    targets: list[tuple[str, Path]] = []
    if out and out.suffix in (".md", ".json"):
        targets.append((out.suffix.lstrip("."), out))
    else:
        d = (out or (repo / ".repomap")).resolve()
        d.mkdir(parents=True, exist_ok=True)
        if "json" in formats:
            targets.append(("json", d / "report.json"))
        if "md" in formats:
            targets.append(("md", d / "report.md"))

    for fmt, path in targets:
        path.parent.mkdir(parents=True, exist_ok=True)
        (write_json if fmt == "json" else write_markdown)(model, path)

    s = model["statistics"]
    c = model["analysis"]["cache"]
    print(
        f"\n{repo.name}: {c['files_total']} files, "
        f"{s['files_analyzed']} analyzed / {s['files_unsupported']} unsupported "
        f"({c['parsed']} parsed, {c['cached']} cached, {c['pruned']} pruned) in "
        f"{model['analysis']['duration_sec']}s\n"
        f"  {s['symbols']} symbols | {s['endpoints']} endpoints | "
        f"{s['call_edges']} call edges | {s['security_locations']} security-relevant | "
        f"{s['import_cycles']} cycles"
    )
    for _fmt, path in targets:
        print(f"wrote {path}")
    return 0


def _readonly(args, repo: Path, cache_dir: Path) -> int:
    db = cache_dir / "repomap.db"
    if not db.exists():
        print("no knowledge store yet — run `repomap analyze` first")
        return 0
    store = Store(db)
    rid = store.repo_id(str(repo))

    if args.cmd == "status":
        run = store.last_run(rid)
        cnt = store.counts(rid)
        print(f"store:  {db}")
        print(f"counts: " + ", ".join(f"{k}={v}" for k, v in cnt.items()))
        if run:
            print(f"last run: {run['files_total']} files, "
                  f"{run['files_parsed']} parsed / {run['files_cached']} cached, "
                  f"{run['duration_sec']}s, commit {run['commit_hash']}")
        store.close()
        return 0

    if args.cmd == "languages":
        rows = store.conn.execute(
            "SELECT language, COUNT(*) n, SUM(status='analyzed') ok, "
            "MAX(analyzer) analyzer FROM files WHERE repo_id=? GROUP BY language "
            "ORDER BY n DESC", (rid,)).fetchall()
        print(f"{'language':14} {'files':>6} {'analyzed':>9}  analyzer")
        for r in rows:
            print(f"{(r['language'] or '(unknown)'):14} {r['n']:>6} {r['ok'] or 0:>9}  "
                  f"{r['analyzer'] or '-'}")
        store.close()
        return 0

    if args.cmd == "symbols":
        q = "SELECT kind, qualified_name, language, file, line FROM symbols WHERE repo_id=?"
        params: list = [rid]
        if args.kind:
            q += " AND kind=?"; params.append(args.kind)
        if args.language:
            q += " AND language=?"; params.append(args.language)
        q += " ORDER BY file, line"
        for r in store.conn.execute(q, params):
            print(f"{r['kind']:11} {r['qualified_name']:50} {r['file']}:{r['line']}")
        store.close()
        return 0

    if args.cmd == "graph":
        edges = store.conn.execute(
            "SELECT file, module, resolved_file FROM imports "
            "WHERE repo_id=? AND resolved_file IS NOT NULL", (rid,)).fetchall()
        print("graph LR")
        for e in edges:
            print(f"    {_nid(e['file'])} --> {_nid(e['resolved_file'])}")
        store.close()
        return 0
    return 0


def _nid(p: str) -> str:
    return '"' + p + '"'


if __name__ == "__main__":
    raise SystemExit(main())
