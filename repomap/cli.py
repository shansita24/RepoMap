"""Command-line interface.

Deterministic:  analyze   security   findings   attack-surface   dependencies  
                trace   status   languages   symbols   graph   clean
Agentic (opt-in LLM, deterministic default):  ask   investigate   investigation
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .core import analyze_repo
from .report_json import write_json
from .report_md import write_markdown
from .report_security import write_security_markdown
from .store import Store


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="repomap",
        description="Language-neutral repository intelligence & security platform.")
    p.add_argument("--version", action="version", version=f"repomap {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    def repo_arg(sp):
        sp.add_argument("path", type=Path)
        sp.add_argument("--cache-dir", type=Path, default=None)

    def scan_knobs(sp):
        sp.add_argument("--ignore", action="append", default=[], metavar="DIR")
        sp.add_argument("--jobs", type=int, default=1, metavar="N",
                        help="parse across N processes (0 = one per CPU); "
                             "only engages above ~200 files to parse")
        sp.add_argument("--max-file-kb", type=int, default=1500, metavar="KB",
                        help="skip source files larger than this (default 1500)")
        sp.add_argument("--include-vendored", action="store_true",
                        help="also analyse vendor/ third_party/ etc.")
        sp.add_argument("--rebuild", action="store_true")
        sp.add_argument("-q", "--quiet", action="store_true")

    a = sub.add_parser("analyze", help="deterministic repository intelligence")
    repo_arg(a)
    a.add_argument("-o", "--output", type=Path, default=None)
    a.add_argument("--format", default="md,json")
    a.add_argument("--since", metavar="GIT_REF")
    a.add_argument("--no-cache", action="store_true")
    a.add_argument("--scip", action="store_true",
                   help="also run installed SCIP indexers for a precise "
                        "symbol/call/import overlay (opt-in; no-op if none found)")
    a.add_argument("--memory", action="store_true",
                   help="build/update the semantic memory index (embeds symbols, "
                        "endpoints, findings; hash-gated; needs sqlite-vec + fastembed)")
    a.add_argument("--embed", default=None, metavar="SPEC",
                   help="embedder for --memory: 'fastembed' (default), "
                        "'fastembed:<model>', or 'hash' (offline, no model)")
    scan_knobs(a)

    s = sub.add_parser("security", help="deterministic SAST (taint + rules)")
    repo_arg(s)
    s.add_argument("-o", "--output", type=Path, default=None)
    s.add_argument("--format", default="md,json")
    s.add_argument("--external", nargs="?", const="all", default=None, metavar="ENGINES",
                   help="also run local scanners and fold their findings in "
                        "(deduplicated, engine-attributed): bare flag = all of "
                        "{semgrep,bandit,gitleaks}, or a comma list e.g. "
                        "--external semgrep,bandit. Each is skipped (not fatal) "
                        "if its binary isn't installed.")
    s.add_argument("--external-timeout", type=int, default=120, metavar="SEC",
                   help="per-engine subprocess timeout (default 120s)")
    s.add_argument("--semgrep-config", default=None, metavar="PATH",
                   help="local Semgrep rule file/dir to use instead of the bundled "
                        "offline pack (never a registry ref — kept local by design)")
    s.add_argument("--osv", action="store_true",
                   help="look up declared dependencies against osv.dev for known "
                        "CVE/GHSA/PYSEC advisories. THE ONLY NETWORK CALL IN REPOMAP: "
                        "sends {ecosystem, name, version} per dependency, nothing else "
                        "(no source, no file contents, no findings). Off by default.")
    scan_knobs(s)

    pl = sub.add_parser("plan", help="show the read/skip triage decision (reads nothing)")
    repo_arg(pl)
    pl.add_argument("--ignore", action="append", default=[], metavar="DIR")
    pl.add_argument("--max-file-kb", type=int, default=1500, metavar="KB")
    pl.add_argument("--include-vendored", action="store_true")
    pl.add_argument("--json", action="store_true")

    sv = sub.add_parser("serve", help="local web dashboard (browse + run scans in a browser)")
    repo_arg(sv)
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8917)
    sv.add_argument("--no-browser", action="store_true")

    f = sub.add_parser("findings", help="list findings from the last security run")
    repo_arg(f)
    f.add_argument("--severity", default=None)
    f.add_argument("--rule", default=None)
    f.add_argument("--min-confidence", type=float, default=0.0)
    f.add_argument("--all", action="store_true", help="include suppressed")
    f.add_argument("--json", action="store_true")

    for name, helptext in (("attack-surface", "endpoints + auth + reachable sinks"),
                           ("dependencies", "declared third-party dependencies")):
        sp = sub.add_parser(name, help=helptext)
        repo_arg(sp)
        sp.add_argument("--json", action="store_true")

    tr = sub.add_parser("trace", help="deterministic source to sink path search")
    repo_arg(tr)
    tr.add_argument("source")
    tr.add_argument("sink")
    tr.add_argument("--json", action="store_true")

    ask = sub.add_parser("ask", help="repository-grounded Q&A (deterministic; --llm optional)")
    repo_arg(ask)
    ask.add_argument("question")
    ask.add_argument("--llm", default=None, metavar="SPEC",
                     help="'ollama:<model>' (local, needs Ollama running) or "
                          "'api:<model>' (any OpenAI-compatible API — needs env "
                          "REPOMAP_LLM_BASE_URL + REPOMAP_LLM_API_KEY). Omit for "
                          "fully deterministic (default).")
    ask.add_argument("--json", action="store_true")

    rc = sub.add_parser("recall", help="semantic search over the memory index "
                                       "(needs a prior `analyze --memory`)")
    repo_arg(rc)
    rc.add_argument("query")
    rc.add_argument("--kind", default=None, choices=["symbol", "endpoint", "finding"])
    rc.add_argument("--k", type=int, default=10)
    rc.add_argument("--embed", default=None)
    rc.add_argument("--json", action="store_true")

    inv = sub.add_parser("investigate", help="agentic security investigation")
    repo_arg(inv)
    inv.add_argument("objective")
    inv.add_argument("--budget", type=int, default=40)
    inv.add_argument("--llm", default=None, metavar="SPEC",
                     help="'ollama:<model>' (local) or 'api:<model>' (OpenAI-"
                          "compatible API, e.g. Groq/Together for an open-source "
                          "model). Omit for fully deterministic (default). Try "
                          "objective \"prompt injection attack chain\" to see the "
                          "correlated llm-excessive-agency + injection hypothesis.")
    inv.add_argument("--json", action="store_true")

    ir = sub.add_parser("investigation", help="show a stored investigation record")
    ir.add_argument("id")
    ir.add_argument("--cache-dir", type=Path, default=None)
    ir.add_argument("--repo", type=Path, default=Path("."))

    for name, helptext in (("status", "cache / last-run info"),
                           ("languages", "language + analyzer coverage"),
                           ("symbols", "list extracted symbols"),
                           ("graph", "import graph as mermaid"),
                           ("clean", "delete the knowledge store")):
        sp = sub.add_parser(name, help=helptext)
        repo_arg(sp)
        if name == "symbols":
            sp.add_argument("--kind", default=None)
            sp.add_argument("--language", default=None)

    args = p.parse_args(argv)

    if args.cmd == "investigation":
        return _cmd_investigation(args)

    repo = args.path.resolve()
    cache_dir = (args.cache_dir or (repo / ".repomap")).resolve()

    if args.cmd == "clean":
        db = cache_dir / "repomap.db"
        for x in (db, db.with_suffix(".db-wal"), db.with_suffix(".db-shm")):
            if x.exists():
                x.unlink()
        print("removed" if not db.exists() else "kept (in use)")
        return 0

    if args.cmd == "plan":
        return _cmd_plan(args, repo)
    if args.cmd == "serve":
        from .server import serve
        return serve(repo, cache_dir, host=args.host, port=args.port,
                     open_browser=not args.no_browser)
    if args.cmd in ("analyze", "security"):
        return _cmd_scan(args, repo, cache_dir)
    if args.cmd == "findings":
        return _cmd_findings(args, repo, cache_dir)
    if args.cmd == "attack-surface":
        return _cmd_attack_surface(args, repo, cache_dir)
    if args.cmd == "dependencies":
        return _cmd_dependencies(args, repo, cache_dir)
    if args.cmd == "trace":
        return _cmd_trace(args, repo, cache_dir)
    if args.cmd == "ask":
        return _cmd_ask(args, repo, cache_dir)
    if args.cmd == "recall":
        return _cmd_recall(args, repo, cache_dir)
    if args.cmd == "investigate":
        return _cmd_investigate(args, repo, cache_dir)
    return _readonly(args, repo, cache_dir)


# ===========================================================================

def _cmd_scan(args, repo: Path, cache_dir: Path) -> int:
    if not repo.is_dir():
        print(f"error: {repo} is not a directory", file=sys.stderr)
        return 2
    want_security = args.cmd == "security"

    def progress(kind: str, path: str) -> None:
        if not args.quiet:
            print(f"  {'cache' if kind == 'cache' else 'parse'}  {path}", file=sys.stderr)

    model = analyze_repo(
        repo, cache_dir,
        use_cache=not getattr(args, "no_cache", False),
        rebuild=getattr(args, "rebuild", False),
        since=getattr(args, "since", None),
        extra_ignores=tuple(getattr(args, "ignore", [])),
        security=want_security,
        external=getattr(args, "external", None),
        external_timeout=getattr(args, "external_timeout", 120),
        semgrep_config=getattr(args, "semgrep_config", None),
        osv=getattr(args, "osv", False),
        scip=getattr(args, "scip", False),
        memory=getattr(args, "memory", False),
        embed_spec=getattr(args, "embed", None),
        jobs=getattr(args, "jobs", 1),
        max_file_kb=getattr(args, "max_file_kb", 1500),
        include_vendored=getattr(args, "include_vendored", False),
        progress=progress,
    )

    formats = {x.strip() for x in args.format.split(",") if x.strip()}
    out = args.output
    targets: list[tuple[str, Path]] = []
    if out and out.suffix in (".md", ".json"):
        targets.append((out.suffix.lstrip("."), out))
    else:
        d = (out or (repo / ".repomap")).resolve()
        d.mkdir(parents=True, exist_ok=True)
        base = "security" if want_security else "report"
        if "json" in formats:
            targets.append(("json", d / f"{base}.json"))
        if "md" in formats:
            targets.append(("md", d / f"{base}.md"))

    for fmt, path in targets:
        path.parent.mkdir(parents=True, exist_ok=True)
        if fmt == "json":
            write_json(model, path)
        elif want_security:
            write_security_markdown(model, path)
        else:
            write_markdown(model, path)

    st = model["statistics"]
    c = model["analysis"]["cache"]
    jobs = model["analysis"].get("parallel_jobs", 1)
    print(f"\n{repo.name}: {c['files_total']} files, {st['files_analyzed']} analyzed "
          f"({c['parsed']} parsed / {c['cached']} cached / {c['pruned']} pruned / "
          f"{st.get('files_skipped', 0)} skipped) in {model['analysis']['duration_sec']}s"
          + (f" [jobs={jobs}]" if jobs != 1 else ""))
    if want_security:
        s = model["security"]["summary"]
        sv = " ".join(f"{k}:{v}" for k, v in s["by_severity"].items()) or "none"
        print(f"  {s['findings_reported']} findings ({sv}) | "
              f"{s['data_flow_paths']} flows ({s['unsanitized_paths']} unsanitised) | "
              f"{s['endpoints']} endpoints ({s['endpoints_without_authz']} unguarded) | "
              f"{s['secrets']} secrets | {s['dependencies']} deps")
        ext = model["security"].get("external", {})
        for d in ext.get("diagnostics", []):
            if d["ran"]:
                print(f"  external [{d['engine']}]: {d['findings']} finding(s) in "
                      f"{d['duration_sec']}s")
            else:
                print(f"  external [{d['engine']}]: skipped — {d.get('error', '?')}",
                      file=sys.stderr)
        if s.get("corroborated_findings"):
            print(f"  {s['corroborated_findings']} finding(s) corroborated by "
                  f"{'>1 engine' if s['corroborated_findings'] != 1 else 'a second engine'}")
        osv = model["security"].get("osv", {})
        if osv.get("requested"):
            if osv.get("error"):
                print(f"  osv: skipped — {osv['error']}", file=sys.stderr)
            else:
                print(f"  osv: {osv.get('vulnerable', 0)} vulnerable dependenc"
                      f"{'y' if osv.get('vulnerable') == 1 else 'ies'} "
                      f"(queried {osv.get('queried', 0)} against osv.dev)")
    else:
        print(f"  {st['symbols']} symbols | {st['endpoints']} endpoints | "
              f"{st['call_edges']} call edges | {st['security_locations']} security-relevant")
    sc = model.get("scip")
    if sc is not None:
        ss = sc["summary"]
        if ss["indexers"]:
            print(f"  scip [{', '.join(ss['indexers'])}]: {ss['symbols']} precise "
                  f"symbols | {ss['resolved_calls']} resolved calls | "
                  f"{ss['resolved_imports']} resolved imports")
        for e in ss.get("errors", []):
            print(f"  scip: {e}", file=sys.stderr)
    mm = model.get("memory")
    if mm is not None:
        if mm.get("available"):
            print(f"  memory [{mm['embedder']}]: {mm['total']} items "
                  f"({mm['embedded']} embedded / {mm['unchanged']} unchanged / "
                  f"{mm['pruned']} pruned)")
        else:
            print(f"  memory: unavailable — {mm.get('reason', '')}", file=sys.stderr)
    for _f, path in targets:
        print(f"wrote {path}")
    return 0


def _cmd_plan(args, repo: Path) -> int:
    if not repo.is_dir():
        print(f"error: {repo} is not a directory", file=sys.stderr)
        return 2
    from .core import plan_repo
    p = plan_repo(repo, extra_ignores=tuple(args.ignore),
                  max_file_kb=args.max_file_kb,
                  include_vendored=args.include_vendored)
    if args.json:
        print(json.dumps(p, indent=2))
        return 0
    s = p["summary"]
    print(f"{repo.name}: {s['files_discovered']} discovered -> "
          f"{s['to_analyze']} to analyse, {s['stubbed']} not read "
          f"({s['skipped']} skipped / {s['unsupported']} unsupported / "
          f"{s['ignored']} ignored)\n")
    print("skip / ignore reasons:")
    for reason, n in s["reasons"].items():
        print(f"  {n:6}  {reason}")
    by_lang: dict[str, int] = {}
    for f in p["analyze"]:
        by_lang[f["language"]] = by_lang.get(f["language"], 0) + 1
    print("\nto analyse, by language:")
    for lang, n in sorted(by_lang.items(), key=lambda kv: -kv[1]):
        print(f"  {n:6}  {lang}")
    return 0


def _need_security(repo: Path, cache_dir: Path):
    """Ensure a security run exists; run one if the store has no findings table rows."""
    from .query import Query
    db = cache_dir / "repomap.db"
    if db.exists():
        try:
            q = Query(cache_dir, repo)
            has = q.store.conn.execute(
                "SELECT 1 FROM analysis_runs WHERE repo_id=? LIMIT 1", (q.rid,)).fetchone()
            q.close()
            if has:
                return
        except Exception:
            pass
    analyze_repo(repo, cache_dir, security=True, progress=lambda *_: None)


def _cmd_findings(args, repo, cache_dir) -> int:
    from .query import Query
    _need_security(repo, cache_dir)
    with Query(cache_dir, repo) as q:
        rows = q.get_findings(args.severity, args.rule, args.min_confidence, args.all)
        if args.json:
            print(json.dumps(rows, indent=2))
            return 0
        if not rows:
            print("no findings")
            return 0
        for f in rows:
            engines = f.get("engines") or ["repomap"]
            tag = "" if engines == ["repomap"] else f" [{'+'.join(engines)}]"
            print(f"[{f['severity']:8} {f['confidence']:.2f} {f['status']:10}] "
                  f"{f['rule_id']:26} {(f['cwe'] or '-'):8} {f['file']}:{f['line']}{tag}")
            print(f"    {f['message'][:110]}")
    return 0


def _cmd_attack_surface(args, repo, cache_dir) -> int:
    from .query import Query
    _need_security(repo, cache_dir)
    with Query(cache_dir, repo) as q:
        eps = q.get_endpoints()
        az = q.get_authorization_points()
        guarded = {a.get("endpoint") for a in az} | {a.get("symbol") for a in az}
        data = []
        for e in eps:
            key = f"{e['method']} {e['path']}"
            data.append({**e, "authorized": key in guarded or e["handler"] in guarded})
        if args.json:
            print(json.dumps({"endpoints": data,
                              "authentication_points": q.get_authentication_points(),
                              "authorization_points": az,
                              "database_operations": q.get_database_operations(),
                              "external_services": q.get_external_services()}, indent=2))
            return 0
        print(f"{len(eps)} endpoint(s); {sum(not d['authorized'] for d in data)} without "
              f"detected authorization\n")
        for d in sorted(data, key=lambda d: d["path"]):
            print(f"  {'[authz]' if d['authorized'] else '[  !  ]'} "
                  f"{d['method']:6} {d['path']:34} -> {d['handler']}  "
                  f"({d['file']}:{d['line']})")
    return 0


def _cmd_dependencies(args, repo, cache_dir) -> int:
    from .query import Query
    _need_security(repo, cache_dir)
    with Query(cache_dir, repo) as q:
        deps = q.get_dependencies()
        if args.json:
            print(json.dumps(deps, indent=2))
            return 0
        if not deps:
            print("no dependency manifests found")
            return 0
        from collections import Counter
        for eco, n in Counter(d["ecosystem"] for d in deps).most_common():
            print(f"{eco}: {n}")
        print()
        for d in sorted(deps, key=lambda d: (d["ecosystem"], d["name"])):
            print(f"  {d['ecosystem']:9} {d['name']:40} {d['version'] or '*':16} "
                  f"{d['scope'] or 'runtime'}")
    return 0


def _cmd_trace(args, repo, cache_dir) -> int:
    from .query import Query
    _need_security(repo, cache_dir)
    with Query(cache_dir, repo) as q:
        paths = q.trace_dataflow(args.source, args.sink)
        if args.json:
            print(json.dumps(paths, indent=2))
            return 0
        if not paths:
            print(f"no data-flow path from '{args.source}' to '{args.sink}'")
            return 0
        for pth in paths:
            print(f"\n{pth['source_category']} -> {pth['sink_category']}  "
                  f"certainty={pth['certainty']} sanitized={pth['sanitized']} "
                  f"hops={pth['hops']}")
            for stp in pth["steps"]:
                print(f"    [{stp['kind']:9}] {stp['expr'][:80]}   "
                      f"({stp['file']}:{stp['line']})")
    return 0


def _cmd_ask(args, repo, cache_dir) -> int:
    _need_security(repo, cache_dir)
    from .ask import answer
    res = answer(cache_dir, repo, args.question, llm=args.llm)
    if args.json:
        print(json.dumps(res, indent=2))
        return 0
    print(res["answer"])
    if res.get("evidence"):
        print("\nevidence:")
        for e in res["evidence"]:
            print(f"  - {e}")
    return 0


def _cmd_recall(args, repo, cache_dir) -> int:
    from .memory import Memory, get_embedder
    if not (cache_dir / "repomap.db").exists():
        print("no knowledge store yet - run `repomap analyze --memory` first")
        return 1
    # no explicit --embed: let Memory.open reconstruct whatever built the index
    mem = Memory.open(cache_dir, get_embedder(args.embed) if args.embed else None)
    if mem is None:
        print("memory unavailable: install `sqlite-vec` and `fastembed` "
              "(or use `--embed hash`)", file=sys.stderr)
        return 1
    try:
        hits = mem.search(repo, args.query, kind=args.kind, k=args.k)
    finally:
        mem.close()
    if args.json:
        print(json.dumps(hits, indent=2))
        return 0
    if not hits:
        print("no matches (is the memory index built? `analyze --memory`)")
        return 0
    for h in hits:
        loc = f"  ({h['file']}:{h['line']})" if h.get("file") else ""
        print(f"[{h['score']:.3f} {h['kind']:8}] {h['text'][:100]}{loc}")
    return 0


def _cmd_investigate(args, repo, cache_dir) -> int:
    _need_security(repo, cache_dir)
    from .agent.investigator import Investigation
    rec = Investigation(repo, cache_dir, args.objective,
                        budget=args.budget, llm=args.llm).run()
    if args.json:
        print(json.dumps(rec, indent=2))
        return 0
    print(f"investigation {rec['id']}  ({rec['family']}, {rec['duration_sec']}s, "
          f"{rec['counts']['hypotheses']} hypotheses, budget {rec['budget_used']}/{rec['budget']})")
    print(f"\n{rec['summary']}\n")
    for h in rec["hypotheses"]:
        icon = {"confirmed": "[+]", "rejected": "[-]",
                "insufficient": "[?]", "open": "[ ]"}[h["status"]]
        print(f"  {icon} [{h['status']:12} {h['confidence']:.2f}] {h['kind']:22} {h['target']}")
        print(f"      {h['statement'][:110]}")
        for e in h["evidence"][:4]:
            print(f"        - {e[:120]}")
    print(f"\nreplay: repomap investigation {rec['id']} --repo {repo}")
    return 0


def _cmd_investigation(args) -> int:
    cache_dir = (args.cache_dir or (args.repo.resolve() / ".repomap")).resolve()
    st = Store(cache_dir / "repomap.db")
    r = st.conn.execute("SELECT * FROM investigations WHERE id=?", (args.id,)).fetchone()
    if not r:
        print("not found")
        return 1
    print(f"objective: {r['objective']}\nllm: {r['llm']}  duration: {r['duration_sec']}s")
    print(f"\nsummary: {r['summary']}\n")
    print("actions:")
    for a in st.conn.execute(
            "SELECT * FROM agent_actions WHERE investigation_id=? ORDER BY ord", (args.id,)):
        print(f"  {a['ord']:2}. {a['tool']:26} {a['args_json'][:50]:50} -> {a['result_summary']}")
    print("\nhypotheses:")
    for h in st.conn.execute("SELECT * FROM hypotheses WHERE investigation_id=?", (args.id,)):
        print(f"  [{h['status']:12} {h['confidence']:.2f}] {h['statement']}")
        for e in json.loads(h["evidence_json"] or "[]"):
            print(f"      - {e[:120]}")
    st.close()
    return 0


# ===========================================================================

def _readonly(args, repo: Path, cache_dir: Path) -> int:
    db = cache_dir / "repomap.db"
    if not db.exists():
        print("no knowledge store yet - run `repomap analyze` first")
        return 0
    store = Store(db)
    rid = store.repo_id(str(repo))

    if args.cmd == "status":
        run = store.last_run(rid)
        print(f"store:  {db}")
        print("counts: " + ", ".join(f"{k}={v}" for k, v in store.counts(rid).items()))
        if run:
            print(f"last run: {run['files_total']} files, {run['files_parsed']} parsed / "
                  f"{run['files_cached']} cached, {run['duration_sec']}s")
        try:
            nf = store.conn.execute("SELECT COUNT(*) c FROM findings WHERE repo_id=?",
                                    (rid,)).fetchone()["c"]
            print(f"findings: {nf}")
        except Exception:
            pass
        try:
            sr = store.conn.execute(
                "SELECT indexers, symbols, resolved_calls, resolved_imports "
                "FROM scip_runs WHERE repo_id=? ORDER BY id DESC LIMIT 1",
                (rid,)).fetchone()
            if sr:
                print(f"scip: {sr['symbols']} symbols, {sr['resolved_calls']} calls, "
                      f"{sr['resolved_imports']} imports "
                      f"({', '.join(json.loads(sr['indexers'])) or 'none'})")
        except Exception:
            pass
        try:
            mrow = store.conn.execute(
                "SELECT kind, COUNT(*) n FROM memory_items WHERE repo_key=? "
                "GROUP BY kind", (str(repo),)).fetchall()
            if mrow:
                total = sum(r["n"] for r in mrow)
                em = store.conn.execute(
                    "SELECT value FROM memory_meta WHERE key='embedder'").fetchone()
                bits = ", ".join("{}={}".format(r["kind"], r["n"]) for r in mrow)
                print(f"memory: {total} items ({bits}) "
                      f"[{em['value'] if em else '?'}]")
        except Exception:
            pass
        store.close()
        return 0

    if args.cmd == "languages":
        for r in store.conn.execute(
            "SELECT language, COUNT(*) n, SUM(status='analyzed') ok, MAX(analyzer) analyzer "
            "FROM files WHERE repo_id=? GROUP BY language ORDER BY n DESC", (rid,)):
            print(f"{(r['language'] or '(unknown)'):14} {r['n']:>5} files  "
                  f"{r['ok'] or 0:>5} analyzed  {r['analyzer'] or '-'}")
        store.close()
        return 0

    if args.cmd == "symbols":
        q = "SELECT kind,qualified_name,language,file,line FROM symbols WHERE repo_id=?"
        pr: list = [rid]
        if args.kind:
            q += " AND kind=?"; pr.append(args.kind)
        if args.language:
            q += " AND language=?"; pr.append(args.language)
        for r in store.conn.execute(q + " ORDER BY file,line", pr):
            print(f"{r['kind']:11} {r['qualified_name']:48} {r['file']}:{r['line']}")
        store.close()
        return 0

    if args.cmd == "graph":
        print("graph LR")
        for e in store.conn.execute(
            "SELECT file,resolved_file FROM imports WHERE repo_id=? "
            "AND resolved_file IS NOT NULL", (rid,)):
            print(f'    "{e["file"]}" --> "{e["resolved_file"]}"')
        store.close()
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
