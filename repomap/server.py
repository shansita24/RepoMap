"""Local dashboard — ``repomap serve``.

A dependency-free HTTP server (stdlib ``http.server`` only) that hands a
single-page UI **every** RepoMap capability, so nothing needs a separate
terminal command:

    GET  /api/report                    the analysed model (report.json / security.json)
    GET  /api/plan                      the scan-triage decision (reads no file bodies)
    GET  /api/snippet?path=&line=       a small source range, for evidence display
    POST /api/scan  {security, external, external_timeout, semgrep_config, osv,
                      history, scip, memory, embed, jobs, max_file_kb, include_vendored}
                                         run analyze/security (+ any opt-in tier) and reload.
                                         `osv: true` is the only field here that reaches the
                                         network (osv.dev) — everything else stays local.
                                         `history: true` also scans git history for
                                         credential-shaped files added in any past commit.
    GET  /api/memory/status             semantic-memory index stats (or {available:false})
    GET  /api/recall?q=&kind=&k=        semantic search over the memory index
    POST /api/ask   {question, llm}     grounded Q&A (auto-runs security first if needed)
    POST /api/investigate {objective, budget, llm, dynamic}   run an agentic investigation.
                                         `dynamic: true` uses the ReAct tool-selection loop
                                         (requires `llm`) instead of the fixed-plan default.
    POST /api/audit {external, osv, history, scip, memory, embed, llm, jobs, max_file_kb,
                      include_vendored}
                                         "Full Audit": max-coverage security scan, then every
                                         correlation-producing investigate family run against
                                         the fresh results in turn — deterministic + everything
                                         in one call.
    GET  /api/investigations            history (this repo, most recent first)
    GET  /api/investigation?id=         one stored investigation, replayed in full
    GET  /api/environment               which optional coverage tools are installed
                                         (ctags, SCIP indexers, sqlite-vec/fastembed,
                                         semgrep/bandit/gitleaks) — read-only, no
                                         install ever happens from the dashboard.

Binds to 127.0.0.1 only. No auth — it is a single-user local tool.
"""
from __future__ import annotations

import importlib
import json
import sqlite3
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from .core import analyze_repo, plan_repo
from .report_json import write_json
from .report_md import write_markdown
from .report_security import write_security_markdown
from .store import Store

_WEB = Path(__file__).parent / "web"
_TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
          ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml",
          ".ico": "image/x-icon", ".json": "application/json"}


class _State:
    def __init__(self, repo: Path, cache_dir: Path):
        self.repo = repo
        self.cache_dir = cache_dir
        self.lock = threading.Lock()
        self.busy = False

    # -- model loading ---------------------------------------------------
    def load_report(self) -> dict[str, Any] | None:
        cands = [p for p in (self.cache_dir / "security.json",
                             self.cache_dir / "report.json") if p.is_file()]
        # whichever scan ran most recently wins
        for p in sorted(cands, key=lambda p: p.stat().st_mtime, reverse=True):
            try:
                m = json.loads(p.read_text("utf-8"))
                m["_source"] = p.name
                m["_mtime"] = p.stat().st_mtime
                return m
            except Exception:
                continue
        return None

    def render_security_markdown(self, model: dict[str, Any], llm_spec: str | None) -> str:
        """Render the latest security scan as the Markdown review report.
        `llm_spec` (same spec as `ask`/`investigate`) optionally adds the
        LLM-narrated summary/attack-chain sections; None = fully deterministic."""
        import tempfile
        from .agent.llm import get_llm
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "security.md"
            write_security_markdown(model, out, narrate=get_llm(llm_spec))
            return out.read_text("utf-8")

    # -- actions -------------------------------------------------------
    def run_scan(self, security: bool, jobs: int, max_file_kb: int,
                 include_vendored: bool, *, external: str | None = None,
                 external_timeout: int = 120, semgrep_config: str | None = None,
                 osv: bool = False, history: bool = False, scip: bool = False,
                 memory: bool = False, embed_spec: str | None = None) -> dict[str, Any]:
        with self.lock:
            self.busy = True
            try:
                model = analyze_repo(
                    self.repo, self.cache_dir, security=security, jobs=jobs,
                    max_file_kb=max_file_kb, include_vendored=include_vendored,
                    external=external if security else None,
                    external_timeout=external_timeout, semgrep_config=semgrep_config,
                    osv=osv if security else False,
                    history=history if security else False,
                    scip=scip, memory=memory, embed_spec=embed_spec,
                    progress=lambda *_: None)
                self.cache_dir.mkdir(parents=True, exist_ok=True)
                base = "security" if security else "report"
                write_json(model, self.cache_dir / f"{base}.json")
                if security:
                    write_security_markdown(model, self.cache_dir / "security.md")
                else:
                    write_markdown(model, self.cache_dir / "report.md")
                return model
            finally:
                self.busy = False

    def plan(self) -> dict[str, Any]:
        return plan_repo(self.repo)

    def snippet(self, path: str, line: int, context: int = 4) -> dict[str, Any]:
        try:
            text = (self.repo / path).read_text("utf-8", "replace").splitlines()
        except OSError as e:
            return {"path": path, "error": str(e)}
        lo, hi = max(1, line - context), min(len(text), line + context)
        return {"path": path, "start": lo, "end": hi, "focus": line,
                "lines": [{"n": n, "text": text[n - 1]} for n in range(lo, hi + 1)]}

    # -- semantic memory (read-only; building the index goes via run_scan) --
    def memory_status(self) -> dict[str, Any]:
        from .memory import Memory
        if not Memory.index_exists(self.cache_dir, self.repo):
            return {"available": False}
        mem = Memory.open(self.cache_dir)
        if mem is None:
            return {"available": False,
                    "reason": "index exists but sqlite-vec/embedder unavailable now"}
        try:
            return {"available": True, **mem.stats(self.repo)}
        finally:
            mem.close()

    def recall(self, query: str, kind: str | None, k: int) -> dict[str, Any]:
        from .memory import Memory
        if not query.strip():
            return {"available": True, "hits": []}
        if not Memory.index_exists(self.cache_dir, self.repo):
            return {"available": False, "hits": []}
        mem = Memory.open(self.cache_dir)
        if mem is None:
            return {"available": False, "hits": []}
        try:
            return {"available": True, "hits": mem.search(self.repo, query, kind=kind, k=k)}
        finally:
            mem.close()

    # -- agent (ask / investigate) — auto-run security once if needed ----
    def _ensure_security(self) -> None:
        db = self.cache_dir / "repomap.db"
        if db.exists():
            try:
                st = Store(db)
                rid = st.repo_id(str(self.repo))
                has = st.conn.execute(
                    "SELECT 1 FROM analysis_runs WHERE repo_id=? LIMIT 1", (rid,)).fetchone()
                st.close()
                if has:
                    return
            except Exception:
                pass
        self.run_scan(True, jobs=1, max_file_kb=1500, include_vendored=False)

    def ask(self, question: str, llm: str | None = None) -> dict[str, Any]:
        from .ask import answer
        self._ensure_security()
        return answer(self.cache_dir, self.repo, question, llm=llm)

    def investigate(self, objective: str, budget: int = 40,
                    llm: str | None = None, dynamic: bool = False) -> dict[str, Any]:
        self._ensure_security()
        if dynamic:
            from .agent.react import ReActInvestigation
            return ReActInvestigation(self.repo, self.cache_dir, objective,
                                      llm=llm, budget=budget).run()
        from .agent.investigator import Investigation
        return Investigation(self.repo, self.cache_dir, objective,
                             budget=budget, llm=llm).run()

    #: one objective per correlation-producing planner family (`general-audit`
    #: is skipped — it just wraps every flat finding as a hypothesis, which
    #: the Findings tab already shows; Full Audit's value-add is the
    #: *correlated* families).
    _AUDIT_OBJECTIVES = [
        "prompt injection attack chain",
        "broken access control idor",
        "injection vulnerabilities",
        "hardcoded secrets",
        "server side request forgery",
    ]

    def full_audit(self, *, external: str | None, external_timeout: int = 120,
                   semgrep_config: str | None = None, osv: bool = False,
                   history: bool = False, scip: bool = False, memory: bool = False,
                   embed_spec: str | None = None, llm: str | None = None, jobs: int = 1,
                   max_file_kb: int = 1500, include_vendored: bool = False) -> dict[str, Any]:
        """Deterministic max-coverage security scan, then every correlation-
        producing `investigate` family run in turn against the fresh results —
        "deterministic + everything" in one call. Families with no matching
        findings return no hypotheses and are omitted from the result."""
        from .agent.investigator import Investigation
        model = self.run_scan(
            True, jobs, max_file_kb, include_vendored,
            external=external, external_timeout=external_timeout,
            semgrep_config=semgrep_config, osv=osv, history=history, scip=scip,
            memory=memory, embed_spec=embed_spec)
        investigations = []
        for objective in self._AUDIT_OBJECTIVES:
            rec = Investigation(self.repo, self.cache_dir, objective,
                                budget=40, llm=llm).run()
            # only surface a family that actually produced a *confirmed*
            # correlation — an "insufficient"/"rejected" hypothesis here is
            # usually the same flat finding re-wrapped by an unrelated
            # family's generic flow-hypothesis step (e.g. `ssrf`'s plan
            # reusing `find_source_sink_paths` also picks up a plain sqli
            # flow), not a real chain worth a "Full Audit" card.
            if rec["counts"]["confirmed"] > 0:
                investigations.append(rec)
        return {"report": model, "investigations": investigations}

    def list_investigations(self) -> list[dict[str, Any]]:
        db = self.cache_dir / "repomap.db"
        if not db.exists():
            return []
        try:
            st = Store(db)
        except sqlite3.OperationalError:
            # the db is mid-write from a concurrent scan (ThreadingHTTPServer
            # runs each request on its own thread) -- transient, not an
            # error worth a 500: just report no history for this refresh.
            return []
        rid = st.repo_id(str(self.repo))
        rows = st.conn.execute(
            "SELECT id,objective,started_at,duration_sec,budget,llm,summary "
            "FROM investigations WHERE repo_id=? ORDER BY started_at DESC LIMIT 100",
            (rid,)).fetchall()
        st.close()
        return [dict(r) for r in rows]

    def get_investigation(self, inv_id: str) -> dict[str, Any] | None:
        db = self.cache_dir / "repomap.db"
        if not db.exists():
            return None
        try:
            st = Store(db)
        except sqlite3.OperationalError:
            return None   # transient lock from a concurrent scan -- see above
        r = st.conn.execute("SELECT * FROM investigations WHERE id=?", (inv_id,)).fetchone()
        if not r:
            st.close()
            return None
        rec = dict(r)
        rec["hypotheses"] = [dict(h) | {"evidence": json.loads(h["evidence_json"] or "[]")}
                             for h in st.conn.execute(
                                 "SELECT * FROM hypotheses WHERE investigation_id=?", (inv_id,))]
        for h in rec["hypotheses"]:
            h.pop("evidence_json", None)
        rec["actions"] = [dict(a) | {"args": json.loads(a["args_json"] or "{}")}
                          for a in st.conn.execute(
                              "SELECT * FROM agent_actions WHERE investigation_id=? ORDER BY ord",
                              (inv_id,))]
        for a in rec["actions"]:
            a.pop("args_json", None)
        st.close()
        return rec


def _handler(state: _State):
    class H(BaseHTTPRequestHandler):
        server_version = "repomap"

        def log_message(self, *a):            # quiet
            pass

        # -- helpers --------------------------------------------------
        def _send(self, code: int, body: bytes, ctype: str):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _json(self, obj: Any, code: int = 200):
            self._send(code, json.dumps(obj).encode("utf-8"), "application/json")

        # -- routing ------------------------------------------------
        def do_GET(self):
            u = urlparse(self.path)
            p, q = u.path, parse_qs(u.query)
            if p == "/" or p == "/index.html":
                return self._static("index.html")
            if p.startswith("/api/"):
                return self._api_get(p, q)
            if p.startswith("/") and ".." not in p:
                return self._static(p.lstrip("/"))
            return self._json({"error": "not found"}, 404)

        def do_HEAD(self):
            self.do_GET()

        def do_POST(self):
            u = urlparse(self.path)
            n = int(self.headers.get("Content-Length") or 0)
            try:
                body = json.loads(self.rfile.read(n) or b"{}")
            except Exception:
                body = {}

            if u.path == "/api/scan":
                if state.busy:
                    return self._json({"error": "a scan is already running"}, 409)
                try:
                    state.run_scan(
                        security=bool(body.get("security")),
                        jobs=int(body.get("jobs", 1)),
                        max_file_kb=int(body.get("max_file_kb", 1500)),
                        include_vendored=bool(body.get("include_vendored", False)),
                        external=(body.get("external") or None),
                        external_timeout=int(body.get("external_timeout", 120)),
                        semgrep_config=(body.get("semgrep_config") or None),
                        osv=bool(body.get("osv")), history=bool(body.get("history")),
                        scip=bool(body.get("scip")), memory=bool(body.get("memory")),
                        embed_spec=(body.get("embed") or None))
                except Exception as exc:
                    return self._json({"error": f"{type(exc).__name__}: {exc}"}, 500)
                return self._json(_report_view(state.load_report()))

            if u.path == "/api/ask":
                q = str(body.get("question") or "").strip()
                if not q:
                    return self._json({"error": "question is required"}, 400)
                try:
                    return self._json(state.ask(q, llm=body.get("llm") or None))
                except Exception as exc:
                    return self._json({"error": f"{type(exc).__name__}: {exc}"}, 500)

            if u.path == "/api/investigate":
                obj = str(body.get("objective") or "").strip()
                if not obj:
                    return self._json({"error": "objective is required"}, 400)
                try:
                    return self._json(state.investigate(
                        obj, budget=int(body.get("budget", 40)),
                        llm=body.get("llm") or None, dynamic=bool(body.get("dynamic"))))
                except Exception as exc:
                    return self._json({"error": f"{type(exc).__name__}: {exc}"}, 500)

            if u.path == "/api/audit":
                if state.busy:
                    return self._json({"error": "a scan is already running"}, 409)
                try:
                    result = state.full_audit(
                        external=(body.get("external") or None),
                        external_timeout=int(body.get("external_timeout", 120)),
                        semgrep_config=(body.get("semgrep_config") or None),
                        osv=bool(body.get("osv")), history=bool(body.get("history")),
                        scip=bool(body.get("scip")), memory=bool(body.get("memory")),
                        embed_spec=(body.get("embed") or None),
                        llm=body.get("llm") or None,
                        jobs=int(body.get("jobs", 1)),
                        max_file_kb=int(body.get("max_file_kb", 1500)),
                        include_vendored=bool(body.get("include_vendored", False)))
                except Exception as exc:
                    return self._json({"error": f"{type(exc).__name__}: {exc}"}, 500)
                result["report"] = _report_view(result["report"])
                return self._json(result)

            return self._json({"error": "not found"}, 404)

        # -- api ---------------------------------------------------
        def _api_get(self, p: str, q: dict):
            if p == "/api/status":
                m = state.load_report()
                return self._json({
                    "repo": str(state.repo), "busy": state.busy,
                    "has_report": m is not None,
                    "source": m and m.get("_source"),
                    "has_security": bool(m and m.get("security")),
                    "generated_at": m and m.get("analysis", {}).get("generated_at"),
                })
            if p == "/api/report":
                m = state.load_report()
                return self._json(_report_view(m) if m else {"error": "no scan yet"},
                                  200 if m else 404)
            if p == "/api/report.md":
                m = state.load_report()
                if not m or not m.get("security"):
                    return self._json({"error": "no security scan yet — run one first"}, 404)
                llm_spec = (q.get("llm") or [""])[0] or None
                try:
                    text = state.render_security_markdown(m, llm_spec)
                except Exception as exc:
                    return self._json({"error": f"{type(exc).__name__}: {exc}"}, 500)
                body = text.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/markdown; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                if (q.get("download") or [""])[0]:
                    name = f"{m['repository']['name']}_security-review.md"
                    self.send_header("Content-Disposition", f'attachment; filename="{name}"')
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)
                return
            if p == "/api/plan":
                return self._json(state.plan())
            if p == "/api/snippet":
                path = (q.get("path") or [""])[0]
                line = int((q.get("line") or ["1"])[0])
                ctx = int((q.get("context") or ["4"])[0])
                return self._json(state.snippet(path, line, ctx))
            if p == "/api/memory/status":
                return self._json(state.memory_status())
            if p == "/api/recall":
                query = (q.get("q") or [""])[0]
                kind = (q.get("kind") or [None])[0] or None
                k = int((q.get("k") or ["10"])[0])
                return self._json(state.recall(query, kind, k))
            if p == "/api/investigations":
                return self._json(state.list_investigations())
            if p == "/api/investigation":
                inv_id = (q.get("id") or [""])[0]
                rec = state.get_investigation(inv_id) if inv_id else None
                return self._json(rec if rec else {"error": "not found"}, 200 if rec else 404)
            if p == "/api/environment":
                return self._json(_capabilities())
            return self._json({"error": "not found"}, 404)

        # -- static ----------------------------------------------
        def _static(self, rel: str):
            fp = (_WEB / rel).resolve()
            if not str(fp).startswith(str(_WEB.resolve())) or not fp.is_file():
                return self._json({"error": "not found"}, 404)
            self._send(200, fp.read_bytes(),
                       _TYPES.get(fp.suffix, "application/octet-stream"))
    return H


def _capabilities() -> dict[str, Any]:
    """Read-only environment check for the maximum-coverage tiers. Every check
    here is cheap: `shutil.which` / one cached `ctags --version` / a plain
    module import — nothing installs anything, ever, from this endpoint."""
    from .analyzers.ctags import _ctags_bin, _CTAGS_LANG
    from .external.runner import ENGINES
    from .scip import INDEXERS

    def has(mod: str) -> bool:
        try:
            importlib.import_module(mod)
            return True
        except Exception:
            return False

    ctags_bin = _ctags_bin()
    return {
        "ctags": {
            "available": bool(ctags_bin), "binary": ctags_bin,
            "languages_added": len(_CTAGS_LANG),
            "hint": "choco install universal-ctags / brew install universal-ctags / "
                    "apt install universal-ctags",
        },
        "scip_indexers": [
            {"language": ix.language, "binary": ix.binary, "available": ix.available()}
            for ix in INDEXERS
        ],
        "memory": {
            "sqlite_vec": has("sqlite_vec"), "fastembed": has("fastembed"),
            "hint": 'pip install ".[memory]"  (or: pip install sqlite-vec fastembed)',
        },
        "external_scanners": [
            {"engine": name, "binary": s.binary, "available": s.available(),
             "hint": "pip install semgrep" if name == "semgrep"
                     else "pip install bandit" if name == "bandit"
                     else "pip install checkov" if name == "checkov"
                     else "https://github.com/gitleaks/gitleaks releases "
                          "(not a Python package)"}
            for name, s in ENGINES.items()
        ],
    }


def _report_view(model: dict[str, Any] | None) -> dict[str, Any]:
    """Trim the model to what the UI consumes (keeps the payload lean)."""
    if not model:
        return {}
    keep = ("schema", "repository", "analysis", "languages", "coverage", "files",
            "symbols", "imports", "calls", "call_edges", "endpoints",
            "security_locations", "import_graph", "cycles", "statistics",
            "security", "scip", "memory", "_source", "_mtime")
    return {k: model[k] for k in keep if k in model}


def serve(repo: Path, cache_dir: Path, *, host: str = "127.0.0.1",
          port: int = 8917, open_browser: bool = True) -> int:
    repo = repo.resolve()
    state = _State(repo, cache_dir.resolve())
    httpd = ThreadingHTTPServer((host, port), _handler(state))
    url = f"http://{host}:{httpd.server_address[1]}/"
    print(f"repomap dashboard  ->  {url}")
    print(f"  repo:  {repo}")
    print(f"  store: {state.cache_dir / 'repomap.db'}")
    print("  Ctrl-C to stop")
    if open_browser:
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    finally:
        httpd.server_close()
    return 0
