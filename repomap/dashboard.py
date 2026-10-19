"""Admin dashboard for the pull-request check: `repomap dashboard`.

A dependency-free (stdlib) web app that shows every pull-request review from the moment the PR is raised to the finished result: queued, running (with the
live stage and tokens spent against the budget), completed (findings with file and line, severity, confidence, CWE/OWASP and the fix, plus the full report).

How events arrive
  * the GitHub workflow posts `start` when the PR is raised, `pr-check` posts `stage` while it runs and `finish` with the result
    (`POST /api/events`, Bearer ingest token), or
  * a run on the same machine writes straight into the registry directory (`repomap pr-check --dashboard-dir DIR`).

Security
  * Everything shown comes from a repository under review, so it is untrusted: the page renders it with `textContent`, never as HTML, under a strict
    Content-Security-Policy; the stored HTML report is served sandboxed.
  * The server binds to 127.0.0.1 by default. Binding to any other address requires an admin token (to view) and an ingest token (to post).
  * Tokens are compared in constant time and are never logged or stored in the registry.
"""
from __future__ import annotations

import hmac
import json
import os
import re
import threading
import time
import urllib.request
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

from .dashboard_ui import PAGE

MAX_BODY = 2_000_000
MAX_EVENTS = 200
_KEY = re.compile(r"[^A-Za-z0-9._#@=-]")
STATUSES = ("queued", "running", "completed", "failed")
_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def safe_key(key: str) -> str:
    """A registry key is also a file name: only a conservative character set survives."""
    k = _KEY.sub("_", str(key or "").strip())[:120]
    return k.lstrip(".") or "run"


def now() -> float:
    return round(time.time(), 3)


class Registry:
    """One JSON file per review under <root>/runs, written atomically; reports under <root>/reports."""

    def __init__(self, root: Path | str):
        self.root = Path(root)
        self.runs = self.root / "runs"
        self.reports = self.root / "reports"
        self.runs.mkdir(parents=True, exist_ok=True)
        self.reports.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def _path(self, key: str) -> Path:
        return self.runs / f"{safe_key(key)}.json"

    def get(self, key: str) -> dict | None:
        try:
            return json.loads(self._path(key).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def _write(self, rec: dict) -> None:
        p = self._path(rec["key"])
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(rec, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, p)

    def apply(self, event: dict) -> dict:
        """Apply one event: {event: start|stage|finish, key, ...}. Unknown fields are ignored; a stage or finish for an unknown key creates the run."""
        kind = str(event.get("event") or "")
        if kind not in ("start", "stage", "finish"):
            raise ValueError(f"unknown event {kind!r}")
        key = safe_key(event.get("key") or "")
        with self._lock:
            rec = self.get(key) or {"key": key, "status": "queued", "created_at": now(), "events": []}
            t = now()
            rec["updated_at"] = t
            for f in ("repo", "pr", "mode", "budget_tokens"):
                if event.get(f) not in (None, ""):
                    rec[f] = event[f] if f != "pr" else {k: str(v)[:300] for k, v in dict(event[f]).items() if k in ("number", "title", "author", "url", "base", "head", "sha")}
            if kind == "start":
                rec.update(status=event.get("status") if event.get("status") in STATUSES else "queued", started_at=rec.get("started_at") or t)
                rec["stage"] = str(event.get("stage") or "PR raised")[:200]
            elif kind == "stage":
                rec["status"] = "running"
                rec["started_at"] = rec.get("started_at") or t
                rec["stage"] = str(event.get("stage") or "")[:200]
                if isinstance(event.get("tokens_used"), (int, float)):
                    rec["tokens_used"] = int(event["tokens_used"])
            else:
                rec["status"] = event.get("status") if event.get("status") in ("completed", "failed") else "completed"
                rec["finished_at"] = t
                rec["stage"] = str(event.get("stage") or ("finished" if rec["status"] == "completed" else "failed"))[:200]
                for f in ("tokens_used", "model_calls", "runtime_seconds", "counts", "error", "scanners_down", "ai_candidates"):
                    if event.get(f) is not None:
                        rec[f] = event[f]
                if isinstance(event.get("findings"), list):
                    rec["findings"] = [_finding(x) for x in event["findings"][:500]]
                if isinstance(event.get("report_html"), str) and event["report_html"]:
                    (self.reports / f"{safe_key(key)}.html").write_text(event["report_html"][:MAX_BODY], encoding="utf-8")
                    rec["has_report"] = True
            if kind in ("start", "stage", "finish") and rec["stage"]:
                ev = rec.setdefault("events", [])
                if not ev or ev[-1].get("stage") != rec["stage"]:
                    ev.append({"t": t, "stage": rec["stage"]})
                    del ev[:-MAX_EVENTS]
            self._write(rec)
            return rec

    def list(self) -> list[dict]:
        out = []
        for p in self.runs.glob("*.json"):
            try:
                r = json.loads(p.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            out.append({k: v for k, v in r.items() if k not in ("findings", "events")} | {"finding_count": len(r.get("findings") or [])})
        out.sort(key=lambda r: r.get("created_at", 0), reverse=True)
        return out

    def report_path(self, key: str) -> Path | None:
        p = self.reports / f"{safe_key(key)}.html"
        return p if p.is_file() else None

    def stats(self) -> dict:
        runs = self.list()
        sev = {s: 0 for s in _SEV_ORDER}
        for r in runs:
            for s, n in ((r.get("counts") or {}).get("by_severity") or {}).items():
                if s in sev:
                    sev[s] += int(n or 0)
        return {"reviews": len(runs), "running": sum(r.get("status") in ("queued", "running") for r in runs),
                "completed": sum(r.get("status") == "completed" for r in runs), "failed": sum(r.get("status") == "failed" for r in runs),
                "findings_by_severity": sev, "tokens_used": sum(int(r.get("tokens_used") or 0) for r in runs)}


def _finding(x: dict) -> dict:
    """A finding as the dashboard stores it: only the fields it shows, each capped."""
    keep = ("file", "line_start", "line_end", "severity", "status", "title", "cwe", "owasp", "remediation", "scanner", "rule_id", "root_cause")
    out = {k: (str(x.get(k))[:600] if isinstance(x.get(k), str) else x.get(k)) for k in keep if x.get(k) is not None}
    c = x.get("confidence")
    if isinstance(c, dict):
        out["confidence"] = {"label": str(c.get("label", ""))[:20], "score": c.get("score"), "basis": str(c.get("basis", ""))[:200]}
    return out


# ---------------------------------------------------------------------------------------------------------------------------
# client side: what pr-check calls (never raises, never blocks the check)
# ---------------------------------------------------------------------------------------------------------------------------

class Reporter:
    """Sends events to a registry directory and/or a dashboard URL. Every failure is swallowed: the dashboard must never affect the review."""

    def __init__(self, key: str, directory: str | None = None, url: str | None = None, token: str | None = None, meta: dict | None = None):
        self.key, self.meta = key, meta or {}
        self.registry = Registry(directory) if directory else None
        self.url = (url or "").rstrip("/") or None
        self.token = token
        self.errors: list[str] = []

    @property
    def enabled(self) -> bool:
        return bool(self.registry or self.url)

    def send(self, kind: str, **fields) -> None:
        if not self.enabled:
            return
        event = {"event": kind, "key": self.key, **self.meta, **fields}
        try:
            if self.registry:
                self.registry.apply(event)
            if self.url:
                req = urllib.request.Request(f"{self.url}/api/events", data=json.dumps(event).encode("utf-8"), method="POST",
                                             headers={"Content-Type": "application/json", **({"Authorization": f"Bearer {self.token}"} if self.token else {})})
                urllib.request.urlopen(req, timeout=8).read()
        except Exception as e:                                  # noqa: BLE001 - advisory by design
            self.errors.append(f"{type(e).__name__}: {str(e)[:120]}")


def pr_meta_from_env(env=None) -> dict:
    """Pull request facts from the GitHub Actions environment (the event payload), if there is one."""
    env = os.environ if env is None else env
    meta: dict = {}
    if env.get("GITHUB_REPOSITORY"):
        meta["repo"] = env["GITHUB_REPOSITORY"]
    path = env.get("GITHUB_EVENT_PATH")
    if path and Path(path).is_file():
        try:
            ev = json.loads(Path(path).read_text(encoding="utf-8"))
            pr = ev.get("pull_request") or {}
            if pr:
                meta["pr"] = {"number": pr.get("number"), "title": pr.get("title"), "author": (pr.get("user") or {}).get("login"),
                              "url": pr.get("html_url"), "base": (pr.get("base") or {}).get("ref"), "head": (pr.get("head") or {}).get("ref"),
                              "sha": ((pr.get("head") or {}).get("sha") or "")[:8]}
        except (OSError, ValueError):
            pass
    return meta


def run_key(meta: dict, fallback: str, env=None) -> str:
    """The same key the workflow's first step uses, so its `start` and pr-check's later events meet in one record."""
    env = os.environ if env is None else env
    if env.get("REPOMAP_RUN_KEY"):
        return safe_key(env["REPOMAP_RUN_KEY"])
    pr = meta.get("pr") or {}
    if meta.get("repo") and pr.get("number"):
        return safe_key(f"{meta['repo']}#{pr['number']}@{pr.get('sha') or 'head'}")
    return safe_key(f"{fallback}#local@{time.strftime('%Y%m%d-%H%M%S')}")


# ---------------------------------------------------------------------------------------------------------------------------
# server
# ---------------------------------------------------------------------------------------------------------------------------

CSP = "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
REPORT_CSP = "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:"


def _same(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def make_handler(registry: Registry, admin_token: str | None, ingest_token: str | None):
    class Handler(BaseHTTPRequestHandler):
        server_version = "RepoMapDashboard"

        def log_message(self, fmt, *args):                      # no request logging: URLs may carry a login token
            pass

        # -- helpers --
        def _send(self, code: int, body: bytes, ctype: str, extra: dict | None = None) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, code: int, obj) -> None:
            self._send(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8", {"Content-Security-Policy": "default-src 'none'"})

        def _viewer_ok(self) -> bool:
            if not admin_token:
                return True
            c = cookies.SimpleCookie(self.headers.get("Cookie", ""))
            if "rm_token" in c and _same(c["rm_token"].value, admin_token):
                return True
            auth = self.headers.get("Authorization", "")
            return auth.startswith("Bearer ") and _same(auth[7:], admin_token)

        def _ingest_ok(self) -> bool:
            if not ingest_token:
                return True
            auth = self.headers.get("Authorization", "")
            return auth.startswith("Bearer ") and _same(auth[7:], ingest_token)

        # -- routes --
        def do_GET(self):                                       # noqa: N802
            u = urlparse(self.path)
            if u.path == "/login":
                tok = (parse_qs(u.query).get("token") or [""])[0]
                if admin_token and _same(tok, admin_token):
                    self._send(302, b"", "text/plain", {"Location": "/", "Set-Cookie": f"rm_token={tok}; HttpOnly; SameSite=Strict; Path=/"})
                else:
                    self._send(401, b"invalid token", "text/plain")
                return
            if not self._viewer_ok():
                self._send(401, b"Sign in: open /login?token=<admin token>", "text/plain")
                return
            if u.path == "/":
                self._send(200, PAGE.encode("utf-8"), "text/html; charset=utf-8", {"Content-Security-Policy": CSP})
            elif u.path == "/api/runs":
                self._json(200, {"stats": registry.stats(), "runs": registry.list()})
            elif u.path.startswith("/api/runs/"):
                rec = registry.get(unquote(u.path[len("/api/runs/"):]))
                self._json(200 if rec else 404, rec or {"error": "not found"})
            elif u.path.startswith("/report/"):
                p = registry.report_path(unquote(u.path[len("/report/"):]))
                if p:
                    self._send(200, p.read_bytes(), "text/html; charset=utf-8", {"Content-Security-Policy": REPORT_CSP})
                else:
                    self._send(404, b"no report", "text/plain")
            elif u.path == "/healthz":
                self._json(200, {"ok": True})
            else:
                self._send(404, b"not found", "text/plain")

        def do_POST(self):                                      # noqa: N802
            if urlparse(self.path).path != "/api/events":
                self._send(404, b"not found", "text/plain")
                return
            try:
                n = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                n = 0
            body = self.rfile.read(n) if 0 < n <= MAX_BODY else b""      # read the body before answering, or the client sees a reset instead of the status
            if not self._ingest_ok():
                self._json(401, {"error": "bad ingest token"})
                return
            if not 0 < n <= MAX_BODY:
                self._json(413 if n > MAX_BODY else 400, {"error": "body missing or too large"})
                return
            try:
                rec = registry.apply(json.loads(body.decode("utf-8")))
            except (ValueError, TypeError, AttributeError) as e:
                self._json(400, {"error": str(e)[:200]})
                return
            self._json(200, {"ok": True, "key": rec["key"], "status": rec["status"]})

    return Handler


def serve(directory: str | Path, host: str = "127.0.0.1", port: int = 8765, admin_token: str | None = None, ingest_token: str | None = None,
          ready=None) -> int:
    loopback = host in ("127.0.0.1", "localhost", "::1")
    if not loopback and not (admin_token and ingest_token):
        print("error: binding to a non-local address requires --admin-token and --ingest-token (or REPOMAP_DASHBOARD_ADMIN_TOKEN / _INGEST_TOKEN)")
        return 2
    registry = Registry(directory)
    httpd = ThreadingHTTPServer((host, port), make_handler(registry, admin_token, ingest_token))
    if ready:
        ready(httpd)
    shown = f"http://{host}:{httpd.server_address[1]}/"
    print(f"RepoMap dashboard: {shown}  (registry {Path(directory).resolve()})" + (f"  sign in once at {shown}login?token=<admin token>" if admin_token else ""))
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0
