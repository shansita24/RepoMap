"""Smoke test of every `repomap` command on a small git repository with a base commit and a pull-request commit.

    python -m evaluation.smoke_cli [--keep] [--installed]

--installed runs the INSTALLED package (from a scratch directory, without this checkout on the path), so data files a wheel
would leave out are caught.

Each command must exit with an expected code and print no Python traceback. Commands that need a model run without one
(their deterministic path); servers are checked through `--help`. Prints one line per command and exits 1 if any failed.
Used as a release gate (docs/release.md)."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

BASE = {
    "app/__init__.py": "",
    "app/routes.py": textwrap.dedent('''
        from flask import Flask, request
        from flask_login import login_required

        from app import store

        app = Flask(__name__)


        @app.post("/users/<int:uid>/delete")
        @login_required
        def delete_user(uid):
            store.delete_user(uid)
            return "deleted"


        @app.get("/report")
        def report():
            return store.report(request.args.get("name"))
    ''').lstrip(),
    "app/store.py": textwrap.dedent('''
        import sqlite3


        def _conn():
            return sqlite3.connect("x.db")


        def delete_user(uid):
            _conn().execute("DELETE FROM users WHERE id = ?", (uid,))


        def report(name):
            return _conn().execute(f"SELECT * FROM orders WHERE customer = '{name}'").fetchall()
    ''').lstrip(),
    "requirements.txt": "flask==3.0.0\n",
}
HEAD_EXTRA = {
    "app/fetch.py": textwrap.dedent('''
        import requests
        from flask import request

        from app.routes import app


        @app.get("/preview")
        def preview():
            return requests.get(request.args.get("url"), timeout=5).text
    ''').lstrip(),
}


def git(repo: Path, *a: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *a], capture_output=True, text=True, check=True).stdout.strip()


def build(root: Path) -> tuple[Path, str]:
    repo = root / "repo"
    for rel, body in BASE.items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(body, encoding="utf-8")
    git(repo, "init", "-q", "-b", "main")
    git(repo, "config", "user.email", "smoke@example.invalid")
    git(repo, "config", "user.name", "smoke")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "base")
    base = git(repo, "rev-parse", "HEAD")
    git(repo, "checkout", "-q", "-b", "pr")
    routes = (repo / "app/routes.py").read_text(encoding="utf-8").replace("@login_required\n", "")
    (repo / "app/routes.py").write_text(routes, encoding="utf-8")
    for rel, body in HEAD_EXTRA.items():
        (repo / rel).write_text(body, encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "pull request")
    return repo, base


def main() -> int:
    keep, installed = "--keep" in sys.argv, "--installed" in sys.argv
    root = Path(tempfile.mkdtemp(prefix="repomap-smoke-"))
    repo, base = build(root)
    out = root / "out"
    env = {k: v for k, v in os.environ.items() if not k.endswith(("_API_KEY", "_API_TOKEN")) and not k.startswith("REPOMAP_LLM_")}
    if installed:
        env.pop("PYTHONPATH", None)
    else:
        env["PYTHONPATH"] = str(ROOT)
    cwd = str(root) if installed else str(ROOT)
    for k in ("GITHUB_ACTIONS", "GITHUB_BASE_REF", "GITHUB_STEP_SUMMARY"):
        env.pop(k, None)
    R, O = str(repo), str(out)
    # (name, argv, accepted exit codes)
    cases = [
        ("version", ["--version"], {0}),
        ("plan", ["plan", R], {0}),
        ("analyze", ["analyze", R, "-o", f"{O}/analyze", "-q"], {0}),
        ("security", ["security", R, "-o", f"{O}/security", "-q"], {0}),
        ("security --history", ["security", R, "--history", "-o", f"{O}/history", "-q"], {0}),
        ("findings", ["findings", R], {0}),
        ("attack-surface", ["attack-surface", R], {0}),
        ("dependencies", ["dependencies", R], {0}),
        ("trace", ["trace", R, "request.args", "execute"], {0, 1}),
        ("ask", ["ask", R, "which endpoints take user input?"], {0}),
        ("investigate", ["investigate", R, "find injection"], {0}),
        ("investigation (none)", ["investigation", "does-not-exist", "--repo", R], {0, 1, 2}),
        ("status", ["status", R], {0}),
        ("languages", ["languages", R], {0}),
        ("symbols", ["symbols", R], {0}),
        ("graph", ["graph", R], {0}),
        ("ci --scope new", ["ci", R, "--base", base, "--scope", "new", "--cache-dir", f"{O}/ci-new", "-q"], {0}),
        ("ci --scope slice", ["ci", R, "--base", base, "--scope", "slice", "--cache-dir", f"{O}/ci-slice", "-q"], {0}),
        ("ci --scope files", ["ci", R, "--base", base, "--scope", "files", "--cache-dir", f"{O}/ci-files", "-q"], {0}),
        ("ci --fail-on high", ["ci", R, "--base", base, "--fail-on", "high", "--cache-dir", f"{O}/ci-fail", "-q"], {1}),
        ("ci --sarif", ["ci", R, "--base", base, "--sarif", f"{O}/ci.sarif", "--cache-dir", f"{O}/ci-sarif", "-q"], {0}),
        ("pr-check (no models)", ["pr-check", R, "--base", base, "-o", f"{O}/pr"], {0}),
        ("pr-check --scope slice (no models)", ["pr-check", R, "--base", base, "--scope", "slice", "-o", f"{O}/pr-slice"], {0}),
        ("preflight", ["preflight"], {0, 1}),
        ("workspace --help", ["workspace", "--help"], {0}),
        ("eval --help", ["eval", "--help"], {0}),
        ("triage --help", ["triage", "--help"], {0}),
        ("benchmark --help", ["benchmark", "--help"], {0}),
        ("serve --help", ["serve", "--help"], {0}),
        ("dashboard --help", ["dashboard", "--help"], {0}),
        ("recall (no memory index)", ["recall", R, "sql"], {0, 1, 2}),
        ("clean", ["clean", R], {0}),
    ]
    failed = 0
    for name, argv, ok in cases:
        t = time.time()
        r = subprocess.run([sys.executable, "-m", "repomap", *argv], capture_output=True, text=True, encoding="utf-8", errors="replace",
                           env=env, cwd=cwd, timeout=900)
        tb = "Traceback (most recent call last)" in (r.stderr + r.stdout)
        good = r.returncode in ok and not tb
        failed += not good
        print(f"{'ok  ' if good else 'FAIL'} {name:<38} exit {r.returncode} ({time.time() - t:.1f}s)" + ("  TRACEBACK" if tb else ""))
        if not good:
            print(textwrap.indent((r.stderr or r.stdout)[-1500:], "      "))
    # outputs a CI integration depends on
    for f in ("ci-new/ci.json", "ci-slice/ci.json", "ci.sarif", "pr/pr-comment.md", "pr-slice/pr-comment.md", "security/security.json"):
        exists = (out / f).is_file()
        failed += not exists
        print(f"{'ok  ' if exists else 'FAIL'} output {f}")
    if installed:
        probe = subprocess.run([sys.executable, "-c", "import repomap; print(repomap.__file__)"], capture_output=True, text=True, env=env, cwd=cwd)
        inside = str(ROOT).lower() in probe.stdout.lower()
        failed += inside
        print(f"{'FAIL' if inside else 'ok  '} ran the installed package: {probe.stdout.strip()}")
    if not keep:
        shutil.rmtree(root, ignore_errors=True)
    else:
        print(f"kept {root}")
    print(f"\n{'ALL PASSED' if not failed else f'{failed} FAILED'}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
