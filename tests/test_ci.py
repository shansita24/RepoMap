import subprocess
import textwrap
from pathlib import Path

from repomap.ci import filter_findings_to_changed, format_annotations, render_step_summary
from repomap.cli import main


def _w(root: Path, rel: str, body: str) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(textwrap.dedent(body), encoding="utf-8")


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True,
                   capture_output=True, text=True)


def _init_git_repo(repo: Path) -> str:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "test")
    _w(repo, "safe.py", "def f():\n    return 1\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "initial")
    base = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"],
                          capture_output=True, text=True, check=True).stdout.strip()
    return base


def _finding(**over) -> dict:
    base = {
        "rule_id": "sqli", "title": "SQL injection", "severity": "high", "confidence": 0.7,
        "cwe": "CWE-89", "owasp": "A03:2021-Injection", "file": "a.py", "line": 1,
        "language": "python", "message": "SQL injection", "evidence": [], "reasoning": "",
        "endpoint": None, "source": None, "sink": None, "flow_id": None, "remediation": "",
        "impact": "", "nist": None, "mitre": None, "related_tests": [],
        "validation": "not-run", "status": "reported", "category": None,
        "engines": ["repomap"], "id": "find-1", "band": "high",
    }
    base.update(over)
    return base


_FINDINGS = [
    _finding(),
    _finding(file="b.py", line=2, rule_id="weak-crypto", title="Weak crypto",
             severity="medium", confidence=0.5, message="Weak crypto", cwe="CWE-327",
             owasp="A02:2021-Cryptographic Failures", band="medium", id="find-2"),
]


def test_filter_findings_to_changed():
    kept = filter_findings_to_changed({"findings": _FINDINGS}, {"a.py"})
    assert [f["rule_id"] for f in kept] == ["sqli"]

    none_changed = filter_findings_to_changed({"findings": _FINDINGS}, set())
    assert none_changed == []


def test_format_annotations_levels_and_escaping():
    findings = [
        {**_FINDINGS[0], "message": "100% bad % data"},
        {**_FINDINGS[1], "severity": "low"},
    ]
    lines = format_annotations(findings)
    assert lines[0].startswith("::error file=a.py,line=1,")
    assert "100%25 bad %25 data" in lines[0]
    assert lines[1].startswith("::warning file=b.py,line=2,")


def test_render_step_summary_empty_and_nonempty():
    empty = render_step_summary({"findings": []}, [], "main", [])
    assert "No findings" in empty

    full = render_step_summary({"findings": _FINDINGS}, _FINDINGS, "main", ["a.py", "b.py"])
    assert "2 finding(s)" in full
    assert "sqli" in full and "weak-crypto" in full


def test_ci_command_end_to_end(tmp_path: Path):
    repo = tmp_path / "repo"
    base = _init_git_repo(repo)

    # a changed file introducing a command-injection-shaped sink
    _w(repo, "danger.py", """
        import subprocess, sys

        def run(cmd):
            subprocess.run(cmd, shell=True)

        def handler(request):
            user_cmd = request.args.get("cmd")
            run(user_cmd)
    """)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "add danger")

    cache = tmp_path / "cache"
    summary = tmp_path / "summary.md"
    rc = main(["ci", str(repo), "--cache-dir", str(cache), "--base", base,
              "--step-summary", str(summary), "-q"])

    assert rc == 0
    assert (cache / "ci.json").exists()
    assert summary.exists()
    assert "changed" in summary.read_text(encoding="utf-8").lower()


def test_ci_fail_on_gates_exit_code(tmp_path: Path):
    repo = tmp_path / "repo"
    base = _init_git_repo(repo)
    _w(repo, "danger.py", """
        import subprocess

        def handler(request):
            cmd = request.args.get("cmd")
            subprocess.run(cmd, shell=True)
    """)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "add danger")

    cache = tmp_path / "cache"
    rc_advisory = main(["ci", str(repo), "--cache-dir", str(cache), "--base", base, "-q"])
    assert rc_advisory == 0  # advisory by default regardless of findings

    rc_blocking = main(["ci", str(repo), "--cache-dir", str(cache), "--base", base,
                        "--fail-on", "low", "-q"])
    assert rc_blocking == 1


def test_ci_post_comment_skips_advisory_without_credentials(tmp_path, monkeypatch, capsys):
    # no GITHUB_TOKEN / GITHUB_REPOSITORY / GITHUB_REF / --pr-number anywhere
    # -- --post-comment must not crash `ci`, just skip with a clear message
    for var in ("GITHUB_TOKEN", "GITHUB_REPOSITORY", "GITHUB_REF"):
        monkeypatch.delenv(var, raising=False)
    repo = tmp_path / "repo"
    base = _init_git_repo(repo)
    _w(repo, "app.py", "x = 1\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "init")

    rc = main(["ci", str(repo), "--cache-dir", str(tmp_path / "cache"), "--base", base,
              "--post-comment", "-q"])
    assert rc == 0   # still advisory -- the missing credentials don't fail the run
    assert "skipped" in capsys.readouterr().err


def test_ci_post_comment_posts_when_credentials_resolve(tmp_path, monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "tok_abc")
    calls = []
    monkeypatch.setattr("repomap.github.upsert_pr_comment",
                        lambda *a, **kw: (calls.append((a, kw)), (True, "posted (HTTP 201)"))[1])

    repo = tmp_path / "repo"
    base = _init_git_repo(repo)
    _w(repo, "app.py", "x = 1\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "init")

    rc = main(["ci", str(repo), "--cache-dir", str(tmp_path / "cache"), "--base", base,
              "--post-comment", "--pr-number", "7", "--repo-slug", "acme/widgets", "-q"])
    assert rc == 0
    assert len(calls) == 1
    args, _ = calls[0]
    assert args[0] == "acme/widgets" and args[1] == 7 and args[3] == "tok_abc"
