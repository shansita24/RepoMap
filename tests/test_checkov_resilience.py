"""Checkov crashes on some machines inside its parallel runner (threads on macOS). RepoMap retries once sequentially, reports the
real error rather than the first warnings, and reads the JSON even when log lines precede it on stdout."""
import json
import subprocess
from types import SimpleNamespace

import pytest

from repomap.external import checkov as C

OK = json.dumps([{"check_type": "dockerfile", "results": {"failed_checks": []}, "summary": {"resource_count": 3}}])
WARN = "2026-12-16 10:12:00,046 [ThreadPoolEx] [WARNI]  An unsupported instruction IMPORT was used in /e2b/template.Dockerfile\n"


def fake_runs(monkeypatch, outcomes):
    calls = []

    def run(cmd, **kw):
        calls.append(kw.get("env"))
        rc, out, err = outcomes[len(calls) - 1]
        return SimpleNamespace(returncode=rc, stdout=out, stderr=err)
    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(C.shutil, "which", lambda b: "/bin/checkov")
    return calls


def test_a_crash_in_the_parallel_runner_is_retried_once_sequentially(monkeypatch, tmp_path):
    monkeypatch.delenv("CHECKOV_PARALLELIZATION_TYPE", raising=False)
    calls = fake_runs(monkeypatch, [(2, "", WARN * 50 + "Traceback ...\nBrokenPipeError: [Errno 32]\n"), (1, OK, WARN)])
    findings, rc, resources = C.CheckovScanner()._invoke(tmp_path, timeout=5, config=None)
    assert len(calls) == 2 and calls[0] is None and calls[1]["CHECKOV_PARALLELIZATION_TYPE"] == "none"
    assert rc == 1 and resources == 3


def test_when_both_runs_fail_the_error_names_the_failure_not_the_warnings(monkeypatch, tmp_path):
    monkeypatch.delenv("CHECKOV_PARALLELIZATION_TYPE", raising=False)
    err = WARN * 50 + "Traceback (most recent call last):\nRecursionError: maximum recursion depth exceeded\n"
    fake_runs(monkeypatch, [(2, "", err), (2, "", err)])
    with pytest.raises(RuntimeError) as e:
        C.CheckovScanner()._invoke(tmp_path, timeout=5, config=None)
    assert "RecursionError" in str(e.value) and "IMPORT" not in str(e.value) and "warning line(s) omitted" in str(e.value)


def test_json_after_log_lines_on_stdout_is_still_read(monkeypatch, tmp_path):
    calls = fake_runs(monkeypatch, [(1, "some log line\n" + OK, "")])
    _f, rc, resources = C.CheckovScanner()._invoke(tmp_path, timeout=5, config=None)
    assert len(calls) == 1 and resources == 3
