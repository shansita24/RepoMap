"""Checkov adapter — infrastructure-as-code misconfiguration + embedded-secret
scanning (Dockerfile, Terraform, Kubernetes, CloudFormation, Helm, ...).

Checkov auto-detects which frameworks are present and exits non-zero when it
finds failed checks (same convention as Bandit) — success is judged by "did
stdout parse as Checkov JSON", never by exit code. Its JSON output shape is
one dict when only one framework matched, or a list of them when several
did — both are normalized here into one findings list.

The open-source ruleset does not self-report a `severity` (confirmed by
running it directly — every check comes back `"severity": null`), so a
small fallback table stands in, same "modest, documented default" pattern
`bandit.py`/`gitleaks.py` already use for a vocabulary that doesn't map
cleanly onto RepoMap's own severity scale.

On Windows, `pip install checkov` puts a `checkov.CMD` shim on PATH, not a
`.exe` — `subprocess.run(["checkov", ...])` with `shell=False` fails with
`FileNotFoundError` for a bare `.cmd`/`.bat` name (confirmed live: the exact
same argv list succeeds once resolved to checkov.CMD's full path first, no
`shell=True` needed). `_invoke` resolves the binary via `shutil.which()`
before calling it for exactly this reason, rather than trusting the bare
name the way every other adapter here does.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

from ..discovery import _SKIP_DIRS
from ..model import Finding
from ..plan import VENDOR_DIRS
from .base import ExternalScanner, rel
from .normalize import CONFIDENCE_WORD, make_finding

#: one `--skip-path <name>` per directory, deliberately NOT a single
#: `|`-joined regex: a .cmd/.bat file (how `pip install checkov` puts it on
#: PATH on Windows) is always re-parsed by cmd.exe's own batch interpreter
#: regardless of how Python quoted the argv list, and cmd.exe treats an
#: unescaped `|` in that re-parsed line as an actual pipe -- confirmed live
#: ("'\.cache' is not recognized as an internal or external command", cmd.exe
#: trying to run `\.cache` as a program because the regex got split on `|`).
#: Plain per-directory flags have no metacharacter for it to misparse.
_SKIP_PATH_ARGS = [a for d in sorted(_SKIP_DIRS | VENDOR_DIRS)
                   for a in ("--skip-path", re.escape(d))]

#: checkov's own `check_type` -> RepoMap's correlation-category vocabulary.
#: "secrets" is the one check_type that should correlate/dedupe against
#: native + Gitleaks secret findings through the existing dedup pipeline;
#: everything else is a class of issue nothing else here detects.
_CATEGORY = {"secrets": "hardcoded-secret"}
_DEFAULT_CATEGORY = "infra-misconfig"

#: fallback only -- checkov's own `severity` field is used first when present.
_DEFAULT_SEVERITY = {"secrets": "high"}
_FALLBACK_SEVERITY = "medium"

_SEV_WORD = {"critical": "critical", "high": "high", "medium": "medium",
            "low": "low", "info": "low"}


def _parse_json(stdout: str):
    """checkov's JSON, also when log lines were printed before it on stdout."""
    try:
        return json.loads(stdout)
    except ValueError:
        pass
    for start in (stdout.find("\n["), stdout.find("\n{")):
        if start >= 0:
            try:
                return json.loads(stdout[start + 1:])
            except ValueError:
                continue
    return None


def _error_text(stderr: str) -> str:
    """The part of checkov's stderr that says what failed: its last non-warning lines, not the first 300 characters of warnings."""
    lines = [ln for ln in (stderr or "").splitlines() if ln.strip() and "[WARNI]" not in ln and " WARNING " not in ln]
    warnings = sum(1 for ln in (stderr or "").splitlines() if "[WARNI]" in ln or " WARNING " in ln)
    tail = "\n".join(lines[-12:])[-900:] if lines else "no error text (only warnings)"
    return tail + (f" [{warnings} warning line(s) omitted]" if warnings else "")


class CheckovScanner(ExternalScanner):
    name = "checkov"
    binary = "checkov"

    def _invoke(self, repo: Path, *, timeout: int,
               config: str | None) -> tuple[list[Finding], int | None, int | None]:
        # resolved full path, not the bare name -- see module docstring
        # (a bare "checkov" fails on Windows, where it's a .CMD shim)
        binary = shutil.which(self.binary) or self.binary
        # "-d ." (relative), not "-d <absolute repo path>" -- confirmed live:
        # passing checkov the SAME absolute path as both `-d` and `cwd`
        # makes it silently return a zero-resource summary (no error, no
        # crash, exit 0) instead of scanning anything; "-d ." with a
        # matching `cwd` scans correctly. Root cause not confirmed inside
        # checkov itself, but the workaround is confirmed reproducible.
        cmd = [binary, "-d", ".", "-o", "json", "--quiet", "--compact",
              *_SKIP_PATH_ARGS]
        # checkov internally computes os.path.relpath(file, root) against
        # the process's *working directory* on some code paths -- on
        # Windows that raises ValueError when cwd and repo are on different
        # drive letters (confirmed live: identical command, only `cwd`
        # differs). Running with cwd=repo sidesteps it entirely.
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                              cwd=str(repo))
        data = _parse_json(proc.stdout)
        if data is None and proc.returncode not in (0, 1) and not os.environ.get("CHECKOV_PARALLELIZATION_TYPE"):
            # checkov's parallel runner (threads on macOS and Windows, fork on Linux) can crash on a large repository; one
            # sequential retry costs time, not coverage
            env = {**os.environ, "CHECKOV_PARALLELIZATION_TYPE": "none"}
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=str(repo), env=env)
            data = _parse_json(proc.stdout)
        if data is None:
            if proc.returncode not in (0, 1):
                raise RuntimeError(_error_text(proc.stderr))
            return [], proc.returncode, None
        blocks = data if isinstance(data, list) else [data]
        findings: list[Finding] = []
        resources = 0
        for block in blocks:
            check_type = block.get("check_type", "unknown")
            for r in block.get("results", {}).get("failed_checks", []):
                findings.append(_to_finding(repo, check_type, r))
            # resource_count lives under "summary" on a normal per-framework
            # block, but at the TOP level on the "summary-only" fallback
            # shape checkov returns when nothing matched any framework at
            # all (the exact shape the -d <absolute path> bug produced) --
            # check both, confirmed live against real output of each shape.
            resources += block.get("summary", {}).get("resource_count",
                                                       block.get("resource_count", 0)) or 0
        return findings, proc.returncode, resources


def _to_finding(repo: Path, check_type: str, r: dict) -> Finding:
    check_id = r.get("check_id", "CKV_UNKNOWN")
    abs_path = r.get("file_abs_path") or r.get("file_path", "")
    file = rel(repo, abs_path)
    line_range = r.get("file_line_range") or [1, 1]
    line = int(line_range[0])
    category = _CATEGORY.get(check_type, _DEFAULT_CATEGORY)
    severity = _SEV_WORD.get((r.get("severity") or "").lower()) \
        or _DEFAULT_SEVERITY.get(check_type, _FALLBACK_SEVERITY)
    name = r.get("check_name", check_id)
    resource = r.get("resource", "")
    return make_finding(
        engine="checkov", rule_id=check_id, category=category,
        # checkov reports no confidence of its own -- "medium" on the
        # shared engine-confidence scale (normalize.CONFIDENCE_WORD),
        # same as every other engine's un-graded pattern match.
        title=name, severity=severity, confidence=CONFIDENCE_WORD["medium"],
        file=file, line=line, language=check_type,
        message=f"{name} ({resource})" if resource else name,
        evidence=[f"{file}:{line} — {check_id}: {name}"],
        reasoning=f"Checkov {check_id} ({check_type} framework) — an infrastructure-"
                 "config check, not a traced data-flow.",
        remediation=r.get("guideline") or "",
    )
