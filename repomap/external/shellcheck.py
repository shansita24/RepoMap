"""ShellCheck adapter: shell scripts (CI steps, entrypoints, install scripts).

Local only, no network. Shell scripts are found from RepoMap's git-aware file list: `*.sh`, `*.bash`, `*.ksh`, and files with a shell
shebang. Only errors and warnings are reported (style notes, and info notes outside the mapped codes, are not security leads). The codes that most often matter for security
(word splitting and globbing of unquoted variables, `eval`, `cd` without a failure check before a destructive command) are mapped to a
correlation category; the rest are reported as `shell` defects.

`shellcheck_command` and `parse_shellcheck` are shared with the triage pipeline (triage/scanners.py)."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

from ..model import Finding
from .base import ExternalScanner
from .normalize import make_finding

_CHUNK = 300
_SHELLS = ("#!/bin/sh", "#!/bin/bash", "#!/usr/bin/env bash", "#!/usr/bin/env sh", "#!/bin/ksh", "#!/bin/dash", "#!/usr/bin/env zsh")
_SEV = {"error": "medium", "warning": "low", "info": "low"}
#: ShellCheck code -> (correlation category, CWE)
CODES = {
    2086: ("command-injection", "CWE-78"),        # unquoted variable: word splitting / globbing
    2046: ("command-injection", "CWE-78"),        # unquoted command substitution
    2048: ("command-injection", "CWE-78"),        # unquoted "$@"
    2068: ("command-injection", "CWE-78"),
    2294: ("code-injection", "CWE-95"),           # eval of an array
    2091: ("code-injection", "CWE-95"),           # executing a command's output
    2115: ("path-traversal", "CWE-73"),           # rm -rf "$VAR/" with a possibly empty variable
    2164: ("configuration", "CWE-252"),           # cd without || exit
    2155: ("configuration", "CWE-252"),           # declare and assign hides the exit status
    2216: ("configuration", "CWE-252"),
}


def shell_files(repo: Path, tracked: list[str] | None = None) -> list[str]:
    if tracked is None:
        from ..rulekit import tracked_files
        tracked = tracked_files(repo)
    out = []
    for rel in tracked:
        low = rel.lower()
        if low.endswith((".sh", ".bash", ".ksh")):
            out.append(rel)
            continue
        if "." in Path(rel).name or low.startswith(("node_modules/", "vendor/")):
            continue
        try:
            with open(repo / rel, "rb") as fh:
                head = fh.read(40).decode("utf-8", "replace")
        except OSError:
            continue
        if head.startswith(_SHELLS):
            out.append(rel)
    return out


def shellcheck_command(files: list[str]) -> list[str]:
    return ["shellcheck", "--format=json1", "--severity=info", "--external-sources", *files]


def parse_shellcheck(doc: dict | list) -> list[dict]:
    """json1 is {"comments": [...]}; the older json format is a bare list. Errors and warnings are kept, and info notes only for the codes
    in CODES (ShellCheck rates SC2086, the unquoted variable, as info)."""
    items = doc.get("comments", []) if isinstance(doc, dict) else doc
    return [c for c in items if isinstance(c, dict) and (c.get("level") in ("error", "warning")
                                                         or (c.get("level") == "info" and int(c.get("code") or 0) in CODES))]


class ShellCheckScanner(ExternalScanner):
    name = "shellcheck"
    binary = "shellcheck"

    def _invoke(self, repo: Path, *, timeout: int, config: str | None) -> tuple[list[Finding], int | None, int | None]:
        files = shell_files(repo)
        if not files:
            return [], 0, None
        found: list[Finding] = []
        code = 0
        for i in range(0, len(files), _CHUNK):
            chunk = files[i:i + _CHUNK]
            proc = subprocess.run(shellcheck_command(chunk), capture_output=True, text=True, timeout=timeout, cwd=str(repo))
            try:
                doc = json.loads(proc.stdout or "{}")
            except ValueError:
                raise RuntimeError(f"shellcheck produced no JSON (exit {proc.returncode}): {(proc.stderr or 'no output').strip()[-300:]}")
            code = proc.returncode
            for c in parse_shellcheck(doc):
                cat, cwe = CODES.get(int(c.get("code") or 0), ("shell", None))
                rule = f"SC{c.get('code')}"
                found.append(make_finding(
                    engine="shellcheck", rule_id=rule, category=cat, title=f"ShellCheck {rule}",
                    severity=_SEV[c["level"]], confidence=0.6 if c["level"] == "error" else 0.45,
                    file=str(c.get("file", "")).lstrip("./"), line=int(c.get("line") or 1), language="shell",
                    message=str(c.get("message", ""))[:300], cwe=cwe,
                    reasoning=f"ShellCheck {rule} ({c['level']}). See https://www.shellcheck.net/wiki/{rule}."))
        return found, code, len(files)
