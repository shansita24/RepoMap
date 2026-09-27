"""Repository hygiene — files that shouldn't be tracked at all, as opposed
to a vulnerability *in* tracked source.

Distinct from every other module in `security*.py`: this isn't a code-
pattern or data-flow question, it's "what does `git ls-files` say is
committed." A manual review of a real repo (OWASP PromptMe) flagged exactly
this class of problem twice, independent of any code-level finding:

- **Compiled bytecode committed** (`.pyc`/`__pycache__`, `.class`, `.pyo`):
  GitHub renders it as an unreadable binary diff, so a reviewer can't
  meaningfully inspect a change to it — a real review-evasion channel in
  a repo whose subject is security review. `.gitignore` listing these
  patterns makes the tree *look* clean without untracking files already
  committed, which actively disguises the problem rather than fixing it.
- **A populated database file committed** (`.db`/`.sqlite`/`.sqlite3`):
  unreviewable in a pull request the same way, and — separately — a schema
  drift trap: most ORM setups only create *missing* tables, never
  reconcile an existing tracked file against a changed schema.
- **OS-metadata noise** (`.DS_Store`, `Thumbs.db`): near-zero risk on its
  own, but trivial to also catch here and it's the same "shouldn't be
  tracked" question.

Deliberately not attempted here: `.env`/`.pem`/credential-shaped files —
that's `secrets.py`'s (content-aware) and `history_secrets.py`'s (git-log)
job; this module only asks "is this kind of *file* tracked," never reads
file content.
"""
from __future__ import annotations

import posixpath
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .model import Finding

_COMPILED_EXT = (".pyc", ".pyo", ".class")
_DB_EXT = (".db", ".sqlite", ".sqlite3")
_OS_NOISE = ("Thumbs.db",)   # .DS_Store handled by suffix-free name match below

_TIMEOUT = 30


@dataclass
class HygieneScanDiagnostic:
    ran: bool = False
    error: str | None = None
    files_scanned: int = 0
    findings: int = 0


def scan(repo: Path) -> tuple[list[Finding], HygieneScanDiagnostic]:
    diag = HygieneScanDiagnostic()
    if not (repo / ".git").exists():
        diag.error = "not a git repository — hygiene scanning needs a real .git directory"
        return [], diag

    try:
        proc = subprocess.run(["git", "ls-files"], cwd=str(repo), capture_output=True,
                              text=True, timeout=_TIMEOUT)
    except (subprocess.SubprocessError, OSError) as e:
        diag.error = f"git ls-files failed: {e}"
        return [], diag
    if proc.returncode != 0:
        diag.error = (proc.stderr or "git ls-files failed")[:300]
        return [], diag

    diag.ran = True
    tracked = [p for p in proc.stdout.splitlines() if p]
    diag.files_scanned = len(tracked)

    findings: list[Finding] = []
    pycache_dirs_seen: set[str] = set()
    for path in tracked:
        name = posixpath.basename(path)
        if name.endswith(_COMPILED_EXT):
            parent = posixpath.dirname(path)
            in_pycache = "__pycache__" in path.split("/")
            if in_pycache and parent in pycache_dirs_seen:
                continue   # one finding per __pycache__ directory, not per file
            if in_pycache:
                pycache_dirs_seen.add(parent)
            findings.append(_bytecode_finding(path))
        elif name.endswith(_DB_EXT):
            findings.append(_db_finding(path))
        elif name in _OS_NOISE or name == ".DS_Store":
            findings.append(_os_noise_finding(path))

    diag.findings = len(findings)
    return findings, diag


def _bytecode_finding(path: str) -> Finding:
    in_pycache = "__pycache__" in path.split("/")
    location = posixpath.dirname(path) if in_pycache else path
    return Finding(
        rule_id="compiled-bytecode-committed", category="repo-hygiene",
        title="Compiled bytecode committed to the repository",
        severity="medium", confidence=0.7, cwe="CWE-1104",
        owasp="A08:2021-Software and Data Integrity Failures",
        file=location, line=1, language="",
        message=f"{'A __pycache__ directory' if in_pycache else 'A compiled file'} "
               f"is tracked in git ({location}).",
        reasoning="`git ls-files` lists this as tracked. GitHub renders a change to "
                 "compiled bytecode as an unreadable binary diff, so a reviewer can't "
                 "meaningfully inspect it — an unreviewable code-change channel.",
        remediation="`git rm -r --cached` this path and commit the removal; add "
                   "`__pycache__/`, `*.pyc`, `*.class` to `.gitignore` (a `.gitignore` "
                   "entry alone does not untrack an already-committed file).",
        impact="A change to this file merges without any reviewer being able to see "
              "what it actually does — in a security-sensitive repository, that's an "
              "unreviewable code-injection channel, not just clutter.",
        nist="PS.1", mitre=None,
        evidence=[f"{path} — tracked by git, compiled/binary"],
    ).finalize()


def _db_finding(path: str) -> Finding:
    return Finding(
        rule_id="database-file-committed", category="repo-hygiene",
        title="Database file committed to the repository",
        severity="low", confidence=0.6, cwe="CWE-1188",
        owasp="A05:2021-Security Misconfiguration",
        file=path, line=1, language="",
        message=f"A database file is tracked in git ({path}).",
        reasoning="`git ls-files` lists this as tracked. A binary `.db`/`.sqlite` file "
                 "renders as an unreadable diff in a pull request, and most ORM setups "
                 "only create *missing* tables at startup — an existing tracked file "
                 "with a changed schema silently drifts out of sync rather than failing "
                 "loudly.",
        remediation="Delete the tracked database file, add its extension to "
                   "`.gitignore`, and seed it from a small, reviewable script or fixture "
                   "invoked at first start instead.",
        impact="Any data baked into the committed file (accounts, fixture rows, "
              "whatever seeded it) ships to everyone who clones the repository and is "
              "unreviewable in a diff the same way compiled bytecode is.",
        nist="PS.1", mitre=None,
        evidence=[f"{path} — tracked by git, binary database file"],
    ).finalize()


def _os_noise_finding(path: str) -> Finding:
    return Finding(
        rule_id="os-metadata-committed", category="repo-hygiene",
        title="OS metadata file committed to the repository",
        severity="info", confidence=0.5, cwe=None, owasp=None,
        file=path, line=1, language="",
        message=f"An OS-generated metadata file is tracked in git ({path}).",
        reasoning="`git ls-files` lists this as tracked — near-zero risk on its own, "
                 "but the same 'shouldn't be tracked' question as the other findings "
                 "in this category.",
        remediation="`git rm --cached` this file and add it to `.gitignore`.",
        impact="Repository noise; no direct security impact.",
        nist=None, mitre=None,
        evidence=[f"{path} — tracked by git"],
    ).finalize()
