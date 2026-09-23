"""Git-*history* secret scanning — the layer `secrets.py` structurally cannot
provide.

Every other secret-detection path in RepoMap (native `secrets.py`, the
Gitleaks adapter with `--no-git`) only ever looks at the current working
tree. A credential committed once and later deleted is invisible to all of
them: the file is gone from HEAD, so there is nothing left to scan. This is
not a bug in those modules — it is a documented boundary (see
docs/limitations.md) — but it is a real, exploitable gap: cloning the
repository still hands out the blob from whatever commit added it, forever,
regardless of what HEAD looks like today.

This module closes that gap with a **targeted**, bounded git-history scan:

1. Walk `git log --all --diff-filter=A` for files whose *path* looks like it
   could carry a credential (`.env`, `*.pem`, `*credential*`, `*secret*`,
   `*config*.json`, private-key/keystore extensions, ...) — mirroring the
   exact technique a human reviewer uses (`git log --diff-filter=A -- '*.env'`
   etc.), not a full-history byte scan of every blob ever committed.
2. For each match, run the *same* regex+entropy scanner `secrets.py` already
   uses (so the vocabulary of what counts as a secret stays in one place)
   against that historical blob's content.
3. Skip anything that's byte-identical to what's at HEAD today — that's
   already covered by the live working-tree scan; this module's whole job is
   the part that scan can't see.

Deliberately NOT implemented here: a full-history scan of every blob ever
committed (`--full-history`/every added+modified path, not just
credential-shaped filenames). That's a real, larger follow-up — see
docs/limitations.md — traded off here for bounded, predictable runtime on
an arbitrary repo.
"""
from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .model import Finding
from .secrets import scan_file as _scan_content

#: filename/path shapes worth the cost of scanning their full git history —
#: the same targeted technique a human reviewer uses (`git log --diff-filter=A
#: -- '*.env'`), not every file ever committed. Being broad here only costs
#: scan time (the content-level regex+entropy check in secrets.py is the
#: real filter) — never a source of false findings on its own.
_SENSITIVE_PATH = re.compile(
    r"(?i)(^|[/\\])("
    r"\.env(\.[^/\\]*)?|"
    r"[^/\\]*\.(pem|key|p12|pfx|jks|keystore)|"
    r"id_(rsa|dsa|ecdsa|ed25519)|"
    r"[^/\\]*(credential|secret)[^/\\]*|"
    r"[^/\\]*config[^/\\]*\.json"
    r")$"
)

#: bounds so an arbitrary repo's full history never makes this unbounded —
#: consistent with every external scanner's own timeout/never-fatal contract.
_MAX_CANDIDATES = 500
_TIMEOUT = 60


@dataclass
class HistoryScanDiagnostic:
    ran: bool = False
    error: str | None = None
    commits_with_added_sensitive_paths: int = 0
    candidates_scanned: int = 0
    findings: int = 0


def scan(repo: Path, *, timeout: int = _TIMEOUT) -> tuple[list[Finding], HistoryScanDiagnostic]:
    diag = HistoryScanDiagnostic()
    if not (repo / ".git").exists():
        diag.error = "not a git repository — history scanning needs a real .git directory"
        return [], diag

    try:
        added = _added_sensitive_paths(repo, timeout=timeout)
    except (subprocess.SubprocessError, OSError) as e:
        diag.error = f"git history walk failed: {e}"
        return [], diag

    diag.ran = True
    diag.commits_with_added_sensitive_paths = len(added)

    findings: list[Finding] = []
    seen: set[tuple[str, str, str]] = set()   # (path, kind, evidence) already reported
    scanned = 0
    for commit, path in added:
        if scanned >= _MAX_CANDIDATES:
            break
        scanned += 1
        content = _show(repo, commit, path, timeout=timeout)
        if content is None:
            continue
        for secret in _scan_content(path, content):
            key = (path, secret.kind, secret.evidence)
            if key in seen:
                continue
            seen.add(key)
            if _already_visible_at_head(repo, path, secret.kind, secret.evidence, timeout=timeout):
                continue
            findings.append(_to_finding(repo, commit, path, secret, timeout=timeout))

    diag.candidates_scanned = scanned
    diag.findings = len(findings)
    return findings, diag


def _run(repo: Path, args: list[str], *, timeout: int) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], cwd=str(repo), capture_output=True,
                          timeout=timeout)


def _added_sensitive_paths(repo: Path, *, timeout: int) -> list[tuple[str, str]]:
    """(commit, path) pairs for every "A" (added) event across all branches,
    oldest-first, restricted to sensitive-looking paths. Oldest-first so a
    path added, deleted, then re-added under the same name keeps the
    earliest introduction as "first seen" once findings are deduped."""
    proc = _run(repo, ["log", "--all", "--diff-filter=A", "--name-status",
                       "--reverse", "--pretty=format:COMMIT %H"], timeout=timeout)
    if proc.returncode != 0:
        return []
    out: list[tuple[str, str]] = []
    commit = None
    for raw in proc.stdout.decode("utf-8", "replace").splitlines():
        if raw.startswith("COMMIT "):
            commit = raw[len("COMMIT "):].strip()
            continue
        if not raw.startswith("A\t") or commit is None:
            continue
        path = raw[2:].strip()
        if _SENSITIVE_PATH.search(path):
            out.append((commit, path))
        if len(out) >= _MAX_CANDIDATES:
            break
    return out


def _show(repo: Path, commit: str, path: str, *, timeout: int) -> bytes | None:
    proc = _run(repo, ["show", f"{commit}:{path}"], timeout=timeout)
    if proc.returncode != 0:
        return None
    return proc.stdout


def _already_visible_at_head(repo: Path, path: str, kind: str, evidence: str,
                             *, timeout: int) -> bool:
    """True when this exact secret is also findable by scanning HEAD's
    working-tree content — i.e. the live secrets scan already reports it, so
    reporting it again from history would just be noise. A file that's been
    deleted, renamed, or edited to no longer contain this secret is NOT
    "already visible" — that's exactly the case this module exists for."""
    head = _show(repo, "HEAD", path, timeout=timeout)
    if head is None:
        return False
    return any(s.kind == kind and s.evidence == evidence for s in _scan_content(path, head))


def _to_finding(repo: Path, commit: str, path: str, secret, *, timeout: int) -> Finding:
    still_tracked = _run(repo, ["cat-file", "-e", f"HEAD:{path}"], timeout=timeout).returncode == 0
    status = "still tracked at HEAD (content since changed)" if still_tracked else "deleted since"
    short = commit[:12]
    return Finding(
        rule_id="secret-in-history", category="hardcoded-secret",
        title="Credential exposed in git history",
        severity="critical", confidence=round(min(0.95, 0.55 + secret.entropy / 12), 3),
        cwe="CWE-798", owasp="A07:2021-Identification and Authentication Failures",
        file=path, line=secret.line, language="",
        message=f"A {secret.kind} was committed at {short} and is reachable from any clone "
                f"even though it is {status}.",
        reasoning="Regex + entropy match on a credential-shaped literal, found by walking "
                 "`git log --all --diff-filter=A` for credential-shaped paths — the working "
                 "tree does not and cannot show this; see docs/limitations.md.",
        remediation="Rotate this credential immediately — it is already disclosed to anyone "
                   "holding a clone, deleted from HEAD or not. Only after rotating, consider "
                   "a history rewrite (git filter-repo/BFG); that breaks every existing clone "
                   "and open pull request, so it is the maintainers' call, not an automated one.",
        impact="Anyone who has ever cloned or forked this repository can recover this "
              "credential from git history regardless of its current HEAD state, and use it "
              "to authenticate as the application against whatever it grants access to.",
        nist="IA-5", mitre="T1552",
        evidence=[f"{path}:{secret.line} — {secret.evidence} — first seen in commit {short}"],
        engines=["repomap-history"],
    ).finalize()
