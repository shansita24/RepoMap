"""Locate the source files in a repo, honouring .gitignore when possible."""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

_SKIP_DIRS = {
    ".git", ".hg", ".svn", "__pycache__", ".mypy_cache", ".pytest_cache",
    ".ruff_cache", "node_modules", ".venv", "venv", "env", ".env",
    ".repomap", "dist", "build", ".tox", ".idea", ".vscode", ".cache",
    "site-packages",
}
_SKIP_SUFFIXES = (".egg-info",)


def discover_files(root: Path, extra_ignores: tuple[str, ...] = ()) -> list[Path]:
    """Return repo-relative file paths.

    Uses ``git ls-files`` when *root* is a git work tree (this honours
    .gitignore exactly); otherwise falls back to a filtered ``os.walk``.
    *extra_ignores* are additional directory names to skip in both modes.
    """
    root = root.resolve()
    skip = _SKIP_DIRS | set(extra_ignores)
    git_files = _git_ls_files(root, skip)
    if git_files is not None:
        return sorted(git_files)
    return sorted(_walk(root, skip))


def _git_ls_files(root: Path, skip: set[str]) -> list[Path] | None:
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "ls-files", "--cached", "--others",
             "--exclude-standard", "-z"],
            capture_output=True, text=True, timeout=30,
        )
    except (FileNotFoundError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    if not proc.stdout:
        return []
    out: list[Path] = []
    for rel in proc.stdout.split("\0"):
        if not rel:
            continue
        relp = Path(rel)
        if _skipped(relp, skip):
            continue
        if (root / relp).is_file():
            out.append(relp)
    return out


def _walk(root: Path, skip: set[str]) -> list[Path]:
    out: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [
            d for d in dirnames
            if d not in skip and not d.endswith(_SKIP_SUFFIXES)
        ]
        for fn in filenames:
            out.append((Path(dirpath) / fn).relative_to(root))
    return out


def _skipped(rel: Path, skip: set[str]) -> bool:
    if set(rel.parts) & skip:
        return True
    return any(part.endswith(_SKIP_SUFFIXES) for part in rel.parts)
