"""Resolve a `path` argument that may be a local directory or a git remote
URL. The only network access this module triggers is an explicit
`git clone` / `git fetch` you can see happening (a visible message is
printed before each one) — see docs/git-sources.md and the network-access
note in docs/limitations.md for the full picture of what RepoMap does and
does not send over the network.
"""
from __future__ import annotations

import hashlib
import re
import subprocess
from pathlib import Path

#: a URI-scheme prefix (https://, git://, ssh://, ...) or SCP-style
#: user@host:path. Deliberately excludes bare "owner/repo" shorthand
#: (ambiguous with a real local directory name) and Windows drive paths
#: (`C:\...` has no "://", so it never matches).
_GIT_URL = re.compile(r"^(?:[a-zA-Z][a-zA-Z0-9+.-]*://|[\w.\-]+@[\w.\-]+:)")

#: persistent clones live here between runs, updated in place rather than
#: re-cloned from scratch every time — same trust model as running
#: `git clone` yourself once and reusing the checkout, just automated.
CLONE_ROOT = Path.home() / ".repomap" / "repos"

_CLONE_TIMEOUT = 600   # a full clone of a large repo takes real time


class GitSourceError(Exception):
    """A git clone/fetch/reset failed, or git itself isn't available."""


def looks_like_git_url(s: str) -> bool:
    return bool(_GIT_URL.match(s.strip()))


def _slug(url: str) -> str:
    name = url.strip().rstrip("/")
    name = re.sub(r"\.git$", "", name)
    name = name.rsplit("/", 1)[-1] if "/" in name else name.rsplit(":", 1)[-1]
    name = re.sub(r"[^A-Za-z0-9_.-]", "-", name) or "repo"
    digest = hashlib.sha256(url.encode()).hexdigest()[:10]
    return f"{name}-{digest}"


def _git(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(["git", *args], cwd=cwd, capture_output=True,
                              text=True, timeout=_CLONE_TIMEOUT)
    except FileNotFoundError:
        raise GitSourceError(
            "'git' was not found on PATH — install git to use a repository URL, "
            "or pass a local directory instead.")
    except subprocess.SubprocessError as e:
        raise GitSourceError(f"git operation timed out or failed: {e}")


def resolve(path_arg: str) -> Path:
    """A local directory string passes through unchanged (resolved). A git
    URL is cloned the first time and updated in place on every call after
    that; the local checkout path is returned either way."""
    if not looks_like_git_url(path_arg):
        return Path(path_arg).resolve()

    url = path_arg.strip()
    dest = CLONE_ROOT / _slug(url)
    CLONE_ROOT.mkdir(parents=True, exist_ok=True)

    if (dest / ".git").exists():
        print(f"repomap: updating cached clone of {url} ...", flush=True)
        fetch = _git("fetch", "--prune", "origin", cwd=dest)
        if fetch.returncode != 0:
            raise GitSourceError(f"git fetch failed for {url}: {fetch.stderr.strip()}")
        # Reset the cached clone to the remote's default branch. That is normally
        # `origin/HEAD`, but the symbolic ref can be absent -- e.g. when the remote
        # is itself a checkout in detached-HEAD state with no local branches (CI
        # runners check out a bare commit), so a clone of it records no origin/HEAD
        # and the `refs/heads/*` fetch above matches nothing. Re-derive origin/HEAD
        # from the remote, and otherwise fetch the remote's HEAD explicitly (which
        # resolves even when it advertises no branches) and reset to that, so the
        # update always refreshes in place instead of failing on a missing ref.
        _git("remote", "set-head", "origin", "--auto", cwd=dest)
        target = "origin/HEAD"
        if _git("rev-parse", "--verify", "--quiet", "origin/HEAD", cwd=dest).returncode != 0:
            head_fetch = _git("fetch", "origin", "HEAD", cwd=dest)
            if head_fetch.returncode != 0:
                raise GitSourceError(
                    f"git fetch HEAD failed for {url}: {head_fetch.stderr.strip()}"
                )
            target = "FETCH_HEAD"
        reset = _git("reset", "--hard", target, cwd=dest)
        if reset.returncode != 0:
            raise GitSourceError(f"git reset failed for {url}: {reset.stderr.strip()}")
    else:
        print(f"repomap: cloning {url} -> {dest} ...", flush=True)
        clone = _git("clone", url, str(dest))
        if clone.returncode != 0:
            raise GitSourceError(f"git clone failed for {url}: {clone.stderr.strip()}")

    return dest.resolve()
