"""Resolving a `path` argument that may be a local directory or a git
remote URL (repomap/gitsource.py). The clone/update tests use a local
`file://` remote pointed at this repo itself, so they run fully offline.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from repomap.gitsource import GitSourceError, looks_like_git_url, resolve

REPO_ROOT = Path(__file__).parent.parent


# -- URL detection ---------------------------------------------------------

@pytest.mark.parametrize("s", [
    "https://github.com/org/repo.git",
    "https://github.com/org/repo",
    "http://example.com/repo.git",
    "git://example.com/repo.git",
    "ssh://git@example.com/repo.git",
    "git@github.com:org/repo.git",
    "file:///D:/repomap",
])
def test_recognises_git_url_shapes(s):
    assert looks_like_git_url(s)


@pytest.mark.parametrize("s", [
    "D:\\repomap",
    "D:/repomap",
    "/home/user/repo",
    ".",
    "..",
    "my-project",
    "org/repo",          # bare shorthand deliberately not supported
    "relative/local/dir",
])
def test_does_not_flag_local_paths(s):
    assert not looks_like_git_url(s)


# -- passthrough for local directories -------------------------------------

def test_local_directory_passes_through_unchanged(tmp_path):
    assert resolve(str(tmp_path)) == tmp_path.resolve()


# -- real clone/update against a local file:// remote ----------------------

def _file_url(p: Path) -> str:
    return p.resolve().as_uri()


def test_clone_then_update_reuses_the_same_checkout(tmp_path, monkeypatch):
    import repomap.gitsource as gitsource
    monkeypatch.setattr(gitsource, "CLONE_ROOT", tmp_path / "clones")

    url = _file_url(REPO_ROOT)
    dest1 = resolve(url)
    assert dest1.is_dir()
    assert (dest1 / ".git").exists()
    # a real checkout of the last commit, not empty (this test file's own
    # source, gitsource.py, is uncommitted at the time this runs, so check
    # something that's actually part of repo history instead)
    assert (dest1 / "setup.cfg").exists()

    # an untracked sentinel survives a real "fetch + reset --hard" update but
    # would be gone if resolve() deleted and re-cloned the directory instead
    sentinel = dest1 / "untracked-sentinel.txt"
    sentinel.write_text("still here?")

    dest2 = resolve(url)                     # second call -> update in place, not re-clone
    assert dest2 == dest1
    assert sentinel.exists()


def test_update_recovers_when_remote_has_no_default_branch(tmp_path, monkeypatch):
    # Reproduces the CI case: the remote is a checkout in detached-HEAD state
    # (how CI runners check out a commit), so the clone records no origin/HEAD
    # and the old `reset --hard origin/HEAD` on the second call raised. The
    # update must still refresh in place without raising.
    import subprocess
    import repomap.gitsource as gitsource
    monkeypatch.setattr(gitsource, "CLONE_ROOT", tmp_path / "clones")

    src = tmp_path / "src"
    src.mkdir()

    def git(*args):
        return subprocess.run(
            ["git", "-C", str(src), *args],
            check=True, capture_output=True, text=True,
        )

    git("init", "-q")
    git("config", "user.email", "t@example.com")
    git("config", "user.name", "Test")
    git("config", "commit.gpgsign", "false")
    (src / "file.txt").write_text("one")
    git("add", ".")
    git("commit", "-qm", "one")
    sha = git("rev-parse", "HEAD").stdout.strip()
    git("checkout", "-q", "--detach", sha)   # detached HEAD, like a CI checkout

    url = _file_url(src)
    dest1 = resolve(url)
    assert (dest1 / "file.txt").exists()

    # make sure origin/HEAD is genuinely absent so the recovery path is exercised
    subprocess.run(
        ["git", "-C", str(dest1), "symbolic-ref", "-d", "refs/remotes/origin/HEAD"],
        capture_output=True,
    )

    sentinel = dest1 / "untracked-sentinel.txt"
    sentinel.write_text("still here?")

    dest2 = resolve(url)                      # update path must not raise
    assert dest2 == dest1
    assert sentinel.exists()


def test_bogus_url_raises_git_source_error(tmp_path, monkeypatch):
    # a nonexistent file:// remote fails fast and offline — no DNS/network
    # timeout risk, unlike a real unreachable host would be
    import repomap.gitsource as gitsource
    monkeypatch.setattr(gitsource, "CLONE_ROOT", tmp_path / "clones")

    bogus = _file_url(tmp_path / "does-not-exist")
    with pytest.raises(GitSourceError):
        resolve(bogus)


def test_different_urls_get_different_slugs(tmp_path):
    from repomap.gitsource import _slug
    a = _slug("https://github.com/org/repo.git")
    b = _slug("git@github.com:org/repo.git")
    assert a != b       # different URL forms of "the same" repo, not deduped (documented)
    assert _slug("https://github.com/org/repo.git") == a   # deterministic
