"""Posting a PR comment — the one piece of `repomap ci` that's opt-in and
reaches the network, alongside `security --osv` and cloning a git-URL repo
source (see docs/limitations.md for the full statement of what network
access RepoMap performs and when).

Off by default: `repomap ci` without `--post-comment` never imports this
module's network path. `GITHUB_TOKEN` is read from the environment at call
time only — RepoMap never stores it, logs it, or requires it for the
advisory default.

Stdlib `urllib` only, same pattern as `osv.py` and the LLM providers in
`agent/llm.py`: never raises, a failure degrades to `(False, reason)`.
"""
from __future__ import annotations

import json
import re
import urllib.error
import urllib.request

API_BASE = "https://api.github.com"

_PR_REF = re.compile(r"refs/pull/(\d+)/merge")


def pr_number_from_ref(ref: str | None) -> int | None:
    """The standard GitHub Actions PR-trigger ref shape
    (`refs/pull/<N>/merge`) -> the PR number, or None if it doesn't match
    (e.g. a push-triggered run, or running locally)."""
    if not ref:
        return None
    m = _PR_REF.search(ref)
    return int(m.group(1)) if m else None


def post_pr_comment(repo: str, pr_number: int, body: str, token: str,
                    *, timeout: int = 30) -> tuple[bool, str]:
    """`repo` is `"owner/name"`. Returns `(ok, message)` — never raises."""
    url = f"{API_BASE}/repos/{repo}/issues/{pr_number}/comments"
    req = urllib.request.Request(
        url, data=json.dumps({"body": body}).encode("utf-8"), method="POST",
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "repomap-ci",
        })
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if 200 <= resp.status < 300:
                return True, f"posted (HTTP {resp.status})"
            return False, f"unexpected HTTP {resp.status}"
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", "replace")[:300]
        return False, f"HTTP {e.code}: {detail}"
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        return False, f"{type(e).__name__}: {e}"
