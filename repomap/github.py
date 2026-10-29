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


#: first line of every comment `repomap ci --post-comment` writes, so the next run finds and updates it. Different
#: from `repomap pr-check`'s marker (`<!-- repomap-review -->`), so the two never overwrite each other's comment.
CI_COMMENT_MARKER = "<!-- repomap-ci -->"

_MAX_COMMENT_PAGES = 30                     # 3,000 comments: past that, post a new one rather than keep paging


def _request(method: str, url: str, token: str, body: dict | None, timeout: int):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={
        "Content-Type": "application/json",
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "User-Agent": "repomap-ci",
    })
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        payload = resp.read() if method == "GET" else b""
        return resp.status, payload


def upsert_pr_comment(repo: str, pr_number: int, body: str, token: str,
                      *, marker: str = CI_COMMENT_MARKER, timeout: int = 30) -> tuple[bool, str]:
    """Update the comment an earlier run left (found by `marker`, its first line), or post one. Every page of the
    PR's comments is read, so a busy PR does not get a second RepoMap comment. Returns `(ok, message)`, never
    raises; if listing fails it posts a new comment rather than post nothing."""
    text = body if body.startswith(marker) else f"{marker}\n{body}"
    base = f"{API_BASE}/repos/{repo}"
    existing = None
    try:
        for page in range(1, _MAX_COMMENT_PAGES + 1):
            status, payload = _request("GET", f"{base}/issues/{pr_number}/comments?per_page=100&page={page}",
                                       token, None, timeout)
            items = json.loads(payload.decode("utf-8") or "[]") if 200 <= status < 300 else []
            mine = [c for c in items if str(c.get("body") or "").startswith(marker)]
            if mine:
                existing = max(mine, key=lambda c: c.get("id", 0))   # the newest, if earlier versions left several
            if len(items) < 100:
                break
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        existing = None
    try:
        if existing is not None:
            status, _ = _request("PATCH", f"{base}/issues/comments/{existing['id']}", token, {"body": text}, timeout)
            verb = "updated"
        else:
            status, _ = _request("POST", f"{base}/issues/{pr_number}/comments", token, {"body": text}, timeout)
            verb = "posted"
        return (True, f"{verb} (HTTP {status})") if 200 <= status < 300 else (False, f"unexpected HTTP {status}")
    except urllib.error.HTTPError as e:
        return False, f"HTTP {e.code}: {e.read().decode('utf-8', 'replace')[:300]}"
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        return False, f"{type(e).__name__}: {e}"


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
