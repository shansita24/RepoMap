"""`repomap ci --post-comment` updates its earlier comment instead of adding one per run (repomap/github.py).
A fake GitHub API in memory: every request is recorded, nothing reaches the network."""
from __future__ import annotations

import io
import json
import urllib.error

from repomap.github import CI_COMMENT_MARKER, upsert_pr_comment


class FakeGitHub:
    def __init__(self, comments, fail_list=False):
        self.comments = comments            # list of {"id", "body"}
        self.requests = []
        self.fail_list = fail_list

    def urlopen(self, req, timeout=None):
        method, url = req.get_method(), req.full_url
        body = json.loads(req.data.decode("utf-8")) if req.data else None
        self.requests.append((method, url, body))
        if method == "GET":
            if self.fail_list:
                raise urllib.error.URLError("boom")
            page = int(url.rsplit("page=", 1)[1])
            return _Resp(200, json.dumps(self.comments[(page - 1) * 100:page * 100]).encode())
        if method == "PATCH":
            cid = int(url.rsplit("/", 1)[1])
            next(c for c in self.comments if c["id"] == cid)["body"] = body["body"]
            return _Resp(200)
        self.comments.append({"id": 10_000 + len(self.comments), "body": body["body"]})
        return _Resp(201)


class _Resp:
    def __init__(self, status, payload=b""):
        self.status, self._payload = status, payload

    def read(self):
        return self._payload

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _install(monkeypatch, gh):
    monkeypatch.setattr("repomap.github.urllib.request.urlopen", gh.urlopen)


def test_first_run_posts_with_the_marker(monkeypatch):
    gh = FakeGitHub([{"id": 1, "body": "LGTM"}])
    _install(monkeypatch, gh)
    ok, msg = upsert_pr_comment("acme/w", 7, "## RepoMap\nbody", "tok")
    assert ok and msg.startswith("posted")
    assert gh.comments[-1]["body"].startswith(CI_COMMENT_MARKER + "\n## RepoMap")


def test_second_run_updates_the_same_comment(monkeypatch):
    gh = FakeGitHub([{"id": 1, "body": "LGTM"}])
    _install(monkeypatch, gh)
    upsert_pr_comment("acme/w", 7, "first", "tok")
    ok, msg = upsert_pr_comment("acme/w", 7, "second", "tok")
    assert ok and msg.startswith("updated")
    mine = [c for c in gh.comments if c["body"].startswith(CI_COMMENT_MARKER)]
    assert len(mine) == 1 and mine[0]["body"].endswith("second")
    assert ("PATCH", f"https://api.github.com/repos/acme/w/issues/comments/{mine[0]['id']}", {"body": mine[0]["body"]}) in gh.requests


def test_finds_its_comment_past_the_first_page(monkeypatch):
    others = [{"id": i, "body": f"comment {i}"} for i in range(1, 251)]
    gh = FakeGitHub(others + [{"id": 999, "body": CI_COMMENT_MARKER + "\nold"}])
    _install(monkeypatch, gh)
    ok, msg = upsert_pr_comment("acme/w", 7, "new", "tok")
    assert ok and msg.startswith("updated")
    assert [m for m, *_ in gh.requests] == ["GET", "GET", "GET", "PATCH"]
    assert gh.comments[-1]["body"].endswith("new") and len(gh.comments) == 251


def test_never_touches_pr_check_comment(monkeypatch):
    gh = FakeGitHub([{"id": 5, "body": "<!-- repomap-review -->\nAI review"}])
    _install(monkeypatch, gh)
    upsert_pr_comment("acme/w", 7, "ci", "tok")
    assert gh.comments[0]["body"] == "<!-- repomap-review -->\nAI review" and len(gh.comments) == 2


def test_listing_failure_still_posts(monkeypatch):
    gh = FakeGitHub([], fail_list=True)
    _install(monkeypatch, gh)
    ok, msg = upsert_pr_comment("acme/w", 7, "body", "tok")
    assert ok and msg.startswith("posted")


def test_write_failure_is_reported_not_raised(monkeypatch):
    def urlopen(req, timeout=None):
        if req.get_method() == "GET":
            return _Resp(200, b"[]")
        raise urllib.error.HTTPError(req.full_url, 403, "Forbidden", hdrs=None, fp=io.BytesIO(b"no"))
    monkeypatch.setattr("repomap.github.urllib.request.urlopen", urlopen)
    ok, msg = upsert_pr_comment("acme/w", 7, "body", "tok")
    assert not ok and "403" in msg
