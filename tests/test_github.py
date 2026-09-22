"""repomap/github.py — PR-comment posting. Stdlib urllib only, mocked here
(no real GitHub access from tests); the URL/headers/body construction is
what's actually verified, matching how osv.py's network calls are tested.
"""
from __future__ import annotations

import json
import urllib.error

import pytest

from repomap.github import pr_number_from_ref, post_pr_comment


def test_pr_number_from_ref_matches_github_actions_shape():
    assert pr_number_from_ref("refs/pull/42/merge") == 42
    assert pr_number_from_ref("refs/heads/main") is None
    assert pr_number_from_ref(None) is None
    assert pr_number_from_ref("") is None


def test_post_pr_comment_constructs_the_right_request(monkeypatch):
    captured = {}

    class _Resp:
        status = 201
        def __enter__(self): return self
        def __exit__(self, *a): return False

    def fake_urlopen(req, timeout=None):
        captured["url"] = req.full_url
        captured["method"] = req.get_method()
        captured["headers"] = {k.lower(): v for k, v in req.header_items()}
        captured["body"] = json.loads(req.data.decode("utf-8"))
        captured["timeout"] = timeout
        return _Resp()

    monkeypatch.setattr("repomap.github.urllib.request.urlopen", fake_urlopen)

    ok, msg = post_pr_comment("acme/widgets", 42, "hello **world**", "tok_abc123")

    assert ok is True and "201" in msg
    assert captured["url"] == "https://api.github.com/repos/acme/widgets/issues/42/comments"
    assert captured["method"] == "POST"
    assert captured["headers"]["authorization"] == "Bearer tok_abc123"
    assert captured["body"] == {"body": "hello **world**"}


def test_post_pr_comment_never_raises_on_http_error(monkeypatch):
    def fake_urlopen(req, timeout=None):
        raise urllib.error.HTTPError(req.full_url, 403, "Forbidden",
                                     hdrs=None, fp=__import__("io").BytesIO(b"nope"))
    monkeypatch.setattr("repomap.github.urllib.request.urlopen", fake_urlopen)

    ok, msg = post_pr_comment("acme/widgets", 1, "x", "bad-token")
    assert ok is False and "403" in msg


def test_post_pr_comment_never_raises_on_network_error(monkeypatch):
    def fake_urlopen(req, timeout=None):
        raise urllib.error.URLError("no route to host")
    monkeypatch.setattr("repomap.github.urllib.request.urlopen", fake_urlopen)

    ok, msg = post_pr_comment("acme/widgets", 1, "x", "tok")
    assert ok is False and "URLError" in msg
