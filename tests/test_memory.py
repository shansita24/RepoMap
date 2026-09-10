"""Semantic memory layer.

Runs against the dependency-free ``hash`` embedder so it needs no model
download and no network. ``sqlite-vec`` is required; the whole module is
skipped if it (or the sqlite extension API) is unavailable.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from repomap import memory as M
from repomap.core import analyze_repo

pytestmark = pytest.mark.skipif(not M._vec_ok(),
                                reason="sqlite-vec / load_extension unavailable")

FIXTURE = Path(__file__).parent / "fixtures" / "poly"


def _open(cache):
    return M.Memory.open(cache, M.get_embedder("hash"))


def test_index_is_hash_gated(tmp_path):
    model = analyze_repo(FIXTURE, tmp_path)
    with _open(tmp_path) as mem:
        first = mem.index_model(FIXTURE, model)
        assert first["total"] > 0 and first["embedded"] == first["total"]
        again = mem.index_model(FIXTURE, model)
        assert again["embedded"] == 0
        assert again["unchanged"] == again["total"] == first["total"]
        assert again["pruned"] == 0


def test_prune_on_shrink(tmp_path):
    model = analyze_repo(FIXTURE, tmp_path)
    with _open(tmp_path) as mem:
        mem.index_model(FIXTURE, model)
        shrunk = dict(model)
        shrunk["symbols"] = model["symbols"][:3]
        shrunk["endpoints"] = []
        stats = mem.index_model(FIXTURE, shrunk)
        assert stats["pruned"] > 0
        assert mem.stats(FIXTURE)["items"] == 3


def test_search_ranks_relevant_symbol(tmp_path):
    model = analyze_repo(FIXTURE, tmp_path)
    with _open(tmp_path) as mem:
        mem.index_model(FIXTURE, model)
        hits = mem.search(FIXTURE, "get user by id", k=5)
        assert hits
        blob = " ".join(h["text"].lower() for h in hits)
        assert "user" in blob
        eps = mem.search(FIXTURE, "http route login", kind="endpoint", k=5)
        assert eps and all(h["kind"] == "endpoint" for h in eps)


def test_embedder_change_resets_index(tmp_path):
    model = analyze_repo(FIXTURE, tmp_path)
    with _open(tmp_path) as mem:
        mem.index_model(FIXTURE, model)
        n = mem.stats(FIXTURE)["items"]
        assert n > 0

    class Tiny(M.HashEmbedder):
        name = "hash-tiny"
        dim = 32

    mem2 = M.Memory.open(tmp_path, Tiny())
    try:
        assert mem2.stats(FIXTURE)["items"] == 0        # incompatible dim -> reset
        mem2.index_model(FIXTURE, model)
        assert mem2.stats(FIXTURE)["items"] == n
    finally:
        mem2.close()


def test_index_exists_is_cheap_and_correct(tmp_path):
    assert M.Memory.index_exists(tmp_path, FIXTURE) is False
    model = analyze_repo(FIXTURE, tmp_path)
    with _open(tmp_path) as mem:
        mem.index_model(FIXTURE, model)
    assert M.Memory.index_exists(tmp_path, FIXTURE) is True


def test_analyze_memory_flag_end_to_end(tmp_path):
    model = analyze_repo(FIXTURE, tmp_path, memory=True, embed_spec="hash")
    assert model["memory"]["available"] is True
    assert model["memory"]["embedded"] == model["memory"]["total"] > 0


@pytest.mark.skipif(M.get_embedder("fastembed") is None,
                    reason="fastembed model not available offline")
def test_fastembed_backend(tmp_path):
    model = analyze_repo(FIXTURE, tmp_path)
    emb = M.get_embedder("fastembed")
    assert emb.dim >= 128
    with M.Memory.open(tmp_path, emb) as mem:
        mem.index_model(FIXTURE, model)
        hits = mem.search(FIXTURE, "authentication and login handler", k=5)
        assert hits and hits[0]["score"] >= hits[-1]["score"]
