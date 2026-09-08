"""Analyzer registry — the only place that maps a language to an analyzer."""
from __future__ import annotations

from functools import lru_cache

from .base import LanguageAnalyzer
from .python_ast import PythonAstAnalyzer
from .specs import build_specs
from .treesitter import TreeSitterAnalyzer


@lru_cache(maxsize=1)
def _analyzers() -> list[LanguageAnalyzer]:
    return [
        PythonAstAnalyzer(),
        TreeSitterAnalyzer(build_specs()),
    ]


@lru_cache(maxsize=1)
def _index() -> dict[str, LanguageAnalyzer]:
    idx: dict[str, LanguageAnalyzer] = {}
    for an in _analyzers():
        for lang in an.languages():
            idx.setdefault(lang, an)   # first registered wins (Python -> ast)
    return idx


def get_analyzer(language: str | None) -> LanguageAnalyzer | None:
    if not language:
        return None
    return _index().get(language)


def supported_languages() -> set[str]:
    return set(_index())


def analyzer_versions() -> dict[str, int]:
    """Name -> version, for cache-invalidation bookkeeping."""
    return {an.name: an.version for an in _analyzers()}
