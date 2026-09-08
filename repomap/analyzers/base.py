"""The analyzer interface. Everything language-specific lives behind this."""
from __future__ import annotations

from abc import ABC, abstractmethod

from ..model import FileAnalysis


class LanguageAnalyzer(ABC):
    #: short id recorded in the cache (part of the invalidation key)
    name: str = "base"
    #: bump to invalidate every cached result produced by this analyzer
    version: int = 1

    @abstractmethod
    def languages(self) -> set[str]:
        """repomap language ids this analyzer can handle."""

    @abstractmethod
    def analyze(self, path: str, source: bytes, language: str,
                sha256: str, size: int) -> FileAnalysis:
        """Parse *source* and return the language-neutral IR for one file.

        Implementations MUST NOT raise for malformed input — capture the problem
        in ``FileAnalysis.error`` and return whatever was extractable.
        """
