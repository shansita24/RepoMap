"""Provider-agnostic LLM seam. Default is :class:`NullLLM` (deterministic mode)."""
from __future__ import annotations

from typing import Any, Protocol


class LLM(Protocol):
    def rank(self, objective: str, items: list[dict], k: int) -> list[int]:
        """Return indices of the *k* items most worth investigating first."""

    def summarise(self, objective: str, evidence: list[str]) -> str:
        """One-paragraph natural-language summary of an investigation."""


class NullLLM:
    """No LLM. Preserves input order; produces a templated summary."""

    name = "null"

    def rank(self, objective: str, items: list[dict], k: int) -> list[int]:
        return list(range(min(k, len(items))))

    def summarise(self, objective: str, evidence: list[str]) -> str:
        return (f"Deterministic investigation of objective '{objective}'. "
                f"{len(evidence)} evidence item(s) collected; see hypotheses and "
                f"findings for detail. No language model was used.")


def get_llm(spec: str | None) -> LLM:
    """`spec` like 'openai:gpt-4o' or 'anthropic:claude-...'. Unknown -> NullLLM."""
    if not spec or spec in ("null", "none", "off"):
        return NullLLM()
    try:
        provider, _, model = spec.partition(":")
        if provider == "echo":            # tiny built-in, for tests
            return NullLLM()
        # Real providers would be wired here; keep the import lazy and optional.
        raise RuntimeError(f"LLM provider '{provider}' not configured in this build")
    except Exception:
        return NullLLM()
