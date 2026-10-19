"""Groq is an OpenAI-compatible provider selected by `provider: groq` and keyed by GROQ_API_KEY."""
import pytest

from repomap.sast.providers import ProviderUnavailable
from repomap.triage.config import PROVIDERS, ModelSpec
from repomap.triage.llm import build_provider


def test_groq_is_a_known_provider_built_from_its_key_and_base_url():
    assert "groq" in PROVIDERS
    p = build_provider(ModelSpec("groq", "qwen/qwen3.8-27b"), {"GROQ_API_KEY": "k"})
    assert p.name == "groq:qwen/qwen3.8-27b" and p.base_url == "https://api.groq.com/openai/v1"
    assert build_provider(ModelSpec("groq", "m"), {"GROQ_API_KEY": "k", "GROQ_BASE_URL": "https://example.test/v1"}).base_url == "https://example.test/v1"


def test_without_the_key_groq_is_unavailable_and_nothing_is_substituted():
    with pytest.raises(ProviderUnavailable):
        build_provider(ModelSpec("groq", "m"), {"OPENAI_API_KEY": "x"})
