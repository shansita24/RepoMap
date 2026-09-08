"""Agentic layer — planner, investigator, hypotheses, validator, tools.

Consumes RepoMap **only** through :mod:`repomap.query`. Fully deterministic
without an LLM; an optional :class:`~repomap.agent.llm.LLM` steers hypothesis
generation and prioritisation but never invents facts.
"""
