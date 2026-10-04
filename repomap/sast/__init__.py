"""Agentic SAST: an AI security researcher that investigates a repository through RepoMap's analysis
tools, proposes hypotheses, verifies them independently, and reports only evidence-backed findings.

    providers  — Ollama / OpenAI (+Portkey) / Anthropic behind one interface, fallback, model routing
    context    — the repository facts (parse/IR/graphs/endpoints/security/multi-repo) the tools read
    tools      — the read-only, cached, size-bounded tool catalogue
    agent      — Investigator (OBSERVE→PLAN→INVESTIGATE→HYPOTHESIZE→VERIFY) and Verifier
    lead       — the lead agent: plans analysts, runs them, deduplicates, verifies, reports
    schema     — the evidence-first finding model and the deterministic evidence check
    benchmark  — blind evaluation against the checked-in review ground truth
"""
