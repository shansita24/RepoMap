"""The correlated LLM-agent attack-chain hypothesis — the piece a traditional
SAST tool (or a single isolated rule) can't produce: excessive agent privilege
chained into whatever injection sink the same tool's data layer reaches,
narrated end-to-end instead of reported as two separate, unconnected findings.
"""
from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from repomap.agent import planner
from repomap.agent.investigator import Investigation
from repomap.core import analyze_repo

FX = Path(__file__).parent / "fixtures" / "security" / "python" / "llm_agent"


def test_planner_routes_prompt_injection_objectives_before_generic_injection():
    assert planner.classify("find a prompt injection attack chain") == "llm-agent-attack-chain"
    assert planner.classify("excessive agency in the agent tools") == "llm-agent-attack-chain"
    # a plain SQL-injection objective must still route to the generic family
    assert planner.classify("find sql injection") == "injection"


def test_attack_chain_hypothesis_confirmed_deterministically(tmp_path):
    cache = tmp_path / "cache"
    analyze_repo(FX, cache, security=True)   # populate the store _validate reads from

    rec = Investigation(FX, cache, "trace the prompt injection to SQL injection attack chain").run()
    assert rec["family"] == "llm-agent-attack-chain"

    chains = [h for h in rec["hypotheses"] if h["kind"] == "llm-attack-chain"]
    assert chains, "expected at least one llm-attack-chain hypothesis"
    h = chains[0]
    assert h["status"] == "confirmed"
    assert h["confidence"] > 0
    # deterministic (NullLLM) narrative names the real files, not invented ones
    assert "transaction_db.py" in h["statement"] or "tools.py" in h["statement"]
    # both constituent findings were re-verified against the store, not just asserted
    assert any(e.startswith("chain link: finding") for e in h["evidence"])
    assert sum(1 for e in h["evidence"] if "confirmed present" in e) >= 2


def test_no_attack_chain_without_both_ingredients(tmp_path):
    """Excessive agency alone (no injection finding anywhere) must not produce
    a chain hypothesis — there is nothing to chain it to."""
    sub = tmp_path / "agency_only_src"
    shutil.copytree(FX, sub)
    (sub / "transaction_db.py").write_text(
        "import sqlite3\n\n"
        "class TransactionDb:\n"
        "    def __init__(self):\n"
        "        self.conn = sqlite3.connect('t.db')\n\n"
        "    def get_user_transactions(self, userId):\n"
        "        cursor = self.conn.cursor()\n"
        "        cursor.execute('SELECT * FROM Transactions WHERE userId = ?', (userId,))\n"
        "        return cursor.fetchall()\n\n"
        "    def close(self):\n"
        "        self.conn.close()\n")
    cache = tmp_path / "cache2"
    model = analyze_repo(sub, cache, security=True)
    rules = {f["rule_id"] for f in model["security"]["findings"]}
    assert "llm-excessive-agency" in rules and "sqli" not in rules

    rec = Investigation(sub, cache, "prompt injection attack chain").run()
    assert not [h for h in rec["hypotheses"] if h["kind"] == "llm-attack-chain"]


@pytest.mark.skipif(True, reason="opt-in live check against a real local Ollama model, "
                                 "not part of the normal suite")
def test_live_ollama_narrates_the_chain(tmp_path):        # pragma: no cover
    """Manual sanity check with a real local model:
    pytest tests/test_llm_attack_chain.py::test_live_ollama_narrates_the_chain --no-skip
    (needs `ollama pull qwen2.5:0.5b` and the Ollama server running)."""
    cache = tmp_path / "cache"
    analyze_repo(FX, cache, security=True)
    rec = Investigation(FX, cache, "prompt injection attack chain",
                        llm="ollama:qwen2.5:0.5b").run()
    chains = [h for h in rec["hypotheses"] if h["kind"] == "llm-attack-chain"]
    assert chains and chains[0]["status"] == "confirmed"
    print(chains[0]["statement"])
