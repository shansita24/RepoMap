"""LLM-agent tool detection + the llm-excessive-agency rule.

Reproduces the shape of a real prompt-injection CTF ("Damn Vulnerable LLM
Agent"): a LangChain `Tool` wraps a function that takes a `userId` argument
and uses it to fetch data, with nothing checking it against the caller's own
identity — a prompt-injection attacker who influences the agent's tool-call
arguments can read another user's data without ever touching an HTTP endpoint.
"""
from pathlib import Path

from repomap.core import analyze_repo

FX = Path(__file__).parent / "fixtures" / "security" / "python" / "llm_agent"


def _scan(tmp_path):
    return analyze_repo(FX, tmp_path, security=True)


def test_langchain_tool_detected_as_endpoint(tmp_path):
    model = _scan(tmp_path)
    tools = {e["path"]: e for e in model["endpoints"] if e["framework"] == "langchain-tool"}
    assert set(tools) == {"GetUserTransactions", "GetUserTransactionsSafe"}
    assert tools["GetUserTransactions"]["handler"] == "get_transactions"
    assert tools["GetUserTransactions"]["method"] == "TOOL"


def test_excessive_agency_flags_unchecked_tool_only(tmp_path):
    model = _scan(tmp_path)
    sec = model["security"]
    agency = [f for f in sec["findings"] if f["rule_id"] == "llm-excessive-agency"]
    assert len(agency) == 1
    f = agency[0]
    assert f["cwe"] == "CWE-862"
    assert f["owasp"] == "LLM08:2025-Excessive Agency"
    assert f["severity"] == "high"
    assert "GetUserTransactions" in f["endpoint"] or "GetUserTransactions" in f["message"]
    assert "userId" in f["message"]
    # the safe variant (calls verify_owner) must NOT be flagged
    assert "GetUserTransactionsSafe" not in f["message"]


def test_sqli_still_detected_in_the_shared_db_layer(tmp_path):
    model = _scan(tmp_path)
    sec = model["security"]
    rules = {f["rule_id"] for f in sec["findings"] if f["status"] == "reported"}
    assert "sqli" in rules
    sqli = next(f for f in sec["findings"] if f["rule_id"] == "sqli")
    assert "transaction_db.py" in sqli["file"]


def test_prompt_injection_surface_flags_the_agent_executor(tmp_path):
    model = _scan(tmp_path)
    sec = model["security"]
    surface = [f for f in sec["findings"] if f["rule_id"] == "llm-prompt-injection-surface"]
    assert len(surface) == 1
    f = surface[0]
    assert f["owasp"] == "LLM01:2025-Prompt Injection"
    assert f["cwe"] is None
    assert f["severity"] == "high"
    assert "main.py" in f["file"]
    assert "GetUserTransactions" in f["message"] and "GetUserTransactionsSafe" in f["message"]


def test_prompt_injection_surface_absent_without_an_agent_executor(tmp_path):
    """Just having langchain-tool endpoints isn't enough — the rule requires an
    actual agent-executor construction wiring them into a ReAct loop."""
    import shutil
    sub = tmp_path / "no_executor_src"
    shutil.copytree(FX, sub)
    (sub / "main.py").unlink()   # remove the only AgentExecutor construction
    model = analyze_repo(sub, tmp_path / "no_executor_cache", security=True)
    rules = {f["rule_id"] for f in model["security"]["findings"]}
    assert "llm-prompt-injection-surface" not in rules
