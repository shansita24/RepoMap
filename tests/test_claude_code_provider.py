"""The claude-code provider: RepoMap's models served by the Claude Code app (`claude -p`) on a subscription.

A fake `claude` executable stands in for the real one: it records its arguments, standard input, working directory and
environment, and answers with the JSON shape `claude -p --output-format json` prints."""
from __future__ import annotations

import json
import os
import stat
import sys

import pytest

from repomap.sast.providers import ClaudeCodeProvider, ProviderError
from repomap.triage.config import ConfigError, ModelSpec, load_config
from repomap.triage.llm import StageClient, build_provider
from repomap.sast.providers import ProviderUnavailable

FAKE = '''#!{python}
import json, os, sys
out = {{"argv": sys.argv[1:], "stdin": sys.stdin.read(), "cwd": os.getcwd(),
       "has_api_key": "ANTHROPIC_API_KEY" in os.environ, "max_out": os.environ.get("CLAUDE_CODE_MAX_OUTPUT_TOKENS")}}
if "--system-prompt-file" in sys.argv:
    out["system"] = open(sys.argv[sys.argv.index("--system-prompt-file") + 1], encoding="utf-8").read()
open(os.environ["FAKE_CLAUDE_LOG"], "w", encoding="utf-8").write(json.dumps(out))
mode = os.environ.get("FAKE_CLAUDE_MODE", "ok")
if mode == "crash":
    sys.stderr.write("boom")
    sys.exit(3)
if mode == "garbage":
    print("not json")
    sys.exit(0)
answers = {{
    "ok": (False, os.environ.get("FAKE_CLAUDE_ANSWER", "the answer")),
    "auth": (True, "Invalid API key - Please run /login"),
    "limit": (True, "Claude AI usage limit reached|1767225600"),
    "overloaded": (True, "API Error: 529 Overloaded"),
}}
is_error, result = answers[mode]
if os.environ.get("FAKE_CLAUDE_RATE"):
    print(json.dumps({{"type": "system", "subtype": "init"}}))
    print(json.dumps({{"type": "rate_limit_event", "rate_limit_info": json.loads(os.environ["FAKE_CLAUDE_RATE"])}}))
print(json.dumps({{"type": "result", "subtype": "error" if is_error else "success", "is_error": is_error, "result": result,
                  "usage": {{"input_tokens": 12, "cache_creation_input_tokens": 1800, "cache_read_input_tokens": 300, "output_tokens": 40}}}}))
'''


@pytest.fixture
def fake(tmp_path):
    exe = tmp_path / "bin" / "claude"
    exe.parent.mkdir()
    exe.write_text(FAKE.format(python=sys.executable), encoding="utf-8")
    exe.chmod(exe.stat().st_mode | stat.S_IXUSR)
    log = tmp_path / "call.json"
    env = {"PATH": f"{exe.parent}{os.pathsep}{os.environ.get('PATH', '')}", "FAKE_CLAUDE_LOG": str(log), "HOME": str(tmp_path),
           "REPOMAP_USAGE_STATE": str(tmp_path / "usage.json")}

    class Fake:
        def __init__(self):
            self.exe, self.env = str(exe), env

        def call(self):
            return json.loads(log.read_text(encoding="utf-8"))

    return Fake()


def test_answer_usage_and_flags(fake):
    p = ClaudeCodeProvider("sonnet", fake.exe, fake.env)
    r = p.chat([{"role": "system", "content": "be terse"}, {"role": "user", "content": "is this exploitable?"}], max_tokens=700)
    assert r.text == "the answer" and r.provider == "claude-code:sonnet" and r.model == "sonnet"
    assert (r.usage.tokens_in, r.usage.tokens_out, r.usage.calls, r.usage.cached_in) == (12 + 1800 + 300, 40, 1, 300)
    call = fake.call()
    argv = call["argv"]
    assert argv[:4] == ["-p", "--output-format", "stream-json", "--verbose"]   # stream-json carries the usage windows
    assert argv[argv.index("--model") + 1] == "sonnet"
    assert argv[argv.index("--tools") + 1] == ""                       # no built-in tools: it only answers
    for flag in ("--strict-mcp-config", "--disable-slash-commands", "--no-session-persistence"):
        assert flag in argv
    assert argv[argv.index("--setting-sources") + 1] == "user"         # the reviewed repository's settings and hooks are never loaded
    assert call["system"] == "be terse" and call["stdin"] == "is this exploitable?"
    assert call["max_out"] == "700"
    assert call["cwd"] != os.getcwd() and "repomap-claude-" in call["cwd"]


def test_conversation_becomes_one_prompt(fake):
    p = ClaudeCodeProvider("opus", fake.exe, fake.env)
    p.chat([{"role": "user", "content": "call a tool"}, {"role": "assistant", "content": '{"tool": "read_file"}'},
            {"role": "user", "content": "tool result: line 1"}])
    stdin = fake.call()["stdin"]
    assert stdin.index("[user]\ncall a tool") < stdin.index('[assistant]\n{"tool": "read_file"}') < stdin.index("[user]\ntool result")
    assert "--system-prompt-file" not in fake.call()["argv"]


def test_subscription_token_wins_over_an_api_key(fake):
    ClaudeCodeProvider("sonnet", fake.exe, {**fake.env, "CLAUDE_CODE_OAUTH_TOKEN": "oauth-x", "ANTHROPIC_API_KEY": "sk-y"}).chat(
        [{"role": "user", "content": "hi"}])
    assert fake.call()["has_api_key"] is False
    ClaudeCodeProvider("sonnet", fake.exe, {**fake.env, "ANTHROPIC_API_KEY": "sk-y"}).chat([{"role": "user", "content": "hi"}])
    assert fake.call()["has_api_key"] is True                          # no token: an API key is the only way to sign in


@pytest.mark.parametrize("mode, fatal, quota, retryable", [
    ("auth", True, False, False), ("limit", False, True, False), ("overloaded", False, False, True),
    ("crash", False, False, True), ("garbage", False, False, True)])
def test_errors_are_classified(fake, mode, fatal, quota, retryable):
    p = ClaudeCodeProvider("sonnet", fake.exe, {**fake.env, "FAKE_CLAUDE_MODE": mode})
    with pytest.raises(ProviderError) as e:
        p.chat([{"role": "user", "content": "hi"}])
    assert (e.value.fatal, e.value.quota_exhausted, e.value.retryable) == (fatal, quota, retryable)


def test_secrets_are_scrubbed_from_errors(fake):
    token = "sk-ant-oat01-abcdefghijklmnopqrstuvwxyz"
    p = ClaudeCodeProvider("sonnet", fake.exe, {**fake.env, "FAKE_CLAUDE_MODE": "crash", "CLAUDE_CODE_OAUTH_TOKEN": token})
    with pytest.raises(ProviderError) as e:
        p.chat([{"role": "user", "content": "hi"}])
    assert token not in str(e.value)


def test_missing_binary_is_fatal(tmp_path):
    with pytest.raises(ProviderError) as e:
        ClaudeCodeProvider("sonnet", str(tmp_path / "nope"), {}).chat([{"role": "user", "content": "hi"}])
    assert e.value.fatal


def test_build_provider(fake, tmp_path):
    p = build_provider(ModelSpec("claude-code", "opus"), {**fake.env, "REPOMAP_CLAUDE_BIN": fake.exe})
    assert isinstance(p, ClaudeCodeProvider) and p.local is False
    with pytest.raises(ProviderUnavailable, match="not on PATH"):
        build_provider(ModelSpec("claude-code", "opus"), {"PATH": str(tmp_path), "REPOMAP_CLAUDE_BIN": "claude-missing"})
    with pytest.raises(ProviderUnavailable, match="turned off"):
        build_provider(ModelSpec("none", "-"), {})


def test_stage_client_redacts_before_the_prompt_leaves(fake):
    client = StageClient(ModelSpec("claude-code", "sonnet"), env={**fake.env, "REPOMAP_CLAUDE_BIN": fake.exe,
                                                                  "FAKE_CLAUDE_ANSWER": '{"verdict": "confirmed"}'})
    assert client.available and not client.local
    res = client.complete_json("judge", "key = AKIAABCDEFGHIJKLMNOP", lambda d: None if "verdict" in d else "missing")
    assert res.data == {"verdict": "confirmed"}
    assert "AKIAABCDEFGHIJKLMNOP" not in fake.call()["stdin"]


def test_config_selects_and_turns_off_stages(tmp_path):
    cfg_file = tmp_path / "repomap.triage.yaml"
    cfg_file.write_text("""models:
  prefilter:    {provider: none, model: "-"}
  confidence:   {provider: none, model: "-"}
  hypothesis:   {primary: {provider: claude-code, model: sonnet}, fallback: null}
  verification: {provider: claude-code, model: opus}
thresholds:
  max_verification_rounds: 1
""", encoding="utf-8")
    cfg = load_config(cfg_file, env={})
    assert (cfg.hypothesis.label, cfg.verification.label) == ("claude-code:sonnet", "claude-code:opus")
    assert cfg.hypothesis_fallback is None and cfg.prefilter.provider == "none" and cfg.confidence.provider == "none"
    assert cfg.thresholds.max_verification_rounds == 1
    env = {"REPOMAP_HYPOTHESIS_PROVIDER": "claude-code", "REPOMAP_HYPOTHESIS_MODEL": "sonnet",
           "REPOMAP_VERIFICATION_PROVIDER": "claude-code", "REPOMAP_VERIFICATION_MODEL": "opus"}
    cfg = load_config(tmp_path / "repomap.triage.yaml", env=env)
    assert cfg.verification.label == "claude-code:opus"
    with pytest.raises(ConfigError):
        load_config(None, env={"REPOMAP_HYPOTHESIS_PROVIDER": "claude-cod"})


def test_the_usage_guard_stops_new_calls_past_the_share_and_remembers_it(fake):
    from repomap.usage_guard import UsageGuard
    g = UsageGuard(0.8, fake.env["REPOMAP_USAGE_STATE"])
    env = {**fake.env, "FAKE_CLAUDE_RATE": json.dumps({"rateLimitType": "five_hour", "utilization": 0.83, "status": "allowed_warning",
                                                       "resetsAt": 4102444800})}
    p = ClaudeCodeProvider("sonnet", fake.exe, env, guard=g)
    assert p.chat([{"role": "user", "content": "hi"}]).text == "the answer"          # the call that reports 83% still answers
    with pytest.raises(ProviderError) as e:
        p.chat([{"role": "user", "content": "again"}])
    assert e.value.quota_exhausted and "five-hour window is at 83%" in str(e.value) and "--retry-failed" in str(e.value)
    assert fake.call()["stdin"] == "hi"                                            # the second call never ran the CLI
    again = UsageGuard(0.8, fake.env["REPOMAP_USAGE_STATE"])                      # a resumed run knows before its first call
    assert again.blocked()


def test_the_plain_json_output_is_still_read(fake):
    p = ClaudeCodeProvider("sonnet", fake.exe, {**fake.env, "REPOMAP_CLAUDE_OUTPUT": "json"})
    assert p.chat([{"role": "user", "content": "hi"}]).text == "the answer"
    assert fake.call()["argv"][:3] == ["-p", "--output-format", "json"]
