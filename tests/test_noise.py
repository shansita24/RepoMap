"""Deterministic proofs that shape-only scanner reports (Bandit B603/B607) are inert; anything not provable stays reported."""
from __future__ import annotations

import pytest

from repomap.noise import inert_subprocess_call


def lines(src: str) -> list[str]:
    return src.strip("\n").splitlines()


def test_literal_only_argument_list_is_inert():
    assert inert_subprocess_call(lines("import subprocess\nsubprocess.run(['git', 'status'])"), 2)


def test_a_variable_validated_earlier_is_inert():
    src = "import subprocess, ipaddress\ndef ping(host):\n    ipaddress.ip_address(host)\n    subprocess.run(['ping', '-c', '1', host], shell=False)"
    assert "validated" in inert_subprocess_call(lines(src), 4)


@pytest.mark.parametrize("call", [
    "subprocess.run(['ls', host])",                                    # unvalidated variable
    "subprocess.run(['ls', f'{host}'])",                               # computed element
    "subprocess.run(['ls', 'a' + host])",                              # concatenation
    "subprocess.run('ls ' + host, shell=True)",                        # shell string
    "subprocess.run(['ls', 'x'], shell=True)",                         # shell=True
    "subprocess.run(['ls', 'x'], shell=flag)",                         # shell not provably False
    "subprocess.run(cmd)",                                             # not a list literal
    "os.system('ls')",                                                 # not subprocess
])
def test_anything_not_provable_stays_reported(call):
    assert inert_subprocess_call(lines(f"import subprocess\ndef f(host, cmd, flag):\n    {call}"), 3) == ""


def test_the_validator_must_name_the_same_variable():
    src = "import subprocess, ipaddress\ndef f(host, other):\n    ipaddress.ip_address(other)\n    subprocess.run(['ping', host])"
    assert inert_subprocess_call(lines(src), 4) == ""


def test_out_of_range_lines_are_safe():
    assert inert_subprocess_call([], 1) == "" and inert_subprocess_call(["x = 1"], 5) == ""


def test_the_agentic_precision_stage_drops_a_proven_inert_bandit_report(tmp_path):
    from repomap.triage.precision import guard_present
    from repomap.triage.schema import Finding
    (tmp_path / "a.py").write_text("import subprocess\nsubprocess.run(['git', 'status'])\n", encoding="utf-8")
    mk = lambda rule: Finding(scanner="bandit", rule_id=rule, title="t", category="command-injection", severity="low", confidence="high",
                              file="a.py", line_start=2, line_end=2, message="m")
    assert "string literal" in guard_present(mk("B603"), tmp_path) and guard_present(mk("B605"), tmp_path) == ""
