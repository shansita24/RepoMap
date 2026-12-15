import json

from repomap.triage.clef import build_record
from repomap.triage.redact import REDACTED, redact_obj


def test_redact_obj_keeps_structure_and_redacts_values():
    state = {"code": 'password="abcd1234"', "lines": ["token=abcdefgh", 3], "n": 1}
    out = redact_obj(state)
    assert out["code"] == f'password="{REDACTED}"'
    assert out["lines"] == [f"token={REDACTED}", 3]
    assert out["n"] == 1


def test_build_record_survives_code_that_reads_like_an_assignment(tmp_path):
    from repomap.triage.schema import Finding
    f = Finding(scanner="bandit", rule_id="B105", title="t", category="secret", severity="low", confidence="medium",
                file="app.py", line_start=1, line_end=1, message="m", snippet='API_KEY = os.environ["X"]\napi_key=abcd1234"def')
    rec = build_record(f, None, 'API_KEY = os.environ["X"]')   # used to raise JSONDecodeError
    assert rec["state"]["code"].endswith('def')
    assert REDACTED in rec["state"]["code"] and "abcd1234" not in rec["state"]["code"]
    assert 'os.environ["X"]' in rec["state"]["code"]           # a reference to code is not a secret value: it stays readable
