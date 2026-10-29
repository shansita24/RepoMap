"""The taint engine must give the same answer on every run.

When an expression combined several tainted identifiers it took the taint (path, and the `sanitized` flag) from
whichever one a set happened to yield first. Python randomises str hashes per process, so `clean + raw` -- one
sanitised input and one raw one -- was reported or suppressed depending on the run. Found while comparing two
runs of the same code on the same tree for `repomap ci --scope new`, which matches findings across commits."""
import json
import os
import subprocess
import sys
import textwrap
from pathlib import Path

from repomap.core import analyze_repo
from repomap.taint import _pick

MIXED = """
from flask import request
import shlex
import subprocess


def handler():
    raw = request.args.get("a")
    clean = shlex.quote(request.args.get("b"))
    subprocess.run("tool " + clean + " " + raw, shell=True)
"""


def _write(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "app.py").write_text(textwrap.dedent(MIXED).lstrip(), encoding="utf-8")
    return root


def test_one_raw_input_is_enough_even_next_to_a_sanitised_one(tmp_path):
    model = analyze_repo(_write(tmp_path / "r"), tmp_path / "c", security=True)
    hits = [f for f in model["security"]["findings"] if f["rule_id"] == "command-injection"]
    assert hits and all(f["status"] == "reported" for f in hits)


def test_pick_prefers_unsanitised_then_name():
    tainted = {"zeta": ("cat", [], False), "alpha": ("cat", [], True), "beta": ("cat", [], False)}
    assert _pick({"alpha", "beta", "zeta"}, tainted) == "beta"
    assert _pick({"alpha"}, tainted) == "alpha"


_DUMP = """
import json, sys
from pathlib import Path
from repomap.core import analyze_repo
m = analyze_repo(Path(sys.argv[1]), Path(sys.argv[2]), security=True, use_cache=False)
print(json.dumps(sorted((f["rule_id"], f["line"], f["status"], f["evidence"]) for f in m["security"]["findings"])))
"""


def test_same_findings_and_evidence_under_different_hash_seeds(tmp_path):
    repo = _write(tmp_path / "r")
    outs = []
    for seed in ("1", "2", "3"):
        env = {**os.environ, "PYTHONHASHSEED": seed}
        r = subprocess.run([sys.executable, "-c", _DUMP, str(repo), str(tmp_path / f"c{seed}")],
                           capture_output=True, text=True, env=env, check=True)
        outs.append(json.loads(r.stdout.strip().splitlines()[-1]))
    assert outs[0] and outs[0] == outs[1] == outs[2]
