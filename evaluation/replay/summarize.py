"""usage: python evaluation/replay/summarize.py <out dir>/replay.json"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from repomap.prslice import WHOLE_REPO_RULES  # noqa: E402

rows = json.load(open(sys.argv[1], encoding="utf-8"))
ok = by_design = real = 0
tn = ts = 0.0
for r in rows:
    if "new" not in r or "slice" not in r or r.get("new_scope") != "new":
        continue
    a = {tuple(x) for x in r["new"]}
    b = {tuple(x) for x in r["slice"]}
    tn += r["new_s"]
    ts += r["slice_s"]
    core = {x for x in a if x[0] not in WHOLE_REPO_RULES}
    if a == b:
        ok += 1
    elif core == b:
        by_design += 1
        print("BY DESIGN", r["commit"], sorted(a - b)[:4])
    else:
        real += 1
        print("DIFF", r["commit"], "only full:", sorted(core - b)[:6], "| only slice:", sorted(b - core)[:6], "| slice files", r.get("slice_files"))
n = ok + by_design + real
print(f"commits compared {n}: identical {ok}, differ only by whole-repo rules {by_design}, real differences {real}; "
      f"time full {tn:.0f}s vs slice {ts:.0f}s")
