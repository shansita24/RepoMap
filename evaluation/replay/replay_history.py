"""Replay a repository's history as pull requests: each commit vs its parent, `repomap ci --scope new` vs `--scope slice`.

usage: python evaluation/replay/replay_history.py <git checkout> <out dir> [N commits]; then evaluation/replay/summarize.py"""
import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

src = Path(sys.argv[1])
out = Path(sys.argv[2])
limit = int(sys.argv[3]) if len(sys.argv) > 3 else 50
out.mkdir(parents=True, exist_ok=True)
commits = subprocess.run(["git", "-C", str(src), "log", "--no-merges", "--format=%H", f"-{limit}"], capture_output=True, text=True).stdout.split()
caches = {m: Path(tempfile.mkdtemp(prefix=f"replay-{m}-")) for m in ("new", "slice")}
prev = out / "replay.json"
rows = json.loads(prev.read_text(encoding="utf-8")) if prev.is_file() else []   # resume: commits already replayed are kept
done = {r["commit"] for r in rows}
for sha in commits:
    if sha[:10] in done:
        continue
    parent = subprocess.run(["git", "-C", str(src), "rev-parse", f"{sha}^"], capture_output=True, text=True).stdout.strip()
    if not parent:
        continue
    wt = Path(tempfile.mkdtemp(prefix="replay-wt-")) / "t"
    subprocess.run(["git", "-C", str(src), "worktree", "add", "-q", "--detach", "--force", str(wt), sha], check=True, capture_output=True)
    row = {"commit": sha[:10]}
    try:
        for mode in ("new", "slice"):
            t = time.time()
            r = subprocess.run([sys.executable, "-m", "repomap", "ci", str(wt), "--base", parent, "--scope", mode, "--cache-dir", str(caches[mode]), "-q"],
                               capture_output=True, text=True, cwd=str(ROOT))
            row[f"{mode}_s"] = round(time.time() - t, 1)
            if r.returncode not in (0, 1):
                row[f"{mode}_error"] = r.stderr[-300:]
                continue
            m = json.loads((caches[mode] / "ci.json").read_text(encoding="utf-8"))
            f = {x["id"]: x for x in m["security"]["findings"]}
            row[f"{mode}_scope"] = m["ci"].get("scope")
            ids = list(m["ci"].get("new") or []) + [w["id"] for w in m["ci"].get("worsened") or []]
            row[mode] = sorted({(f[i]["rule_id"], f[i]["file"], f[i]["line"]) for i in ids if i in f})
            row[f"{mode}_inconclusive"] = len(m["ci"].get("inconclusive") or [])
            if mode == "slice":
                row["slice_files"] = m["ci"]["slice"]["files"]
    finally:
        subprocess.run(["git", "-C", str(src), "worktree", "remove", "--force", str(wt)], capture_output=True)
        shutil.rmtree(wt.parent, ignore_errors=True)
    rows.append(row)
    print(json.dumps(row, default=str)[:400], flush=True)
    (out / "replay.json").write_text(json.dumps(rows, indent=1, default=str), encoding="utf-8")
(out / "replay.json").write_text(json.dumps(rows, indent=1, default=str), encoding="utf-8")
