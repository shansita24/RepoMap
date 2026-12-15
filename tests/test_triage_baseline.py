"""`pr-check` / `security --agentic --changed-since`: findings already present at the merge base are left out before any model call; only
what the pull request introduced or made worse reaches the models (repomap/triage/baseline.py). No live model: the hypothesis and verifier
clients are recording stand-ins, and the scanners are a deterministic fake that reports what the code at each commit contains."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

from test_triage_cost_and_surface import write
from test_triage_pipeline import FILES, HYPO_ROUND, VERIFY_ROUND, Model, cfg, clients

from repomap.triage import pipeline as PL
from repomap.triage.scanners import ScanReport
from repomap.triage.schema import Finding

#: (substring on a line, scanner, rule, category, severity)
PATTERNS = [("% term", "bandit", "B608", "sql-injection", "medium"),
            ("sk-live-", "gitleaks", "generic-api-key", "secret", "high"),
            ("os.system(", "bandit", "B605", "command-injection", "high")]


def content_scanner(repo, which=(), **_kw) -> ScanReport:
    found = []
    for path in sorted(Path(repo).rglob("*.py")):
        rel = path.relative_to(repo).as_posix()
        if rel.startswith(".") or "/." in rel:
            continue
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            for needle, scanner, rule, cat, sev in PATTERNS:
                if needle in line:
                    found.append(Finding(scanner, rule, rule, cat, sev, "high", rel, n, n, f"{rule} at {rel}:{n}", snippet=line.strip(), repository="proj"))
    counts: dict = {}
    for f in found:
        counts[f.scanner] = counts.get(f.scanner, 0) + 1
    return ScanReport(findings=found, raw_counts=counts, unique=dict(counts))


def git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout.strip()


ADMIN = "import os\n\n\ndef run(request):\n    os.system('report ' + request.args['c'])\n"


def pr_repo(tmp_path: Path) -> tuple[Path, str]:
    root = write(tmp_path / "proj", FILES)
    git(root, "init", "-q")
    git(root, "config", "user.email", "t@example.com")
    git(root, "config", "user.name", "t")
    git(root, "add", "-A")
    git(root, "commit", "-qm", "base")
    base = git(root, "rev-parse", "HEAD")
    (root / "app" / "admin.py").write_text(ADMIN, encoding="utf-8")
    (root / "app" / "routes.py").write_text(FILES["app/routes.py"] + "\n\ndef health():\n    return 'ok'\n", encoding="utf-8")
    git(root, "add", "-A")
    git(root, "commit", "-qm", "pull request")
    return root, base


def test_only_what_the_pull_request_introduced_reaches_the_models(tmp_path, monkeypatch):
    root, base = pr_repo(tmp_path)
    monkeypatch.setattr(PL, "run_scanners", content_scanner)
    luna, sol = Model(HYPO_ROUND(), name="luna"), Model(VERIFY_ROUND(), name="sol")
    cl, *_ = clients(luna=luna, sol=sol)
    scope = {"app/admin.py", "app/routes.py"}
    res = PL.Pipeline(cfg(), cl, tmp_path / "runs").run(root, run_id="b1", scope_files=scope, pr_base=base)

    by_rule = {f.rule_id: f for f in res.findings}
    assert by_rule["B608"].drop_reason == "PRE_EXISTING"            # the SQL injection was already there (routes.py feeds it, unchanged)
    assert by_rule["generic-api-key"].drop_reason == "PRE_EXISTING"
    new = by_rule["B605"]
    assert new.drop_reason == "" and new.metadata["pr_tier"] == "new"
    assert "not present at the merge base" in new.metadata["pr_reason"]
    # which finding the investigation was opened on (later turns, and the verifier's prompt, echo the scripted replies, which were written
    # for another fixture and mention app/repo.py themselves; only the hypothesis stage's opening reflects the pipeline's choice)
    opened = next(m["content"] for m in luna.calls[0] if m["role"] == "user")
    assert "app/admin.py" in opened and "app/repo.py" not in opened and "app/config.py" not in opened
    assert len(luna.calls) == 2                                    # one finding investigated: the one this change introduced
    assert not res.analyses.get(by_rule["B608"].id) or not res.analyses[by_rule["B608"].id].hypothesis
    meta = json.loads((res.run_dir / "run.json").read_text("utf-8"))["pr_baseline"]
    assert (meta["new"], meta["worsened"], meta["pre_existing"] + meta["pre_existing_touched"]) == (1, 0, 2)
    assert any(n.startswith("PR BASELINE: compared with the merge base") for n in res.notes)
    assert res.analyses[by_rule["B608"].id].prefilter["classification"] in ("pre_existing", "pre_existing_touched")

    # the comment, from this run's own report: counts reconcile and pre-existing findings are said to be unreviewed, not safe
    from repomap.triage import report as R
    o = res.metrics["pr_outcomes"]                                     # what the CLI writes to triage-report.json
    assert o["detections"] == o["unique"] + o["merged_duplicates"] and o["by_attribution"].keys() == {"new"}
    text = R.pr_comment(res.verified, res.metrics, {"repository": str(root), "run_id": "b1"}, notes=res.notes)
    assert "not re-investigated by AI in this review and are not necessarily safe or fixed" in text
    assert f"From {o['detections']} scanner detection(s) attributed to this change" in text
    assert "**Review status:" in text and "No new issues detected" not in text


def test_a_pull_request_that_only_touches_old_code_spends_no_model_call(tmp_path, monkeypatch):
    root = write(tmp_path / "proj", FILES)
    for a in (("init", "-q"), ("config", "user.email", "t@example.com"), ("config", "user.name", "t"), ("add", "-A"), ("commit", "-qm", "base")):
        git(root, *a)
    base = git(root, "rev-parse", "HEAD")
    (root / "app" / "repo.py").write_text("# a comment\n" + FILES["app/repo.py"], encoding="utf-8")   # shifts the old flaw down one line
    git(root, "commit", "-qam", "comment")
    monkeypatch.setattr(PL, "run_scanners", content_scanner)
    luna, sol = Model([], name="luna"), Model([], name="sol")
    cl, *_ = clients(luna=luna, sol=sol)
    res = PL.Pipeline(cfg(), cl, tmp_path / "runs").run(root, run_id="b2", scope_files={"app/repo.py"}, pr_base=base)
    assert luna.calls == [] and sol.calls == []
    assert next(f for f in res.findings if f.rule_id == "B608").drop_reason == "PRE_EXISTING"


def test_a_failed_baseline_falls_back_to_the_changed_files_and_says_so(tmp_path, monkeypatch):
    root, base = pr_repo(tmp_path)

    def scanner(repo, which=(), **kw):
        if Path(repo).resolve() != root.resolve():
            raise RuntimeError("semgrep exploded")
        return content_scanner(repo, which, **kw)

    monkeypatch.setattr(PL, "run_scanners", scanner)
    cl, *_ = clients(luna=Model(HYPO_ROUND() * 3, name="luna"), sol=Model(VERIFY_ROUND() * 3, name="sol"))
    res = PL.Pipeline(cfg(), cl, tmp_path / "runs").run(root, run_id="b3", scope_files={"app/admin.py", "app/routes.py"}, pr_base=base)
    assert any(n.startswith("PR BASELINE UNAVAILABLE") and "semgrep exploded" in n for n in res.notes)
    assert next(f for f in res.findings if f.rule_id == "B608").drop_reason == "OUT_OF_SCOPE"   # the old changed-file rule


def test_a_scanner_that_fails_on_the_merge_base_is_dropped_from_both_sides_and_no_old_finding_reaches_the_models(tmp_path, monkeypatch):
    """Bandit runs on the head but fails on the merge base: its findings cannot be told new from old, so they are all left out (not sent to
    the models), the run says so in the incomplete-analysis form pr-check lists, and the other scanners are still compared as usual."""
    root, base = pr_repo(tmp_path)

    def scanner(repo, which=(), **kw):
        rep = content_scanner(repo, which, **kw)
        if Path(repo).resolve() != root.resolve():
            rep.findings = [f for f in rep.findings if f.scanner != "bandit"]
            rep.errors = {"bandit": "bandit exited 2: boom"}
        return rep

    monkeypatch.setattr(PL, "run_scanners", scanner)
    luna, sol = Model([], name="luna"), Model([], name="sol")
    cl, *_ = clients(luna=luna, sol=sol)
    res = PL.Pipeline(cfg(), cl, tmp_path / "runs").run(root, run_id="b4", scope_files={"app/admin.py", "app/routes.py"}, pr_base=base)
    by_rule = {f.rule_id: f for f in res.findings}
    assert by_rule["B605"].drop_reason == "SCANNER_FAILED_ON_BASE" and by_rule["B608"].drop_reason == "SCANNER_FAILED_ON_BASE"
    assert by_rule["generic-api-key"].drop_reason == "PRE_EXISTING"            # gitleaks ran on both sides: compared as usual
    assert luna.calls == [] and sol.calls == []
    note = next(n for n in res.notes if n.startswith("scanner bandit DID NOT RUN:"))
    assert "merge base" in note and "2 finding(s)" in note
    assert not any(n.startswith("PR BASELINE UNAVAILABLE") for n in res.notes)


def test_slice_mode_scans_only_the_impact_slice(tmp_path, monkeypatch):
    """`security --agentic --changed-since <base> --pr-scope slice`: the pipeline runs on a tree holding only the files the change can
    affect. app/config.py (the secret) is outside the slice and never scanned; app/repo.py is reached from the edited routes.py, so its
    old SQL injection is scanned at both commits and left out as pre-existing; the new command injection goes to the models."""
    import repomap.cli as cli
    root, base = pr_repo(tmp_path)
    luna, sol = Model(HYPO_ROUND(), name="luna"), Model(VERIFY_ROUND(), name="sol")
    cl, *_ = clients(luna=luna, sol=sol)
    scanned = []

    def scanner(repo, which=(), **kw):
        scanned.append(Path(repo))
        return content_scanner(repo, which, **kw)

    monkeypatch.setattr(PL, "build_clients", lambda c, env=None: (cl, []))
    monkeypatch.setattr(PL, "run_scanners", scanner)
    monkeypatch.setattr(PL, "preflight", lambda c: [])
    monkeypatch.setattr("repomap.triage.config.load_config", lambda path=None, env=None: cfg())
    out = tmp_path / "o"
    cli.main(["security", str(root), "--agentic", "--changed-since", base, "--pr-scope", "slice", "--run-id", "s1", "-o", str(out), "--quiet"])
    report = json.loads((out / "triage" / "s1" / "triage-report.json").read_text("utf-8"))
    store = json.loads((out / "triage" / "s1" / "findings.json").read_text("utf-8"))
    rules = {f["rule_id"]: f for f in store}
    assert "generic-api-key" not in rules                                   # config.py was not in the slice
    assert rules["B608"]["drop_reason"] == "PRE_EXISTING"
    assert rules["B605"]["drop_reason"] == "" and rules["B605"]["metadata"]["pr_tier"] == "new"
    assert all(not (p / "app" / "config.py").exists() for p in scanned)   # neither tree held it
    assert any(n.startswith("IMPACT SLICE:") for n in report["notes"])
    assert len(luna.calls) == 2
