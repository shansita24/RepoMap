"""An investigation is minutes of model calls: the pipeline says so after every finding, so a CI log (and the dashboard) never looks hung."""
from __future__ import annotations

from test_triage_pipeline import HYPO_ROUND, VERIFY_ROUND, Model, canned, cfg, clients, repo  # noqa: F401  (repo is a fixture)

from repomap.triage import pipeline as PL


def test_every_finished_finding_is_announced_with_its_state_and_the_tokens_used_so_far(repo, tmp_path):
    lines = []
    cl, *_ = clients(luna=Model(HYPO_ROUND(), name="luna"), sol=Model(VERIFY_ROUND(), name="sol"))
    PL.Pipeline(cfg(), cl, tmp_path / "runs", progress=lines.append).run(repo, run_id="p1", scan_report=canned(repo))
    done = [l for l in lines if l.startswith("investigated ")]
    assert done, lines
    assert done[0].startswith("investigated 1/") and " at " in done[0] and "-> CONFIRMED" in done[0] and "hosted tokens used so far" in done[0]
