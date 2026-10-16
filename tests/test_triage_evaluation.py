"""Phase J instruments: Clef calibration and tool-call validation (scripted backends; the maths and the reporting)."""
import json

import pytest

from repomap.core import analyze_repo
from repomap.sast.context import SecurityContext
from repomap.sast.tools import ToolBox
from repomap.triage import clef as K
from repomap.triage import evaluation as E
from repomap.triage.config import ModelSpec
from repomap.triage.llm import StageClient
from test_triage_hypothesis import FILES, Model, final, tool


def corpus_file(tmp_path, labels):
    repo = tmp_path / "app"
    for rel, body in FILES.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
    fs = []
    for i, (label, cx) in enumerate(labels):
        fs.append({"id": f"c{i}", "scanner": "bandit", "rule_id": "B608", "category": "sql-injection", "severity": "high",
                   "file": "app/repo.py", "line_start": 6, "message": "sqli", "label": label, "complexity": cx})
    p = tmp_path / "corpus.json"
    p.write_text(json.dumps({"repo": "app", "findings": fs}), encoding="utf-8")
    return p


class ByLabel:
    """A Clef stand-in that returns a preset score per corpus order."""
    name, model = "scripted", "clef-test"

    def __init__(self, scores):
        self.scores, self.i = list(scores), 0

    def score(self, record):
        p = self.scores[self.i]
        self.i += 1
        return {"answers": {"exploitable": p, "needs_context": 0.2}}


def test_the_corpus_loads_findings_with_snippets_and_validates_labels(tmp_path):
    repo, items = E.load_corpus(corpus_file(tmp_path, [("exploitable", "simple"), ("false_positive", "dataflow")]))
    assert repo.name == "app" and [m["label"] for _, m in items] == ["exploitable", "false_positive"]
    assert "conn.execute" in items[0][0].snippet and items[0][0].repository == "app"
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"repo": "app", "findings": [{"id": "x", "scanner": "s", "rule_id": "r", "category": "c", "file": "f",
                                                            "line_start": 1, "label": "maybe"}]}), encoding="utf-8")
    with pytest.raises(ValueError, match="label must be one of"):
        E.load_corpus(bad)


def test_confusion_precision_recall_and_auroc_on_a_known_set():
    rows = [(0.9, True), (0.8, True), (0.6, False), (0.4, True), (0.2, False), (0.1, False)]
    c = E.confusion(rows, 0.5)
    assert (c["tp"], c["fp"], c["fn"], c["tn"]) == (2, 1, 1, 2) and c["precision"] == round(2 / 3, 4) and c["recall"] == round(2 / 3, 4)
    assert E.auroc([0.9, 0.8, 0.4], [0.6, 0.2, 0.1]) == round(8 / 9, 4)
    assert E.auroc([], [0.1]) is None
    assert E.confusion([], 0.5)["precision"] is None


def test_calibration_detects_an_overconfident_scorer():
    honest = [(0.9, True)] * 9 + [(0.9, False)]
    overconfident = [(0.95, True)] * 5 + [(0.95, False)] * 5
    assert E.calibration(honest)["ece"] < 0.05 < E.calibration(overconfident)["ece"]
    assert E.calibration([])["brier"] is None
    assert E.calibration([(1.0, True)])["bins"][0]["n"] == 1                # p == 1.0 lands in the top bin


def test_the_clef_experiment_reports_every_threshold_and_only_suggests(tmp_path):
    labels = [("exploitable", "simple")] * 6 + [("false_positive", "simple")] * 6 + [("ambiguous", "dataflow")] * 3
    _, items = E.load_corpus(corpus_file(tmp_path, labels))
    scores = [0.95, 0.9, 0.9, 0.85, 0.8, 0.7] + [0.1, 0.2, 0.15, 0.3, 0.4, 0.05] + [0.5, 0.6, 0.45]
    r = E.clef_experiment(items, ByLabel(scores))
    assert r["n_scored"] == 15 and r["n_decided"] == 12 and r["n_ambiguous"] == 3 and r["auroc"] == 1.0
    assert len(r["threshold_table"]) == 19 and r["suggestion"]["clef_high"] is not None and r["suggestion"]["clef_low"] is not None
    assert r["suggestion"]["clef_low"] <= r["suggestion"]["clef_high"] and "far too few" in r["suggestion"]["caveat"]
    assert "not a setting" in r["suggestion"]["caveat"] and r["ambiguous_scores"] == [0.45, 0.5, 0.6]
    txt = E.format_clef_report(r)
    assert "AUROC 1.0" in txt and "suggested clef_low" in txt and "CAVEAT" in txt


def test_errors_are_counted_not_scored(tmp_path):
    _, items = E.load_corpus(corpus_file(tmp_path, [("exploitable", "simple")] * 2))

    class Flaky(ByLabel):
        failed = False

        def score(self, record):
            if not self.failed:
                self.failed = True
                raise K.ClefUnavailable("503")
            return super().score(record)
    r = E.clef_experiment(items, Flaky([0.9]))
    assert r["n_scored"] == 1 and r["n_errors"] == 1 and r["errors"][0]["error"] == "503"


def test_a_backend_that_ranks_badly_is_visible_in_the_numbers(tmp_path):
    _, items = E.load_corpus(corpus_file(tmp_path, [("exploitable", "simple")] * 4 + [("false_positive", "simple")] * 4))
    r = E.clef_experiment(items, ByLabel([0.1, 0.2, 0.3, 0.2, 0.9, 0.8, 0.9, 0.7]))
    assert r["auroc"] < 0.1 and r["suggestion"]["clef_high"] is None


# ---------------------------------------------------------------------------
# tool-calling
# ---------------------------------------------------------------------------

@pytest.fixture()
def ctx(tmp_path):
    repo = tmp_path / "app"
    for rel, body in FILES.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
    return SecurityContext(repo, analyze_repo(repo, tmp_path / "c", security=True))


def run_tc(tmp_path, ctx, model, mix):
    _, items = E.load_corpus(corpus_file(tmp_path, mix))
    return E.toolcall_experiment(items, StageClient(ModelSpec("ollama", model.model), model), ctx, ToolBox(ctx),
                                 bar=E.ToolCallBar(min_per_bucket=2))


GOOD = lambda: [tool(("read_file", {"path": "app/repo.py"})), final()]


def test_a_reliable_model_passes_every_complexity_bucket(tmp_path, ctx):
    mix = [("exploitable", "simple")] * 2 + [("exploitable", "cross_file")] * 2 + [("exploitable", "dataflow")] * 2
    r = run_tc(tmp_path, ctx, Model(GOOD() * 6, name="good"), mix)
    assert r["acceptable_for_step3"] and r["overall"]["tool_call_success_rate"] == 1.0 and r["overall"]["successful_investigation_rate"] == 1.0
    assert set(r["buckets"]) == {"simple", "cross_file", "dataflow"} and list(r["served_models"]) == ["good"]
    assert "ACCEPTABLE as the Step-3 model: YES" in E.format_toolcall_report(r)


def test_malformed_tool_calls_and_failed_investigations_fail_the_bar(tmp_path, ctx):
    sloppy = [tool(("read_file", {"path": "nope.py"}), ("rm_rf", {}), ("find_callers", {"symbol": 1})), final(), final(),
              "garbage", "garbage", "garbage", "garbage"]
    mix = [("exploitable", "simple")] * 2 + [("exploitable", "cross_file")] * 2 + [("exploitable", "dataflow")] * 2
    r = run_tc(tmp_path, ctx, Model(sloppy * 4, name="sloppy"), mix)
    assert not r["acceptable_for_step3"] and r["overall"]["invalid_tool_args"] >= 3 and r["overall"]["tool_call_success_rate"] < 0.9
    assert "ACCEPTABLE as the Step-3 model: NO" in E.format_toolcall_report(r)


def test_a_bucket_too_small_to_judge_cannot_pass_and_a_missing_bucket_fails(tmp_path, ctx):
    r = run_tc(tmp_path, ctx, Model(GOOD() * 3, name="good"), [("exploitable", "simple")] * 3)
    assert r["buckets"]["simple"]["passes"] and not r["acceptable_for_step3"]          # no cross_file / dataflow findings were tested
    tiny = run_tc(tmp_path, ctx, Model(GOOD() * 3, name="good"),
                  [("exploitable", "simple")] + [("exploitable", "cross_file")] + [("exploitable", "dataflow")])
    assert not any(b["passes"] for b in tiny["buckets"].values())


def test_the_clef_experiment_cost_is_estimated_up_front(tmp_path):
    _, items = E.load_corpus(corpus_file(tmp_path, [("exploitable", "simple")] * 20))
    class Hosted(ByLabel):
        model = "@cf/cloudflare/clef-flash"
    cost = E.estimate_clef_cost(items, Hosted([0.5] * 20))
    assert 0 < cost < 500                                                       # 20 findings are a few Neurons each, nowhere near 10,000
    assert E.estimate_clef_cost(items[:5], Hosted([0.5] * 5)) < cost
