"""Cross-repo linking on a real system: Unguard, 16 services, 7 languages.

Skipped unless a checkout is available (set UNGUARD_DIR, or clone
https://github.com/dynatrace-oss/unguard next to the repo). The ground truth is the helm
chart's declared service dependencies plus endpoint links checked by hand against the callee
source — see evaluation/multirepo.py for how each is derived and what they do not prove."""
import os
from pathlib import Path

import pytest

pytest.importorskip("yaml")
from evaluation.multirepo import GOLDEN, evaluate  # noqa: E402

UNGUARD = Path(os.environ.get("UNGUARD_DIR", "D:/multirepo-targets/unguard-upstream"))
pytestmark = pytest.mark.skipif(not (UNGUARD / "chart" / "values.yaml").is_file(),
                                reason="Unguard checkout not available")


@pytest.fixture(scope="module")
def with_chart(tmp_path_factory):
    return evaluate(UNGUARD, tmp_path_factory.mktemp("ug"))


@pytest.fixture(scope="module")
def without_chart(tmp_path_factory):
    return evaluate(UNGUARD, tmp_path_factory.mktemp("ug2"), use_chart=False)


def test_declared_service_edges_are_found_and_nothing_extra(with_chart):
    assert with_chart["edge_recall"] >= 0.9
    assert with_chart["edge_precision_vs_declared"] == 1.0
    assert with_chart["found_not_declared"] == []


def test_the_one_miss_is_reported_with_its_reason(with_chart):
    """ad-service is ASP.NET Razor/minimal-API; no endpoints are extracted, and the linker says so."""
    assert with_chart["missed"] == [("frontend-nextjs", "ad-service")]
    assert with_chart["missed_because"] == {"frontend-nextjs->ad-service": ["target-has-no-endpoints"]}


def test_hand_verified_endpoint_links(with_chart):
    assert with_chart["golden_wrong_or_missing"] == []
    assert with_chart["golden_correct"] == len(GOLDEN)


def test_service_graph_survives_without_the_deployment_manifest(without_chart):
    """Env var *names* alone (USER_AUTH_SERVICE_ADDRESS) recover the same graph."""
    assert without_chart["edge_recall"] >= 0.9 and without_chart["edge_precision_vs_declared"] == 1.0
    assert {h for e in without_chart["model"]["edges"] for h in e["how"]} == {"env-convention"}


def test_same_origin_frontend_calls_are_not_linked_to_services_by_filename(with_chart):
    """`services/LikeService.ts` calls the Next.js route `/ui/api/like/...` on its own origin; it
    must not become a link to like-service because the file is called LikeService."""
    links = with_chart["model"]["links"]
    assert not [l for l in links if l["caller_file"] == "services/LikeService.ts"]
    assert not [l for l in links if l["target_how"] == "lexical"]
    same = [u for u in with_chart["model"]["unlinked"] if u["reason"] == "same-origin"]
    assert len(same) >= 30


def test_microblog_routes_are_not_prefixed_by_a_method_level_request_mapping(with_chart):
    """Regression: a method-level @RequestMapping("/timeline") was read as the class prefix."""
    eps = {(e["method"], e["effective_path"]) for e in with_chart["model"]["links"]
           if e["callee"] == "microblog-service"}
    assert ("POST", "/post") in eps and ("GET", "/post/{}") in eps
    assert not any(p.startswith("/timeline/post") for _, p in eps)


def test_aspnet_controller_route_includes_the_controller_name(with_chart):
    eps = {l["effective_path"] for l in with_chart["model"]["links"] if l["callee"] == "membership-service"}
    assert "/membership-service/add/{}" in eps
