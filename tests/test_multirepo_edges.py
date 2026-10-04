"""Edge cases for the multi-repo layer: identity matching corners, composition fallbacks,
manifest and file-system failures, and the report's truncation and reachability sections."""
import json
import sys
from pathlib import Path

import pytest

from repomap.linker import ServiceFacts, ServiceIndex, link, resolve_target
from repomap.mounts import extract_mounts
from repomap.model import FileAnalysis, Import
from repomap.report_workspace import build_workspace_markdown
from repomap.servicenames import host_labels, is_public_host
from repomap import workspace as W


def ep(method, path, file="r.py", line=1, handler="h"):
    return {"method": method, "path": path, "framework": "x", "handler": handler, "file": file, "line": line,
            "language": "python"}


def call(method, path, **kw):
    base = {"file": "c.py", "line": 1, "method": method, "path": path, "host_literal": None, "host_envs": [],
            "base_path_envs": [], "hints": [], "local": False, "dynamic": False, "channel": "http",
            "confidence": 0.8, "evidence": [], "symbol": None}
    base.update(kw)
    return base


def svc(name, endpoints=(), calls=(), **kw):
    return ServiceFacts(name=name, endpoints=list(endpoints), http_calls=list(calls), **kw)


# ---------------------------------------------------------------------------
# service identity
# ---------------------------------------------------------------------------

def test_longest_deployment_suffix_wins_and_two_letter_names_are_never_suffix_matched():
    idx = ServiceIndex([svc("auth"), svc("user-auth"), svc("ui")])
    assert [s.name for s in idx.match_host("release-user-auth")] == ["user-auth"]
    assert idx.match_host("release-ui") == []             # `ui` is too short to be a suffix key


def test_match_core_edge_cases():
    idx = ServiceIndex([svc("user-auth-service"), svc("billing-service")])
    assert idx.match_core(()) == []
    assert idx.match_core(("zzz",), subset=True) == []
    assert [s.name for s in idx.match_core(("user", "auth", "v2"), subset=True)] == ["user-auth-service"]


def test_an_env_that_only_partially_names_a_service_is_a_weaker_match():
    web = svc("web", calls=[call("GET", "/x", host_envs=["USER_AUTH_V2_SERVICE_ADDRESS"])])
    auth = svc("user-auth-service", [ep("GET", "/x")])
    r = link([web, auth])
    assert len(r.links) == 1 and r.links[0].target_how == "env-convention"
    assert r.links[0].confidence < 0.7                    # 0.6 partial, not 0.8 exact


def test_members_sharing_a_namespace_word_get_a_short_alias():
    members = [svc("shop-users"), svc("shop-orders"), svc("shop-gateway"), svc("billing")]
    idx = ServiceIndex(members)
    assert [s.name for s in idx.match_host("users")] == ["shop-users"]
    assert idx.implicit == {"shop-users": "users", "shop-orders": "orders", "shop-gateway": "gateway"}
    # two members do not make a namespace
    assert ServiceIndex([svc("a-x"), svc("a-y"), svc("b")]).implicit == {}


def test_resolve_target_with_no_evidence_is_empty():
    web = svc("web")
    assert resolve_target(call("GET", "/x"), web, ServiceIndex([web]), {}).service is None


# ---------------------------------------------------------------------------
# matching and link kinds
# ---------------------------------------------------------------------------

def test_service_wide_base_path_is_tried_as_a_variant():
    web = svc("web", calls=[call("GET", "/status-service/deployments", host_envs=["S_URL"])])
    status = svc("status", [ep("GET", "/deployments")], base_path="/status-service")
    lk = link([web, svc("x"), status], {"S_URL": {"status"}}).links[0]
    assert lk.effective_path == "/status-service/deployments"


def test_a_call_with_no_path_links_the_service_only():
    web = svc("web", calls=[call("GET", None, host_envs=["API_URL"])])
    lk = link([web, svc("api", [ep("GET", "/x")])], {"API_URL": {"api"}}).links[0]
    assert (lk.match, lk.endpoint_path, lk.callee) == ("service-only", None, "api")
    assert lk.confidence < 0.7


def test_same_origin_without_a_path_or_without_a_matching_route_is_reported():
    own = svc("web", [ep("GET", "/known")],
              calls=[call("GET", "/unknown"), call("GET", None, line=2, hints=[])])
    r = link([own])
    assert [(u.line, u.reason, u.detail) for u in r.unlinked] == [
        (1, "same-origin", "no matching endpoint in this repository"), (2, "same-origin", "no path to match")]


def test_two_equally_good_endpoints_are_both_reported_as_ambiguous_with_lower_confidence():
    web = svc("web", calls=[call("GET", "/x/1", host_envs=["S_URL"])])
    s = svc("s", [ep("GET", "/x/{}", file="a.py", line=1), ep("GET", "/x/{}", file="b.py", line=2)])
    r = link([web, s], {"S_URL": {"s"}})
    assert len(r.links) == 2 and all(l.ambiguous for l in r.links)
    single = link([svc("web", calls=[call("GET", "/x/1", host_envs=["S_URL"])]),
                   svc("s", [ep("GET", "/x/{}")])], {"S_URL": {"s"}}).links[0]
    assert r.links[0].confidence < single.confidence


# ---------------------------------------------------------------------------
# mounts
# ---------------------------------------------------------------------------

def _fa(path, text, imports=(), endpoints=()):
    return FileAnalysis(path=path, language="python", analyzer="test", analyzer_version=1, sha256="0", size=len(text),
                        lines=len(text.splitlines()), status="analyzed", imports=list(imports), endpoints=list(endpoints))


def test_extract_mounts_without_source_access_or_on_failure_is_empty():
    assert extract_mounts([_fa("a.py", "")], None) == []

    def boom(_):
        raise RuntimeError("disk gone")
    assert extract_mounts([_fa("a.py", "x")], boom) == []


def test_unresolvable_includes_and_non_literal_prefixes_add_nothing():
    text = ("from fastapi import FastAPI\napp = FastAPI()\n"
            "app.include_router(mystery.router, prefix='/api')\n"
            "app.include_router(other.router, prefix=PREFIX)\n"
            "app.include_router(other.router)\n")
    assert extract_mounts([_fa("m.py", text)], lambda p: text) == []


def test_django_regex_prefix_unresolvable_module_and_non_drf_register_are_ignored():
    text = ("from django.urls import path, include, re_path\n"
            "urlpatterns = [re_path(r'^api/', include('billing.urls')), path('x/', include('nowhere.urls')),\n"
            "               path('y/', include(router.urls))]\nrouter.register(r'things', ThingViewSet)\n"
            "other.register('a', B)\n")
    assert extract_mounts([_fa("proj/urls.py", text)], lambda p: text) == []


def test_drf_register_with_a_dynamic_prefix_is_skipped():
    text = ("from rest_framework import routers\nrouter = routers.DefaultRouter()\n"
            "router.register(PREFIX, V)\nrouter.register(r'ok', V)\n")
    out = extract_mounts([_fa("urls.py", text)], lambda p: text)
    assert [(m["kind"], m["prefix"]) for m in out] == [("route", "/ok")]


# ---------------------------------------------------------------------------
# hosts
# ---------------------------------------------------------------------------

def test_host_helpers():
    assert host_labels("https://user:pw@Billing.Prod.svc.cluster.local:8080/x?y=1") == ("billing.prod", "billing")
    assert is_public_host("localhost") is False and is_public_host("api") is False
    assert is_public_host("api.stripe.com") and not is_public_host("api.prod")
    assert not is_public_host("anything.example") and not is_public_host("api.mycorp.com", ("mycorp.com",))


# ---------------------------------------------------------------------------
# manifest + file-system failure paths
# ---------------------------------------------------------------------------

def test_directory_without_a_manifest_and_non_object_manifests(tmp_path):
    with pytest.raises(W.WorkspaceError, match="no repomap.workspace"):
        W.load_workspace(tmp_path)
    (tmp_path / "w.json").write_text("[1, 2]")
    with pytest.raises(W.WorkspaceError, match="must be an object"):
        W.load_workspace(tmp_path / "w.json")
    with pytest.raises(W.WorkspaceError, match="cannot read"):
        W.load_workspace(tmp_path / "missing.json")


def test_yaml_manifest_valid_invalid_and_without_pyyaml(tmp_path, monkeypatch):
    pytest.importorskip("yaml")
    (tmp_path / "svc").mkdir()
    good = tmp_path / "w.yaml"
    good.write_text("name: demo\nmembers:\n  - path: svc\n    tier: experimental\n")
    ws = W.load_workspace(good)
    assert (ws.name, ws.members[0].tier) == ("demo", "experimental")
    bad = tmp_path / "bad.yaml"
    bad.write_text("members: [unclosed")
    with pytest.raises(W.WorkspaceError, match="invalid YAML"):
        W.load_workspace(bad)
    monkeypatch.setitem(sys.modules, "yaml", None)               # `import yaml` now raises ImportError
    with pytest.raises(W.WorkspaceError, match="PyYAML is not installed"):
        W.load_workspace(good)


def test_roles_are_guessed_from_names():
    assert [W._guess_role(n) for n in ("web-app", "edge-gateway", "rag-service", "superset-analytics", "billing")] \
        == ["frontend", "gateway", "ai", "analytics", None]


def test_env_scanner_caps_large_trees_and_tolerates_unreadable_files(tmp_path, monkeypatch):
    for i in range(6):
        (tmp_path / f"deploy{i}").mkdir()
        (tmp_path / f"deploy{i}" / "values.yaml").write_text(f"X_URL: http://a{i}\n")
    assert len(W._env_files(tmp_path, [tmp_path], limit=3)) >= 3
    ws = W.parse_workspace({"members": [{"path": "deploy0"}]}, tmp_path)
    real = Path.read_text

    def flaky(self, *a, **k):
        if self.name == "values.yaml" and "deploy1" in str(self):
            raise OSError("locked")
        return real(self, *a, **k)
    monkeypatch.setattr(Path, "read_text", flaky)
    env, _ = W.collect_env_bindings(ws)
    assert "http://a0" in env["X_URL"] and "http://a1" not in env["X_URL"]


def test_discovery_survives_unlistable_directories(tmp_path, monkeypatch):
    (tmp_path / "svc").mkdir()
    (tmp_path / "svc" / "package.json").write_text("{}")
    real = Path.iterdir

    def deny(self):
        if self.name == "svc":
            raise OSError("denied")
        return real(self)
    monkeypatch.setattr(Path, "iterdir", deny)
    # `svc` has a marker file, so it is a member even though listing *inside* it is denied
    assert W.discover_members(tmp_path, depth=2) == [{"name": "svc", "path": "svc", "tier": "prod"}]
    assert W._is_project(tmp_path / "nope") is False


# ---------------------------------------------------------------------------
# security reachability end to end, and the report
# ---------------------------------------------------------------------------

DEMO = Path(__file__).resolve().parent.parent / "examples" / "multirepo-demo"


def test_security_flag_adds_reachability_and_skips_findings_without_endpoints(tmp_path):
    m = W.analyze_workspace(W.load_workspace(DEMO), tmp_path, security=True)
    assert "reachability" in m and isinstance(m["reachability"], list)
    from repomap.linker import LinkResult
    assert W.reachable_findings(LinkResult([], [], [], [], [], {}),
                                {"api": [{"rule_id": "x", "severity": "low", "file": "f", "line": 1}]}) == []


def _model(links=0, unlinked=0, reach=()):
    return {
        "workspace": {"name": "w", "tiers_analyzed": "all"},
        "stats": {"services": 1, "analyzed": 1, "http_calls": links + unlinked, "linked": links, "intra_repo": 0,
                  "unlinked": unlinked, "service_edges": 0},
        "services": [{"name": "a", "tier": "prod", "analyzed": True, "endpoints": 1, "http_calls": 1,
                      "languages": {"python": 1}}],
        "edges": [],
        "links": [{"caller": "a", "caller_file": "f.py", "caller_line": i, "method": "GET", "call_path": "/x",
                   "callee": "b", "endpoint_method": "GET", "effective_path": "/x", "match": "exact",
                   "confidence": 0.9, "target_how": "manifest-env", "ambiguous": False}
                  for i in range(links)],
        "unlinked": [{"caller": "a", "file": "g.py", "line": i, "method": "GET", "path": "/y",
                      "reason": "target-unresolved", "detail": "no member matches X", "channel": "http"}
                     for i in range(unlinked)],
        "unreached": {}, "reachability": list(reach)}


def test_report_truncates_long_tables_and_lists_cross_repo_findings():
    md = build_workspace_markdown(_model(links=200, unlinked=20, reach=[
        {"severity": "high", "service": "b", "rule_id": "sqli", "file": "q.py", "line": 3,
         "endpoint": "GET /x", "reachable_from": ["a:f.py:1"]}]), limit=10)
    assert "more in workspace.json" in md and "more" in md.split("target-unresolved")[1]
    assert "## Findings reachable from other repositories" in md and "sqli" in md
    assert json.dumps(_model()) and "Linked calls" not in build_workspace_markdown(_model(links=0, unlinked=0))
