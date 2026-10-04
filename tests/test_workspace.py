"""Workspace layer: manifest, discovery, env bindings, tiers, and the end-to-end demo
(a monorepo frontend/backend, a Superset-style analytics service, an AI service, and an
experimental tier)."""
import json
import shutil
from pathlib import Path

import pytest

from repomap.cli import main
from repomap.linker import HttpLink, LinkResult
from repomap.report_workspace import build_workspace_markdown
from repomap.workspace import (WorkspaceError, analyze_workspace, collect_env_bindings, discover_members,
                               init_manifest, load_workspace, parse_workspace, reachable_findings,
                               scan_env_text)

DEMO = Path(__file__).resolve().parent.parent / "examples" / "multirepo-demo"


@pytest.fixture(scope="module")
def demo_model(tmp_path_factory):
    return analyze_workspace(load_workspace(DEMO), tmp_path_factory.mktemp("ws"))


def _links(model):
    return {(l["caller"], l["method"], l["call_path"], l["callee"], l["endpoint_method"], l["effective_path"])
            for l in model["links"] if l["channel"] == "http"}


# ---------------------------------------------------------------------------
# manifest
# ---------------------------------------------------------------------------

def test_manifest_reports_every_problem_at_once(tmp_path):
    (tmp_path / "a").mkdir()
    with pytest.raises(WorkspaceError) as e:
        parse_workspace({"members": [{"path": "a"}, {"name": "a", "path": "a"}, {"path": "missing"},
                                     {"name": "x"}]}, tmp_path)
    problems = e.value.args[0]
    assert len(problems) == 3
    assert any("duplicate name" in p for p in problems)
    assert any("does not exist" in p for p in problems)
    assert any("needs at least a `path`" in p for p in problems)


def test_empty_workspace_is_an_error(tmp_path):
    with pytest.raises(WorkspaceError):
        parse_workspace({"members": []}, tmp_path)


def test_manifest_is_found_in_a_directory_and_defaults_apply(tmp_path):
    (tmp_path / "svc").mkdir()
    (tmp_path / "repomap.workspace.json").write_text(json.dumps({"members": [{"path": "svc"}]}))
    ws = load_workspace(tmp_path)
    m = ws.members[0]
    assert (m.name, m.tier) == ("svc", "prod")


def test_invalid_json_is_a_workspace_error(tmp_path):
    (tmp_path / "w.json").write_text("{nope")
    with pytest.raises(WorkspaceError, match="invalid JSON"):
        load_workspace(tmp_path / "w.json")


# ---------------------------------------------------------------------------
# discovery
# ---------------------------------------------------------------------------

def _tree(root: Path, spec: dict):
    for rel, body in spec.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body)


def test_init_finds_services_and_tiers_by_glob(tmp_path):
    _tree(tmp_path, {
        "web-app/package.json": "{}", "billing-api/pyproject.toml": "", "poc-agent/requirements.txt": "",
        "poc-voice/requirements.txt": "", "docs/readme.md": "x", "node_modules/x/package.json": "{}",
        "deploy/values.yaml": "api:\n  env:\n    A_URL: http://a\n"})
    data = init_manifest(tmp_path, experimental=("poc-*",))
    tiers = {m["name"]: m["tier"] for m in data["members"]}
    assert tiers == {"web-app": "prod", "billing-api": "prod", "poc-agent": "experimental",
                     "poc-voice": "experimental"}
    assert next(m for m in data["members"] if m["name"] == "web-app")["role"] == "frontend"
    assert data["manifests"] == ["deploy/values.yaml"]


def test_monorepo_packages_are_found_at_depth_two(tmp_path):
    _tree(tmp_path, {"apps/web/package.json": "{}", "apps/api/package.json": "{}"})
    assert {m["name"] for m in discover_members(tmp_path, depth=2)} == {"web", "api"}
    assert discover_members(tmp_path, depth=1) == []


# ---------------------------------------------------------------------------
# env bindings from deployment files
# ---------------------------------------------------------------------------

def test_env_scanner_reads_helm_compose_k8s_and_dotenv():
    text = """
env:
  API_URL: http://api:8080              # helm / compose mapping
  - TOKEN_URL=http://auth:9000          # compose list form
  - name: USER_AUTH_ADDRESS             # k8s container env
    value: "user-auth-service:9091"
  - name: FROM_SECRET
    valueFrom:
      secretKeyRef: {name: s, key: k}
PORT_URL=http://x:1                      # dotenv
TEMPLATED: "{{ .Values.thing }}"
INTERPOLATED: ${OTHER_VAR}
DEFAULTED: ${FOO:-http://fallback:7000}
"""
    got = {n: v for n, v, _ in scan_env_text(text)}
    assert got["API_URL"] == "http://api:8080"
    assert got["TOKEN_URL"] == "http://auth:9000"
    assert got["USER_AUTH_ADDRESS"] == "user-auth-service:9091"
    assert got["PORT_URL"] == "http://x:1"
    assert got["DEFAULTED"] == "http://fallback:7000"
    assert "FROM_SECRET" not in got and "TEMPLATED" not in got and "INTERPOLATED" not in got


def test_manual_env_bindings_win_and_are_labelled(tmp_path):
    (tmp_path / "svc").mkdir()
    ws = parse_workspace({"members": [{"path": "svc"}], "env": {"X_URL": "http://svc"}}, tmp_path)
    env, src = collect_env_bindings(ws)
    assert env["X_URL"] == {"http://svc"}
    assert src["X_URL"][0]["file"] == "<manifest env>"


# ---------------------------------------------------------------------------
# the demo, end to end
# ---------------------------------------------------------------------------

def test_demo_links_every_hop_across_five_repos(demo_model):
    assert _links(demo_model) == {
        ("web", "GET", "/api/quotas/{}", "api", "GET", "/api/quotas/{}"),
        ("web", "POST", "/api/quotas", "api", "POST", "/api/quotas"),
        ("web", "DELETE", "/api/quotas/{}", "api", "DELETE", "/api/quotas/{}"),
        ("web", "POST", "/api/dashboards/guest-token", "api", "POST", "/api/dashboards/guest-token"),
        # api -> ai-services and api -> the Superset-style analytics service
        ("api", "POST", "/ai/v1/summarize", "ai-services", "POST", "/ai/v1/summarize"),
        ("api", "POST", "/api/v1/security/guest_token", "superset", "POST", "/api/v1/security/guest_token"),
        # and back: ai-services -> api, whose route only exists once the Express mount is composed
        ("ai-services", "GET", "/api/quotas/{}", "api", "GET", "/api/quotas/{}"),
    }


def test_demo_service_graph(demo_model):
    assert {(e["caller"], e["callee"]) for e in demo_model["edges"]} == {
        ("web", "api"), ("web", "ai-services"), ("api", "ai-services"), ("api", "superset"),
        ("ai-services", "api")}


def test_demo_fastapi_router_prefix_and_include_prefix_are_composed(demo_model):
    lk = next(l for l in demo_model["links"] if l["callee"] == "ai-services" and l["channel"] == "http")
    assert lk["endpoint_path"] == "/summarize"                  # as declared on the router
    assert lk["effective_path"] == "/ai/v1/summarize"           # APIRouter(prefix="/v1") + include_router(prefix="/ai")
    assert lk["match"] == "mounted"


def test_demo_express_mount_prefix_is_composed(demo_model):
    lk = next(l for l in demo_model["links"] if l["caller"] == "ai-services")
    assert lk["endpoint_path"] != lk["effective_path"]          # router-relative `/:teamId` -> full path
    assert lk["match"] == "mounted"


def test_demo_hosts_come_from_deployment_values_not_guesses(demo_model):
    assert {l["target_how"] for l in demo_model["links"]} == {"manifest-env"}
    assert all(l["confidence"] >= 0.85 for l in demo_model["links"])


def test_demo_dangling_call_and_external_traffic_are_accounted_for(demo_model):
    reasons = {(u["file"], u["reason"]) for u in demo_model["unlinked"]}
    assert reasons == {("src/api.ts", "no-matching-endpoint"), ("src/realtime.ts", "external-service")}
    assert {u["channel"] for u in demo_model["unlinked"]} == {"http", "supabase-realtime"}


def test_demo_websocket_and_graphql_are_linked_to_their_servers(demo_model):
    by = {l["channel"]: l for l in demo_model["links"] if l["channel"] != "http"}
    assert (by["websocket"]["callee"], by["websocket"]["endpoint_method"], by["websocket"]["effective_path"])         == ("ai-services", "WEBSOCKET", "/ai/v1/stream")          # APIRouter(prefix="/v1") + include prefix "/ai"
    assert (by["graphql"]["callee"], by["graphql"]["endpoint_method"], by["graphql"]["effective_path"])         == ("api", "POST", "/graphql")
    assert demo_model["stats"]["linked_by_channel"] == {"graphql": 1, "http": 7, "websocket": 1}


def test_demo_routes_nobody_calls_are_listed(demo_model):
    assert {e["path"] for e in demo_model["unreached"]["api"]} == {"/health", "/internal/ai-callback"}
    assert {e["path"] for e in demo_model["unreached"]["superset"]} == {"/api/v1/chart/{}", "/health"}


def test_demo_experimental_tier_is_skipped_by_default_and_included_on_request(demo_model, tmp_path):
    assert demo_model["members"]["poc-agent"]["analyzed"] is False
    assert not any(l["caller"] == "poc-agent" for l in demo_model["links"])
    full = analyze_workspace(load_workspace(DEMO), tmp_path, tiers=None)
    callers = {(l["caller"], l["callee"]) for l in full["links"] if l["caller"] == "poc-agent"}
    assert callers == {("poc-agent", "api"), ("poc-agent", "ai-services")}


def test_a_prod_call_into_an_unanalyzed_tier_is_reported(tmp_path):
    ws_dir = tmp_path / "w"
    shutil.copytree(DEMO, ws_dir)
    # make the prod AI service call the experimental agent
    (ws_dir / "ai-services" / "app" / "main.py").write_text(
        'import os\nimport requests\n\n\ndef go():\n    requests.get(os.getenv("POC_AGENT_URL") + "/status")\n')
    (ws_dir / "experimental" / "poc-agent" / "agent.py").write_text(
        "from fastapi import FastAPI\napp = FastAPI()\n\n\n@app.get('/status')\ndef s():\n    return 1\n")
    manifest = json.loads((ws_dir / "repomap.workspace.json").read_text())
    manifest["env"] = {"POC_AGENT_URL": "http://poc-agent:9000"}
    (ws_dir / "repomap.workspace.json").write_text(json.dumps(manifest))
    m = analyze_workspace(load_workspace(ws_dir), tmp_path / "out")
    u = [x for x in m["unlinked"] if x["reason"] == "target-not-analyzed"]
    assert len(u) == 1 and "poc-agent" in u[0]["detail"] and "experimental" in u[0]["detail"]


def test_second_run_reuses_the_per_member_cache(tmp_path):
    ws = load_workspace(DEMO)
    first = analyze_workspace(ws, tmp_path)
    second = analyze_workspace(ws, tmp_path)
    assert first["links"] == second["links"] and first["unlinked"] == second["unlinked"]
    assert {p.name for p in (tmp_path / "cache").iterdir()} == {"web", "api", "superset", "ai-services"}


# ---------------------------------------------------------------------------
# reachability across repos
# ---------------------------------------------------------------------------

def test_a_finding_on_an_endpoint_is_attributed_to_the_repos_that_call_it():
    lk = HttpLink(caller="web", caller_file="a.ts", caller_line=5, caller_symbol=None, callee="api",
                  callee_file="q.js", callee_line=3, callee_handler="h", method="POST", call_path="/quotas",
                  endpoint_method="POST", endpoint_path="/", effective_path="/api/quotas", match="mounted",
                  target_how="manifest-env", confidence=0.9)
    result = LinkResult(services=[], links=[lk], intra=[], unlinked=[], edges=[], unreached={})
    findings = {"api": [{"rule_id": "sqli", "severity": "high", "file": "q.js", "line": 3,
                         "endpoint": "POST /api/quotas", "title": "SQL injection"},
                        {"rule_id": "xss", "severity": "low", "file": "q.js", "line": 9,
                         "endpoint": "GET /unrelated", "title": "x"}]}
    out = reachable_findings(result, findings)
    assert [(r["rule_id"], r["reachable_from"]) for r in out] == [("sqli", ["web:a.ts:5"])]


# ---------------------------------------------------------------------------
# report + CLI
# ---------------------------------------------------------------------------

def test_markdown_report_has_graph_links_and_reasons(demo_model):
    md = build_workspace_markdown(demo_model)
    for needle in ("```mermaid", "web -->|5| api", "## Linked calls", "no-matching-endpoint",
                   "external-service", "| channel |", "## Endpoints nothing in the workspace calls"):
        assert needle in md, needle


def test_cli_init_then_link(tmp_path, capsys):
    root = tmp_path / "sys"
    _tree(root, {"web/package.json": "{}", "api/requirements.txt": "flask\n",
                 "api/app.py": "from flask import Flask\napp = Flask(__name__)\n\n"
                               "@app.route('/ping')\ndef ping():\n    return 'x'\n",
                 "web/src/a.js": "fetch(`${process.env.API_URL}/ping`)\n",
                 "deploy/values.yaml": "web:\n  env:\n    API_URL: http://api:5000\n"})
    assert main(["workspace", "init", str(root)]) == 0
    assert main(["workspace", "init", str(root)]) == 2                      # refuses to overwrite
    assert main(["workspace", "link", str(root), "-q"]) == 0
    out = json.loads((root / ".repomap-workspace" / "workspace.json").read_text())
    assert [(l["caller"], l["callee"], l["endpoint_path"]) for l in out["links"]] == [("web", "api", "/ping")]
    assert (root / ".repomap-workspace" / "workspace.md").read_text().startswith("# Workspace")


def test_cli_link_with_a_broken_manifest_exits_2(tmp_path, capsys):
    (tmp_path / "w.json").write_text(json.dumps({"members": [{"path": "nope"}]}))
    assert main(["workspace", "link", str(tmp_path / "w.json")]) == 2
    assert "does not exist" in capsys.readouterr().err
