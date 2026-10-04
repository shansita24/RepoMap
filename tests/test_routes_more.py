"""Route facts for Go groups, Next.js file routes, ASP.NET (minimal APIs + Razor Pages), DRF `@action`,
OpenAPI import, and linking of WebSocket / GraphQL / Supabase channels."""
import json
from pathlib import Path

import pytest

from repomap.core import analyze_repo
from repomap.linker import ServiceFacts, compose_endpoints, link
from repomap.openapi import find_specs, merge_spec_endpoints, spec_endpoints


def _model(tmp_path: Path, files: dict[str, str]) -> dict:
    repo = tmp_path / "repo"
    for rel, body in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
    return analyze_repo(repo, tmp_path / "cache")


def _addresses(model: dict) -> set[tuple[str, str]]:
    svc = ServiceFacts("s", endpoints=model["endpoints"], imports=model["imports"], mounts=model["mounts"])
    return {(e.method, e.paths[0][0]) for e in compose_endpoints(svc)}


# ---------------------------------------------------------------------------
# Go
# ---------------------------------------------------------------------------

GO = '''package main

import (
    "github.com/labstack/echo/v4"
    "os"
)

var apiPath = GetEnv("API_PATH", "/status-service")

func main() {
    server := echo.New()
    api := server.Group(apiPath)
    v1 := api.Group("/v1")
    api.GET("/deployments", h)
    v1.POST("/items", h)
    server.GET("/healthz", h)
}
'''


def test_go_group_prefix_from_an_env_default_and_a_nested_group(tmp_path):
    assert _addresses(_model(tmp_path, {"server.go": GO})) == {
        ("GET", "/status-service/deployments"), ("POST", "/status-service/v1/items"), ("GET", "/healthz")}


def test_go_group_with_a_dynamic_prefix_adds_nothing(tmp_path):
    m = _model(tmp_path, {"s.go": "package main\nfunc f(p string) {\n  g := e.Group(p)\n  g.GET(\"/x\", h)\n}\n"})
    assert m["mounts"] == []


# ---------------------------------------------------------------------------
# Next.js
# ---------------------------------------------------------------------------

def test_nextjs_app_router_methods_params_groups_and_base_path(tmp_path):
    m = _model(tmp_path, {
        "next.config.js": "module.exports = { basePath: '/ui' };\n",
        "app/api/like/[postId]/route.ts": "export async function POST(req) {}\nexport const DELETE = async () => {};\n",
        "app/api/files/[...path]/route.ts": "export async function GET() {}\n",
        "app/(marketing)/api/hello/route.ts": "export async function GET() {}\n",
        "app/api/none/route.ts": "const x = 1;\n",
    })
    assert _addresses(m) == {("POST", "/ui/api/like/{}"), ("DELETE", "/ui/api/like/{}"),
                             ("GET", "/ui/api/files/{**}"), ("GET", "/ui/api/hello")}


def test_nextjs_pages_router_and_src_layout(tmp_path):
    m = _model(tmp_path, {
        "src/pages/api/users/[id].ts": ("export default function handler(req, res) {\n"
                                        "  if (req.method === 'PUT') {}\n  if (req.method === 'DELETE') {}\n}\n"),
        "src/pages/api/index.ts": "export default function handler(req, res) {}\n",
    })
    assert _addresses(m) == {("PUT", "/api/users/{}"), ("DELETE", "/api/users/{}"), ("ALL", "/api")}


def test_a_client_call_to_its_own_nextjs_route_becomes_an_intra_link(tmp_path):
    m = _model(tmp_path, {
        "next.config.js": "module.exports = { basePath: '/ui' };\n",
        "app/api/like/[postId]/route.ts": "export async function POST(req) {}\n",
        "services/like.ts": "import path from 'path';\nconst BASE = '/ui';\n"
                            "export const like = (id) => fetch(path.join(BASE, `/api/like/${id}`), { method: 'POST' });\n"})
    web = ServiceFacts("web", endpoints=m["endpoints"], imports=m["imports"], mounts=m["mounts"],
                       http_calls=m["http_calls"])
    r = link([web])
    assert [(l.effective_path, l.callee) for l in r.intra] == [("/ui/api/like/{}", "web")] and r.unlinked == []


# ---------------------------------------------------------------------------
# ASP.NET
# ---------------------------------------------------------------------------

def test_aspnet_minimal_api_groups_and_methods(tmp_path):
    m = _model(tmp_path, {"Program.cs": (
        "var app = WebApplication.Create(args);\n"
        "var api = app.MapGroup(\"/api\");\nvar v2 = api.MapGroup(\"/v2\");\n"
        "api.MapGet(\"/ping\", () => \"pong\");\nv2.MapPost(\"/orders/{id}\", (int id) => id);\n"
        "app.MapMethods(\"/multi\", new[] { \"PUT\", \"PATCH\" }, () => 1);\napp.MapDelete(\"/x\", () => 1);\n")})
    assert _addresses(m) == {("GET", "/api/ping"), ("POST", "/api/v2/orders/{}"), ("PUT", "/multi"),
                             ("PATCH", "/multi"), ("DELETE", "/x")}


def test_razor_pages_routes_methods_templates_and_index(tmp_path):
    cs = "using Microsoft.AspNetCore.Mvc.RazorPages;\npublic class M : PageModel {\n%s\n}\n"
    m = _model(tmp_path, {
        "Pages/ads.cshtml": "@page\n@model M\n", "Pages/ads.cshtml.cs": cs % "public void OnGet() {}",
        "Pages/ads/delete.cshtml": "\ufeff@page\n", "Pages/ads/delete.cshtml.cs": cs % "public async Task<IActionResult> OnPostAsync() { }",
        "Pages/Index.cshtml": "@page\n", "Pages/Index.cshtml.cs": cs % "public void OnGet() {}",
        "Pages/item.cshtml": "@page \"{id:int}\"\n", "Pages/item.cshtml.cs": cs % "public void OnGet(int id) {}",
        "Pages/custom.cshtml": "@page \"/elsewhere\"\n", "Pages/custom.cshtml.cs": cs % "public void OnPut() {}",
        "Pages/Shared/_Layout.cshtml": "@page\n", "Pages/Shared/_Layout.cshtml.cs": cs % "public void OnGet() {}",
        "Pages/NotAPage.cshtml": "<p>no @page directive</p>\n", "Pages/NotAPage.cshtml.cs": cs % "public void OnGet() {}",
    })
    assert _addresses(m) == {("GET", "/ads"), ("POST", "/ads/delete"), ("GET", "/"), ("GET", "/item/{id:int}"),
                             ("PUT", "/elsewhere")} or \
        _addresses(m) == {("GET", "/ads"), ("POST", "/ads/delete"), ("GET", "/"), ("GET", "/item/{}"),
                          ("PUT", "/elsewhere")}


# ---------------------------------------------------------------------------
# DRF @action
# ---------------------------------------------------------------------------

def test_drf_action_routes(tmp_path):
    m = _model(tmp_path, {
        "proj/urls.py": ("from django.urls import path, include\nfrom rest_framework import routers\n"
                         "from billing.views import QuotaViewSet\nrouter = routers.DefaultRouter()\n"
                         "router.register(r'quotas', QuotaViewSet)\n"
                         "urlpatterns = [path('api/', include(router.urls))]\n"),
        "billing/views.py": ("from rest_framework import viewsets\nfrom rest_framework.decorators import action\n\n"
                             "class QuotaViewSet(viewsets.ModelViewSet):\n"
                             "    @action(detail=True, methods=['post'], url_path='approve')\n"
                             "    def approve(self, request, pk=None): pass\n\n"
                             "    @action(detail=False, methods=['get'])\n"
                             "    def summary(self, request): pass\n\n"
                             "class Other(viewsets.ViewSet):\n"
                             "    @action(detail=False)\n    def nope(self, request): pass\n")})
    assert _addresses(m) == {("ALL", "/api/quotas"), ("ALL", "/api/quotas/{}"),
                             ("POST", "/api/quotas/{}/approve"), ("GET", "/api/quotas/summary")}


# ---------------------------------------------------------------------------
# OpenAPI
# ---------------------------------------------------------------------------

SPEC = {"openapi": "3.0.0", "servers": [{"url": "https://{host}/billing/v1"}],
        "paths": {"/invoices": {"get": {"operationId": "listInvoices"}, "post": {}, "parameters": []},
                  "/invoices/{id}": {"delete": {"operationId": "dropInvoice"}}}}


def test_openapi_operations_become_endpoints_with_the_server_base_path(tmp_path):
    (tmp_path / "openapi.json").write_text(json.dumps(SPEC))
    eps = spec_endpoints(tmp_path / "openapi.json", tmp_path)
    assert {(e["method"], e["path"], e["handler"]) for e in eps} == {
        ("GET", "/billing/v1/invoices", "listInvoices"), ("POST", "/billing/v1/invoices", ""),
        ("DELETE", "/billing/v1/invoices/{id}", "dropInvoice")}
    assert all(e["framework"] == "openapi" and e["file"] == "openapi.json" for e in eps)


def test_swagger2_base_path_and_non_specs_and_duplicates(tmp_path):
    (tmp_path / "swagger.json").write_text(json.dumps({"swagger": "2.0", "basePath": "/api",
                                                        "paths": {"/a": {"get": {}}}}))
    (tmp_path / "openapi-notes.json").write_text(json.dumps({"hello": "world"}))
    (tmp_path / "openapi-bad.json").write_text("{nope")
    existing = [{"method": "GET", "path": "/api/a", "file": "app.py", "line": 3}]
    merged, info = merge_spec_endpoints(existing, tmp_path)
    assert merged == existing                              # the source already gave GET /api/a
    assert info == {"specs": 1, "skipped": 0, "added": 0}


def test_yaml_specs_are_read_when_pyyaml_exists_and_skipped_when_not(tmp_path, monkeypatch):
    pytest.importorskip("yaml")
    (tmp_path / "openapi.yaml").write_text("openapi: 3.0.0\npaths:\n  /x:\n    get: {}\n")
    merged, info = merge_spec_endpoints([], tmp_path)
    assert [(e["method"], e["path"]) for e in merged] == [("GET", "/x")] and info["added"] == 1
    import sys
    monkeypatch.setitem(sys.modules, "yaml", None)
    merged, info = merge_spec_endpoints([], tmp_path)
    assert merged == [] and info["skipped"] == 1


def test_spec_discovery_skips_vendored_trees_and_is_bounded(tmp_path):
    (tmp_path / "node_modules" / "x").mkdir(parents=True)
    (tmp_path / "node_modules" / "x" / "openapi.json").write_text("{}")
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "openapi.v2.json").write_text("{}")
    assert [p.name for p in find_specs(tmp_path)] == ["openapi.v2.json"]


def test_a_member_with_only_an_openapi_contract_links_through_the_workspace(tmp_path):
    from repomap.workspace import analyze_workspace, parse_workspace
    (tmp_path / "web").mkdir()
    (tmp_path / "web" / "app.js").write_text("fetch(`${process.env.BILLING_URL}/billing/v1/invoices`);\n")
    (tmp_path / "billing").mkdir()
    (tmp_path / "billing" / "openapi.json").write_text(json.dumps(SPEC))
    (tmp_path / "billing" / "Program.cs").write_text("class P {}\n")
    ws = parse_workspace({"members": [{"path": "web"}, {"path": "billing"}], "env": {"BILLING_URL": "http://billing"}},
                         tmp_path)
    out = analyze_workspace(ws, tmp_path / "out")
    assert [(l["callee"], l["endpoint_method"], l["effective_path"]) for l in out["links"]] == [
        ("billing", "GET", "/billing/v1/invoices")]
    assert out["members"]["billing"]["openapi_endpoints_added"] == 3


# ---------------------------------------------------------------------------
# channels
# ---------------------------------------------------------------------------

def ep(method, path, file="s.py", line=1):
    return {"method": method, "path": path, "framework": "x", "handler": "h", "file": file, "line": line,
            "language": "python"}


def call(channel, path=None, **kw):
    base = {"file": "c.ts", "line": 1, "method": None, "path": path, "host_literal": None, "host_envs": [],
            "base_path_envs": [], "hints": [], "local": False, "dynamic": False, "channel": channel,
            "confidence": 0.8, "evidence": [], "symbol": None}
    base.update(kw)
    return base


def test_websocket_links_to_a_websocket_route_not_to_a_get_route_of_the_same_path():
    web = ServiceFacts("web", http_calls=[call("websocket", "/ws/stream", host_envs=["AI_WS"])])
    ai = ServiceFacts("ai", endpoints=[ep("WEBSOCKET", "/ws/stream", line=3), ep("POST", "/ws/stream", line=9)])
    r = link([web, ai], {"AI_WS": {"ws://ai:8000"}})
    assert [(l.channel, l.endpoint_method, l.callee_line) for l in r.links] == [("websocket", "WEBSOCKET", 3)]
    assert r.stats()["linked_by_channel"] == {"websocket": 1}
    assert r.edges[0]["channels"] == ["websocket"]


def test_graphql_matches_post_graphql_and_falls_back_to_the_service():
    gql = ServiceFacts("web", http_calls=[call("graphql", "/graphql", host_envs=["API"])])
    with_route = ServiceFacts("api", endpoints=[ep("POST", "/graphql")])
    assert [(l.match, l.endpoint_method) for l in link([gql, with_route], {"API": {"api"}}).links] == [("exact", "POST")]
    no_route = ServiceFacts("api", endpoints=[ep("GET", "/other")])
    lk = link([gql, no_route], {"API": {"api"}}).links[0]
    assert (lk.match, lk.channel, lk.endpoint_path) == ("service-only", "graphql", None)
    unread = ServiceFacts("api", languages={"ruby": 4})
    assert link([gql, unread], {"API": {"api"}}).links[0].match == "service-only"


def test_supabase_is_an_external_service_and_other_unresolved_channels_are_third_party():
    web = ServiceFacts("web", http_calls=[
        call("supabase-realtime", host_envs=["SUPABASE_URL"], line=1),
        call("supabase-realtime", line=2),                                         # no project URL visible
        call("websocket", host_literal="live.stripe.com", line=3),
        call("graphql", "/g", host_envs=["EXT_URL"], line=4)])
    r = link([web, ServiceFacts("api")], {"SUPABASE_URL": {"https://x.supabase.co"}, "EXT_URL": {"https://x.io"}})
    assert [(u.line, u.reason) for u in r.unlinked] == [
        (1, "external-service"), (2, "external-service"), (3, "target-unresolved"), (4, "target-unresolved")]


def test_a_self_hosted_supabase_member_links_by_service():
    web = ServiceFacts("web", http_calls=[call("supabase-realtime", host_envs=["SUPABASE_URL"])])
    r = link([web, ServiceFacts("supabase")], {"SUPABASE_URL": {"http://supabase:8000"}})
    assert [(l.callee, l.channel, l.match) for l in r.links] == [("supabase", "supabase-realtime", "service-only")]


def test_unknown_channels_stay_not_modeled():
    web = ServiceFacts("web", http_calls=[call("carrier-pigeon", "/x", host_envs=["X"])])
    assert [u.reason for u in link([web]).unlinked] == ["channel-not-modeled"]


def test_a_mounted_routers_relative_path_is_not_a_second_address():
    """`GET /{}` on a router mounted under /api/quotas must not answer a call to `/graphql`."""
    from repomap.linker import match_endpoint
    mounted = {"method": "GET", "path": "/:id", "framework": "express", "handler": "h", "file": "q.js", "line": 1,
               "language": "javascript"}
    mount = {"method": "ALL", "path": "/api/quotas", "framework": "express", "handler": "quotas", "file": "s.js",
             "line": 1, "language": "javascript"}
    imports = [{"file": "s.js", "names": ["quotas"], "resolved_file": "q.js", "module": "./q"}]
    svc = ServiceFacts("api", endpoints=[mount, mounted], imports=imports)
    eps = compose_endpoints(svc)
    assert match_endpoint(call("http", "/graphql", method="GET"), eps, {})[0] == []
    assert len(match_endpoint(call("http", "/api/quotas/5", method="GET"), eps, {})[0]) == 1


# ---------------------------------------------------------------------------
# Python websocket / api_route endpoints
# ---------------------------------------------------------------------------

def test_fastapi_websocket_and_api_route_are_endpoints(tmp_path):
    m = _model(tmp_path, {"app.py": (
        "from fastapi import APIRouter\nrouter = APIRouter()\n"
        "@router.websocket('/ws/stream')\nasync def s(ws): pass\n"
        "@router.api_route('/multi', methods=['GET', 'POST'])\nasync def multi(): pass\n")})
    assert {(e["method"], e["path"]) for e in m["endpoints"]} == {("WEBSOCKET", "/ws/stream"), ("GET", "/multi"),
                                                                  ("POST", "/multi")}


# ---------------------------------------------------------------------------
# Next.js routes are real endpoints (attack surface), not only linker facts
# ---------------------------------------------------------------------------

def test_nextjs_route_files_are_endpoints_in_the_ir(tmp_path):
    m = _model(tmp_path, {
        "next.config.js": "module.exports = { basePath: '/ui' };\n",
        "app/api/like/[postId]/route.ts": "export async function POST(req) {}\nexport const GET = async () => {};\n",
        "pages/api/ping.ts": "export default function handler(req, res) { res.end('x') }\n"})
    got = {(e["method"], e["path"], e["framework"]) for e in m["endpoints"]}
    assert got == {("POST", "/api/like/{}", "nextjs"), ("GET", "/api/like/{}", "nextjs"), ("ALL", "/api/ping", "nextjs")}
    assert {(x["kind"], x["prefix"]) for x in m["mounts"]} == {("own", "/ui")}      # basePath, applied to the two app routes
    assert {(e.method, e.paths[0][0]) for e in compose_endpoints(
        ServiceFacts("s", endpoints=m["endpoints"], mounts=m["mounts"]))} >= {("POST", "/ui/api/like/{}")}


def test_nextroutes_helpers():
    from repomap.nextroutes import exported_methods, route_file
    assert route_file("src/app/(shop)/api/[id]/route.ts") == ("app", "/api/{}", "")
    assert route_file("web/pages/api/users/index.js") == ("pages", "/api/users", "web/")
    assert route_file("app/page.tsx") is None and route_file("lib/api/route.ts") is None
    assert exported_methods("export { GET, POST } from './h';", "app") == [("GET", 1), ("POST", 1)]
    assert exported_methods("handler(req) { if (req.method === 'PATCH') {} }", "pages") == [("PATCH", 1)]
