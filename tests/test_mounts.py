"""Route composition for Python frameworks, and what it buys the cross-repo linker:
a client calls `/api/v1/items/5`, the router declares `/{id}`."""
from pathlib import Path

from repomap.core import analyze_repo
from repomap.linker import ServiceFacts, compose_endpoints, link


def _model(tmp_path: Path, files: dict[str, str]) -> dict:
    repo = tmp_path / "repo"
    for rel, body in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
    return analyze_repo(repo, tmp_path / "cache")


def _paths(model) -> set[tuple[str, str]]:
    svc = ServiceFacts("s", endpoints=model["endpoints"], imports=model["imports"], mounts=model["mounts"])
    return {(e.method, e.paths[0][0]) for e in compose_endpoints(svc)}


FASTAPI = {
    "app/__init__.py": "",
    "app/main.py": ("from fastapi import FastAPI\n"
                    "from app.routers import items\n"
                    "from .routers.users import router as users_router\n"
                    "import app.routers.orders as orders\n"
                    "app = FastAPI()\n"
                    "app.include_router(items.router, prefix='/api/v1')\n"
                    "app.include_router(users_router, prefix='/u', tags=['x'])\n"
                    "app.include_router(orders.router, prefix='/api/v2')\n"),
    "app/routers/__init__.py": "",
    "app/routers/items.py": ("from fastapi import APIRouter\nrouter = APIRouter(prefix='/items')\n"
                             "@router.get('/{id}')\ndef g(id): pass\n@router.post('/')\ndef p(): pass\n"),
    "app/routers/users.py": "from fastapi import APIRouter\nrouter = APIRouter()\n@router.get('/me')\ndef g(): pass\n",
    "app/routers/orders.py": ("from fastapi import APIRouter\nrouter = APIRouter(prefix='/orders')\n"
                             "@router.get('/')\ndef g(): pass\n"),
}


def test_fastapi_router_prefix_include_prefix_aliases_and_dotted_imports(tmp_path):
    assert _paths(_model(tmp_path, FASTAPI)) == {
        ("GET", "/api/v1/items/{}"), ("POST", "/api/v1/items"), ("GET", "/u/me"), ("GET", "/api/v2/orders")}


def test_flask_blueprint_url_prefix_at_registration(tmp_path):
    m = _model(tmp_path, {
        "app/__init__.py": ("from flask import Flask\nfrom .views import bp\napp = Flask(__name__)\n"
                            "app.register_blueprint(bp, url_prefix='/api/v1/chart')\n"),
        "app/views.py": ("from flask import Blueprint\nbp = Blueprint('chart', __name__)\n"
                         "@bp.route('/<int:id>', methods=['GET', 'PUT'])\ndef g(id): pass\n")})
    assert _paths(m) == {("GET", "/api/v1/chart/{}"), ("PUT", "/api/v1/chart/{}")}


def test_flask_blueprint_own_url_prefix(tmp_path):
    m = _model(tmp_path, {"views.py": ("from flask import Blueprint\nbp = Blueprint('c', __name__, url_prefix='/c')\n"
                                       "@bp.route('/x')\ndef g(): pass\n")})
    assert _paths(m) == {("GET", "/c/x")}


def test_django_include_regex_routes_and_leading_slash(tmp_path):
    m = _model(tmp_path, {
        "proj/urls.py": ("from django.urls import path, include, re_path\n"
                         "urlpatterns = [path('api/', include('billing.urls')),\n"
                         "               re_path(r'^legacy/(?P<id>\\d+)/$', v), path('', home)]\n"),
        "billing/__init__.py": "",
        "billing/urls.py": ("from django.urls import path\nfrom . import views\n"
                            "urlpatterns = [path('quotas/<int:pk>/', views.q), path('quotas/', views.QL.as_view())]\n")})
    assert _paths(m) == {("ALL", "/"), ("ALL", "/api/quotas"), ("ALL", "/api/quotas/{}"), ("ALL", "/legacy/{}")}


def test_drf_router_register_expands_to_list_and_detail_routes(tmp_path):
    m = _model(tmp_path, {
        "proj/urls.py": ("from django.urls import path, include\nfrom rest_framework import routers\n"
                         "from billing.views import QuotaViewSet\nrouter = routers.DefaultRouter()\n"
                         "router.register(r'quotas', QuotaViewSet)\n"
                         "urlpatterns = [path('api/v1/', include(router.urls))]\n"),
        "billing/views.py": "from rest_framework import viewsets\nclass QuotaViewSet(viewsets.ModelViewSet): pass\n"})
    assert _paths(m) == {("ALL", "/api/v1/quotas"), ("ALL", "/api/v1/quotas/{}")}


def test_a_router_without_any_prefix_adds_no_facts(tmp_path):
    m = _model(tmp_path, {"a.py": "from fastapi import FastAPI\napp = FastAPI()\n@app.get('/x')\ndef g(): pass\n"})
    assert m["mounts"] == []
    assert _paths(m) == {("GET", "/x")}


def test_a_client_full_path_now_matches_a_prefixed_router(tmp_path):
    """The reason this module exists: without composition `/{id}` has no literal segment and
    the call `/api/v1/items/{}` cannot be linked."""
    server = _model(tmp_path / "s", FASTAPI)
    web = ServiceFacts("web", http_calls=[{
        "file": "a.ts", "line": 3, "method": "GET", "path": "/api/v1/items/{}", "host_literal": None,
        "host_envs": ["ITEMS_URL"], "base_path_envs": [], "hints": [], "local": False, "dynamic": False,
        "channel": "http", "confidence": 0.9, "evidence": [], "symbol": None}])
    items = ServiceFacts("items", endpoints=server["endpoints"], imports=server["imports"],
                         mounts=server["mounts"])
    r = link([web, items], {"ITEMS_URL": {"items"}})
    assert [(l.effective_path, l.match) for l in r.links] == [("/api/v1/items/{}", "mounted")]
    # and the same service *without* the composition facts cannot be matched
    bare = ServiceFacts("items", endpoints=server["endpoints"], imports=server["imports"])
    assert link([web, bare], {"ITEMS_URL": {"items"}}).links == []
