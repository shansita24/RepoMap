"""Authentication applied above the handler (router_auth.py): credited per route, and only where a guard really covers the route."""
from repomap import router_auth as RA
from repomap.model import Endpoint


def ep(file, line, path, method="GET"):
    return Endpoint(method=method, path=path, framework="fastapi", handler="h", file=file, line=line, language="python")


def keys(points):
    return {p.endpoint for p in points}


def test_a_route_dependency_in_the_signature_is_authentication():
    text = ("from fastapi import APIRouter, Depends\nrouter = APIRouter()\n\n@router.get('/me')\n"
            "def me(user = Depends(get_current_user)):\n    return user\n\n@router.get('/open')\ndef open_():\n    return 1\n")
    pts = RA.scan([ep("api/me.py", 4, "/me"), ep("api/me.py", 8, "/open")], {"api/me.py": text})
    assert keys(pts) == {"GET /me"} and pts[0].mechanism == "framework"


def test_router_dependencies_cover_every_route_on_the_router_and_an_unrelated_dependency_does_not():
    guarded = ("router = APIRouter(prefix='/x', dependencies=[Depends(require_user)])\n\n@router.get('/a')\ndef a():\n    return 1\n")
    other = ("router = APIRouter(dependencies=[Depends(get_db)])\n\n@router.get('/b')\ndef b():\n    return 1\n")
    pts = RA.scan([ep("api/a.py", 3, "/x/a"), ep("api/b.py", 3, "/b")], {"api/a.py": guarded, "api/b.py": other})
    assert keys(pts) == {"GET /x/a"}


def test_include_router_with_dependencies_covers_the_included_module():
    main = ("from fastapi import FastAPI, Depends\nfrom app.api import admin\napp = FastAPI()\n"
            "app.include_router(admin.router, prefix='/admin', dependencies=[Depends(verify_admin_token)])\n")
    admin = "router = APIRouter()\n\n@router.post('/purge')\ndef purge():\n    return 1\n"
    texts = {"app/__init__.py": "", "app/main.py": main, "app/api/__init__.py": "", "app/api/admin.py": admin, "app/api/public.py": admin}
    pts = RA.scan([ep("app/api/admin.py", 3, "/admin/purge", "POST"), ep("app/api/public.py", 3, "/purge", "POST")], texts)
    assert keys(pts) == {"POST /admin/purge"}


def test_auth_middleware_and_a_rejecting_hook_cover_the_app_but_a_hook_that_rejects_nothing_does_not():
    mw = "app = FastAPI()\napp.add_middleware(AuthenticationMiddleware, backend=JWTBackend())\n"
    pts = RA.scan([ep("svc/routes.py", 3, "/r")], {"svc/main.py": mw, "svc/routes.py": "@app.get('/r')\ndef r():\n    return 1\n"})
    assert keys(pts) == {"GET /r"}
    noop = "app = Flask(__name__)\n\n@app.before_request\ndef log_it():\n    logger.info('hit')\n"
    assert RA.scan([ep("svc/routes.py", 3, "/r")], {"svc/main.py": noop}) == []
    cors = "app = FastAPI()\napp.add_middleware(CORSMiddleware, allow_origins=['*'])\n"
    assert RA.scan([ep("svc/routes.py", 3, "/r")], {"svc/main.py": cors}) == []


def test_an_app_wide_guard_stays_inside_its_own_service():
    hook = ("app = Flask(__name__)\n\n@app.before_request\ndef auth():\n    if not request.headers.get('Authorization'):\n        abort(401)\n")
    texts = {"services/a/app/__init__.py": "", "services/a/app/main.py": hook, "services/b/app/__init__.py": "",
             "services/b/app/routes.py": "", "services/a/app/routes.py": ""}
    pts = RA.scan([ep("services/a/app/routes.py", 1, "/a"), ep("services/b/app/routes.py", 1, "/b")], texts)
    assert keys(pts) == {"GET /a"}


def test_agent_tools_are_not_credited_with_web_middleware():
    hook = "app = Flask(__name__)\n\n@app.before_request\ndef auth():\n    abort(401)\n"
    assert RA.scan([ep("tools.py", 1, "run_sql", method="TOOL")], {"main.py": hook}) == []


def test_the_benchmark_flask_hook_is_recognised(tmp_path):
    from pathlib import Path

    from repomap.core import analyze_repo
    root = Path(__file__).parent / "fixtures" / "benchmark_repo"
    m = analyze_repo(root, tmp_path / "c", security=True, use_cache=False)
    eps = {a["endpoint"] for a in m["security"]["auth_points"] if a["mechanism"] == "middleware"}
    assert "GET /api/invoices" in eps and not any(e.startswith("TOOL") for e in eps)
