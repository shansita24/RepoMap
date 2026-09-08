import hashlib

from repomap.analyzers.python_ast import PythonAstAnalyzer


def _an(src: str, path: str = "pkg/mod.py"):
    b = src.encode()
    return PythonAstAnalyzer().analyze(path, b, "python",
                                       hashlib.sha256(b).hexdigest(), len(b))


def test_symbols_and_scope():
    fa = _an('''
import os
from .db import get_user

class UserService(Base):
    def __init__(self, repo):
        self.repo = repo

    async def load(self, uid):
        return get_user(uid)
''')
    kinds = {s.qualified_name: s.kind for s in fa.symbols}
    assert kinds["pkg.mod"] == "module"          # module keeps its dotted path
    assert kinds["UserService"] == "class"       # symbols are scope-relative
    assert kinds["UserService.__init__"] == "constructor"
    assert kinds["UserService.load"] == "method"
    svc = next(s for s in fa.symbols if s.name == "load")
    assert svc.parent == "UserService"
    assert svc.params == ["self", "uid"]


def test_imports_relative_level():
    fa = _an("from ..pkg.sub import thing\nimport a.b.c\n")
    rel = [i for i in fa.imports if i.module.startswith(".")]
    assert rel and rel[0].module == "..pkg.sub" and rel[0].names == ["thing"]


def test_calls_have_caller():
    fa = _an('''
def outer(x):
    return inner(x) + free()
''')
    callees = {(c.caller, c.callee_name) for c in fa.calls}
    assert ("outer", "inner") in callees
    assert ("outer", "free") in callees


def test_endpoints_flask_fastapi_django():
    fa = _an('''
@app.route("/a", methods=["GET", "POST"])
def a(): ...

@router.get("/b/{id}")
async def b(id): ...
''', path="app.py")
    got = {(e.method, e.path, e.framework) for e in fa.endpoints}
    assert ("GET", "/a", "flask") in got
    assert ("POST", "/a", "flask") in got
    assert ("GET", "/b/{id}", "fastapi/starlette") in got

    fa2 = _an('urlpatterns = [path("about/", views.about)]\n', path="urls.py")
    assert any(e.framework == "django" and e.path == "about/" for e in fa2.endpoints)


def test_syntax_error_captured():
    fa = _an("def (: pass\n", path="broken.py")
    assert fa.status == "error" and "syntax error" in fa.error
