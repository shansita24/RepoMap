"""OpenAPI spec discovery and operationId -> source-symbol resolution
(repomap/openapi.py). A spec-first service (connexion, API Gateway, a vendor
contract) declares its route table in the spec; these are the two things that
turned VAmPI's entire attack surface from "0 endpoints audited" into real
coverage: the filename is recognised, and each operationId is linked back to
the handler's source so the access-control rules and the attack-surface pass
can read a real body."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import pytest

from repomap import openapi as O


@dataclass
class _Sym:
    name: str
    qualified_name: str
    file: str
    line: int
    language: str = "python"


@pytest.mark.parametrize("name,expected", [
    ("openapi.yaml", True),
    ("openapi.json", True),
    ("swagger.json", True),
    ("openapi3.yml", True),      # the OpenAPI-3 convention — the case VAmPI used and the old regex missed
    ("openapi3.0.yml", True),
    ("swagger2.json", True),
    ("openapi-v3.yml", True),
    ("notes.yml", False),
    ("openapiclient.ts", False),
])
def test_spec_filenames_including_a_digit_right_after_the_stem_are_recognised(name, expected):
    assert bool(O._SPEC_NAME.match(name)) is expected


def _write_spec(root: Path) -> None:
    (root / "openapi3.yml").write_text(
        "openapi: 3.0.1\n"
        "info: {title: t, version: '1'}\n"
        "paths:\n"
        "  /users/v1/{username}:\n"
        "    get:\n"
        "      operationId: api_views.users.get_by_username\n"
        "    delete:\n"
        "      operationId: api_views.users.delete_user\n",
        encoding="utf-8")


def test_a_versioned_spec_name_yields_its_operations(tmp_path):
    pytest.importorskip("yaml")
    _write_spec(tmp_path)
    specs = O.find_specs(tmp_path)
    assert [p.name for p in specs] == ["openapi3.yml"]
    eps = O.spec_endpoints(specs[0], tmp_path)
    ops = {(e["method"], e["handler"]) for e in eps}
    assert ("GET", "api_views.users.get_by_username") in ops
    assert ("DELETE", "api_views.users.delete_user") in ops
    assert all(e["language"] == "openapi" for e in eps)


def test_operationid_resolves_to_the_source_symbol():
    eps = [
        {"method": "GET", "path": "/u/{username}", "framework": "openapi",
         "handler": "api_views.users.get_by_username", "file": "openapi3.yml", "line": 0, "language": "openapi"},
        {"method": "DELETE", "path": "/u/{username}", "framework": "openapi",
         "handler": "pkg.mod.not_in_index", "file": "openapi3.yml", "line": 0, "language": "openapi"},
    ]
    sym = _Sym("get_by_username", "api_views.users.get_by_username", "api_views/users.py", 45)
    sym_by_qual = {sym.qualified_name: sym}
    sym_by_name = {sym.name: [sym]}
    resolved = O.resolve_endpoints_to_source(eps, sym_by_qual, sym_by_name)
    assert resolved == 1
    # the resolvable one now points at real source the authz rules can read
    assert eps[0]["file"] == "api_views/users.py" and eps[0]["line"] == 45
    assert eps[0]["language"] == "python" and eps[0]["handler"] == "get_by_username"
    # the unresolved one is left exactly as it was — never mislinked
    assert eps[1]["file"] == "openapi3.yml" and eps[1]["language"] == "openapi"


def test_an_ambiguous_bare_name_is_left_unresolved_rather_than_mislinked():
    eps = [{"method": "GET", "path": "/x", "framework": "openapi",
            "handler": "some.module.handler", "file": "spec.yml", "line": 0, "language": "openapi"}]
    a = _Sym("handler", "mod_a.handler", "a.py", 1)
    b = _Sym("handler", "mod_b.handler", "b.py", 2)
    resolved = O.resolve_endpoints_to_source(eps, {}, {"handler": [a, b]})
    assert resolved == 0 and eps[0]["language"] == "openapi"
