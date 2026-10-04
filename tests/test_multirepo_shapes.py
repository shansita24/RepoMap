"""Shapes real gateways use that a single-file view cannot link: a shared axios instance
exported from another module, hosts held in a `config.services.x` object, routers mounted with
an inline `require()`, repos named `<org>-<service>`, and test code that must not count."""
import json
from pathlib import Path

import pytest

from repomap.workspace import analyze_workspace, parse_workspace


def _write(root: Path, files: dict[str, str]) -> None:
    for rel, body in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")


@pytest.fixture()
def shop(tmp_path):
    _write(tmp_path / "acme-gateway", {
        "package.json": "{}",
        "src/config.js": ("module.exports = {\n  services: {\n"
                          "    users: process.env.USERS_URL || 'http://user-service:5001',\n"
                          "    payments: process.env.PAYMENTS_URL || 'http://payment-service:8084',\n"
                          "  },\n};\n"),
        "src/clients/http.js": ("const axios = require('axios');\n"
                                "const internal = axios.create({ timeout: 5000 });\n"
                                "module.exports = { internal };\n"),
        "src/server.js": ("const express = require('express');\nconst app = express();\n"
                          "app.use('/api/users', require('./routes/users'));\napp.listen(8080);\n"),
        "src/routes/users.js": ("const router = require('express').Router();\n"
                                "const config = require('../config');\n"
                                "const { internal } = require('../clients/http');\n"
                                "const USERS = config.services.users;\n"
                                "const PAYMENTS = config.services.payments;\n"
                                "router.get('/me', (req, res) => internal.get(`${USERS}/users/${req.user.id}`));\n"
                                "router.post('/pay', (req, res) => internal.post(`${PAYMENTS}/charge`, req.body));\n"
                                "async function doc(kind) { return internal.get(`${PAYMENTS}/${kind}/${req.id}`); }\n"
                                "module.exports = router;\n"),
        "test/gateway.test.js": ("const request = require('supertest');\n"
                                 "const agent = require('axios').create();\n"
                                 "agent.get('http://acme-users:5001/users/1');\n"),
    })
    _write(tmp_path / "acme-users", {
        "requirements.txt": "flask\n",
        "app/__init__.py": ("from flask import Flask\nfrom .routes import bp\napp = Flask(__name__)\n"
                            "app.register_blueprint(bp)\n"),
        "app/routes.py": ("from flask import Blueprint\nbp = Blueprint('users', __name__)\n"
                          "@bp.get('/users/<int:uid>')\ndef get_user(uid): return {}\n"
                          "@bp.put('/users/<int:uid>')\ndef put_user(uid): return {}\n"),
        "tests/test_users.py": ("def test_x(client):\n    client.get('/users/1')\n"),
    })
    _write(tmp_path / "acme-orders", {"README.md": "orders\n", "package.json": "{}"})
    ws = parse_workspace({"members": [{"path": "acme-gateway"}, {"path": "acme-users"},
                                      {"path": "acme-orders"}]}, tmp_path)
    return analyze_workspace(ws, tmp_path / "out")


def test_shared_instance_config_object_inline_require_and_implicit_alias_link_end_to_end(shop):
    got = {(l["caller_file"], l["method"], l["call_path"], l["callee"], l["effective_path"])
           for l in shop["links"]}
    assert got == {("src/routes/users.js", "GET", "/users/{}", "acme-users", "/users/{}")}
    link = shop["links"][0]
    assert link["target_how"] == "env-convention"            # USERS_URL -> `acme-users`, minus the shared `acme-`


def test_calls_through_an_unbound_service_are_reported_not_dropped(shop):
    pay = [u for u in shop["unlinked"] if u["path"] == "/charge"]
    assert pay and pay[0]["reason"] == "target-unresolved" and "PAYMENTS_URL" in pay[0]["detail"]


def test_a_path_that_is_entirely_runtime_supplied_is_not_wildcard_matched(shop):
    wild = [u for u in shop["unlinked"] if u["path"] == "/{}/{}"]
    assert len(wild) == 1                                    # reported, and never linked to `/users/{}`
    assert not [l for l in shop["links"] if l["call_path"] == "/{}/{}"]


def test_test_code_is_not_an_outbound_edge(shop):
    files = {x["file"] for x in shop["unlinked"]} | {l["caller_file"] for l in shop["links"]} | \
            {l["caller_file"] for l in shop["intra"]}
    assert not any("test" in f for f in files)
