"""`HttpCall` extraction: URL expression parsing, client idioms per language, and the
cases that must *not* look like an outbound request."""
from pathlib import Path

import pytest

from repomap.core import analyze_repo
from repomap.httpcalls import normalize_path, parse_url_expr


# ---------------------------------------------------------------------------
# URL expressions
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("expr,lang,path,envs", [
    ("`${process.env.AI_URL}/v1/x/${id}`", "typescript", "/v1/x/{}", ["AI_URL"]),
    ("process.env.SUPERSET_URL + '/api/v1/chart/' + id", "javascript", "/api/v1/chart/{}", ["SUPERSET_URL"]),
    ("os.getenv('EVERSTAGE_API_URL') + '/api/quotas'", "python", "/api/quotas", ["EVERSTAGE_API_URL"]),
    ("'%s/items/%d' % (os.environ['SVC_URL'], i)", "python", "/items/{}", ["SVC_URL"]),
    ('fmt.Sprintf("%s/v1/items/%s", os.Getenv("CATALOG_ADDR"), id)', "go", "/v1/items/{}", ["CATALOG_ADDR"]),
    ('String.format("%s/orders/%d", System.getenv("ORDER_URL"), id)', "java", "/orders/{}", ["ORDER_URL"]),
    ("'/api/items/:id'", "javascript", "/api/items/{}", []),
    ("'/api/items/<int:id>/x'", "python", "/api/items/{}/x", []),
    ("'/api/files/*'", "javascript", "/api/files/{**}", []),
])
def test_url_expression_parts(expr, lang, path, envs):
    u = parse_url_expr(expr, lang)
    assert u.path == path
    assert u.host_envs == envs
    assert not u.dynamic


def test_literal_host_is_split_from_path():
    u = parse_url_expr("'https://analytics.example.com/api/v1/chart'", "javascript")
    assert (u.host_literal, u.path) == ("analytics.example.com", "/api/v1/chart")
    assert not u.local


def test_localhost_is_flagged_local():
    assert parse_url_expr("'http://localhost:8080/health'", "python").local


def test_a_bare_variable_is_dynamic_not_guessed():
    u = parse_url_expr("url", "javascript")
    assert u.dynamic and u.path is None


def test_resolver_follows_a_constant():
    consts = {"BASE": "'https://svc.example.com'"}      # the resolver yields the assigned expression's text
    u = parse_url_expr("BASE + '/ping'", "javascript", consts.get)
    assert (u.host_literal, u.path) == ("svc.example.com", "/ping")


@pytest.mark.parametrize("raw,norm", [
    ("/a/:id/b", "/a/{}/b"), ("/a/<int:id>", "/a/{}"), ("/a/{id}/", "/a/{}"),
    ("/a/[slug]/c", "/a/{}/c"), ("/a/${x}", "/a/{}"), ("/a/*", "/a/{**}"), ("/A//b", "/A/b"),
])
def test_normalize_path(raw, norm):
    assert normalize_path(raw) == norm


# ---------------------------------------------------------------------------
# per-language client idioms, through the real pipeline
# ---------------------------------------------------------------------------

def _calls(tmp_path: Path, files: dict[str, str]) -> list[dict]:
    repo = tmp_path / "repo"
    for rel, body in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
    return analyze_repo(repo, tmp_path / "cache")["http_calls"]


def _one(calls, **want):
    hit = [c for c in calls if all(c.get(k) == v for k, v in want.items())]
    assert hit, f"no call matching {want} in {[(c['method'], c['path'], c['client']) for c in calls]}"
    return hit[0]


def test_javascript_clients(tmp_path):
    calls = _calls(tmp_path, {"src/c.js": """
const axios = require('axios');
const http = axios.create({ baseURL: process.env.API_BASE_URL });
async function a(id) {
  await fetch(`${process.env.CATALOG_URL}/items/${id}`);
  await http.get('/quotas');
  await axios.post('https://billing.example.com/charge', {});
  await axios({ method: 'delete', url: '/things/1' });
}
"""})
    assert _one(calls, path="/items/{}")["host_envs"] == ["CATALOG_URL"]
    assert _one(calls, method="GET", path="/quotas")["host_envs"] == ["API_BASE_URL"]
    assert _one(calls, method="POST", path="/charge")["host_literal"] == "billing.example.com"


def test_python_clients(tmp_path):
    calls = _calls(tmp_path, {"app/c.py": """
import os
import requests
import httpx

API = os.environ["API_URL"]

def run(team):
    requests.get(f"{API}/quotas/{team}")
    requests.post(os.getenv("AI_URL") + "/v1/run", json={})
    httpx.put("https://crm.example.com/accounts/1")
"""})
    assert _one(calls, method="GET", path="/quotas/{}")["host_envs"] == ["API_URL"]
    assert _one(calls, method="POST", path="/v1/run")["host_envs"] == ["AI_URL"]
    assert _one(calls, method="PUT")["host_literal"] == "crm.example.com"


def test_go_clients(tmp_path):
    calls = _calls(tmp_path, {"main.go": """
package main

import (
    "fmt"
    "net/http"
    "os"
)

func run(id string) {
    http.Get(fmt.Sprintf("%s/v1/items/%s", os.Getenv("CATALOG_ADDR"), id))
    http.Post("https://pay.example.com/charge", "application/json", nil)
}
"""})
    assert _one(calls, method="GET", path="/v1/items/{}")["host_envs"] == ["CATALOG_ADDR"]
    assert _one(calls, method="POST")["host_literal"] == "pay.example.com"


def test_java_constructor_injected_host_is_followed(tmp_path):
    """The URL is built in one class, the host arrives through a constructor argument
    supplied from an env var elsewhere — the shape Unguard's microblog-service uses."""
    calls = _calls(tmp_path, {
        "src/main/java/app/AuthClient.java": """
package app;
import org.springframework.web.client.RestTemplate;
public class AuthClient {
    private final String baseUrl;
    private final RestTemplate rest = new RestTemplate();
    public AuthClient(String baseUrl) { this.baseUrl = baseUrl; }
    public String check(String jwt) {
        return rest.getForObject(baseUrl + "/auth/check", String.class);
    }
}
""",
        "src/main/java/app/Main.java": """
package app;
public class Main {
    public static void main(String[] a) {
        AuthClient c = new AuthClient(System.getenv("USER_AUTH_SERVICE_ADDRESS"));
    }
}
"""})
    c = _one(calls, method="GET", path="/auth/check")
    assert c["host_envs"] == ["USER_AUTH_SERVICE_ADDRESS"]
    assert any("constructor" in e for e in c["evidence"])


def test_csharp_and_php_clients(tmp_path):
    calls = _calls(tmp_path, {
        "Svc.cs": """
using System.Net.Http;
public class Svc {
    public async System.Threading.Tasks.Task Go(HttpClient client) {
        await client.GetAsync("https://reports.example.com/v1/summary");
    }
}
""",
        "ping.php": """<?php
$resp = $client->request('POST', 'https://notify.example.com/send', ['json' => []]);
"""})
    assert _one(calls, language="csharp")["host_literal"] == "reports.example.com"
    assert _one(calls, language="php", method="POST")["host_literal"] == "notify.example.com"


# ---------------------------------------------------------------------------
# things that are not outbound requests
# ---------------------------------------------------------------------------

def test_lookalikes_are_not_http_calls(tmp_path):
    calls = _calls(tmp_path, {
        "a.js": """
const express = require('express');
const app = express();
const router = express.Router();
app.get('/health', (req, res) => res.send('ok'));
router.post('/items', handler);
const cache = new Map();
cache.get('/not/a/url');
const cfg = settings.get('/etc/thing');
""",
        "b.py": """
import os
d = {}
d.get("/key")
os.environ.get("HOME")
cache.get("/x")
"""})
    assert calls == []


def test_non_rest_channels_are_inventoried_not_dropped(tmp_path):
    calls = _calls(tmp_path, {"rt.ts": """
import { createClient } from '@supabase/supabase-js';
import { ApolloClient, InMemoryCache } from '@apollo/client';
const sb = createClient(process.env.SUPABASE_URL!, process.env.KEY!);
sb.channel('commissions').subscribe();
const ws = new WebSocket('wss://live.example.com/socket');
const gql = new ApolloClient({ uri: 'https://graph.example.com/graphql', cache: new InMemoryCache() });
"""})
    chans = {c["channel"]: c for c in calls}
    assert set(chans) == {"supabase-realtime", "websocket", "graphql"}
    assert chans["websocket"]["host_literal"] == "live.example.com"
    assert chans["graphql"]["host_literal"] == "graph.example.com"


def test_import_gate_blocks_unrelated_channel_lookalikes(tmp_path):
    calls = _calls(tmp_path, {"x.ts": "const r = tv.channel('news'); const io = (a) => a; io(1);"})
    assert calls == []


# ---------------------------------------------------------------------------
# endpoint-extractor fixes that cross-repo linking depends on
# ---------------------------------------------------------------------------

def _endpoints(tmp_path, files):
    repo = tmp_path / "repo"
    for rel, body in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
    return {(e["method"], e["path"]) for e in analyze_repo(repo, tmp_path / "cache")["endpoints"]}


def test_http_client_receivers_are_not_routes(tmp_path):
    eps = _endpoints(tmp_path, {"api.ts": """
import axios from 'axios';
const client = axios.create({ baseURL: process.env.API_BASE_URL });
export const list = () => client.get('/api/quotas');
export const make = (b) => client.post('/api/quotas', b);
export const direct = () => axios.get('/api/direct');
const app = require('express')();
app.get('/real', (req, res) => res.send('x'));
"""})
    assert eps == {("GET", "/real")}


def test_spring_method_level_request_mapping_is_a_route_not_a_prefix(tmp_path):
    eps = _endpoints(tmp_path, {"src/C.java": """
package a;
@RestController
public class C {
    @RequestMapping("/timeline")
    public String t() { return ""; }
    @PostMapping("/post")
    public String p() { return ""; }
}
""", "src/D.java": """
package a;
@RestController
@RequestMapping("/v2")
public class D {
    @GetMapping("/things")
    public String t() { return ""; }
}
"""})
    assert eps == {("ALL", "/timeline"), ("POST", "/post"), ("GET", "/v2/things")}


def test_aspnet_controller_token_is_the_class_name(tmp_path):
    eps = _endpoints(tmp_path, {"Controllers/MembershipController.cs": """
using Microsoft.AspNetCore.Mvc;
[ApiController]
[Route("[controller]-service")]
public class MembershipController : ControllerBase {
    [HttpGet("{userid}")]
    public string Get(string userid) { return ""; }
    [HttpPost("add/{userid}")]
    public string Add(string userid) { return ""; }
}
"""})
    assert eps == {("GET", "/membership-service/{userid}"), ("POST", "/membership-service/add/{userid}")}
