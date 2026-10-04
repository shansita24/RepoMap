"""More URL-expression shapes and client idioms (the long tail of `test_httpcalls.py`)."""
from pathlib import Path

import pytest

from repomap.core import analyze_repo
from repomap.httpcalls import env_names, parse_url_expr, split_args, split_top


# ---------------------------------------------------------------------------
# URL expressions
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("expr,lang,path,host,envs", [
    ("env('SVC_URL') . '/api/x/' . $id", "php", "/api/x/{}", None, ["SVC_URL"]),
    ("'{}/users/{}'.format(os.environ['SVC_URL'], uid)", "python", "/users/{}", None, ["SVC_URL"]),
    ("new URL('/v1/x', process.env.API_URL).toString()", "javascript", "/v1/x", None, ["API_URL"]),
    ("new URL(process.env.API_URL + '/v1/y')", "javascript", "/v1/y", None, ["API_URL"]),
    ('URI.create(System.getenv("A_URL") + "/z")', "java", "/z", None, ["A_URL"]),
    ('new Uri(Environment.GetEnvironmentVariable("B_URL") + "/c")', "csharp", "/c", None, ["B_URL"]),
    ("urljoin(os.environ['BASE_URL'], '/q')", "python", "/q", None, ["BASE_URL"]),
    ("path.posix.join(API, 'a', 'b')", "javascript", "/a/b", None, []),
    ("'http://user:pw@db.internal:5432/x'", "python", "/x", "db.internal", []),
    ("'wss://rt.example.com/socket'", "javascript", "/socket", "rt.example.com", []),
    ("'//cdn.example.com/a.js'", "javascript", "/a.js", "cdn.example.com", []),     # scheme-relative: a host
    ("`${scheme}://host.example.com/p`", "javascript", "/p", "host.example.com", []),
    ("a ?? 'http://svc:1/p'", "javascript", "/p", "svc", []),                        # a literal default is evidence
    ("'/api/' + encodeURIComponent(id) + '/x'", "javascript", "/api/{}/x", None, []),
    ("'/search?q=' + q", "javascript", "/search", None, []),
    ("'/a/' + (x ? 'b' : 'c')", "javascript", "/a/{}", None, []),
])
def test_more_url_expressions(expr, lang, path, host, envs):
    u = parse_url_expr(expr, lang)
    assert (u.path, u.host_literal, u.host_envs) == (path, host, envs)


def test_env_fallback_prefers_the_env_var_over_a_localhost_default():
    u = parse_url_expr("process.env.API_URL || 'http://localhost:3000'", "javascript")
    assert u.host_envs == ["API_URL"] and not u.local


def test_a_host_plus_a_base_path_variable_is_split():
    u = parse_url_expr("process.env.THINGS_URL + process.env.THINGS_BASE_PATH + '/x'", "javascript")
    assert u.host_envs == ["THINGS_URL"] and u.base_path_envs == ["THINGS_BASE_PATH"] and u.path == "/x"


def test_url_with_a_port_variable_does_not_make_the_port_a_host():
    u = parse_url_expr("`http://${process.env.HOST_NAME}:${process.env.SERVICE_PORT}/health`", "javascript")
    assert u.host_envs == ["HOST_NAME"] and u.path == "/health"


def test_empty_and_unparseable_expressions_are_safe():
    assert parse_url_expr("", "python").path is None
    assert parse_url_expr("((((", "javascript") is not None


@pytest.mark.parametrize("text,expected", [
    ("os.getenv('SVC_URL')", ["SVC_URL"]), ("process.env['CATALOG_URL']", ["CATALOG_URL"]),
    ('System.getenv("ORDER_URL")', ["ORDER_URL"]), ("env('PAY_URL')", ["PAY_URL"]),
    ("os.environ['API_URL']", ["API_URL"]), ("settings.BILLING_URL", ["BILLING_URL"]),
    ("config('X_URL')", ["X_URL"]), ("requireEnv('AD_SERVICE_ADDRESS')", ["AD_SERVICE_ADDRESS"]),
    ("import.meta.env.VITE_API", ["VITE_API"]), ("os.getenv('A_URL') + process.env.B_URL", ["A_URL", "B_URL"]),
    ("process.env.Mixed", ["Mixed"]), ("plain.thing", []),
])
def test_env_names(text, expected):
    assert env_names(text) == expected


def test_splitters_respect_quotes_and_brackets():
    assert [x.strip() for x in split_top("a, (b, c), 'd,e', [f,g]", (",",))] == ["a", "(b, c)", "'d,e'", "[f,g]"]
    assert split_args("x, y(1,2), 'z'") == ["x", "y(1,2)", "'z'"]


# ---------------------------------------------------------------------------
# client idioms through the real pipeline
# ---------------------------------------------------------------------------

def _calls(tmp_path: Path, files: dict[str, str]) -> list[dict]:
    repo = tmp_path / "repo"
    for rel, body in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
    return analyze_repo(repo, tmp_path / "cache")["http_calls"]


def _key(calls):
    return {(c["client"], c["method"], c["path"], c["host_literal"], tuple(c["host_envs"]),
             tuple(c["base_path_envs"])) for c in calls}


def test_axios_config_form_and_got(tmp_path):
    calls = _calls(tmp_path, {"a.js": (
        "const axios = require('axios');\nconst got = require('got');\n"
        "async function f() {\n"
        "  await axios({ method: 'post', url: '/things', baseURL: process.env.THINGS_URL + process.env.THINGS_BASE_PATH });\n"
        "  await axios('https://x.example.com/y');\n"
        "  await got('https://g.example.com/z');\n}\n")})
    assert _key(calls) == {
        ("axios", "POST", "/things", None, ("THINGS_URL",), ("THINGS_BASE_PATH",)),
        ("axios", "GET", "/y", "x.example.com", (), ()),
        ("got", "GET", "/z", "g.example.com", (), ())}


def test_python_session_instances_urllib_and_dynamic_calls(tmp_path):
    calls = _calls(tmp_path, {"a.py": (
        "import urllib.request, requests, os, httpx\n"
        "urllib.request.urlopen('https://u.example.com/a')\n"
        "s = requests.Session()\n"
        "s.get(os.environ['SVC_URL'] + '/s')\n"
        "c = httpx.Client(base_url=os.environ['API_URL'], timeout=5)\n"
        "c.post('/items')\n"
        "requests.request('POST', 'https://r.example.com/q')\n"
        "def later(url):\n    requests.get(url)\n")})
    keyed = _key(calls)
    assert ("urllib", "GET", "/a", "u.example.com", (), ()) in keyed
    assert ("http-client", "GET", "/s", None, ("SVC_URL",), ()) in keyed
    assert ("http-client", "POST", "/items", None, ("API_URL",), ()) in keyed      # base URL from the ctor call
    assert ("requests", "POST", "/q", "r.example.com", (), ()) in keyed
    dyn = [c for c in calls if c["dynamic"]]
    assert len(dyn) == 1 and dyn[0]["path"] is None                                # a runtime URL is kept, flagged


def test_go_new_request_forms(tmp_path):
    calls = _calls(tmp_path, {"m.go": (
        "package main\nimport (\"net/http\"; \"os\"; \"context\")\n"
        "func f() {\n"
        "  req, _ := http.NewRequest(\"POST\", os.Getenv(\"SVC\")+\"/items\", nil)\n  _ = req\n"
        "  req2, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, \"https://g.example.com/h\", nil)\n  _ = req2\n"
        "  http.PostForm(\"https://f.example.com/form\", nil)\n  http.Head(\"https://h.example.com/ping\")\n}\n")})
    assert _key(calls) == {
        ("net/http", "POST", "/items", None, ("SVC",), ()),
        ("net/http", "GET", "/h", "g.example.com", (), ()),
        ("net/http", "POST", "/form", "f.example.com", (), ()),
        ("net/http", "HEAD", "/ping", "h.example.com", (), ())}


def test_java_okhttp_webclient_apache_and_java11(tmp_path):
    calls = _calls(tmp_path, {"A.java": (
        "import okhttp3.*; import java.net.http.*; import java.net.URI;\n"
        "import org.springframework.web.reactive.function.client.WebClient;\n"
        "class A {\n  WebClient webClient; OkHttpClient client = new OkHttpClient();\n"
        "  void f(String id) throws Exception {\n"
        "    Request r = new Request.Builder().url(System.getenv(\"ORDER_URL\") + \"/orders/\" + id).post(body).build();\n"
        "    HttpRequest h = HttpRequest.newBuilder().uri(URI.create(\"https://j.example.com/v1/x\")).GET().build();\n"
        "    webClient.get().uri(\"/status\").retrieve();\n"
        "    webClient.post().uri(System.getenv(\"PAY_URL\") + \"/charge\").retrieve();\n"
        "    HttpPost p = new HttpPost(\"https://apache.example.com/a\");\n  }\n}\n")})
    assert _key(calls) == {
        ("okhttp", "POST", "/orders/{}", None, ("ORDER_URL",), ()),
        ("java-httpclient", "GET", "/v1/x", "j.example.com", (), ()),
        ("webclient", "GET", "/status", None, (), ()),
        ("webclient", "POST", "/charge", None, ("PAY_URL",), ()),
        ("apache-httpclient", "POST", "/a", "apache.example.com", (), ())}


def test_csharp_httpclient_with_any_receiver_name_but_not_other_getasync(tmp_path):
    calls = _calls(tmp_path, {"A.cs": (
        "using System.Net.Http;\nclass A {\n"
        "  async void F(HttpClient c) {\n"
        "    await c.PostAsync(\"https://cs.example.com/a\", null);\n"
        "    await c.GetStringAsync(Environment.GetEnvironmentVariable(\"CS_URL\") + \"/b\");\n  }\n"
        "  void G() { var x = repo.GetAsync(id); }\n}\n")})
    assert _key(calls) == {("httpclient", "POST", "/a", "cs.example.com", (), ()),
                           ("httpclient", "GET", "/b", None, ("CS_URL",), ())}


def test_php_laravel_and_guzzle_request(tmp_path):
    calls = _calls(tmp_path, {"a.php": (
        "<?php\nuse Illuminate\\Support\\Facades\\Http;\n"
        "$r = Http::post(env('SVC_URL') . '/charge', []);\n"
        "$this->client->request('PUT', 'https://p.example.com/y');\n"
        "$this->client->get('https://p.example.com/z');\n"
        "$c->get('https://p.example.com/not-a-client-name');\n")})
    keyed = _key(calls)
    assert ("laravel-http", "POST", "/charge", None, ("SVC_URL",), ()) in keyed
    assert ("guzzle", "PUT", "/y", "p.example.com", (), ()) in keyed
    assert ("guzzle", "GET", "/z", "p.example.com", (), ()) in keyed
    assert not any(k[2] == "/not-a-client-name" for k in keyed)


def test_test_and_example_paths_are_not_runtime_edges(tmp_path):
    body = "import requests\nrequests.get('https://x.example.com/a')\n"
    assert _calls(tmp_path, {"tests/test_a.py": body, "examples/demo.py": body, "app/x_test.py": body}) == []
    assert len(_calls(tmp_path / "second", {"app/real.py": body})) == 1


# ---------------------------------------------------------------------------
# regression: URI-template literals, Java windows, channels, constructor hops
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("expr,lang,path", [
    ("'/items/{id}'", "javascript", "/items/{}"),
    ("'/items/{id}/sub'", "python", "/items/{}/sub"),
    ('"/items/{id}/x/{n}"', "java", "/items/{}/x/{}"),
])
def test_uri_template_braces_survive_the_query_string_split(expr, lang, path):
    """The placeholder for an unknown variable once contained `?`, and the query-string split cut
    straight through it, truncating `/items/{id}/sub` to `/items/` plus a stray control character."""
    assert parse_url_expr(expr, lang).path == path


def _by(calls):
    return sorted((c["channel"], c["client"], c["method"], c["path"], c["host_literal"], tuple(c["host_envs"]))
                  for c in calls)


def test_java_resttemplate_builders_and_apache_verbs(tmp_path):
    calls = _calls(tmp_path, {"B.java": (
        "import org.apache.http.client.methods.*; import java.net.http.*; import java.net.URI;\n"
        "import org.springframework.web.client.RestTemplate;\n"
        "class B {\n  RestTemplate rest = new RestTemplate(); WebClient apiClient;\n"
        "  void f() throws Exception {\n"
        "    rest.getForObject(\"https://rt.example.com/a\", String.class);\n"
        "    rest.postForEntity(System.getenv(\"RT_URL\") + \"/b\", body, String.class);\n"
        "    HttpRequest r = HttpRequest.newBuilder(URI.create(\"https://j2.example.com/c\")).POST(x).build();\n"
        "    HttpRequest r2 = HttpRequest.newBuilder().uri(URI.create(\"https://j3.example.com/d\")).header(\"a\",\"b\").DELETE().build();\n"
        "    HttpPut put = new HttpPut(\"https://apache.example.com/put\");\n"
        "    HttpDelete del = new HttpDelete(System.getenv(\"DEL_URL\") + \"/x\");\n"
        "    apiClient.put().uri(\"/items/{id}\", id).bodyValue(x).retrieve();\n"
        "    Request rq = new Request.Builder().url(\"https://ok.example.com/e\").delete().build();\n"
        "  }\n}\n")})
    assert _by(calls) == [
        ("http", "apache-httpclient", "DELETE", "/x", None, ("DEL_URL",)),
        ("http", "apache-httpclient", "PUT", "/put", "apache.example.com", ()),
        ("http", "java-httpclient", "DELETE", "/d", "j3.example.com", ()),
        ("http", "java-httpclient", "POST", "/c", "j2.example.com", ()),
        ("http", "okhttp", "DELETE", "/e", "ok.example.com", ()),
        ("http", "resttemplate", "GET", "/a", "rt.example.com", ()),
        ("http", "resttemplate", "POST", "/b", None, ("RT_URL",)),
        ("http", "webclient", "PUT", "/items/{}", None, ())]


def test_js_and_python_channel_clients(tmp_path):
    js = _calls(tmp_path / "js", {"rt.ts": (
        "import io from 'socket.io-client';\nimport { ApolloClient } from '@apollo/client';\n"
        "import { GraphQLClient } from 'graphql-request';\n"
        "const s = io('https://ws.example.com');\n"
        "const a = new ApolloClient({ uri: process.env.GRAPH_URL, cache });\n"
        "const g = new GraphQLClient('https://gql.example.com/graphql');\n")})
    assert _by(js) == [
        ("graphql", "apollo-client", None, None, None, ("GRAPH_URL",)),
        ("graphql", "graphql-request", None, "/graphql", "gql.example.com", ()),
        ("websocket", "socket.io-client", None, None, "ws.example.com", ())]
    py = _calls(tmp_path / "py", {"rt.py": (
        "import websockets, os\nfrom gql.transport.requests import RequestsHTTPTransport\n"
        "from supabase import create_client\nasync def f():\n"
        "    async with websockets.connect('wss://p.example.com/ws'): pass\n"
        "t = RequestsHTTPTransport(url=os.environ['GQL_URL'])\nsb = create_client(a, b)\n"
        "sb.channel('x').subscribe()\n")})
    assert _by(py) == [
        ("graphql", "gql", None, None, None, ("GQL_URL",)),
        ("supabase-realtime", "supabase-py", None, None, None, ()),
        ("websocket", "websockets", None, "/ws", "p.example.com", ())]


def test_one_client_class_built_in_two_places_carries_both_hosts(tmp_path):
    calls = _calls(tmp_path, {
        "c/client.py": ("import requests\nclass AuthClient:\n    def __init__(self, base):\n        self.base = base\n"
                        "    def check(self):\n        return requests.get(self.base + '/auth/check')\n"),
        "c/main.py": "import os\nfrom client import AuthClient\nc = AuthClient(os.environ['AUTH_URL'])\n",
        "c/more.py": "from client import AuthClient\nimport settings\nd = AuthClient(settings.OTHER_URL)\n"})
    assert len(calls) == 1
    assert sorted(calls[0]["host_envs"]) == ["AUTH_URL", "OTHER_URL"]


def test_an_extractor_failure_never_breaks_analysis(monkeypatch, tmp_path):
    import repomap.httpcalls as H
    monkeypatch.setattr(H, "_extract", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("bug")))
    assert H.extract_http_calls([]) == []
    monkeypatch.undo()
    monkeypatch.setitem(H._MATCHERS, "python", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("bug")))
    assert _calls(tmp_path, {"a.py": "import requests\nrequests.get('https://x.example.com/a')\n"}) == []


def test_php_double_quoted_interpolation_and_short_format_argument_lists():
    assert parse_url_expr('"$base/users/$id"', "php").path == "/users/{}"
    u = parse_url_expr("'{}/x/{}/tail'.format(a)", "python")
    assert u.path == "/x/{}/tail"                      # fewer arguments than holes: the rest are unknown


def test_unparseable_url_expression_degrades_to_dynamic(monkeypatch):
    import repomap.httpcalls as H
    monkeypatch.setattr(H, "_parts", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("bug")))
    assert H.parse_url_expr("'/x'", "python").dynamic is True


def test_client_recognition_without_a_visible_factory_or_instance(tmp_path):
    calls = _calls(tmp_path, {"a.js": (
        "const axios = require('axios');\n"
        "const inst = axios.create({ baseURL: 'https://i.example.com' });\n"
        "async function f(apiUrl) {\n"
        "  await getApi().get('/factory-without-definition');\n"
        "  await inst.get('/p');\n"
        "  await userApi.get('/receiver-by-name');\n"
        "  await fetch(apiUrl);\n}\n")})
    by_path = {c["path"]: c for c in calls}
    assert any("client factory getApi()" in e for e in by_path["/factory-without-definition"]["evidence"])
    assert by_path["/p"]["host_literal"] == "i.example.com"
    assert any("looks like an HTTP client" in e for e in by_path["/receiver-by-name"]["evidence"])
    assert by_path[None]["dynamic"] is True            # `fetch(apiUrl)`: url-shaped name, runtime value


def test_okhttp_method_call_names_the_verb(tmp_path):
    calls = _calls(tmp_path, {"A.java": (
        "import okhttp3.*;\nclass A { void f() {\n"
        "  Request r = new Request.Builder().url(\"https://ok.example.com/p\").method(\"PATCH\", body).build();\n}}\n")})
    assert [(c["method"], c["path"]) for c in calls] == [("PATCH", "/p")]
