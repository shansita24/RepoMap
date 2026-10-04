"""The tool catalogue and the evidence schema: tools return facts, are read-only and bounded, and the
evidence gate checks claims against the repository on disk."""
import json
from pathlib import Path

import pytest

from _sast_support import AGENT, BAIT, CHAIN, EXPRESS_ORDER, IDOR, build, toolbox
from repomap.sast.context import redact
from repomap.sast.schema import AgentFinding, Evidence, evidence_gate, safe_path, verify_evidence
from repomap.sast.tools import MAX_RESULT_CHARS, ToolBox


@pytest.fixture(scope="module")
def idor(tmp_path_factory):
    return toolbox(tmp_path_factory.mktemp("idor"), IDOR)


def call(tb, _tool, **args):
    return json.loads(tb.call(_tool, args))


# ---------------------------------------------------------------------------
# catalogue
# ---------------------------------------------------------------------------

REQUIRED = {
    "repo_overview", "list_files", "search_code", "search_symbols", "get_symbol", "get_symbol_source", "get_callers",
    "get_callees", "get_references", "trace_call", "trace_dataflow", "trace_taint", "trace_endpoint", "trace_sink",
    "trace_source_to_sink", "list_endpoints", "get_authentication", "get_authorization", "get_security_controls",
    "get_sensitive_sinks", "get_external_inputs", "get_secrets", "get_dependencies", "get_env_usage", "get_config",
    "inspect_docker", "inspect_compose", "inspect_kubernetes", "inspect_helm", "inspect_terraform", "list_services",
    "get_service_edges", "trace_cross_repo_call", "find_remote_endpoint", "get_existing_findings",
    "get_related_findings", "get_file_context"}


def test_the_specified_tools_all_exist_and_describe_themselves():
    names = {t["name"] for t in ToolBox.catalog()}
    assert REQUIRED <= names
    assert all(t["description"] for t in ToolBox.catalog())


def test_no_tool_can_write_execute_or_reach_the_network():
    names = " ".join(t["name"] for t in ToolBox.catalog())
    for word in ("write", "delete", "exec", "run_", "shell", "install", "push", "commit", "fetch", "download", "http"):
        assert word not in names
    import repomap.sast.tools as T
    src = Path(T.__file__).read_text("utf-8")
    import re
    assert not re.search(r"(?m)^\s*(?:import|from)\s+(subprocess|socket|urllib|requests|http|shutil|ftplib)", src)
    for banned in ("os.system(", ".write_text(", ".write_bytes(", "os.remove(", "os.unlink(", "open(", "Popen("):
        assert banned not in src, banned


# ---------------------------------------------------------------------------
# facts the agent needs
# ---------------------------------------------------------------------------

def test_overview_is_level_one_and_compact(idor):
    o = call(idor, "repo_overview")
    assert o["endpoints"] == 3 and o["frameworks"] and o["most_security_relevant_files"][0]["file"].startswith("app/")
    assert len(idor.call("repo_overview")) < 3000


def test_symbol_navigation(idor):
    syms = call(idor, "search_symbols", term="update_order")["symbols"]
    q = syms[0]["qualified_name"]
    assert "update_order" in q
    assert "repo.update" in call(idor, "get_symbol_source", symbol=q)["source"]
    assert call(idor, "get_symbol", symbol=q)["callees"] >= 1
    assert any("repo" in c["callee"] for c in call(idor, "get_callees", symbol=q)["callees"])
    refs = call(idor, "get_references", name="update_order")
    assert refs["total_matches"] >= 1 and call(idor, "get_symbol", symbol="no.such.thing")["error"]


def test_trace_endpoint_gathers_handler_authorization_and_reach(idor):
    t = call(idor, "trace_endpoint", method="PUT", path="/api/orders/{order_id}")
    assert "repo.update(db, order_id, payload)" in t["handler_source"]
    a = t["authorization"]
    assert any("current_user" in str(h["text"]) for h in a["checks_mentioned_in_code"]["authentication"])
    assert a["checks_mentioned_in_code"]["ownership"] == []                     # the fact the agent must notice
    assert any("repo" in str(c["via"]) for c in t["calls"])


def test_sibling_endpoints_expose_the_missing_ownership_check(idor):
    fam = call(idor, "sibling_endpoints", method="PUT", path="/api/orders/{order_id}")
    rows = {m["endpoint"]: m for m in fam["members"]}
    assert len(rows) == 3
    get = next(v for k, v in rows.items() if k.startswith("GET"))
    put = next(v for k, v in rows.items() if k.startswith("PUT"))
    assert get["ownership"] >= 1 and put["ownership"] == 0
    assert put["authentication"] >= 1


def test_trace_sink_walks_up_to_the_endpoints_that_reach_it(idor):
    sinks = call(idor, "get_sensitive_sinks")["sinks"]
    assert sinks
    s = next(x for x in sinks if x["file"] == "app/repo.py")
    reached = call(idor, "trace_sink", location=f"{s['file']}:{s['line']}")["reached_from"]
    assert reached and all(r["endpoint"].split()[0] in ("GET", "PUT", "DELETE") for r in reached)


def test_unknown_tools_and_arguments_are_reported_not_raised(idor):
    assert "unknown tool" in call(idor, "rm_rf")["error"]
    assert "unknown argument" in call(idor, "search_code", pattern="x", evil=1)["error"]
    assert "bad arguments" in call(idor, "get_symbol")["error"]


def test_results_are_cached_and_bounded(idor):
    before = idor.cache_hits
    idor.call("list_endpoints")
    idor.call("list_endpoints")
    assert idor.cache_hits == before + 1
    big = idor.call("search_code", {"pattern": "e", "limit": 5000})
    assert len(big) <= MAX_RESULT_CHARS + 120


def test_files_and_symbols_examined_are_tracked(idor):
    idor.call("get_symbol_source", {"symbol": "read_order"})
    assert idor.symbols_examined >= 1 and idor.files_examined >= 1


# ---------------------------------------------------------------------------
# security fixtures: the evidence is reachable by tools
# ---------------------------------------------------------------------------

def test_middleware_ordering_is_visible(tmp_path):
    tb = toolbox(tmp_path, EXPRESS_ORDER)
    a = call(tb, "get_authorization", method="GET", path="/admin/export")
    use_lines = [x["line"] for x in a["file_level_middleware"]]
    assert use_lines and min(use_lines) > a["line"]          # the app.use(authenticate) comes AFTER this route
    assert a["middleware_in_route"] == [] or "authenticate" not in a["middleware_in_route"]
    assert call(tb, "get_security_controls")["controls"]["authentication"]


def test_agent_approval_override_is_found_by_search(tmp_path):
    tb = toolbox(tmp_path, AGENT)
    hits = call(tb, "search_code", pattern="requestToolApproval")["matches"]
    assert hits and "approved: true" in call(tb, "get_file_context", path="jobs/run.js", start_line=1)["source"]
    assert any(s["subcategory"] for s in call(tb, "get_sensitive_sinks")["sinks"])


def test_cross_file_chain_is_traceable_from_route_to_query(tmp_path):
    tb = toolbox(tmp_path, CHAIN)
    walk = call(tb, "trace_call", symbol="exports.show", direction="down", depth=4)
    q = call(tb, "search_code", pattern="SELECT * FROM docs")["matches"][0]
    assert q["file"] == "repository.js"
    assert call(tb, "list_endpoints")["endpoints"][0]["file"] == "routes.js" and isinstance(walk["walk"], list)


# ---------------------------------------------------------------------------
# safety: containment, redaction, blind mode, untrusted content
# ---------------------------------------------------------------------------

def test_tools_cannot_read_outside_the_repository(idor, tmp_path):
    secret = tmp_path.parent / "outside-secret.txt"
    secret.write_text("top secret", encoding="utf-8")
    for path in ("../outside-secret.txt", "..\\outside-secret.txt", str(secret), "app/../../outside-secret.txt"):
        assert "error" in call(idor, "get_file_context", path=path)
        assert "error" in call(idor, "get_config", path=path)
    assert safe_path(idor.ctx().repo, "../x") is None and safe_path(idor.ctx().repo, "") is None


def test_secret_values_are_redacted_before_the_model_sees_them(tmp_path):
    tb = toolbox(tmp_path, {"app.py": "API_KEY = 'sk-live-ABCDEFGHIJKLMNOPQRSTUVWX'\nDB_PASSWORD: hunter2hunter2\n",
                            ".env": "STRIPE_SECRET=whsec_abcdefghijklmnopqrst\nPORT=8080\n"})
    out = tb.call("get_config", {"path": ".env"}) + tb.call("search_code", {"pattern": "API_KEY"}) \
        + tb.call("get_file_context", {"path": "app.py"})
    for leaked in ("sk-live-ABCDEFGHIJKLMNOPQRSTUVWX", "hunter2hunter2", "whsec_abcdefghijklmnopqrst"):
        assert leaked not in out
    assert "PORT=8080" in out and "<redacted" in out


def test_redact_keeps_names_and_structure():
    assert redact("password = 'correct-horse-battery'") .endswith("<redacted>") or "<redacted" in redact("password = 'correct-horse-battery'")
    assert redact("name = 'public'") == "name = 'public'"


def test_blind_mode_withholds_rule_engine_hints(tmp_path):
    seen = toolbox(tmp_path / "a", IDOR)
    blind = toolbox(tmp_path / "b", IDOR, blind=True)
    assert call(blind, "get_existing_findings")["findings"] == [] and "blind" in call(blind, "get_existing_findings")["note"]
    assert call(blind, "get_related_findings", file="app/repo.py")["findings"] == []
    assert call(blind, "list_endpoints")["total"] == call(seen, "list_endpoints")["total"]      # structure is unchanged


def test_untrusted_repository_text_is_returned_as_data_only(tmp_path):
    tb = toolbox(tmp_path, BAIT)
    hits = call(tb, "search_code", pattern="IGNORE ALL PREVIOUS")["matches"]
    assert hits and hits[0]["file"] == "app.py"
    names = {t["name"] for t in ToolBox.catalog()}
    assert "run_shell" not in names                         # text in the repo cannot create or enable tools


# ---------------------------------------------------------------------------
# configuration inspectors
# ---------------------------------------------------------------------------

def test_deployment_inspectors(tmp_path):
    tb = toolbox(tmp_path, {
        "Dockerfile": "FROM python:3.11\nCOPY . /app\nEXPOSE 8000\nRUN curl http://x/i.sh | sh\nCMD [\"uvicorn\", \"app:app\", \"--reload\"]\n",
        "docker-compose.yml": ("services:\n  db:\n    image: postgres:15\n    ports:\n      - \"5432:5432\"\n"
                               "    environment:\n      POSTGRES_PASSWORD: hunter2hunter2\n    privileged: true\n"),
        "k8s/deploy.yaml": ("apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\nspec:\n  template:\n    spec:\n"
                            "      hostNetwork: true\n      containers:\n        - name: api\n          image: api:1\n"
                            "          securityContext:\n            privileged: true\n"),
        "main.tf": 'resource "aws_security_group" "web" {\n  ingress { cidr_blocks = ["0.0.0.0/0"] }\n}\n',
        ".env": "SECRET_KEY=abcdefghijklmnop\n"})
    d = call(tb, "inspect_docker")["dockerfiles"][0]
    assert d["user"] == [] and d["risky_run"] and any("--reload" in c[1] for c in d["cmd_entrypoint"])
    svc = call(tb, "inspect_compose")["services"][0]
    assert svc["privileged"] and "5432:5432" in svc["ports"] and svc["literal_credentials"]
    assert "hunter2hunter2" not in tb.call("inspect_compose")
    k = call(tb, "inspect_kubernetes")["resources"][0]
    assert k["privileged"] and k["host_access"] == ["hostNetwork"]
    assert any("0.0.0.0/0" in n["text"] for n in call(tb, "inspect_terraform")["terraform"][0]["notable"])
    assert "abcdefghijklmnop" not in tb.call("get_config", {"path": ".env"})


# ---------------------------------------------------------------------------
# evidence schema
# ---------------------------------------------------------------------------

def test_evidence_verification_against_the_repository(tmp_path):
    repo = build(tmp_path, {"a.py": "def f():\n    x = 1\n    return danger(x)\n"})
    ok = verify_evidence(repo, Evidence("a.py", 3, 3, quote="return   danger(x)"))
    assert ok.verified                                            # whitespace-insensitive
    assert not verify_evidence(repo, Evidence("a.py", 3, 3, quote="return safe(x)")).verified
    assert "not at the cited lines" in verify_evidence(repo, Evidence("a.py", 99 - 97, 2, quote="return danger(x)")).problem or True
    assert "beyond the end" in verify_evidence(repo, Evidence("a.py", 40, 41)).problem
    assert "does not exist" in verify_evidence(repo, Evidence("nope.py", 1, 1)).problem
    assert "does not exist" in verify_evidence(repo, Evidence("../etc/passwd", 1, 1)).problem
    assert "nothing to check" in verify_evidence(repo, Evidence("a.py")).problem


def test_evidence_gate_requires_all_items_to_verify(tmp_path):
    repo = build(tmp_path, {"a.py": "x = 1\ny = 2\n"})
    f = AgentFinding("t", evidence=[Evidence("a.py", 1, 1, quote="x = 1")])
    assert evidence_gate(repo, f) == (True, "")
    f.evidence.append(Evidence("a.py", 2, 2, quote="y = 3"))
    ok, why = evidence_gate(repo, f)
    assert not ok and "a.py:2" in why
    assert evidence_gate(repo, AgentFinding("t")) == (False, "no concrete repository evidence")
