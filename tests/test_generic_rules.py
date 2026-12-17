"""Generic rules (repomap/generic_rules.py): every rule fires on its made-up positive fixture and stays quiet on the safe variant.

Fixtures live in tests/fixtures/generic_rules/<rule>/{bad,good}/. Notebook fixtures are built here, so no credential-shaped string is
committed to this repository."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from repomap import generic_rules as G

FIX = Path(__file__).parent / "fixtures" / "generic_rules"
RULES = sorted(p.name for p in FIX.iterdir() if p.is_dir())


def _files(root: Path) -> list[str]:
    return sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file())


def _scan(root: Path):
    return G.scan(root, _files(root))


def test_every_rule_has_a_positive_and_a_negative_fixture():
    assert set(RULES) >= {"untrusted-query-execute", "sql-regex-table-allowlist", "sql-identifier-quoted-compare", "authz-fail-open",
                          "optional-tenant-filter", "readonly-tool-writes", "getenv-insecure-default", "unpinned-npx",
                          "unpinned-package-install", "container-image-latest", "sensitive-data-logged"}
    for r in RULES:
        assert (FIX / r / "bad").is_dir() and (FIX / r / "good").is_dir(), r


@pytest.mark.parametrize("rule", RULES)
def test_the_rule_fires_on_every_positive_file(rule):
    root = FIX / rule / "bad"
    hit_files = {f.file for f in _scan(root) if f.rule_id == rule}
    # every positive file that is not a helper (helpers live under store/) must carry a finding
    expected = {f for f in _files(root) if not f.startswith("store/")}
    assert expected <= hit_files, sorted(expected - hit_files)


@pytest.mark.parametrize("rule", RULES)
def test_the_rule_is_quiet_on_the_safe_variant(rule):
    found = [f for f in _scan(FIX / rule / "good") if f.rule_id == rule]
    assert found == [], [(f.file, f.line, f.message) for f in found]


def test_untrusted_query_covers_every_kind_of_entry_point_and_follows_the_helper():
    found = [f for f in _scan(FIX / "untrusted-query-execute" / "bad") if f.rule_id == "untrusted-query-execute"]
    by_file = {f.file: f for f in found}
    assert "LLM/agent tool argument" in by_file["tools/search.py"].message and "fetch" in by_file["tools/search.py"].message
    assert "queue message" in by_file["workers/consumer.py"].message
    assert "webhook" in by_file["api/hooks.py"].message
    assert "LLM/agent tool argument" in by_file["agent/loop.py"].message
    task = by_file["workers/jobs.py"]                                  # a Celery task: lower trust, reported at low
    assert "background task" in task.message and task.severity == "low"
    assert all(f.severity == "high" and f.cwe == "CWE-89" for f in found if f is not task)


def test_a_query_that_passes_a_check_first_is_reported_at_medium():
    root = Path(__file__).parent / "fixtures" / "benchmark_repo"
    found = {(f.file, f.rule_id): f for f in _scan(root)}
    assert found[("app/agent_tools/report_query.py", "untrusted-query-execute")].severity == "high"
    checked = [f for (file, rule), f in found.items() if file == "app/agent_tools/export.py" and rule == "untrusted-query-execute"]
    assert checked and all(f.severity == "medium" and "after a check" in f.message for f in checked)


def test_the_benchmark_repositorys_planted_bugs_are_all_found_by_rules_and_its_safe_twins_are_not():
    root = Path(__file__).parent / "fixtures" / "benchmark_repo"
    found = {(f.rule_id, f.file, f.line) for f in _scan(root)}
    rules_at = {(r, file) for r, file, _ in found}
    assert ("sql-regex-table-allowlist", "app/agent_tools/report_query.py") in rules_at
    assert ("sql-identifier-quoted-compare", "app/agent_tools/sql_check.py") in rules_at
    assert ("authz-fail-open", "app/auth/permissions.py") in rules_at
    assert ("optional-tenant-filter", "app/repositories/invoices.py") in rules_at
    assert ("readonly-tool-writes", "app/agent_tools/maintenance.py") in rules_at
    lines = {(r, file): ln for r, file, ln in found}
    assert lines[("sql-identifier-quoted-compare", "app/agent_tools/sql_check.py")] == 11          # check_tables, not check_tables_strict
    assert lines[("authz-fail-open", "app/auth/permissions.py")] == 22                               # can_view_document, not can_edit_document
    assert lines[("optional-tenant-filter", "app/repositories/invoices.py")] == 8                    # list_invoices, not list_invoices_for_tenant
    assert lines[("readonly-tool-writes", "app/agent_tools/maintenance.py")] == 10                   # count_stale_reports, not list_stale_reports


def _notebook(tmp_path: Path, outputs: list[str]) -> Path:
    cells = [{"cell_type": "markdown", "source": ["# Analysis"]}]
    cells += [{"cell_type": "code", "source": ["print(x)"], "outputs": [{"output_type": "stream", "name": "stdout", "text": [o]}]}
              for o in outputs]
    (tmp_path / "analysis.ipynb").write_text(json.dumps({"cells": cells, "nbformat": 4}, indent=1), encoding="utf-8")
    return tmp_path


def test_a_notebook_output_with_a_credential_or_personal_data_is_reported_without_the_value(tmp_path):
    key = "AKIA" + "QWERTYUIOPASDFGH"                                   # assembled at run time: no key-shaped literal in the source
    card = "4111 " + "1111 1111 1111"
    root = _notebook(tmp_path, ["rows: 3\n", f"aws key {key}\n", f"jane.roe@acme-widgets.io paid with {card}\n"])
    found = _scan(root)
    sec = [f for f in found if f.rule_id == "notebook-output-secret"]
    pii = [f for f in found if f.rule_id == "notebook-output-personal-data"]
    assert len(sec) == 1 and "Cell 3" in sec[0].message and key not in json.dumps([vars(f) for f in found])
    assert len(pii) == 1 and "email address" in pii[0].message and "payment card number" in pii[0].message
    assert "jane.roe" not in json.dumps([vars(f) for f in found])


def test_a_notebook_with_clean_outputs_is_quiet(tmp_path):
    root = _notebook(tmp_path, ["rows: 3\n", "mean 4.2, contact support@example.com\n"])
    assert [f for f in _scan(root) if f.rule_id.startswith("notebook-")] == []


def test_the_rules_run_inside_the_native_security_scan(tmp_path):
    from repomap.core import analyze_repo
    root = FIX / "authz-fail-open" / "bad"
    sec = analyze_repo(root, tmp_path / "cache", security=True, use_cache=False)["security"]
    assert any(f["rule_id"] == "authz-fail-open" for f in sec["findings"])


def test_hardcoded_signing_secret_grades_a_weak_value_higher_and_stays_quiet_when_sourced():
    weak = G._signing_secret("config.py", "SECRET_KEY = 'random'")
    assert len(weak) == 1 and weak[0].severity == "high" and weak[0].confidence == 0.8
    assert "weak" in weak[0].evidence[0]
    strong = G._signing_secret("s.py", "JWT_SECRET = 'A7fQ2zLp9Kd1Rb4Wm8Xy3Nc'")
    assert len(strong) == 1 and strong[0].confidence == 0.6
    # config['SECRET_KEY'] = 'x' subscript form, and a jwt.sign call with a literal
    assert G._signing_secret("c.py", "app.config['SECRET_KEY'] = 'topsecretvalue'")
    assert G._signing_secret("a.js", 'jwt.sign(payload, "literal-signing-key")')
    # quiet when the key comes from the environment / a secrets manager, or is a placeholder
    assert G._signing_secret("ok.py", "SECRET_KEY = os.environ['SECRET_KEY']") == []
    assert G._signing_secret("ok.js", "const s = process.env.JWT_SECRET") == []
    assert G._signing_secret("ok.py", "SECRET_KEY = '${SECRET_KEY}'") == []
    assert G._signing_secret("ok.py", "# SECRET_KEY = 'example-in-a-comment'") == []


def test_mass_assignment_fires_on_privileged_binds_and_stays_quiet_when_safe():
    import ast as _ast
    bad = "def r():\n d=request.get_json()\n return User(username=d['username'], admin=d['admin'])\n"
    f = G._py_mass_assignment("r.py", bad, _ast.parse(bad))
    assert len(f) == 1 and f[0].rule_id == "mass-assignment" and f[0].severity == "high"
    spread = "def r():\n b=request.get_json()\n return Account.objects.create(**b)\n"
    assert G._py_mass_assignment("s.py", spread, _ast.parse(spread))
    # privileged field decided by the request key even via an if/else on it (VAmPI shape)
    guarded = ("def r():\n d=request.get_json()\n a=True if d['admin'] else False\n"
               " return User(username=d['username'], admin=a)\n")
    assert G._py_mass_assignment("g.py", guarded, _ast.parse(guarded))
    # safe: privileged field set server-side, only non-privileged fields from the request
    ok = "def r():\n d=request.get_json()\n return User(username=d['username'], admin=False)\n"
    assert G._py_mass_assignment("ok.py", ok, _ast.parse(ok)) == []
    # safe: no request read at all
    noreq = "def r():\n return User(username='x', admin=flag)\n"
    assert G._py_mass_assignment("n.py", noreq, _ast.parse(noreq)) == []


def test_sensitive_data_in_response_fires_only_on_a_real_credential_field_read():
    import ast as _ast
    bad = "def j(self):\n return {'username': self.username, 'password': self.password}\n"
    f = G._py_sensitive_response("j.py", bad, _ast.parse(bad))
    assert len(f) == 1 and f[0].rule_id == "sensitive-data-in-response"
    jf = "def v(u):\n return jsonify({'name': u.name, 'api_key': u.api_key})\n"
    assert G._py_sensitive_response("v.py", jf, _ast.parse(jf))
    # safe: credential key with a literal value (not a stored-field read)
    lit = "def e():\n return {'password': 'provide a password'}\n"
    assert G._py_sensitive_response("l.py", lit, _ast.parse(lit)) == []
    # safe: only non-credential fields
    ok = "def j(self):\n return {'username': self.username, 'email': self.email}\n"
    assert G._py_sensitive_response("ok.py", ok, _ast.parse(ok)) == []


def test_user_enumeration_fires_on_distinct_messages_and_is_quiet_on_a_combined_one():
    import ast as _ast
    bad = ("def login_user():\n u=User.query.filter_by(username=n).first()\n"
           " if u and p!=u.password:\n  return 'Password is not correct'\n"
           " elif not u:\n  return 'Username does not exist'\n")
    f = G._py_user_enumeration("b.py", bad, _ast.parse(bad))
    assert len(f) == 1 and f[0].rule_id == "user-enumeration" and f[0].cwe == "CWE-204"
    # safe: one combined message, no discriminator
    good = ("def login_user():\n u=User.query.filter_by(username=n).first()\n"
            " if (u and p!=u.password) or (not u):\n  return 'Invalid username or password'\n")
    assert G._py_user_enumeration("g.py", good, _ast.parse(good)) == []
    # not an auth function -> not considered, even with a 'not found' message
    nonauth = "def get_item(i):\n it=Item.query.get(i)\n if not it:\n  return 'Item not found'\n return it\n"
    assert G._py_user_enumeration("n.py", nonauth, _ast.parse(nonauth)) == []


def test_xxe_fires_on_a_dangerous_parser_and_is_quiet_when_hardened():
    import ast as _ast
    bad = "from lxml import etree\ndef h(x):\n p=etree.XMLParser(load_dtd=True, no_network=False)\n return etree.fromstring(x, p)\n"
    assert [f.rule_id for f in G._xxe("b.py", bad)] == ["xxe"]
    good = "from lxml import etree\ndef h(x):\n p=etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False)\n return etree.fromstring(x, p)\n"
    assert G._xxe("g.py", good) == []
    # stdlib parser without defusedxml -> flagged; with defusedxml -> quiet
    assert G._xxe("s.py", "import xml.dom.minidom\nxml.dom.minidom.parseString(data)\n")
    assert G._xxe("d.py", "import defusedxml\nimport xml.dom.minidom\nxml.dom.minidom.parseString(data)\n") == []


def test_jwt_weak_algorithm_detects_none_confusion_and_disabled_verification():
    import ast as _ast
    none = "import jwt\njwt.decode(t, k, algorithms=['HS256','none'])\n"
    assert [f.rule_id for f in G._jwt_weak("n.py", none, _ast.parse(none))] == ["jwt-none-algorithm"]
    conf = "ALLOWED_ALGORITHMS=['RS256','HS256']\n"
    assert [f.rule_id for f in G._jwt_weak("c.py", conf, _ast.parse(conf))] == ["jwt-algorithm-confusion"]
    off = "import jwt\njwt.decode(token, verify=False)\n"
    assert any(f.rule_id == "jwt-verification-disabled" for f in G._jwt_weak("o.py", off, _ast.parse(off)))
    # safe: a single pinned algorithm
    ok = "import jwt\njwt.decode(t, k, algorithms=['RS256'])\n"
    assert G._jwt_weak("ok.py", ok, _ast.parse(ok)) == []


def test_command_injection_follows_a_wrapper_and_is_quiet_on_constant_commands():
    import ast as _ast
    # helper hop: handler -> rp() -> os.popen. This is the case the core source->sink
    # taint engine does not follow; the generic rule is scoped to it and does NOT
    # re-report direct sinks (os.system(tainted)) the core engine already catches.
    helper = "import os\ndef rp(c):\n return os.popen(c).read()\ndef lookup():\n a=request.form['a']\n return rp('nslookup '+a)\n"
    mods = {"h.py": (helper, _ast.parse(helper))}
    funcs = G._functions(mods)
    cs = G._cmd_summaries(funcs)
    assert cs.get("rp") == {0}
    f = G._py_command_injection(mods, funcs, cs)
    assert [x.rule_id for x in f] == ["command-injection"] and f[0].severity == "critical"
    # a direct os.system(tainted) is left to the core engine -> this rule stays quiet
    direct = "import os\ndef h():\n host=request.args['h']\n return os.system('ping '+host)\n"
    mods = {"d.py": (direct, _ast.parse(direct))}
    funcs = G._functions(mods)
    assert G._py_command_injection(mods, funcs, G._cmd_summaries(funcs)) == []
    # safe: subprocess arg-vector helper (shell=False) is not a command sink
    safe = ("import subprocess\ndef sr(args):\n return subprocess.run(args, shell=False)\n"
            "def h():\n a=request.form['a']\n return sr(['echo', a])\n")
    mods = {"s.py": (safe, _ast.parse(safe))}
    funcs = G._functions(mods)
    assert G._py_command_injection(mods, funcs, G._cmd_summaries(funcs)) == []


def test_cbc_padding_oracle_fires_on_unauthenticated_cbc_decrypt_only():
    import ast as _ast
    bad = "from Crypto.Cipher import AES\ndef dec(v,k,iv):\n c=AES.new(k,AES.MODE_CBC,iv)\n return unpad(c.decrypt(v))\n"
    f = G._py_cbc_padding_oracle("b.py", bad, _ast.parse(bad))
    assert [x.rule_id for x in f] == ["cbc-padding-oracle"]
    # safe: authenticated mode (GCM)
    gcm = "from Crypto.Cipher import AES\ndef dec(v,k,n,t):\n c=AES.new(k,AES.MODE_GCM,nonce=n)\n return c.decrypt_and_verify(v,t)\n"
    assert G._py_cbc_padding_oracle("g.py", gcm, _ast.parse(gcm)) == []
    # safe: CBC but a MAC is verified in the same function
    mac = "import hmac\nfrom Crypto.Cipher import AES\ndef dec(v,k,iv,sig):\n hmac.compare_digest(sig, mac(v))\n c=AES.new(k,AES.MODE_CBC,iv)\n return c.decrypt(v)\n"
    assert G._py_cbc_padding_oracle("m.py", mac, _ast.parse(mac)) == []
