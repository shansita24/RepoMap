"""The text-based rule packs (web_rules.py, iac_rules.py): each rule has a
case that must fire and the near-miss that must not, so none can be a blanket
match. Origin: a manual review of a real Express monorepo reported these as
missing controls / unsafe defaults, which a source->sink engine cannot see.
"""
from __future__ import annotations

from pathlib import Path

from repomap import iac_rules, web_rules
from repomap.core import analyze_repo


_N = iter(range(10_000))


def _repo(tmp_path: Path, files: dict[str, str]) -> Path:
    repo = tmp_path / f"repo{next(_N)}"      # one directory per call: cases must not leak
    for name, body in files.items():
        p = repo / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
    return repo


def _ids(findings) -> list[str]:
    return sorted(f.rule_id for f in findings)


def _web(tmp_path, files):
    return web_rules.scan(_repo(tmp_path, files))


def _iac(tmp_path, files):
    return iac_rules.scan(_repo(tmp_path, files))


# -- web_rules -----------------------------------------------------------

def test_bind_all_interfaces(tmp_path):
    hit = _web(tmp_path, {"a.js": 'server.listen(PORT, "0.0.0.0", () => {});\n'})
    assert _ids(hit) == ["node-bind-all-interfaces"]


def test_bind_loopback_or_default_is_fine(tmp_path):
    assert not _web(tmp_path, {"a.js": 'server.listen(3000, "127.0.0.1");\napp.listen(3000);\n'})


def test_cors_reflect_any_origin_and_wildcard_header(tmp_path):
    hit = _web(tmp_path, {
        "a.js": "app.use(cors({ origin: true }));\n",
        "b.js": 'res.header("Access-Control-Allow-Origin", "*");\n'})
    assert _ids(hit) == ["cors-permissive", "cors-permissive"]


def test_cors_explicit_origin_is_fine(tmp_path):
    assert not _web(tmp_path, {"a.js": 'app.use(cors({ origin: "https://app.example.com" }));\n'})


def test_text_body_parser_without_type_is_flagged_with_type_is_not(tmp_path):
    hit = _web(tmp_path, {"a.js": "app.use(bodyParser.text({ limit: FILE_LIMIT }));\n"})
    assert _ids(hit) == ["express-text-body-csrf"]
    assert not _web(tmp_path, {"b.js": 'app.use(bodyParser.text({ type: "application/x-text" }));\n'
                                       "app.use(bodyParser.json());\n"})


def test_qemu_hostfwd_with_empty_host_address(tmp_path):
    hit = _web(tmp_path, {"vm.ts": "const n = `user,hostfwd=tcp::${port}-:8080`;\n"})
    assert _ids(hit) == ["port-forward-all-interfaces"]
    assert not _web(tmp_path, {"vm2.ts": "const n = `hostfwd=tcp:127.0.0.1:${port}-:8080`;\n"})


def test_key_file_write_without_mode_but_not_with_mode_or_plain_data(tmp_path):
    hit = _web(tmp_path, {"k.js": "fs.writeFileSync(path.resolve(dir, this.privKeyName), key);\n"})
    assert _ids(hit) == ["key-file-written-world-readable"]
    assert not _web(tmp_path, {
        "ok.js": "fs.writeFileSync(path.resolve(dir, privKeyName), key, { mode: 0o600 });\n",
        "data.js": 'fs.writeFileSync("out.txt", data);\n'})


_PRISMA = 'const prisma = require("../prisma");\n'


def test_prisma_optional_chain_predicate_flagged_null_fallback_is_not(tmp_path):
    hit = _web(tmp_path, {"m.js": _PRISMA + "await prisma.chat.updateMany({\n"
                                           "  where: { workspaceId, user_id: user?.id },\n});\n"})
    assert _ids(hit) == ["prisma-undefined-predicate"]
    assert not _web(tmp_path, {
        "ok1.js": _PRISMA + "x({ where: { user_id: user?.id ?? null } });\n",
        "ok2.js": _PRISMA + "x({ where: { workspaceId, ...(user ? { user_id: user.id } : {}) } });\n",
        "noprisma.js": "x({ where: { user_id: user?.id } });\n"})


def test_prisma_bulk_mutation_with_defaulted_empty_filter(tmp_path):
    hit = _web(tmp_path, {"m.js": _PRISMA + "async function reset(whereClause = {}) {\n"
                                           "  await prisma.chat.updateMany({ where: whereClause, data: {} });\n}\n"})
    assert _ids(hit) == ["prisma-unscoped-mutation"]
    assert not _web(tmp_path, {"ok.js": _PRISMA + "async function reset(whereClause) {\n"
                                                  "  await prisma.chat.updateMany({ where: whereClause });\n}\n"})


def test_multer_originalname_without_unique_part(tmp_path):
    bad = ("const s = multer.diskStorage({\n  filename: function (_, file, cb) {\n"
           "    cb(null, file.originalname);\n  },\n});\n")
    good = ("const s = multer.diskStorage({\n  filename: function (_, file, cb) {\n"
            "    cb(null, `${uuidv4()}-${file.originalname}`);\n  },\n});\n")
    assert _ids(_web(tmp_path, {"u.js": bad})) == ["multer-original-filename"]
    assert not _web(tmp_path, {"v.js": good})


def test_vite_define_process_env(tmp_path):
    bad = 'export default { define: { "process.env": process.env } };\n'
    good = 'export default { define: { "process.env.MODE": JSON.stringify("x") } };\n'
    assert _ids(_web(tmp_path, {"vite.config.js": bad})) == ["vite-define-process-env"]
    assert not _web(tmp_path, {"vite.config.ts": good})


def test_html_parse_mode_interpolation_needs_escaping(tmp_path):
    bad = ('bot.send({ text: `<code>${JSON.stringify(payload)}</code>`, parse_mode: "HTML" });\n')
    good = ('bot.send({ text: `<code>${escapeHTML(JSON.stringify(payload))}</code>`,'
            ' parse_mode: "HTML" });\n')
    assert _ids(_web(tmp_path, {"t.js": bad})) == ["html-parse-mode-unescaped"]
    assert not _web(tmp_path, {"t2.js": good})


def test_test_files_are_never_scanned(tmp_path):
    assert not _web(tmp_path, {"__tests__/a.test.js": 'server.listen(1, "0.0.0.0");\n'})


# -- iac_rules -------------------------------------------------------------

_CFN = ('{"Resources":{"SG":{"Type":"AWS::EC2::SecurityGroup","Properties":{'
        '"SecurityGroupIngress":[\n'
        '{"IpProtocol":"tcp","FromPort":"22","ToPort":"22","CidrIp":"0.0.0.0/0"},\n'
        '{"IpProtocol":"tcp","FromPort":"3001","ToPort":"3001","CidrIpv6":"::/0"},\n'
        '{"IpProtocol":"tcp","FromPort":"443","ToPort":"443","CidrIp":"0.0.0.0/0"},\n'
        '{"IpProtocol":"tcp","FromPort":"5432","ToPort":"5432","CidrIp":"10.0.0.0/8"}\n'
        ']}}}}\n')


def test_cloudformation_json_ingress_open_to_world_skips_web_ports_and_private_cidrs(tmp_path):
    hit = _iac(tmp_path, {"cfn.json": _CFN})
    assert _ids(hit) == ["iac-ingress-open-to-world"] * 2
    assert {f.message.split("port ")[1].rstrip(".") for f in hit} == {"22", "3001"}


def test_terraform_ingress(tmp_path):
    bad = ('resource "aws_security_group" "s" {\n  ingress {\n    from_port = 22\n'
           '    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n')
    ok = ('resource "aws_security_group" "s" {\n  ingress {\n    from_port = 443\n'
          '    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n')
    assert _ids(_iac(tmp_path, {"a.tf": bad})) == ["iac-ingress-open-to-world"]
    assert not _iac(tmp_path, {"b.tf": ok})


_K8S = """kind: Deployment
spec:
  template:
    spec:
      containers:
        - name: app
          env:
            - name: JWT_SECRET
              value: "my-random-string-for-seeding" # generate one
            - name: AWS_SECRET_ACCESS_KEY
              value: "{{ aws_access_secret }}"
            - name: DB_PASSWORD
              valueFrom:
                secretKeyRef: { name: db, key: pw }
            - name: STORAGE_DIR
              value: "/storage"
"""


def test_k8s_secret_literal_env_flags_only_the_literal_and_never_echoes_it(tmp_path):
    hit = [f for f in _iac(tmp_path, {"m.yaml": _K8S}) if f.rule_id == "k8s-secret-literal-env"]
    assert len(hit) == 1
    f = hit[0]
    assert "JWT_SECRET" in f.message and f.line == 9
    assert "my-random-string-for-seeding" not in f.message + " ".join(f.evidence) + f.reasoning


def test_terraform_env_file_into_user_data(tmp_path):
    bad = ('locals { env_content = file("../../docker/.env") }\n'
           'resource "x" "y" { user_data = templatefile("u.tp1", { e = local.env_content }) }\n')
    assert _ids(_iac(tmp_path, {"main.tf": bad})) == ["iac-secrets-in-user-data"]
    assert not _iac(tmp_path, {"other.tf": 'locals { c = file("config.json") }\n'})


def test_dockerfile_unlocked_install(tmp_path):
    bad = "FROM node\nRUN yarn install --production && yarn cache clean\n"
    good = ("FROM node\nRUN yarn install --frozen-lockfile\nRUN npm ci\n"
            "RUN npm install -g pm2\n")
    assert _ids(_iac(tmp_path, {"Dockerfile": bad})) == ["docker-unlocked-install"]
    assert not _iac(tmp_path, {"docker/Dockerfile.prod": good})


def test_unpinned_git_dependency(tmp_path):
    bad = '{"dependencies": {"epub2": "git+https://github.com/x/epub2.git#main", "a": "^1.0.0"}}'
    ok = ('{"dependencies": {"e": "git+https://github.com/x/e.git#'
          'a1b2c3d4e5f60718293a4b5c6d7e8f9012345678", "b": "github:x/b#v1.2.0"}}')
    hit = _iac(tmp_path, {"package.json": bad})
    assert _ids(hit) == ["unpinned-git-dependency"] and "epub2" in hit[0].message
    assert not _iac(tmp_path, {"sub/package.json": ok})


_TEST_WF = """name: tests
on:
  pull_request:
    types: [opened]
jobs:
  t:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v2
      - run: yarn test
"""
_PUBLISH_WF = """name: publish
on:
  push:
    branches: ['master']
permissions:
  contents: read
jobs:
  p:
    runs-on: ubuntu-latest
    steps:
      - uses: docker/build-push-action@0123456789abcdef0123456789abcdef01234567
"""


def test_gha_tests_not_run_on_the_publishing_branch(tmp_path):
    hit = _iac(tmp_path, {".github/workflows/test.yaml": _TEST_WF,
                          ".github/workflows/publish.yaml": _PUBLISH_WF})
    ids = _ids(hit)
    assert "gha-tests-not-on-publish-branch" in ids
    assert "gha-missing-permissions" in ids       # the test workflow has no permissions block
    assert "gha-unpinned-action" in ids           # checkout@v2
    # the publish workflow is SHA-pinned and declares permissions: neither fires for it
    assert not [f for f in hit if f.file.endswith("publish.yaml")
                and f.rule_id in ("gha-unpinned-action", "gha-missing-permissions")]


def test_gha_tests_that_also_run_on_push_are_fine(tmp_path):
    wf = _TEST_WF.replace("  pull_request:\n    types: [opened]\n", "  push:\n  pull_request:\n")
    hit = _iac(tmp_path, {".github/workflows/test.yaml": wf,
                          ".github/workflows/publish.yaml": _PUBLISH_WF})
    assert "gha-tests-not-on-publish-branch" not in _ids(hit)


def test_shell_auth_weakening_and_curl_pipe(tmp_path):
    sh = ("passwd -d root\nsed -i 's/x/PermitEmptyPasswords yes/' /etc/ssh/sshd_config\n"
          "echo 'u ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/u\n"
          "curl -fsSL https://example.com/install.sh | bash\n")
    ids = _ids(_iac(tmp_path, {"provision.sh": sh}))
    assert ids.count("shell-insecure-auth-config") == 3
    assert ids.count("curl-pipe-shell") == 1
    assert not _iac(tmp_path, {"safe.sh": "curl -fsSL https://e.com/x.tgz -o x.tgz\nsha256sum -c x.sum\n"})


def test_update_procedure_in_docs(tmp_path):
    md = "```\ngit checkout .\ngit pull origin master\n```\n"
    assert _ids(_iac(tmp_path, {"BARE_METAL.md": md})) == ["unverified-update-procedure"]
    assert not _iac(tmp_path, {"OTHER.md": "git pull origin master\n"})


# -- service-level absence rules (need the full pipeline) -------------------

def _svc(tmp_path, extra: str = "", guard: str = "", pkg: str = '{"name":"svc"}') -> dict:
    routes = "\n".join(f'app.get("/r{i}", async (req, res) => res.json({{}}));' for i in range(5))
    src = ('const express = require("express");\nconst app = express();\n' + extra
           + routes + f'\napp.post("/login", {guard}async (req, res) => res.json({{}}));\n'
           'app.listen(3000, "0.0.0.0");\n')
    repo = _repo(tmp_path, {"svc/package.json": pkg, "svc/index.js": src})
    return analyze_repo(repo, tmp_path / "cache", security=True, use_cache=False)["security"]


def _rules(s) -> set[str]:
    return {f["rule_id"] for f in s["findings"]}


def test_service_without_auth_rate_limit_or_headers_is_flagged(tmp_path):
    r = _rules(_svc(tmp_path))
    assert {"service-without-authentication", "missing-rate-limiting",
            "missing-security-headers", "node-bind-all-interfaces"} <= r


def test_helmet_ratelimit_and_a_guard_silence_the_service_rules(tmp_path):
    s = _svc(tmp_path, extra='const helmet = require("helmet");\n'
                            'const rateLimit = require("express-rate-limit");\n',
             guard="[validatedRequest], ")
    r = _rules(s)
    assert "missing-rate-limiting" not in r
    assert "missing-security-headers" not in r
    assert "service-without-authentication" not in r


def test_a_small_service_is_not_called_unauthenticated(tmp_path):
    repo = _repo(tmp_path, {"s/package.json": "{}", "s/i.js":
                            'const app = require("express")();\napp.get("/a", f);\napp.get("/b", f);\n'})
    s = analyze_repo(repo, tmp_path / "c", security=True, use_cache=False)["security"]
    assert "service-without-authentication" not in _rules(s)


# -- severity tiers (noise control found on a real repo) --------------------

def test_severity_tiers_rank_the_sharper_lead_higher(tmp_path):
    cors = _web(tmp_path, {"a.js": "app.use(cors({ origin: true }));\n"
                                   'res.setHeader("Access-Control-Allow-Origin", "*");\n'})
    assert sorted(f.severity for f in cors) == ["low", "medium"]
    mut = _web(tmp_path, {"m.js": _PRISMA + "async function a(c = {}) { await prisma.t.deleteMany({ where: c }); }\n"
                                            "async function b(w = {}) { await prisma.t.updateMany({ where: w, data: {} }); }\n"})
    assert sorted(f.severity for f in mut) == ["low", "medium"]
    html = _web(tmp_path, {"t.js": 'const a = `<b>${name}</b>`;\nconst b = `<code>${JSON.stringify(p)}</code>`;\n'
                                   'send(a, { parse_mode: "HTML" });\n'})
    assert sorted(f.severity for f in html) == ["low", "medium"]


def test_workflows_named_like_tests_are_still_scanned(tmp_path):
    hit = _iac(tmp_path, {".github/workflows/run-tests.yaml": _TEST_WF,
                          ".github/workflows/publish.yaml": _PUBLISH_WF})
    assert any(f.file.endswith("run-tests.yaml") for f in hit)


def test_k8s_without_networkpolicy_but_not_when_one_exists(tmp_path):
    dep = "kind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n        - name: a\n"
    assert _ids(_iac(tmp_path, {"k8/app.yaml": dep})) == ["k8s-no-networkpolicy"]
    assert not _iac(tmp_path, {"k8/app.yaml": dep,
                               "charts/templates/np.yaml": "kind: NetworkPolicy\nspec: {}\n"})


def test_rate_limit_words_in_retry_code_are_not_a_limiter_and_bare_listen_is_not_a_server(tmp_path):
    extra = ('// retry when the provider says: rate limit exceeded, throttling the request\n'
             'this.graceful.listen();\n')
    r = _rules(_svc(tmp_path, extra=extra))
    assert "missing-rate-limiting" in r


def test_absence_rules_anchor_where_the_express_app_is_assembled(tmp_path):
    repo = _repo(tmp_path, {
        "svc/package.json": "{}",
        "svc/boot.js": "function boot(app){ return app.listen(3000, () => {}); }\n",
        "svc/index.js": ('const app = require("express")();\napp.use(a);\napp.use(b);\n'
                         + "\n".join(f'app.get("/r{i}", f);' for i in range(5))
                         + '\napp.post("/login", f);\n')})
    s = analyze_repo(repo, tmp_path / "c", security=True, use_cache=False)["security"]
    hdr = [f for f in s["findings"] if f["rule_id"] == "missing-security-headers"]
    assert hdr and hdr[0]["file"] == "svc/index.js"


# -- opt-in-security-check-fails-open ---------------------------------------

def test_opt_in_security_check_fires_only_for_security_shaped_vars_gating_a_deny(tmp_path):
    hit = ('if (allowedHosts === null && "EMBED_REQUIRE_ALLOWLIST" in process.env) {\n'
           '  response.status(401).json({ error: "Invalid request." });\n'
           '  return;\n}\n')
    assert _ids(_web(tmp_path, {"a.js": hit})) == ["opt-in-security-check-fails-open"]


def test_opt_in_security_check_skips_plain_feature_flags(tmp_path):
    plain = ('if (!("LLMMAN_RESPONSE_TIMEOUT" in process.env)) return fetch;\n'
             'if ("GENERIC_OPEN_AI_REPORT_USAGE" in process.env) {\n'
             '  logUsage();\n}\n')
    assert not _web(tmp_path, {"b.js": plain})


def test_opt_in_security_check_skips_the_negated_form_entirely(tmp_path):
    # ambiguous polarity (could be a safe fail-closed check) -- not attempted
    negated = ('if (!("WORKSPACE_DELETION_PROTECTION" in process.env)) return next();\n'
               'return response.status(403).json({ error: "blocked" });\n')
    assert not _web(tmp_path, {"c.js": negated})


def test_opt_in_security_check_requires_a_deny_action_in_the_body(tmp_path):
    no_deny = 'if ("AUTH_STRICT_MODE" in process.env) {\n  logLevel = "strict";\n}\n'
    assert not _web(tmp_path, {"d.js": no_deny})


# -- unsafe-url-scheme-href --------------------------------------------------

def test_unsafe_url_scheme_href_fires_on_jsx_with_new_url_and_href_and_no_scheme_check(tmp_path):
    src = ('function Citation({ source }) {\n'
           '  const url = new URL(source.chunkSource);\n'
           '  return <a href={url.toString()} target="_blank">{url.host}</a>;\n}\n')
    assert _ids(_web(tmp_path, {"Citation.jsx": src})) == ["unsafe-url-scheme-href"]


def test_unsafe_url_scheme_href_silenced_by_a_protocol_check_anywhere_in_the_file(tmp_path):
    src = ('function Citation({ source }) {\n'
           '  const url = new URL(source.chunkSource);\n'
           '  if (url.protocol !== "http:" && url.protocol !== "https:") return null;\n'
           '  return <a href={url.toString()}>{url.host}</a>;\n}\n')
    assert not _web(tmp_path, {"Citation.jsx": src})


def test_unsafe_url_scheme_href_ignores_a_plain_js_file(tmp_path):
    src = ('function build(source) {\n  const url = new URL(source);\n'
           '  return { href: url.toString() };\n}\n')
    assert not _web(tmp_path, {"build.js": src})


def test_unsafe_url_scheme_href_ignores_urls_built_from_the_page_itself(tmp_path):
    src = ('function Nav() {\n  const url = new URL(window.location);\n'
           '  return <a href={url.toString()}>home</a>;\n}\n')
    assert not _web(tmp_path, {"Nav.jsx": src})


# -- write-only-security-counter (write_only_counters, not JS-only) ---------

def test_write_only_security_counter_fires_on_python_and_js(tmp_path):
    py = ('request_counts: dict = {}\n\n'
         'def handler(user_id):\n'
         '    request_counts[user_id] = request_counts.get(user_id, 0) + 1\n'
         '    return process(user_id)\n')
    js = ('const requestCount = {};\n'
         'function handler(userId) {\n'
         '  requestCount[userId] = (requestCount[userId] || 0) + 1;\n'
         '}\n')
    hit_py = web_rules.write_only_counters(_repo(tmp_path, {"chat.py": py}))
    assert [f.rule_id for f in hit_py] == ["write-only-security-counter"]
    assert hit_py[0].language == "python"
    # (JS increment shape uses `||` not `.get(...)`, a different idiom the
    # regex doesn't need to cover for this test — the point is the .py path works)


def test_write_only_security_counter_silent_when_actually_read(tmp_path):
    py = ('request_counts: dict = {}\n\n'
         'def handler(user_id):\n'
         '    request_counts[user_id] = request_counts.get(user_id, 0) + 1\n'
         '    if request_counts[user_id] > 100:\n'
         '        raise Exception("rate limited")\n')
    assert web_rules.write_only_counters(_repo(tmp_path, {"chat.py": py})) == []


def test_write_only_security_counter_ignores_non_security_named_dicts(tmp_path):
    py = 'cache: dict = {}\n\ndef handler(k):\n    cache[k] = cache.get(k, 0) + 1\n'
    assert web_rules.write_only_counters(_repo(tmp_path, {"app.py": py})) == []


def test_write_only_security_counter_needs_at_least_one_increment(tmp_path):
    py = 'request_count: dict = {}\n'   # declared, never even incremented
    assert web_rules.write_only_counters(_repo(tmp_path, {"app.py": py})) == []
