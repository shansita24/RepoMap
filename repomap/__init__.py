"""RepoMap — a language-neutral repository intelligence & security platform."""

__version__ = "0.33.0"

# Bumped when the parse pipeline / IR shape changes in a way that should force a
# full re-index. Individual analyzers also carry their own ``version``.
# v5: ctags breadth fallback (Tier B) — previously-unsupported languages now
#     contribute symbols.
PIPELINE_VERSION = 5

# Security layer versions — a bump forces `repomap security` to recompute
# (the parse cache in `files` is untouched).
TAINT_VERSION = 4   # v2: fns/call resolution keyed by (file, qualified_name) instead of
                    #     qualified_name alone — two files defining a same-named function
                    #     no longer collide and silently corrupt/drop each other's findings
                    # v3: per-root visit budget + `truncated` in taint stats; the old global
                    #     8000-visit cap silently starved later files once calls resolved better
                    # v4: source patterns case-sensitive, framework-tagged ones only where the
                    #     framework is imported, none inside plain string literals; `src.file-upload`
                    #     no longer matches any `.file` attribute
RULES_VERSION = 24# v2: llm-excessive-agency; v3: llm-prompt-injection-surface;
                    # v4: sqli-credential-exposure + impact/nist/mitre fields on every rule;
                    # v5: AuthPoint(kind="ownership-check") — was declared in the schema,
                    #     never actually produced; business-logic leads sharpened to name
                    #     the specific gap (ownership, mutation/idempotency, recovery guard)
                    # v6: secrets.py skips .env.example-shaped filenames and
                    #     locales/i18n/lang/translations paths (fewer false positives,
                    #     same secret-detection patterns otherwise)
                    # v7: secrets.py's password-assignment pattern now matches JSON's
                    #     "key": "value" shape (previously only unquoted key = "value"),
                    #     and the 600-char line cap now exempts the private-key pattern
                    #     (a real Box JWT config's PEM block on one long JSON-escaped
                    #     line was previously invisible to both)
                    # v8: two new native rules, flask-debug-enabled / flask-bind-all-
                    #     interfaces — source-text match on a `.run()` call's debug=True
                    #     / host="0.0.0.0", independent of Bandit's B201/B104, which
                    #     miss any app whose Flask instance isn't locally instantiated
                    #     in the same file
                    # v9: path-traversal findings on a bare Path(x) construction are
                    #     suppressed (not reported) when that source line chains only a
                    #     safe accessor (.name/.stem/.suffix/.parts) and no real I/O
                    #     method — fixes a real false positive without losing detection
                    #     of Path(x).open()-style chains
                    # v10: new jinja-unsafe-output rule (templates.py) — every
                    #      `{{ x | safe }}` in an HTML/Jinja template is reported;
                    #      confidence/severity raised when x traces to a request source
                    #      through the correlated render_template(...) call's own
                    #      same-function assignments (bounded a few hops)
                    # v11: catalog.py's source taxonomy now covers request *metadata*
                    #      (request.host/url/referrer/path for Flask, equivalents for
                    #      Django/Express) — previously only body/query params were
                    #      sources, so a Host-header SSRF/open-redirect chain was
                    #      entirely invisible to the taint engine
                    # v12: new repo_hygiene.py, always on (no opt-in flag) — flags
                    #      compiled bytecode (.pyc/__pycache__), committed database
                    #      files, and OS metadata (.DS_Store) via `git ls-files`; a
                    #      repo-hygiene question, not a code-pattern one, so it never
                    #      reads file content the way every other rule here does
                    # v13: precision pass from comparing a real Express repo against a
                    #      manual review — environment/CLI-sourced flows demoted to low,
                    #      JSON.parse-sourced flows capped at medium, test/docs/example
                    #      paths demoted, static template interpolations no longer SQLi,
                    #      Express middleware counts as auth, route paths must start
                    #      with "/", secret placeholders/names/templated URLs skipped,
                    #      filename-sanitizer helpers recognised; new
                    #      secret-default-in-env-template rule (env_templates.py)
                    # v14: text-rule packs for what a manual review reports and a taint
                    #      engine cannot — unsafe defaults, missing controls, IaC/CI
                    #      (web_rules.py, iac_rules.py, rulekit.py); 27 new always-on
                    #      rules, scored against a 42-finding manual review in
                    #      evaluation/benchmark.py; absence rules anchor at the file
                    #      where the Express app is assembled
                    # v15: JS/TS call-graph work changes what taint sees (namespace-object
                    #      symbols, this.m(), builtins external); catalog: path.*/`.write`
                    #      sinks made precise
                    # v16: siblings.py — sibling-route-missing-guard +
                    #      sibling-guard-inconsistency (directory-scoped population
                    #      comparison, not a fixed pattern); catalog: sink.ssrf's
                    #      `requests.` fragment word-boundary-anchored (matched any
                    #      identifier merely ending in "Requests.delete")
                    # v19: opt-in-security-check-fails-open ("FLAG" in process.env
                    #      gating a deny, positive form only) + unsafe-url-scheme-href
                    #      (new URL() rendered into a React href, no .protocol check)
                    # v20: subprocess.*() without shell=True demoted (never invokes a
                    #      shell, so not shell-injectable) -- os.system/os.popen unaffected
                    # v21: _AUTH_MIDDLEWARE scoped to JS/TS only -- was matching a bare
                    #      Python handler function NAME (e.g. "login") as if it were a
                    #      middleware array, silently suppressing absence findings across
                    #      every FastAPI/Flask/Django service scanned
                    # v24: removed the five repo-shaped rules added in v23 (fail-open-validation-guard,
                    #      missing-input-limit, agent-approval-auto-granted, static-health-check,
                    #      unused-raw-sql-helper): they fired only on the reviewed repositories
                    # v23: redos.py (static regex shape analysis), defect_rules.py (fail-open
                    #      validation guard, unbounded request field, swallowed exception, CORS
                    #      credentials wildcard, long-lived JWT), docker_rules.py (root user,
                    #      dev server in image, compose datastore ports on 0.0.0.0)
                    # v22: write-only-security-counter (web_rules.py) -- a rate-limit-
                    #      shaped dict written but never read anywhere in the file
                    # v17: correlate.py's leaked-secret-preferred-over-fresh — a
                    #      secret-shaped env var this repo's own template leaks,
                    #      read elsewhere as `VAR || generate()`; a Portkey LLM
                    #      provider (agent/llm.py) plus two provider-agnostic HTTP
                    #      fixes it exposed (User-Agent, temperature=0 retry)
                    # v18: precision pass against a second independent manual
                    #      review — secrets.py recognises a bare-word SDK
                    #      placeholder as name-like; catalog.py's path-basename
                    #      sanitizer covers JS (was Python-only) and tolerates
                    #      Prettier-wrapped multiline chains; a containment-guard
                    #      call (isWithin/...) near a sink demotes the finding

# Precise (SCIP) overlay version — a bump forces `analyze --scip` to re-ingest.
SCIP_VERSION = 1
