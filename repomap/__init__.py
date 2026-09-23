"""RepoMap — a language-neutral repository intelligence & security platform."""

__version__ = "0.13.0"

# Bumped when the parse pipeline / IR shape changes in a way that should force a
# full re-index. Individual analyzers also carry their own ``version``.
# v5: ctags breadth fallback (Tier B) — previously-unsupported languages now
#     contribute symbols.
PIPELINE_VERSION = 5

# Security layer versions — a bump forces `repomap security` to recompute
# (the parse cache in `files` is untouched).
TAINT_VERSION = 2   # v2: fns/call resolution keyed by (file, qualified_name) instead of
                    #     qualified_name alone — two files defining a same-named function
                    #     no longer collide and silently corrupt/drop each other's findings
RULES_VERSION = 6   # v2: llm-excessive-agency; v3: llm-prompt-injection-surface;
                    # v4: sqli-credential-exposure + impact/nist/mitre fields on every rule;
                    # v5: AuthPoint(kind="ownership-check") — was declared in the schema,
                    #     never actually produced; business-logic leads sharpened to name
                    #     the specific gap (ownership, mutation/idempotency, recovery guard)
                    # v6: secrets.py skips .env.example-shaped filenames and
                    #     locales/i18n/lang/translations paths (fewer false positives,
                    #     same secret-detection patterns otherwise)

# Precise (SCIP) overlay version — a bump forces `analyze --scip` to re-ingest.
SCIP_VERSION = 1
