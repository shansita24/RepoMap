"""RepoMap — a language-neutral repository intelligence & security platform."""

__version__ = "0.7.0"

# Bumped when the parse pipeline / IR shape changes in a way that should force a
# full re-index. Individual analyzers also carry their own ``version``.
# v5: ctags breadth fallback (Tier B) — previously-unsupported languages now
#     contribute symbols.
PIPELINE_VERSION = 5

# Security layer versions — a bump forces `repomap security` to recompute
# (the parse cache in `files` is untouched).
TAINT_VERSION = 1
RULES_VERSION = 3   # v2: llm-excessive-agency; v3: llm-prompt-injection-surface

# Precise (SCIP) overlay version — a bump forces `analyze --scip` to re-ingest.
SCIP_VERSION = 1
