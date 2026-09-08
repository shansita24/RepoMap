"""RepoMap — a language-neutral repository intelligence & security platform."""

__version__ = "0.3.0"

# Bumped when the parse pipeline / IR shape changes in a way that should force a
# full re-index. Individual analyzers also carry their own ``version``.
PIPELINE_VERSION = 3

# Security layer versions — a bump forces `repomap security` to recompute
# (the parse cache in `files` is untouched).
TAINT_VERSION = 1
RULES_VERSION = 1
