"""RepoMap — a language-neutral repository intelligence engine."""

__version__ = "0.2.0"

# Bumped when the pipeline / model shape changes in a way that should force a
# full re-index on the next run. Individual analyzers also carry their own
# ``version`` (see repomap.analyzers.*) which invalidates just their cache rows.
PIPELINE_VERSION = 2
