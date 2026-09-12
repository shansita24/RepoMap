"""External SAST-tool ingestion layer (opt-in).

RepoMap's own taint + rule engine (:mod:`repomap.rules`) is the deterministic
core. This package lets **mature, already-open-source local scanners**
contribute additional evidence into the *same* :class:`repomap.model.Finding`
shape, so one report and one query API cover both — see
:func:`repomap.external.runner.run_external`.

Design rules (see ``docs/external-scanners.md``):

* Local only. No adapter here ever sends source code, findings, or file paths
  over the network. Semgrep is always invoked with a local rule file/dir and
  ``--metrics=off``; nothing here calls the Semgrep/Bandit/Gitleaks registries.
* Never fatal. A missing binary, a timeout, or a non-JSON crash is recorded as
  a :class:`~repomap.external.base.ScanDiagnostic` and skipped — it never aborts
  `repomap security`.
* Original attribution preserved. A normalized :class:`~repomap.model.Finding`
  keeps the engine name and the engine's own rule id
  (``rule_id="bandit:B602"``), plus a shared ``category`` used only for
  cross-engine deduplication/correlation against RepoMap's own rule ids.
* Secrets are never echoed. Gitleaks matches are redacted exactly like
  :mod:`repomap.secrets` — kind + location + entropy, never the secret value.
"""
from .base import ExternalScanner, ScanDiagnostic
from .runner import ENGINES, run_external

__all__ = ["ExternalScanner", "ScanDiagnostic", "ENGINES", "run_external"]
