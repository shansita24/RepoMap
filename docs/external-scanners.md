# External scanner ingestion (`repomap/external/`)

RepoMap's own taint + rule engine (`taint.py` + `rules.py`) is the deterministic
core: no finding without a concrete evidence chain, no data-flow claim without a
resolved call edge. That precision means it stays silent on anything it can't
prove — a pattern that's *probably* dangerous but has no traced attacker-source
is not reported.

This layer lets a handful of mature, already-open-source **local** scanners
contribute exactly that kind of pattern-level evidence, normalized into the
same `repomap.model.Finding` shape RepoMap's own rules produce — one report,
one query API, for both.

```
repo files
    │
    ├─▶ RepoMap native (taint + rules)  ──┐
    │                                     ├─▶ external/dedup.py ──▶ security.findings
    └─▶ external scanners (opt-in) ───────┘        (merge / corroborate)
```

## Principles

1. **Local only, by design.** Semgrep always runs against a local rule
   file/dir with `--metrics=off` — never a registry ref. Gitleaks runs
   `--no-git` against the working tree, not a network-fetched database. No
   adapter here ever uploads source, findings, or paths anywhere.
2. **Never fatal.** A missing binary, a timeout, or a non-JSON crash is
   recorded as a `ScanDiagnostic` (`repomap/external/base.py`) and skipped.
   `repomap security` never aborts because an external tool isn't installed.
3. **Attribution preserved.** A normalized finding's `rule_id` is
   `"<engine>:<engine's own rule id>"` (e.g. `bandit:B602`,
   `semgrep:python-eval-exec`) — never rewritten to a RepoMap rule id. A
   separate `category` field (RepoMap's own rule-id vocabulary: `sqli`,
   `command-injection`, `code-injection`, `hardcoded-secret`, `weak-crypto`, …)
   exists purely for cross-engine correlation.
4. **Secrets are never echoed.** Gitleaks matches are redacted exactly like
   `repomap/secrets.py` — kind, location, entropy, never the secret value.
5. **Deterministic core stays deterministic.** `repomap analyze` and a plain
   `repomap security` (no `--external`) are completely unaffected — this
   layer only runs when explicitly requested.

## Engines

| Engine | Binary | Install | Scope | Network? |
|---|---|---|---|---|
| **Semgrep** | `semgrep` | `pip install semgrep` | multi-language patterns; bundled offline rule pack (`external/rules/local.yml`), or point `--semgrep-config` at your own local pack | none (`--metrics=off`, local config) |
| **Bandit** | `bandit` | `pip install bandit` | Python-specific | none |
| **Gitleaks** | `gitleaks` | not a Python package — [releases](https://github.com/gitleaks/gitleaks) / `brew install gitleaks` / `choco install gitleaks` | secret patterns, working tree only (`--no-git`) | none |
| **Checkov** | `checkov` | `pip install checkov` | infrastructure-as-code misconfigurations (Dockerfile, Terraform, Kubernetes, CloudFormation, Helm, ...) + its own embedded-secret scan | none |

Each is auto-detected (`shutil.which`); an engine you haven't installed is
reported as `skipped` in diagnostics, not an error.

## Usage

```bash
repomap security ./repo --external                       # all four (skips what's missing)
repomap security ./repo --external semgrep,bandit         # just these
repomap security ./repo --external --external-timeout 60  # per-engine subprocess timeout
repomap security ./repo --external semgrep --semgrep-config ./my-rules/   # your own local pack
```

Output — CLI summary, `security.md`'s Appendix "External scanners", and
`security.json`'s `security.external` block — always shows what ran, what was
skipped and why, and how many findings each contributed
(`security.summary.by_engine`, `.external_engines_ran`, `.corroborated_findings`).
`repomap findings` tags a multi-engine finding: `[semgrep+bandit]`.

## Bandit category mapping (`external/bandit.py`)

Bandit test ids are mapped to RepoMap's correlation categories (`command-injection`,
`code-injection`, `hardcoded-secret`, `insecure-deserialization`, `weak-crypto`,
`sqli`, `ssrf`, `path-traversal`, `template-injection`); anything unmapped is
still reported, just tagged `category: other` (never merged with a RepoMap
finding, but never dropped either). Severity/confidence come straight from
Bandit's own `issue_severity` / `issue_confidence` — a scanner-only confidence
(0.35 / 0.55 / 0.75), deliberately capped below what a *proven* RepoMap taint
path can reach.

## Checkov (`external/checkov.py`)

`check_type == "secrets"` maps to `category="hardcoded-secret"` (so it
correlates/dedupes with native + Gitleaks secret findings through the
same pipeline below); every other `check_type` (dockerfile, terraform,
kubernetes, cloudformation, helm, ...) maps to a new `category=
"infra-misconfig"` — a class of issue nothing else in RepoMap detects.
The open-source ruleset reports no `severity` of its own (confirmed live —
every check comes back `"severity": null`), so a small fallback table
stands in (`secrets` → high, everything else → medium); checkov's own
value is used when a future ruleset does provide one. Its `guideline` URL
becomes the finding's `remediation` directly.

Two Windows-specific fixes were needed and are worth knowing about if this
adapter ever needs touching again: `pip install checkov` puts a `.CMD`
shim on PATH rather than a `.exe`, which `subprocess.run([...])` can't
execute without resolving the full path first (`shutil.which`); and
checkov internally computes a path relative to the *process* working
directory on some code paths, which raises on Windows when that cwd and
the scanned repo are on different drive letters — fixed by running with
`cwd=repo`. Vendor-directory exclusion (`--skip-path`) is passed as one
flag per directory name rather than a single `|`-joined regex, because a
`.cmd` invocation is always re-parsed by `cmd.exe`'s own batch
interpreter regardless of how the argv list was quoted, and it treats an
unescaped `|` in that re-parsed line as a real pipe.

**A third bug, found comparing RepoMap's output against a standalone
full-ruleset Semgrep scan of the same repo**: passing checkov `-d
<absolute path>` while *also* setting `cwd=` to that same absolute path
(the fix above) makes checkov silently return a **zero-resource summary**
— exit 0, no error, no exception, just `{"resource_count": 0, "failed":
0, ...}` — instead of scanning anything. Confirmed reproducible: the exact
same command with `-d "."` instead of the absolute path, `cwd` unchanged,
scans correctly. Root cause not traced inside checkov itself; the fix is
`-d "."` always, never the absolute repo path, whenever `cwd=repo` is
also set. This one is worth remembering — it fails *silently*, so a
correctness regression here would look like "checkov ran fine, found
nothing" rather than an error anyone would notice.

## Silent-failure detection (`ScanDiagnostic.suspicious`)

The Checkov bug documented above — an engine reporting `ran=True, findings=0`
while having actually scanned nothing — was only caught by chance, cross-
checking RepoMap's output against a separate tool's scan of the same repo.
Nothing in RepoMap itself flagged it, because "ran successfully, found
nothing" and "silently scanned nothing" produce identical output otherwise.

Every `ScanDiagnostic` now also carries:

```python
resources_scanned: int | None   # a tool-confirmed count, or None when the engine reports none
suspicious: bool                # ran, found nothing, AND confirmed it touched nothing
```

`resources_scanned` always comes from a field the underlying tool itself
reports as having actually processed — never an echo of the file list
RepoMap handed it, and never a guess:

| Engine | Source of `resources_scanned` |
|---|---|
| Semgrep | `len(data["paths"]["scanned"])` — semgrep's own confirmed file list |
| Bandit | count of per-file keys in `data["metrics"]` (excluding `_totals`) |
| Checkov | `summary.resource_count` (or the top-level fallback shape) — the exact field the original bug's output was missing a check for |
| Gitleaks | **always `None`** — gitleaks' JSON report is a bare findings array with no structured scanned-count anywhere; only a human-readable byte count on stderr, which is deliberately not parsed (fragile across versions). An honest gap, not a guessed-at number. |

`suspicious` is computed once, centrally, in `ExternalScanner.run()`:
`resources_scanned == 0 and findings == 0`. Since `None == 0` is `False` in
Python, an engine with no signal (gitleaks) is never falsely flagged.

Surfaced in three places: a `⚠` warning line on stderr from the CLI summary,
a `suspicious` status pill (plus a `resources scanned` column) in the
dashboard's Engine diagnostics table, and the raw fields in
`security.json`'s `external.diagnostics[]` for anything else querying it
directly. This is a visibility feature, not a self-healing one — nothing
retries or auto-fixes a suspicious run; a human or a CI gate decides what to
do with the warning. It also doesn't catch every silent-failure shape (e.g.
an engine that touches one file out of a thousand and calls it done) — see
`docs/limitations.md`.

## Deduplication (`external/dedup.py`)

Two findings are the *same* location iff: same `file`, same `category`
(`finding.category` if set, else `finding.rule_id`), and lines within `WINDOW=2`
of each other.

| Situation | Result |
|---|---|
| RepoMap native + one external match | native finding stays primary (keeps its id), `engines` gains the external name, confidence bumped by `+0.15` (capped at `0.97`) |
| Two external engines agree | the first becomes primary, same bump |
| External-only, no match | reported standalone at the engine's own confidence — **never boosted** |

This is deliberately conservative: agreement nudges confidence, it never
manufactures certainty, and a native finding is never demoted or removed by an
external disagreement.

## Adding a new adapter

1. Subclass `ExternalScanner` (`external/base.py`): set `name`, `binary`,
   implement `_invoke(repo, timeout, config) -> (findings, exit_code,
   resources_scanned)` — may raise, the base class's `run()` wraps it into a
   `ScanDiagnostic` and computes `suspicious` from the third value. Return
   `None` for `resources_scanned` when the engine's own output gives no way
   to confirm a count — never estimate one from RepoMap's own input file
   list (see "Silent-failure detection" above).
2. Build each `Finding` via `external/normalize.py::make_finding(engine=...,
   rule_id=..., category=..., ...)` so namespacing/attribution stay consistent.
3. Map the engine's own severity/confidence vocabulary through
   `normalize.severity_of` / `confidence_of`, or a bespoke table if the engine's
   scale doesn't fit those words (see `bandit.py::_CONF`).
4. Register it in `external/runner.py::ENGINES`.
5. Add mapping tests with canned output (see `tests/test_external.py`) plus an
   end-to-end test gated on `shutil.which("<binary>")`.

## What this is *not*

- Not a replacement for RepoMap's own taint engine — that stays the
  proof-required, always-on core.
- Not OSV-Scanner / Trivy (dependency-vulnerability / container scanning) —
  a distinct, still-open follow-up (`docs/roadmap.md`). IaC misconfiguration
  scanning specifically is now covered by Checkov, above.
- Not an LLM triage layer — `repomap/agent/llm.py` is a separate, still-unwired
  seam; this layer produces more *deterministic* evidence, nothing speculative.
