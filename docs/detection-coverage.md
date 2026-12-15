# Detection coverage

The agentic pipeline can only investigate what the detection layer reports. This document says what the layer covers, how to measure it, and
how to tell a miss in the detectors from a loss somewhere later. Nothing here is a claim about exploitability: a scanner finding is a
*candidate*, never a verdict.

## Four things that must not be conflated

| Term | Meaning |
|---|---|
| **Scanner finding** | A detector (Semgrep, Bandit, Gitleaks, Checkov, RepoMap's native engine) reported something at a place. A lead, with the detector's own confidence. |
| **AI candidate** | A scanner finding that survived the deterministic pre-filter/dedup and entered the hypothesis → verification stages. |
| **AI-confirmed** | The verifier tried to refute the hypothesis and could not (state `CONFIRMED`). The only state that means "likely real". |
| **Benchmark match** | A judge decided a reported finding is the same issue as a reference finding. A property of an evaluation, not of the product. |

"Detected" in the coverage tools below means the first two only. Whether the AI stages then confirm it is measured separately by
`evaluation/triage_benchmark.py`.

## What each scanner covers (audit)

| Engine | Runs by default in `--agentic` | Sees | Does not see | Failure visibility |
|---|---|---|---|---|
| Semgrep | yes (`registry`: `p/default`, `p/secrets`, `p/security-audit` + language packs, cached; `--ruleset` / `--semgrep-config` overrides) | source files in languages its rules cover; `--no-git-ignore`, so ignored-but-present files are scanned | files in languages with no rule; hygiene; history | status, files scanned, raw/normalised counts, `suspicious` when it ran but scanned nothing |
| Bandit | yes | Python source (`-r`) | every other language; configuration | same |
| Gitleaks | yes (working tree, `gitleaks dir`); `--history` adds `gitleaks git` over every commit | credential-shaped text in files, and (history) in past commits | secrets that no rule shape matches | same; always `--redact=100` |
| Checkov | yes | Terraform, CloudFormation, Kubernetes, Dockerfile, GitHub Actions and the other frameworks Checkov supports | application code | through RepoMap's adapter (Windows path workaround, silent-failure detection) |
| RepoMap native | yes | taint flows (SQL, command, code, path, SSRF, redirect, XSS, template, deserialization), weak crypto, hard-coded secrets, access control (`missing-authorization`, `idor-missing-ownership-check`, `privileged-route-unguarded`, sibling outliers), Docker/compose/CI/IaC rules, web hardening, repository hygiene, `secret-in-history` with `--history` | what a regex/taint rule cannot express | `ScannerDiagnostic` with rule-pack versions, suppressed count and history/hygiene errors |

A scanner that fails, is not installed, or runs and sees nothing is recorded as such in the run's `scanner_report`; it is never a silent
zero. Scanner findings are never turned into confirmed vulnerabilities.

## Working tree versus history

Both Gitleaks and the native `secret-in-history` rule have a history mode. It is off by default because it is slower and noisier, and is
selected with `repomap security <repo> --agentic --history` (`repomap triage scan --history` for the scanner stage alone). A finding from
history carries `metadata.history = true` and its commit; a secret in a past commit and the same text still in the tree are different
findings and are never merged. The diagnostic's `mode` says `working-tree` or `working-tree+git-history`.

## Repository hygiene

`repomap/repo_hygiene.py` reports tracked files whose *type* is the problem: compiled bytecode, database files, OS metadata, and (catalog ids
RM-HYG-004 to RM-HYG-009) environment files, private keys and key stores, credential and state files, backup and dump files, log files and
committed dependency trees. Findings are "potential exposure" leads. Templates (`.env.example`) are skipped; files under test/fixture/example
paths are kept at `info`. These findings are exempt from the location filters in the pre-filter (a committed `__pycache__` directory is a
finding *because of where it is*).

## Drop reasons and deduplication

Nothing leaves the pipeline before investigation without a machine-readable reason (`Finding.drop_reason`, `schema.DROP_REASONS`):
`FILTERED_TEST`, `FILTERED_VENDOR`, `FILTERED_GENERATED`, `FILTERED_NON_PRODUCTION`, `DUPLICATE`, `INVALID_LOCATION`, `UNSUPPORTED_FILE`,
`LOW_VALUE_ARTIFACT`. Deduplication is deterministic (`triage/dedupe.py`): two findings are one logical issue only when they share file, rule
*family* (`triage/families.py`, the defect class across engines), overlapping lines (±2) and history status. The primary keeps every absorbed
report as provenance and its `engines` list grows; same file plus nearby line is never enough, so two defects on one `.run(...)` call stay
two findings. Every finding carries a stable logical `fingerprint` built from file, family, CWE and sink/source rather than from a line number.

## Measuring it

```
repomap eval coverage [--fixtures tests/fixtures/coverage] [--no-external] [--only SEC-001,HYG-004] [--json out.json]
```

Each fixture under `tests/fixtures/coverage/` is a tiny invented repository with a label in `manifest.json` (`expected`, the `match` pattern
for the responsible rule/family, the file, and any git-history set-up). The harness builds each as a real git repository, runs the native
engine and (unless `--no-external`) the offline external scanners, converts what they report to canonical findings, and reports recall by
category, the detector responsible for each hit, false positives on the safe variants, scanner errors, and how many findings the deterministic
filter and dedup would remove. A detector that crashes is reported as `DETECTOR ERROR`, never as a quiet zero.

The fixtures were written together with the detectors they exercise, so their recall measures *regression and wiring*, not generalisation.
Generalisation is checked against real repositories with reviewed findings, using the matrix below.

`python -m evaluation.detection_matrix --repo <checkout> --truth <ground-truth.json> --benchmark <name> [--engines default] [--pipeline-history] [--offline-stages]`
traces every reference finding of one benchmark in a ground-truth file you supply (format in `docs/evaluation.md`) through the layers and
classifies it as exactly one of `DETECTOR_MISS`, `SCANNER_NOT_RUN`, `RULE_NOT_ENABLED`, `ADAPTER_LOSS`, `FILTER_LOSS`, `DEDUP_LOSS`,
`BENCHMARK_MAPPING_ISSUE` or `DETECTED_SUCCESSFULLY`. The per-reference descriptors it uses (the optional `vclass`, `rx`, `detector` and
`recommend` fields of a ground-truth row) are diagnostic metadata read only by that tool; no production detector reads them.

## Dependencies: declared versus resolved, matched against advisories

`repomap/deps.py` reads manifests; `repomap/lockfiles.py` reads lockfiles (package-lock.json v1-v3, yarn.lock, pnpm-lock.yaml, poetry.lock,
uv.lock, Pipfile.lock, Cargo.lock, composer.lock, packages.lock.json). Every dependency records what the project *asks for* and what it *gets*:
`declared` (the manifest text), `resolved_version` (an exact version from a lockfile, or an exact manifest pin), `version_source` (the file it came
from) and `version_kind` (`resolved`, `exact`, `range`, `unspecified`). A range or an unspecified version is never guessed: `resolved_version` stays
null. The lockfile's remaining packages are added as transitive dependencies. Only static parsing is used; nothing is installed or executed.

The inventory (`security.dependency_inventory`, printed by `repomap security`, stored in the agentic run, shown in the report) lists packages by
ecosystem, direct/transitive, how many have an exact version, how many do not, and which manifests have no lockfile, so "no vulnerabilities found"
is never mistaken for "checked".

Vulnerability matching is `repomap/osv.py`, which queries the osv.dev REST API (RepoMap does not run the OSV-Scanner binary). It is opt-in
(`--osv`, or `osv` in the scanner list) because it is the one feature that calls the network, and it sends only `{ecosystem, name, exact version}`
in batches of at most 1000. Packages without an exact version are skipped and named in the diagnostic. In the agentic pipeline a match is a database
fact: it is reported directly (`DIRECT_REPORT`) with no model call, and states that reachability of the vulnerable code is not assessed.
