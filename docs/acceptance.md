# Acceptance

The checks that must pass before RepoMap is offered to another repository, and what was verified on 2026-12-15.

| # | Criterion | How it is checked | Result |
|---|---|---|---|
| 1 | No repository-specific names in RepoMap | `python -m repomap.banned_names` (also in CI) | pass: none found |
| 2 | Semgrep registry packs load with metrics off | `repomap preflight --scanners semgrep --semgrep-config registry --path <repo>`; `tests/test_semgrep_packs.py` | pass: p/default (1074 rules), p/secrets (52), p/security-audit (225), p/python (151), all run with `--metrics=off` |
| 3 | The cache works with the network blocked | the same preflight with `HTTPS_PROXY` pointing at a closed port | pass: every pack served from `~/.repomap/semgrep-cache`; the registry was not asked |
| 4 | Each rule passes its fixtures | `tests/test_detection_coverage.py`, `tests/test_generic_rules.py`, `tests/test_defect_rules.py`, `tests/test_web_iac_rules.py` | pass |
| 5 | AI discovery with no scanner finds the planted bugs | `tests/test_acceptance.py` on `tests/fixtures/benchmark_repo` | pass, scripted models (see below) |
| 6 | A pull-request run stays within its budget | `tests/test_acceptance.py::test_a_pull_request_run_stays_within_its_token_budget` | pass: no request is started if its estimate could cross the budget; overshoot 0 |
| 7 | A stopped monthly run resumes without paying again for finished work | `tests/test_acceptance.py::test_a_run_stopped_by_the_usage_limit_resumes_without_paying_again_for_finished_work` | pass |

The full suite passed with 1653 tests (14 skipped).

## 5. The planted bugs

The benchmark repository (`tests/fixtures/benchmark_repo`, labels in `evaluation/benchmarks/labels.json`) has five planted logic bugs.
Each has a safe counterpart that must not be reported.

| Label | Bug | Function | Checklist item it is audited against |
|---|---|---|---|
| B-01 | regex table allowlist; a comma join reads another tenant's table | `run_report_query` | CWE-185 (the `regex` signal: its callee checks with a regex) |
| B-02 | table names compared with their quotes kept; a quoted identifier evades the check | `check_tables` | CWE-1289 |
| B-03 | authorization fails open when the policy lookup raises | `can_view_document` | CWE-636 |
| B-04 | the tenant filter is applied only when the caller sends one | `list_invoices` | CWE-639 |
| B-05 | an agent tool declared read-only deletes rows | `count_stale_reports` | LLM06:2025 |

The test uses scripted models. It shows the engine does its part:
- every bug becomes an audit unit;
- that unit's prompt lists the right checklist item and shows the code;
- a cited claim at the bug passes the citation check and goes to the verifier;
- the confirmed finding is reported with origin `ai_discovery`.

The test does not measure how good a real model is. Semgrep's registry packs find none of the five bugs, which is why discovery exists.

Running this on a real model needs a Claude subscription token. None was available where this was verified, so that run is still to do.
To run it:

```bash
export CLAUDE_CODE_OAUTH_TOKEN=...           # from `claude setup-token`; never commit it or paste it anywhere
export REPOMAP_HYPOTHESIS_PROVIDER=claude-code REPOMAP_HYPOTHESIS_MODEL=sonnet
export REPOMAP_VERIFICATION_PROVIDER=claude-code REPOMAP_VERIFICATION_MODEL=opus
export REPOMAP_PREFILTER_PROVIDER=none REPOMAP_CONFIDENCE_PROVIDER=none
repomap security tests/fixtures/benchmark_repo --agentic --discovery --scanners none --run-id bench-1 --max-usage 0.8 -o /tmp/bench
python - <<'PY'
import json
labels = json.load(open("evaluation/benchmarks/labels.json"))
rows = [r for r in json.load(open("/tmp/bench/triage/bench-1/triage-report.json"))["findings"] if r["status"] == "CONFIRMED"]
hit = lambda loc: any(r["file"] == loc["file"] and loc["lines"][0] - 3 <= r.get("line_start", 0) <= loc["lines"][1] + 3 for r in rows)
for f in labels["findings"]:
    print(f["id"], "found" if any(hit(l) for l in f["locations"]) else "MISSED")
PY
```

Pass when all five labels are found and no negative is reported. The run stops by itself at 80% of the 5-hour or 7-day window.

## 7. Resuming after a forced stop

The test stops the subscription after three answers with the same error the usage guard raises (`usage_limit…`, quota exhausted). It then checks:
- the three finished units are saved as done;
- the unit in flight is **not** saved as done or failed: it was not audited;
- the run's notes say why it stopped.

A second run with the same run id and `--retry-failed` asks only the units not yet audited, and ends with all five bugs confirmed.

This acceptance work found and fixed a bug. A unit stopped by the usage guard used to be saved as `failed`, and no later run asked it again. Now:
- a quota stop ends discovery without recording the unit;
- `--retry-failed` also asks again any unit whose call failed.
