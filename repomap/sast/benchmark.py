"""Blind evaluation of the agentic SAST engine against the reviewed benchmark findings.

Two sides that never meet:

* the **scan** receives only a repository path (and, in blind mode, no rule-engine hints). It imports nothing
  from this module's ground-truth loading, and nothing about the benchmark reaches a prompt;
* the **evaluator** runs afterwards, reads the ground truth, and decides — semantically, not by title
  match — whether any agent finding describes the same underlying vulnerability.

A semantic judge (a model) compares each reviewed finding with a shortlist of agent findings (selected by
shared files and wording, so a finding about unrelated code is never even offered). Without a model the
judge falls back to a stricter heuristic and says so in the output.
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from .agent import Budget
from .dedupe import tokens
from .lead import LeadAgent, ScanResult, build_contexts
from .prompts import extract_json
from .providers import ModelRouter, ProviderUnavailable
from .schema import CONFIRMED, LIKELY, AgentFinding, Evidence

#: A ground-truth file you supply (``--truth``). Its shape::
#:
#:   {"findings": [{"benchmark": "<name>", "finding_id": "...", "title": "...", "files": [...], ...}],
#:    "checkouts": {"<name>": "<glob under the checkout root>"}}          # optional; default: a folder named <name>
#:
#: Nothing about any particular repository is built in: the benchmark names come from the file.


def load_truth(path: Path) -> list[dict]:
    return json.loads(Path(path).read_text("utf-8"))["findings"]


def benchmark_names(truth: list[dict]) -> tuple[str, ...]:
    """The benchmarks a ground-truth file defines, in first-seen order."""
    return tuple(dict.fromkeys(t["benchmark"] for t in truth))


def checkout_globs(path: Path) -> dict[str, str]:
    return dict(json.loads(Path(path).read_text("utf-8")).get("checkouts") or {})


def find_checkout(name: str, root: Path | None = None, globs: dict[str, str] | None = None) -> Path | None:
    root = root or Path.home() / ".repomap" / "repos"
    hits = sorted(root.glob((globs or {}).get(name, name))) if root.is_dir() else []
    return hits[0] if hits else None


@dataclass
class Match:
    finding_id: str
    title: str
    matched: str | None = None               # AgentFinding.id
    verdict: str = ""
    method: str = ""                         # llm | heuristic | none
    reason: str = ""
    candidates: list = field(default_factory=list)   # titles the judge was shown
    votes: list = field(default_factory=list)        # every judge vote: {"pick": finding id or None, "reason": ...}

    @property
    def disagreement(self) -> str:
        """"k/n" when the votes were not unanimous (the judge is itself a model and its variance is reported)."""
        picks = [v["pick"] for v in self.votes]
        if len(set(picks)) <= 1:
            return ""
        top = max(picks.count(x) for x in set(picks))
        return f"{len(picks) - top}/{len(picks)}"


def _files_of(f: AgentFinding) -> set[str]:
    return {e.file for e in f.evidence}


def shortlist(truth: dict, findings: list[AgentFinding], k: int = 6) -> list[AgentFinding]:
    tfiles = {Path(x).as_posix() for x in truth["files"]}
    ttoks = tokens(truth["title"] + " " + truth["description"])
    scored = []
    for f in findings:
        shared = len(tfiles & _files_of(f))
        words = len(ttoks & tokens(f.title + " " + f.description)) / max(len(ttoks), 1)
        if shared or words >= 0.12:
            scored.append((shared * 2 + words, f))
    scored.sort(key=lambda x: -x[0])
    return [f for _, f in scored[:k]]


def heuristic_match(truth: dict, cands: list[AgentFinding]) -> tuple[AgentFinding | None, str]:
    """Same file AND substantial wording overlap — stricter than the judge, used only without a model."""
    tfiles = {Path(x).as_posix() for x in truth["files"]}
    ttoks = tokens(truth["title"] + " " + truth["description"])
    best, best_s = None, 0.0
    for f in cands:
        if not (tfiles & _files_of(f)):
            continue
        s = len(ttoks & tokens(f.title + " " + f.description + " " + f.impact)) / max(len(tokens(f.title + " " + f.description)), 1)
        if s > best_s:
            best, best_s = f, s
    return (best, f"shares a file and {best_s:.0%} of its wording") if best and best_s >= 0.18 else (None, "")


JUDGE_SYSTEM = """You judge whether an automated security finding describes the SAME underlying vulnerability as a
human reviewer's finding. Match on root cause and the code involved, not on wording: different titles can describe
one defect, and one file can hold several different defects.
Say MATCH only if fixing the automated finding's root cause would fix the reviewer's finding (or the automated
finding states the same defect at the same place). A finding that is merely about the same file, or only about a
related symptom, is NOT a match. Reply with one JSON object: {"match": "<candidate id>" or null, "reason": "..."}."""


JUDGE_VOTES = 3          # the judge is itself a model: a match needs a majority of independent verdicts


def judge_llm(router: ModelRouter, truth: dict, cands: list[AgentFinding], votes: int | None = None
              ) -> tuple[AgentFinding | None, str]:
    hit, why, _ = judge_llm_votes(router, truth, cands, votes)
    return hit, why


def judge_llm_votes(router: ModelRouter, truth: dict, cands: list[AgentFinding], votes: int | None = None
                    ) -> tuple[AgentFinding | None, str, list[dict]]:
    votes = JUDGE_VOTES if votes is None else votes
    listing = [{"id": f.id, "title": f.title, "description": f.description[:700], "attack_path": f.attack_path[:6],
                "evidence": [f"{e.file}:{e.start_line}-{e.end_line} {e.reason[:100]}" for e in f.evidence[:5]]} for f in cands]
    user = (f"REVIEWER FINDING\ntitle: {truth['title']}\nfiles: {truth['files']}\n"
            f"description: {truth['description'][:1500]}\n\nAUTOMATED CANDIDATES\n{json.dumps(listing, ensure_ascii=False)}")
    picks: list[tuple[str, str]] = []
    for n in range(max(1, votes)):
        try:
            r = router.reasoning.chat([{"role": "system", "content": JUDGE_SYSTEM}, {"role": "user", "content": user}],
                                      max_tokens=300, temperature=0.0)
        except ProviderUnavailable:
            if not picks:
                return None, "judge unavailable", []
            break
        except Exception:
            if not picks:
                raise
            break
        d = extract_json(r.text) or {}
        picks.append((str(d.get("match") or ""), str(d.get("reason", ""))[:300]))
        if n == 1 and picks[0][0] == picks[1][0]:
            break                                    # two agree: a third vote cannot change the majority
    ids = {f.id for f in cands}
    record = [{"pick": (pk if pk in ids else None), "reason": why} for pk, why in picks]
    tally: dict[str, int] = {}
    for pick, _why in picks:
        if pick in ids:
            tally[pick] = tally.get(pick, 0) + 1
    if tally:
        best = max(tally, key=tally.get)
        if tally[best] * 2 > len(picks):
            why = next(w for p, w in picks if p == best)
            return next(f for f in cands if f.id == best), f"{tally[best]}/{len(picks)} votes: {why}", record
    return None, (picks[0][1] if picks else ""), record


def evaluate(truth_rows: list[dict], findings: list[AgentFinding], router: ModelRouter | None,
             *, counted: tuple[str, ...] = (CONFIRMED,)) -> list[Match]:
    """Match each reviewed finding to an agent finding. Candidates are those whose verdict is in `counted`."""
    pool = [f for f in findings if f.verdict in counted]
    out: list[Match] = []
    for t in truth_rows:
        m = Match(t["finding_id"], t["title"])
        cands = shortlist(t, pool)
        if cands:
            votes: list = []
            if router is not None:
                hit, why, votes = judge_llm_votes(router, t, cands)
            else:
                hit, why = heuristic_match(t, cands)
            m.votes = votes
            m.method = "llm" if router is not None else "heuristic"
            m.reason = why or ""
            m.candidates = [f.title[:80] for f in cands]
            if hit is not None:
                m.matched, m.verdict = hit.id, hit.verdict
        out.append(m)
    return out


@dataclass
class RepoRun:
    name: str
    total: int
    result: ScanResult
    matches: dict[str, list[Match]] = field(default_factory=dict)       # keyed by "confirmed" / "likely_or_better"
    native: str = "n/a"
    native_matches: list = field(default_factory=list)       # per reviewed finding: did a native finding describe it?
    seconds: float = 0.0
    mode: str = ""
    diagnosis: list = field(default_factory=list)            # per reviewed finding: which pipeline layer lost it
    error: str = ""

    def detected(self, key: str = "confirmed") -> int:
        return sum(1 for m in self.matches.get(key, []) if m.matched)


def native_findings(contexts) -> list[AgentFinding]:
    """The deterministic engine's own findings, as AgentFindings, so the same judge can score them."""
    out = []
    for ctx in contexts.values():
        for f in ctx.findings:
            af = AgentFinding(title=f["title"], category=f["rule_id"], severity=f["severity"], description=f.get("message", ""),
                              evidence=[Evidence(f["file"], f["line"], f["line"], verified=True)], verdict=CONFIRMED,
                              sources=["native"])
            out.append(af.finalize())
    return out


def load_findings(path: Path) -> list[AgentFinding]:
    """Findings saved by an earlier run (`findings-<repo>.json`), to be judged against the same truth."""
    out = []
    data = json.loads(Path(path).read_text("utf-8"))
    for d in (data["findings"] if isinstance(data, dict) else data):
        ev = [Evidence(**{k: v for k, v in e.items() if k in Evidence.__dataclass_fields__}) for e in d.get("evidence", [])]
        fields = {k: v for k, v in d.items() if k in AgentFinding.__dataclass_fields__ and k != "evidence"}
        out.append(AgentFinding(**fields, evidence=ev))
    return out


def run_repo(name: str, repo: Path, truth_rows: list[dict], router: ModelRouter, *, blind: bool, budget: Budget,
             parallel: int, cache_dir: Path, progress: Callable[[str], None], coverage: bool = True,
             checkpoint_dir: Path | None = None) -> RepoRun:
    t0 = time.time()
    contexts, _ = build_contexts(repo, cache_dir / name, blind=blind, progress=progress)
    native = native_findings(contexts)
    # the scan sees the repository and nothing else: no truth rows, no benchmark ids, no highlighted files
    result = LeadAgent(router, contexts, budget=budget, parallel=parallel, progress=progress, coverage=coverage).run()
    if checkpoint_dir is not None:                 # the scan is the expensive part: keep it before any judging starts
        from .report import to_json as _scan_json
        checkpoint_dir.mkdir(parents=True, exist_ok=True)
        (checkpoint_dir / f"scan-{name}.json").write_text(_scan_json(result), encoding="utf-8")
        progress(f"scan saved to {checkpoint_dir / ('scan-' + name + '.json')}")
    run = RepoRun(name, len(truth_rows), result, seconds=round(time.time() - t0, 1),
                  mode=("blind" if blind else "agentic") + ("" if coverage else " (no coverage queue)"))
    run.native_matches = evaluate(truth_rows, native, router, counted=(CONFIRMED,))
    run.matches["confirmed"] = evaluate(truth_rows, result.findings, router, counted=(CONFIRMED,))
    run.matches["likely_or_better"] = evaluate(truth_rows, result.findings, router, counted=(CONFIRMED, LIKELY))
    run.native = f"{sum(1 for m in run.native_matches if m.matched)}/{len(truth_rows)} (measured with the same judge)"
    if result.items:
        from .diagnose import diagnose
        try:
            run.diagnosis = diagnose(truth_rows, run, router)
        except Exception as e:                      # diagnosis is advisory: it never costs a run its score
            run.diagnosis = [{"id": "error", "found": False, "root_cause": f"diagnosis failed: {e}", "layers": {}, "notes": {}}]
    return run


def native_score(name: str, repo: Path, truth_rows: list[dict]) -> str:
    """How many reviewed findings the deterministic engine alone credits (from the ground truth's own flag)."""
    flags = [t.get("current_detection") for t in truth_rows]
    if any(f is None for f in flags):
        return "n/a"
    return f"{sum(1 for f in flags if f)}/{len(flags)}"


def _mode_line(runs: list[RepoRun], blind: bool) -> str:
    if blind:
        return "BLIND evaluation (no labels, no rule hints, no memory)"
    modes = sorted({r.mode for r in runs if r.mode}) or ["agentic"]
    return "AGENTIC (native findings offered as leads + coverage queue; no labels): " + ", ".join(modes)


def format_report(runs: list[RepoRun], *, blind: bool, router_desc: dict, judge: str) -> str:
    lines = ["RepoMap Agentic SAST", "====================", "",
             f"mode: {_mode_line(runs, blind)}   "
             f"models: reasoning={router_desc.get('reasoning')} fast={router_desc.get('fast')}   judge: {judge}",
             f"calls served by: {router_desc.get('served_by') or 'n/a'}"]
    if router_desc.get("fallback_calls"):
        lines.append(f"WARNING: {router_desc['fallback_calls']} call(s) were answered by a FALLBACK provider "
                     f"({router_desc.get('dead_providers') or 'primary unavailable'}); results are not from the "
                     f"configured model alone")
    lines.append("")
    tot_c = tot_l = tot_n = 0
    for r in runs:
        c, l = r.detected("confirmed"), r.detected("likely_or_better")
        tot_c += c
        tot_l += l
        tot_n += r.total
        m = r.result.metrics
        matched = {x.matched for x in r.matches.get("confirmed", []) if x.matched}
        unmatched = [f for f in r.result.findings if f.verdict == CONFIRMED and f.id not in matched]
        lines += [r.name, f"  Native context: {r.native}",
                  f"  AI findings: {c}/{r.total}  (confirmed)   {l}/{r.total} (confirmed+likely)",
                  f"  Coverage: {100 * c // max(r.total, 1)}%   agent-confirmed {m.get('confirmed', 0)}, likely {m.get('likely', 0)},"
                  f" uncertain {m.get('uncertain', 0)}, rejected {m.get('rejected', 0)}"]
        if "native_candidates" in m:
            lines.append(f"  Native candidates offered: {m['native_candidates']}  -> confirmed by agent {m['native_confirmed']}, "
                         f"dismissed with evidence {m['native_dismissed']}, not settled {m['native_unreviewed']}")
            lines.append(f"  AI-discovered (no native lead): {m['ai_discovered']}  ({m['ai_discovered_confirmed']} confirmed)   "
                         f"final findings: {m['final_findings']}")
            lines.append(f"  Work items (surfaces + leads): {m['surfaces'] + m['native_candidates']}  investigated {m['items_investigated']}, "
                         f"unresolved {m['items_unresolved']}")
        lines.append(f"  Confirmed findings matching no reviewed item: {len(unmatched)} (not necessarily false positives: the "
                     f"reviews are not exhaustive)")
        lines.append(f"  steps {m.get('steps', 0)} (+{m.get('verify_steps', 0)} verifier turns), tool calls {m.get('tool_calls', 0)}, "
                     f"tokens {m.get('tokens_in', 0) + m.get('tokens_out', 0)}, {r.seconds}s")
        if r.result.ledger:
            from .coverage import format_ledger
            lines += ["", "  " + format_ledger(r.result.ledger).replace("\n", "\n  ")]
        lines.append("")
        if r.error:
            lines.append(f"  ERROR: {r.error}\n")
    lines += ["TOTAL", f"  Detected: {tot_c}/{tot_n} confirmed ({tot_l}/{tot_n} incl. likely)",
              f"  Coverage: {100 * tot_c // max(tot_n, 1)}%", ""]
    return "\n".join(lines)


def format_comparison(run: RepoRun, blind_matches: list[Match] | None = None) -> str:
    """Per reviewed finding: which approach credited it (Native engine / Blind AI / Agentic AI)."""
    cols = ["Native", "Blind AI", "Agentic"]
    nat = {m.finding_id: m for m in run.native_matches}
    blind = {m.finding_id: m for m in (blind_matches or [])}
    agt = {m.finding_id: m for m in run.matches.get("confirmed", [])}
    rows = [f"{run.name}: per-finding comparison", f"{'Finding':<8}" + "".join(f"{c:^10}" for c in cols) + "  title"]
    totals = [0, 0, 0]
    for t in run.matches.get("confirmed", []):
        marks = []
        for k, src in enumerate((nat, blind, agt)):
            m = src.get(t.finding_id)
            ok = bool(m and m.matched)
            totals[k] += ok
            marks.append("n/a" if (src is blind and not blind_matches) else ("yes" if ok else "no"))
        rows.append(f"{t.finding_id:<8}" + "".join(f"{x:^10}" for x in marks) + "  " + t.title[:60])
    n = len(run.matches.get("confirmed", []))
    rows.append(f"{'TOTAL':<8}" + "".join(f"{(str(v) + '/' + str(n)) if (i != 1 or blind_matches) else 'n/a':^10}"
                                           for i, v in enumerate(totals)))
    return "\n".join(rows)


def run_benchmark(router: ModelRouter, *, truth_path: Path, which: tuple[str, ...] | None = None, blind: bool = True,
                  budget: Budget | None = None, parallel: int = 1, paths: dict[str, Path] | None = None,
                  cache_dir: Path | None = None, progress: Callable[[str], None] | None = None,
                  checkout_root: Path | None = None, coverage: bool = True,
                  checkpoint_dir: Path | None = None) -> tuple[list[RepoRun], str]:
    progress = progress or (lambda _m: None)
    truth = load_truth(truth_path)
    globs = checkout_globs(truth_path)
    which = which or benchmark_names(truth)
    budget = budget or Budget()
    cache_dir = cache_dir or Path.home() / ".repomap" / "sast-benchmark"
    runs: list[RepoRun] = []
    for name in which:
        repo = (paths or {}).get(name) or find_checkout(name, checkout_root, globs)
        rows = [t for t in truth if t["benchmark"] == name]
        if repo is None or not Path(repo).is_dir():
            r = RepoRun(name, len(rows), ScanResult(), error=f"no checkout found for {name} (pass --path {name}=DIR)")
            runs.append(r)
            continue
        progress(f"== {name}")
        runs.append(run_repo(name, Path(repo), rows, router, blind=blind, budget=budget, parallel=parallel,
                             cache_dir=cache_dir, progress=progress, coverage=coverage, checkpoint_dir=checkpoint_dir))
    return runs, format_report(runs, blind=blind, router_desc=router.describe(), judge="model (semantic)")


def format_final(run: RepoRun, router_desc: dict) -> str:
    """The closing block of a benchmark run: provider and model actually used, per-finding status, counts, cost, failures."""
    m = run.result.metrics
    served = router_desc.get("served_by") or {}
    total_items = (m.get("surfaces", 0) + m.get("native_candidates", 0)) if "surfaces" in m else 0
    cov = f"{100 * m.get('items_investigated', 0) // total_items}%" if total_items else "n/a (no coverage queue)"
    found = {x.finding_id: x for x in run.matches.get("confirmed", [])}
    lines = ["RepoMap Agentic SAST Evaluation", f"Repository: {run.name}", f"Mode: {run.mode or 'n/a'}",
             "Provider: " + (", ".join(f"{k} ({v} calls)" for k, v in served.items()) or "n/a"),
             f"Model: reasoning={router_desc.get('reasoning')} fast={router_desc.get('fast')}", "",
             f"Score: {run.detected('confirmed')}/{run.total}", ""]
    for fid, x in found.items():
        lines.append(f"{fid}: {'FOUND' if x.matched else 'MISSED'}" + (f"  (judge votes disagree {x.disagreement})" if x.disagreement else ""))
    lines += ["", f"Confirmed findings: {m.get('confirmed', 0)}", f"Rejected hypotheses: {m.get('rejected', 0)}",
              f"Uncertain hypotheses: {m.get('uncertain', 0)}", f"Investigation coverage: {cov}", "",
              f"Tool calls: {m.get('tool_calls', 0)}", f"Turns: {m.get('steps', 0)} (+{m.get('verify_steps', 0)} verifier)",
              f"Tokens: {m.get('tokens_in', 0) + m.get('tokens_out', 0)}", f"Runtime: {run.seconds} seconds", "",
              f"Provider retries: {router_desc.get('provider_retries', 0)}",
              f"Provider failures: {router_desc.get('provider_failures', 0)}"]
    if router_desc.get("fallback_calls"):
        lines.append(f"WARNING: {router_desc['fallback_calls']} call(s) were served by a fallback provider")
    causes: dict[str, list[str]] = {}
    for d in run.diagnosis:
        if not d.get("found") and d.get("root_cause"):
            causes.setdefault(d["root_cause"], []).append(d["id"])
    lines += ["", "Major failure modes:"]
    lines += [f"{n}. {k}: {', '.join(v)}" for n, (k, v) in enumerate(sorted(causes.items(), key=lambda kv: -len(kv[1])), 1)] \
        or ["none: every reviewed finding was credited"]
    return "\n".join(lines)
