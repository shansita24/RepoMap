"""Attack-surface-originated candidates: RepoMap's own surface map, offered to the hypothesis agent as places worth examining.

Scanners report what their rules match. A vulnerability that no rule describes (a new framework, an unusual sink, a missing check) is
invisible to them. RepoMap already builds a structured map of everything in a repository that carries a security property
(`sast.surfaces.build_surfaces`: endpoints, auth boundaries, sinks, sources, database and filesystem operations, outbound calls ...).
This module turns the HIGH-VALUE part of that map into ordinary `Finding`s with `scanner="attack_surface"` and `origins=["attack_surface"]`,
so that they travel through the SAME pipeline as a scanner finding: deterministic filtering and deduplication, Qwen pre-filter, Clef triage,
the hypothesis agent, the verifier, the report. There is no second analyzer and no second triage path.

What it does NOT do: hand a model the repository. Selection is deterministic, reproducible and bounded:

  1. only surface kinds that can carry a vulnerability (sinks, state-changing or identifier-taking endpoints, unauthenticated endpoint
     families) in the configured categories, at or above a risk threshold, outside tests and vendored code;
  2. a sink counts only if something reaches it: a data-flow path ends there, or its function is a request handler or is called from one,
     or the function itself reads attacker input. A sink nothing external can reach is not a surface;
  3. candidates are ranked (taint evidence, reachability, absence of a guard, RepoMap's own risk) and cut to `max_attack_surfaces`.

The hypothesis agent then decides, with tools, whether a real vulnerability exists. A nominated surface is a question, never a finding: the
agent may answer "no vulnerability here", and anything it does claim goes to the verifier.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..rulekit import is_non_prod
from ..sast.context import SecurityContext, redact
from ..sast.surfaces import Surface, build_surfaces
from .config import SurfaceConfig
from .schema import ORIGIN_SURFACE, SURFACE_SCANNER, Finding

#: RepoMap surface category -> the triage category the rest of the pipeline (families, tiers, Clef) understands
_TRIAGE_CATEGORY = {
    "sql": "sql-injection", "command_injection": "command-injection", "ssrf": "ssrf", "file_path": "path-traversal",
    "deserialization": "deserialization", "xss": "xss", "authorization": "authorization", "authentication": "authentication",
    "injection": "injection", "input_validation": "injection", "cryptography": "crypto",
}
_SEVERITY_BY_RISK = {5: "high", 4: "high", 3: "medium", 2: "low", 1: "low", 0: "info"}


@dataclass
class SurfaceMetrics:
    surfaces_total: int = 0
    considered: int = 0                       # in a configured category, at or above the risk threshold, in production code
    selected: int = 0
    dropped: dict = field(default_factory=dict)
    by_category: dict = field(default_factory=dict)

    def drop(self, why: str) -> None:
        self.dropped[why] = self.dropped.get(why, 0) + 1

    def as_dict(self) -> dict:
        return {"surfaces_total": self.surfaces_total, "considered": self.considered, "selected": self.selected, "dropped": self.dropped,
                "by_category": self.by_category}


class _Reach:
    """What reaches a code location, from RepoMap's model: data-flow ends, request handlers, and the call graph above a function."""

    def __init__(self, ctx: SecurityContext):
        self.ctx = ctx
        self.flow_sinks: dict[tuple, dict] = {}
        for p in ctx.flows:
            self.flow_sinks.setdefault((p.get("file"), p.get("line")), p)
        self.handlers: dict[str, str] = {}                    # qualified handler name -> endpoint key
        for ep in ctx.endpoints:
            sym = ctx.handler_symbol(ep)
            if sym:
                self.handlers.setdefault(sym["qualified_name"], ctx.endpoint_key(ep))
        self.guarded_endpoints = {a.get("endpoint") for a in ctx.auth_points if a.get("endpoint")}
        self.guarded_symbols = {a.get("symbol") for a in ctx.auth_points if a.get("symbol")}
        self.sources_in: dict[tuple, list[dict]] = {}
        for l in ctx.security_locations:
            if l.get("category") == "source":
                self.sources_in.setdefault((l["file"], l.get("symbol") or ""), []).append(l)

    def entry_of(self, file: str, line: int) -> tuple[str | None, str | None, bool]:
        """(entrypoint, enclosing function, guarded) for a location."""
        sym = self.ctx.symbol_at(file, line)
        if sym is None:
            return None, None, False
        q = sym["qualified_name"]
        if q in self.handlers:
            return self.handlers[q], q, q in self.guarded_symbols or self.handlers[q] in self.guarded_endpoints
        for hop in self.ctx.reach(q, "up", depth=3, limit=20):
            tgt = self.ctx.resolve_symbol(hop["via"].split(" -> ")[-1]) if " -> " in hop["via"] else None
            for cand in ([tgt["qualified_name"]] if tgt else []) + [hop["via"].split(" -> ")[0]]:
                if cand in self.handlers:
                    return self.handlers[cand], q, cand in self.guarded_symbols or self.handlers[cand] in self.guarded_endpoints
        return None, q, q in self.guarded_symbols


def _flow_facts(path: dict | None) -> tuple[str | None, str | None]:
    if not path:
        return None, None
    steps = path.get("steps") or []
    src = next((s for s in steps if s.get("kind") in ("source", "param")), None)
    snk = next((s for s in reversed(steps) if s.get("kind") == "sink"), None)
    return (redact(str(src.get("expr")))[:100] if src else None, redact(str(snk.get("expr")))[:100] if snk else None)


def select(ctx: SecurityContext, cfg: SurfaceConfig) -> tuple[list[tuple[float, Surface, dict]], SurfaceMetrics]:
    """Ranked (score, surface, facts) for the surfaces worth a hypothesis. Deterministic: same code model, same output."""
    m = SurfaceMetrics()
    surfaces = [s for s in build_surfaces(ctx) if s.kind != "overflow"]
    m.surfaces_total = len(surfaces)
    reach = _Reach(ctx)
    cats = set(cfg.categories)
    out: list[tuple[float, Surface, dict]] = []
    seen: set = set()
    for s in surfaces:
        if s.category not in cats:
            m.drop("category not configured")
            continue
        is_sink, is_ep = s.kind.startswith("sink:"), s.kind in ("endpoint", "endpoint-family")
        if not (is_sink or is_ep):
            m.drop("not a sink or an endpoint")
            continue
        if s.risk < cfg.min_risk:
            m.drop("below the risk threshold")
            continue
        if is_non_prod(s.file):
            m.drop("test, example or documentation path")
            continue
        key = (s.file, s.line, s.category)
        if key in seen:
            m.drop("duplicate surface")
            continue
        seen.add(key)
        m.considered += 1
        facts: dict = {"tainted_flow": False, "entrypoint": None, "guarded": None}
        score = float(s.risk)
        if is_sink:
            flow = reach.flow_sinks.get((s.file, s.line))
            entry, fn, guarded = reach.entry_of(s.file, s.line)
            reads_input = bool(reach.sources_in.get((s.file, s.symbol or (fn or ""))))
            if not (flow or entry or reads_input):
                m.drop("no external entry reaches the sink")
                continue
            src, snk = _flow_facts(flow)
            facts.update(tainted_flow=bool(flow), entrypoint=entry, guarded=guarded, source=src, sink=snk or s.label, function=fn,
                         sanitized=bool(flow and flow.get("sanitized")))
            score += (3 if flow and not flow.get("sanitized") else 1 if flow else 0) + (1.5 if entry else 0) + (0 if guarded else 1) + (1 if reads_input else 0)
        else:
            eps = s.facts.get("endpoints") or [s.label]
            if s.kind == "endpoint-family":
                unguarded = [e for e in eps if e not in reach.guarded_endpoints]
                if not unguarded:
                    m.drop("every endpoint of the family has a guard")
                    continue
                facts.update(entrypoint=unguarded[0], guarded=False, unguarded_endpoints=unguarded[:6])
                score += 1.5
            else:
                guarded = s.label in reach.guarded_endpoints or (s.symbol and s.symbol in reach.guarded_symbols)
                facts.update(entrypoint=s.label, guarded=bool(guarded), id_param=bool(s.facts.get("id_param")),
                             state_changing=bool(s.facts.get("state_changing")), function=s.symbol or None)
                score += (0 if guarded else 1.5) + (1 if s.facts.get("id_param") else 0) + (1 if s.facts.get("state_changing") else 0)
        out.append((score, s, facts))
    out.sort(key=lambda t: (-t[0], t[1].file, t[1].line, t[1].kind))
    return out, m


def surface_findings(ctx: SecurityContext, cfg: SurfaceConfig) -> tuple[list[Finding], dict]:
    """The attack-surface candidates as pipeline findings, ranked and capped."""
    ranked, m = select(ctx, cfg)
    kept: list = []
    per_file: dict[str, int] = {}
    for item in ranked:
        if len(kept) >= max(cfg.max_attack_surfaces, 0):
            m.drop("beyond max_attack_surfaces")
        elif per_file.get(item[1].file, 0) >= cfg.max_per_file:
            m.drop("beyond max_per_file")
        else:
            per_file[item[1].file] = per_file.get(item[1].file, 0) + 1
            kept.append(item)
    findings: list[Finding] = []
    for score, s, facts in kept:
        category = _TRIAGE_CATEGORY.get(s.category, "other")
        rule = "surface-" + re.sub(r"[^a-z0-9]+", "-", s.kind.lower()).strip("-")
        tainted = facts.get("tainted_flow")
        surface = {"id": s.id, "kind": s.kind, "category": s.category, "label": redact(s.label)[:160], "risk": s.risk,
                   **{k: v for k, v in facts.items() if v not in (None, [], "")}}
        msg = (f"RepoMap attack-surface candidate: {redact(s.label)[:160]}. No scanner reported this; RepoMap's surface map nominated it because "
               + ("an input flows to this sink." if tainted else "the surface is reachable and security-sensitive."))
        f = Finding(scanner=SURFACE_SCANNER, rule_id=rule, title=f"Attack surface: {redact(s.label)[:90]}", category=category,
                    severity=_SEVERITY_BY_RISK.get(s.risk, "medium"), confidence="medium" if tainted else "low", file=s.file,
                    line_start=max(s.line, 1), line_end=max(s.line, 1), message=msg, snippet=s.snippet[:400],
                    function_name=facts.get("function") or "", metadata={"surface": surface, "source": facts.get("source"), "sink": facts.get("sink"),
                                                                          "surface_score": round(score, 2)},
                    origins=[ORIGIN_SURFACE])
        findings.append(f)
        m.by_category[s.category] = m.by_category.get(s.category, 0) + 1
    m.selected = len(findings)
    return findings, m.as_dict()
