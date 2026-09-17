"""Repository-grounded Q&A.

Deterministic: the answer is assembled from :mod:`repomap.query` results only.
An optional LLM (``llm=`` spec) rephrases the assembled facts into prose — it
never adds a fact. Without an LLM you get a compact templated answer + evidence.
"""
from __future__ import annotations

import re
from pathlib import Path

from .agent.llm import get_llm
from .query import Query
from .store import Store

_INTENTS = [
    ("auth_impl", r"how does auth|where.*(authentication|auth).*(implement|work|handled|done)"
                  r"|authentication (checks|logic)"),
    ("no_authz", r"endpoints? (that )?(lack|without|missing).*(authoriz|auth|access control)"
                 r"|unprotected endpoints|which endpoints.*no auth"),
    ("input_to_sql", r"(http|user|input|param).*(to|reach).*(sql|database|query)"
                     r"|sql injection paths|paths? from .* to sql"),
    ("id_endpoints", r"(accept|take).*(user.controlled )?(resource )?id"
                     r"|endpoints? with .*id|idor"),
    ("shell", r"execute .*shell|run .*command|shell command|os command|command execution"),
    ("external", r"external service|outbound (http|request)|third.?party (api|service)|ssrf"),
    ("deps", r"dependenc|packages|libraries|which .*(installed|required)"),
    ("jwt", r"jwt|json web token|token (creat|validat|verif)"),
    ("secrets", r"secret|hardcoded|api key|credential"),
    ("explain", r"why (was|is) (this )?finding|explain finding|classified as"),
    ("findings", r"vulnerab|finding|issue|risk|security problem"),
]


def _intent(question: str) -> str:
    q = question.lower()
    for name, rx in _INTENTS:
        if re.search(rx, q):
            return name
    return "search"


def answer(cache_dir: Path, repo: Path, question: str, *, llm: str | None = None,
          token_budget: int | None = None) -> dict:
    intent = _intent(question)
    with Query(cache_dir, repo) as q:
        ans, ev = _ANSWERERS.get(intent, _search)(q, question)

    # retrieval order: structured/exact answerers first (above), then a
    # best-effort semantic top-up from the memory index when one exists.
    related = _semantic(cache_dir, repo, question)
    if related:
        ev = ev + ["(semantic) " + r for r in related]

    store = Store(Path(cache_dir) / "repomap.db")
    rid = store.repo_id(str(Path(repo).resolve()))
    model = get_llm(llm, token_budget=token_budget,
                    cache=(store.get_llm_cache, lambda k, v: store.put_llm_cache(rid, k, v)))
    token_usage = 0
    if getattr(model, "name", "null") != "null" and ev:
        ans = model.summarise(question, [ans, *ev])
        token_usage = getattr(model, "total_tokens", 0)
    store.close()
    return {"question": question, "intent": intent, "answer": ans,
            "evidence": ev, "semantic": related, "token_usage": token_usage}


def _semantic(cache_dir: Path, repo: Path, question: str, k: int = 5) -> list[str]:
    try:
        from .memory import Memory
    except Exception:
        return []
    # only pay the embedder/model cost if an index was actually built
    if not Memory.index_exists(cache_dir, repo):
        return []
    mem = Memory.open(cache_dir)
    if mem is None:
        return []
    try:
        hits = mem.search(repo, question, k=k)
    except Exception:
        return []
    finally:
        mem.close()
    out = []
    for h in hits:
        loc = f" ({h['file']}:{h['line']})" if h.get("file") else ""
        out.append(f"{h['score']:.2f} {h['kind']}: {h['text'][:120]}{loc}")
    return out


# -- answerers: (Query, question) -> (answer_text, [evidence lines]) -----

def _auth_impl(q, _):
    an = q.get_authentication_points()
    az = q.get_authorization_points()
    if not an and not az:
        return ("No authentication or authorization points were detected. Either the "
                "app is unauthenticated, or it uses a scheme RepoMap doesn't recognise.",
                [])
    mechs = sorted({a["mechanism"] for a in an} | {a["mechanism"] for a in az})
    lines = [f"{a['file']}:{a['line']} — {a['kind']}/{a['mechanism']}: {a['evidence']}"
             for a in (an + az)[:15]]
    return (f"{len(an)} authentication and {len(az)} authorization point(s) detected, "
            f"using: {', '.join(mechs)}.", lines)


def _no_authz(q, _):
    eps = q.get_endpoints()
    az = q.get_authorization_points()
    guarded = {a.get("endpoint") for a in az} | {a.get("symbol") for a in az}
    bad = [e for e in eps if f"{e['method']} {e['path']}" not in guarded
           and e["handler"] not in guarded]
    lines = [f"{e['method']} {e['path']}  ->  {e['handler']}  ({e['file']}:{e['line']})"
             for e in bad[:30]]
    return (f"{len(bad)} of {len(eps)} endpoints have no detected authorization check.",
            lines)


def _input_to_sql(q, _):
    paths = q.find_source_sink_paths(sink_category="sql-execution")
    lines = []
    for p in paths[:20]:
        lines.append(" -> ".join(f"{s['kind']}({s['file']}:{s['line']})" for s in p["steps"]))
    return (f"{len(paths)} unsanitised data-flow path(s) from an HTTP input to SQL "
            f"execution." if paths else "No unsanitised HTTP-input → SQL-execution "
            "paths were found.", lines)


def _id_endpoints(q, _):
    eps = q.get_endpoints()
    idp = [e for e in eps if re.search(r"[:{<]\s*\w*(id|pk|uuid|slug|key)\b|/:\w+|/<\w+>",
                                       e["path"], re.I)]
    lines = [f"{e['method']} {e['path']}  ->  {e['handler']}  ({e['file']}:{e['line']})"
             for e in idp]
    return (f"{len(idp)} endpoint(s) take a user-controlled resource identifier.", lines)


def _shell(q, _):
    s = q.get_sinks("command-execution")
    lines = [f"{x['file']}:{x['line']} — {x['evidence']}"
             + (f"  (in {x['symbol']})" if x.get("symbol") else "") for x in s]
    return (f"{len(s)} command/shell execution sink(s).", lines)


def _external(q, _):
    x = q.get_external_services()
    lines = [f"{e['file']}:{e['line']} — {e.get('method') or ''} "
             f"{e.get('target') or e['kind']}" for e in x]
    return (f"{len(x)} outbound external-service call site(s).", lines)


def _deps(q, _):
    d = q.get_dependencies()
    from collections import Counter
    by = Counter(x["ecosystem"] for x in d)
    lines = [f"{x['ecosystem']}: {x['name']} {x['version'] or ''}" for x in d[:40]]
    return (f"{len(d)} declared dependencies across {len(by)} ecosystem(s): "
            + ", ".join(f"{k}={v}" for k, v in by.most_common()), lines)


def _jwt(q, _):
    s = q.get_sinks("jwt-verification")
    ap = [a for a in q.get_authentication_points() if "jwt" in a["evidence"].lower()
          or "jwt" in a["mechanism"].lower()]
    lines = [f"{x['file']}:{x['line']} — {x['evidence']}" for x in s + ap]
    return (f"{len(s)} JWT verify/decode site(s) and {len(ap)} JWT-related auth point(s).",
            lines)


def _secrets(q, _):
    s = q.get_secrets()
    lines = [f"{x['file']}:{x['line']} — {x['evidence']}" for x in s]
    return (f"{len(s)} hardcoded-secret candidate(s) (evidence redacted).", lines)


def _explain(q, question):
    m = re.search(r"\b([0-9a-f]{16})\b", question)
    if not m:
        fs = q.get_findings(include_suppressed=True)
        return ("Pass a finding id (16 hex chars). Current findings: "
                + ", ".join(f"{f['id']}({f['rule_id']})" for f in fs[:10]), [])
    d = q.explain_finding(m.group(1))
    if not d:
        return (f"No finding {m.group(1)}.", [])
    ev = d.get("evidence", [])
    if d.get("flow"):
        ev = ev + [f"flow: " + " -> ".join(
            f"{s['kind']}({s['file']}:{s['line']})" for s in d["flow"]["steps"])]
    return (f"{d['title']} ({d['rule_id']}, {d['severity']}, confidence "
            f"{d['confidence']:.0%}). {d['message']} Reasoning: {d.get('reasoning','')}",
            ev)


def _findings(q, _):
    fs = q.get_findings()
    from collections import Counter
    by = Counter(f["severity"] for f in fs)
    lines = [f"[{f['severity']}] {f['rule_id']} {f['file']}:{f['line']} (conf {f['confidence']:.2f})"
             for f in fs[:25]]
    return (f"{len(fs)} reported finding(s): "
            + ", ".join(f"{k}={v}" for k, v in by.most_common()), lines)


def _search(q, question):
    terms = [t for t in re.findall(r"[A-Za-z_][A-Za-z0-9_]{2,}", question)
             if t.lower() not in _STOP][:3]
    hits = []
    for t in terms:
        hits += q.search_symbols(t, limit=8)
    seen, uniq = set(), []
    for h in hits:
        if h["qualified_name"] not in seen:
            seen.add(h["qualified_name"])
            uniq.append(h)
    lines = [f"{h['kind']} {h['qualified_name']}  ({h['file']}:{h['line']})" for h in uniq[:20]]
    return (f"No specific intent matched. Symbol matches for {terms}: {len(uniq)}.", lines)


_STOP = {"the", "and", "for", "how", "does", "where", "which", "what", "are", "this",
         "that", "with", "from", "into", "code", "app", "repo", "have", "has", "can",
         "get", "all", "any", "list", "show", "find"}

_ANSWERERS = {
    "auth_impl": _auth_impl, "no_authz": _no_authz, "input_to_sql": _input_to_sql,
    "id_endpoints": _id_endpoints, "shell": _shell, "external": _external,
    "deps": _deps, "jwt": _jwt, "secrets": _secrets, "explain": _explain,
    "findings": _findings, "search": _search,
}
