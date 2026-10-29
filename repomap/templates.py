"""Jinja/Flask template output-escaping analysis.

The taint engine (`taint.py`) only ever sees Python source. A `{{ x | safe }}`
in a *rendered template* disables Jinja's autoescaping for that value
entirely, and nothing upstream of this module can see it — `languages.py`
recognizes `.html`, but there is no template analyzer; templates never
become part of the IR `taint.py` walks.

This module closes that gap with a targeted, best-effort scan:

1. Find every `{{ x | safe }}` in an HTML/Jinja template.
2. Find every `render_template(...)`/`render_template_string(...)` call whose
   first positional argument (the template name) matches that template's
   filename.
3. For each match, read that call's keyword arguments from raw source (the
   IR's own `Call.args` drops keyword *names* — see `_call_kwargs_from_source`
   below) and check whether the one named `x`'s value traces back to a known
   taint source through same-function assignments, bounded to a few hops
   (the same "feeder" technique `securityscan.py::_dynamic_query_flows`
   already uses for SQL, generalised to more than one hop here since a
   Flask `render_template(...)` call is commonly a few assignments removed
   from the original `request.*` read).

Every `{{ x | safe }}` is reported regardless of whether step 3 finds a
traced source — an unescaped output sink is worth surfacing on its own,
same as `hardcoded-secret`/`weak-crypto` need no taint proof — but a traced
source raises confidence and severity, and an untraceable one is marked
explicitly as unproven rather than silently guessed at.
"""
from __future__ import annotations

import re
from pathlib import Path

from .catalog import Catalog, SourceScope, source_scopes
from .model import Finding

_SAFE_VAR = re.compile(
    r"\{\{\s*([A-Za-z_]\w*)(?:\s*\|\s*[A-Za-z_]\w*(?:\([^)]*\))?)*\s*\|\s*safe\b[^}]*\}\}")
_RENDER_CALL_NAMES = {"render_template", "render_template_string"}
_MAX_HOPS = 3
_WINDOW_LINES = 20


def scan(files, calls, cat: Catalog, repo: Path) -> list[Finding]:
    render_calls = [c for c in calls
                    if (c.callee_expr or "").split(".")[-1] in _RENDER_CALL_NAMES]
    assigns_by_func_by_file = _index_assigns_by_file(files)
    scopes = source_scopes(files)
    out: list[Finding] = []
    for fa in files:
        if fa.language != "html":
            continue
        try:
            text = (repo / fa.path).read_text("utf-8", "replace")
        except OSError:
            continue
        matches = [c for c in render_calls if _renders(c, fa.path)]
        for i, line in enumerate(text.splitlines(), 1):
            for m in _SAFE_VAR.finditer(line):
                out.append(_evaluate(fa.path, i, m.group(1), matches, cat,
                                     repo, assigns_by_func_by_file, scopes))
    return out


def _index_assigns_by_file(files) -> dict[str, dict]:
    """file -> (enclosing-function-qualname -> [Assign, ...]) — the same
    same-function grouping `securityscan.py::_dynamic_query_flows` builds
    per file, computed once here from the `FileAnalysis` list already
    produced by the parse pipeline (no re-parsing)."""
    from collections import defaultdict
    out: dict[str, dict] = {}
    for fa in files:
        by_func = defaultdict(list)
        for a in fa.assigns:
            by_func[a.func or ""].append(a)
        out[fa.path] = by_func
    return out


def _renders(call, tpl_file: str) -> bool:
    """A basename-only filename match isn't enough: a repo with several
    independent apps (e.g. one per subdirectory) commonly has more than one
    `templates/index.html` sharing the exact same filename. Confirmed live
    as a real false correlation: an unrelated app's own `index.html`
    render_template() call was picked up as "the" renderer of a different
    app's same-named template, attributing evidence to the wrong app
    entirely.

    The relationship that actually holds is "shares the app root" — Flask
    resolves templates relative to the app's `root_path`, i.e. the
    directory *containing* `templates/`, call it `app_root`. Any caller at
    or below `app_root` (the app's own module, or a blueprint nested a
    level deeper) can plausibly render it; a caller outside `app_root`
    entirely (a different, unrelated app) cannot. Requiring the caller's
    directory to be an *ancestor* of the template's directory was too
    strict — it rejected a blueprint module living beside `templates/`
    rather than above it, a normal Flask layout."""
    if not call.args:
        return False
    first = call.args[0]
    if len(first) >= 2 and first[0] in "'\"" and first[-1] == first[0]:
        first = first[1:-1]
    if Path(first).name != Path(tpl_file).name:
        return False
    app_root = _app_root(Path(tpl_file))
    caller_dir = Path(call.file).parent
    return caller_dir == app_root or app_root in caller_dir.parents


def _app_root(tpl_path: Path) -> Path:
    """The directory containing this template's `templates/` folder — walks
    up looking for a segment literally named `templates` (the Flask
    convention) so a nested `templates/emails/index.html` still resolves to
    the right app root; falls back to the template's grandparent directory
    when no `templates` segment is found (an unconventional folder name)."""
    for parent in tpl_path.parents:
        if parent.name.lower() == "templates":
            return parent.parent
    return tpl_path.parent.parent


def _evaluate(tpl_file: str, line: int, var: str, render_matches, cat: Catalog,
              repo: Path, assigns_by_file: dict, scopes: dict | None = None) -> Finding:
    traced_source: str | None = None
    render_evidence = None
    for c in render_matches:
        assigns_cache = assigns_by_file.get(c.file, {})
        kwargs = _call_kwargs_from_source(repo, c)
        if var not in kwargs:
            continue
        render_evidence = f"{c.file}:{c.line} — render_template(..., {var}={kwargs[var]})"
        traced_source = _traces_to_source(
            kwargs[var], assigns_cache, c.caller or "", cat, "python", _MAX_HOPS,
            (scopes or {}).get(c.file))
        if traced_source:
            break

    evidence = [f"{tpl_file}:{line} — {{{{ {var} | safe }}}}"]
    if render_evidence:
        evidence.append(render_evidence[:200])

    if traced_source:
        severity, confidence, note = "high", 0.75, (
            f"`{var}` traces back to an HTTP-request-derived value (`{traced_source[:80]}`) "
            f"through same-function assignments, reaching a `{{{{ {var} | safe }}}}` output "
            "with Jinja's autoescaping disabled.")
    elif render_evidence:
        severity, confidence, note = "medium", 0.4, (
            f"`{var}` is rendered with `|safe`, but its value at the correlated "
            "`render_template(...)` call could not be traced to a known request source "
            "within a few same-function assignments — may be a static/trusted value, or the "
            "chain may cross a function boundary this scan doesn't follow.")
    else:
        severity, confidence, note = "low", 0.3, (
            f"`{var}` is rendered with `|safe`, but no `render_template(...)`/"
            "`render_template_string(...)` call rendering this exact template file was found "
            "in this repo's Python source — the source of this value is unknown.")

    return Finding(
        rule_id="jinja-unsafe-output", category="xss",
        title="Template output rendered with autoescaping disabled",
        severity=severity, confidence=confidence, cwe="CWE-79",
        owasp="A03:2021-Injection", file=tpl_file, line=line, language="html",
        message=f"`{{{{ {var} | safe }}}}` disables Jinja's autoescaping for this value.",
        reasoning=note,
        remediation="Keep autoescaping on and mark only genuinely trusted, static markup "
                   "safe — pass it as a separate context variable wrapped in "
                   "`markupsafe.Markup(...)`, not the same variable carrying request- or "
                   "model-derived text.",
        impact="Any HTML or script content reaching this variable renders unescaped in the "
              "viewer's browser — stored or reflected XSS, depending on how the value "
              "reaches this template.",
        nist="SI-10", mitre="T1190" if traced_source else None,
        evidence=evidence,
    ).finalize()


def _traces_to_source(value_text: str, assigns_by_func: dict, caller: str,
                      cat: Catalog, lang: str, hops: int,
                      scope: SourceScope | None = None) -> str | None:
    """Bounded backward walk through the same function's own assignments:
    does `value_text`, or something it was itself assigned from (up to
    `hops` levels back), match a known taint-source pattern?"""
    if cat.match_source(value_text, lang, scope):
        return value_text
    if hops <= 0:
        return None
    ids = set(re.findall(r"[A-Za-z_]\w*", value_text))
    for a in assigns_by_func.get(caller, []):
        if a.target in ids:
            found = _traces_to_source(a.rhs, assigns_by_func, caller, cat, lang, hops - 1, scope)
            if found:
                return found
    return None


def _call_kwargs_from_source(repo: Path, call) -> dict[str, str]:
    """Best-effort keyword-name -> value-expression-text map for a call,
    read from raw source. `Call.args` (the IR) drops keyword names entirely
    — `python_ast.py`'s `_argtext(k.value)` keeps only the value — so a
    render_template(..., response_text=x, user_input=y) call can't be
    matched against a template's `x`/`y` variable names from the IR alone."""
    try:
        lines = (repo / call.file).read_text("utf-8", "replace").splitlines()
    except OSError:
        return {}
    if not lines or call.line < 1:
        return {}
    window = "\n".join(lines[call.line - 1: call.line - 1 + _WINDOW_LINES])
    start = window.find("(")
    if start == -1:
        return {}
    depth = 0
    end = None
    for i in range(start, len(window)):
        if window[i] == "(":
            depth += 1
        elif window[i] == ")":
            depth -= 1
            if depth == 0:
                end = i
                break
    if end is None:
        return {}
    kwargs: dict[str, str] = {}
    for part in _split_top_level(window[start + 1:end]):
        m = re.match(r"^\s*([A-Za-z_]\w*)\s*=(?!=)\s*(.+?)\s*$", part, re.S)
        if m:
            kwargs[m.group(1)] = re.sub(r"\s+", " ", m.group(2))
    return kwargs


def _split_top_level(text: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    in_str: str | None = None
    cur: list[str] = []
    for ch in text:
        if in_str:
            cur.append(ch)
            if ch == in_str:
                in_str = None
            continue
        if ch in "'\"":
            in_str = ch
            cur.append(ch)
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    if cur:
        parts.append("".join(cur))
    return parts
