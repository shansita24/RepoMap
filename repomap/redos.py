"""Static ReDoS analysis: find regular expressions whose *shape* lets a crafted string take
super-linear time, without running them.

Two shapes, both well-defined and neither a guess about the input:

* **exponential** — an unbounded group whose body can re-enter the same unbounded atom with
  nothing mandatory in between (`(a+)+`, `(\\w+\\s?)*`), or an unbounded group of alternatives that
  can each match the same single character (`(\\w|\\d)+`, `(.|\\n)*`).
* **polynomial** — a run of adjacent unbounded atoms whose character classes overlap, so the
  matcher can split the same text between them in many ways: `\\s*[^>]*?\\s*` is cubic because
  `[^>]` also matches whitespace. A run of *k* mutually-overlapping unbounded atoms is O(n^k).

A single `.*`, two unbounded atoms separated by something they cannot match (`\\d+,\\d+`), and
`(?:\\d+,)*` (a mandatory delimiter inside the loop) are all linear and are NOT reported. Only
degree >= 3 and exponential shapes are, because a quadratic match on a short field is not worth
a reviewer's time.

This reads the pattern, not the data flow: whether an attacker controls the *subject* string is
for the reviewer, and the finding says so. Python (`re.*`), JavaScript/TypeScript (regex literals
and `new RegExp("...")`) are scanned.
"""
from __future__ import annotations

import itertools
import re
from dataclasses import dataclass
from pathlib import Path

from . import rulekit as rk
from .model import Finding

INF = 10 ** 9

_UNIVERSE = (list("abcxyzABCXYZ019_ \t\n") + list(".,;:!?-<>/'\"()[]{}@#$%^&*+=|\\~`"))


def _all() -> frozenset[str]:
    return frozenset(_UNIVERSE)


_DIGIT = frozenset(c for c in _UNIVERSE if c.isdigit())
_WORD = frozenset(c for c in _UNIVERSE if c.isalnum() or c == "_")
_SPACE = frozenset(" \t\n")
_NODOT = frozenset(c for c in _UNIVERSE if c != "\n")
_ESC_CLASS = {"d": _DIGIT, "D": _all() - _DIGIT, "w": _WORD, "W": _all() - _WORD,
              "s": _SPACE, "S": _all() - _SPACE}
_ESC_CHAR = {"n": "\n", "t": "\t", "r": "\r", "f": "\f", "v": "\v", "0": "\0"}


@dataclass
class Atom:
    cls: frozenset
    lo: int = 1
    hi: int = 1
    possessive: bool = False


@dataclass
class Group:
    alts: list[list]
    lo: int = 1
    hi: int = 1
    possessive: bool = False


@dataclass
class Issue:
    kind: str                # exponential | polynomial
    degree: int
    detail: str


class _Parser:
    def __init__(self, src: str):
        self.s = src
        self.i = 0

    def parse(self) -> list[list]:
        alts = self._alts()
        return alts

    def _alts(self) -> list[list]:
        alts: list[list] = [[]]
        while self.i < len(self.s):
            c = self.s[self.i]
            if c == ")":
                break
            if c == "|":
                self.i += 1
                alts.append([])
                continue
            node = self._atom()
            if node is None:
                continue
            node = self._quant(node)
            alts[-1].append(node)
        return alts

    def _quant(self, node):
        if self.i >= len(self.s):
            return node
        c = self.s[self.i]
        lo = hi = None
        if c == "*":
            lo, hi = 0, INF
            self.i += 1
        elif c == "+":
            lo, hi = 1, INF
            self.i += 1
        elif c == "?":
            lo, hi = 0, 1
            self.i += 1
        elif c == "{":
            m = re.match(r"\{(\d*)(?:(,)(\d*))?\}", self.s[self.i:])
            if not m or (m.group(1) == "" and m.group(3) in (None, "")):
                return node
            lo = int(m.group(1) or 0)
            hi = (INF if (m.group(3) in (None, "") and m.group(2)) else int(m.group(3))) if m.group(2) \
                else lo
            self.i += m.end()
        else:
            return node
        poss = False
        if self.i < len(self.s) and self.s[self.i] == "?":
            self.i += 1                     # lazy: same worst case as greedy
        elif self.i < len(self.s) and self.s[self.i] == "+":
            self.i += 1
            poss = True                     # possessive: no backtracking
        node.lo, node.hi = lo, hi
        node.possessive = node.possessive or poss          # `(?>...)` is atomic whatever follows it
        return node

    def _atom(self):
        s, c = self.s, self.s[self.i]
        if c == "(":
            return self._group()
        if c == "[":
            return self._class()
        if c == "\\":
            return self._escape()
        self.i += 1
        if c == ".":
            return Atom(_NODOT)
        if c in "^$":
            return None
        return Atom(frozenset([c]))

    def _escape(self):
        s = self.s
        self.i += 1
        if self.i >= len(s):
            return Atom(frozenset("\\"))
        c = s[self.i]
        self.i += 1
        if c in "bB":
            return None                                    # zero-width
        if c in _ESC_CLASS:
            return Atom(_ESC_CLASS[c])
        if c in "pP":
            if self.i < len(s) and s[self.i] == "{":
                j = s.find("}", self.i)
                self.i = j + 1 if j != -1 else len(s)
            return Atom(_WORD)
        if c in "xu":
            ch = self._hex(c)
            return Atom(frozenset([ch]) if ch else _all())
        if c.isdigit() and c != "0":
            return Atom(_all())                            # a back-reference: unknown width
        if c in "kK" and self.i < len(s) and s[self.i] == "<":
            j = s.find(">", self.i)
            self.i = j + 1 if j != -1 else len(s)
            return Atom(_all())
        return Atom(frozenset([_ESC_CHAR.get(c, c)]))

    def _hex(self, kind: str) -> str | None:
        """Consume the hex digits of a two-digit x-escape or four-digit u-escape (the letter is consumed)."""
        n = 2 if kind == "x" else 4
        digits = self.s[self.i:self.i + n]
        if len(digits) == n and all(d in "0123456789abcdefABCDEF" for d in digits):
            self.i += n
            return chr(int(digits, 16))
        return None

    def _class_char(self):
        """One member of a character class: ('set', frozenset) for class escapes such as d or w, else ('char', c)."""
        s = self.s
        c = s[self.i]
        if c == "\\" and self.i + 1 < len(s):
            e = s[self.i + 1]
            self.i += 2
            if e in _ESC_CLASS:
                return "set", _ESC_CLASS[e]
            if e in "xu":
                return "char", self._hex(e) or e
            return "char", _ESC_CHAR.get(e, e)
        self.i += 1
        return "char", c

    def _class(self):
        s = self.s
        self.i += 1
        neg = False
        if self.i < len(s) and s[self.i] == "^":
            neg = True
            self.i += 1
        members: set[str] = set()
        first = True
        while self.i < len(s) and (s[self.i] != "]" or first):
            first = False
            kind, lo_c = self._class_char()
            if kind == "set":
                members |= lo_c
                continue
            if self.i + 1 < len(s) and s[self.i] == "-" and s[self.i + 1] != "]":
                self.i += 1
                hk, hi_c = self._class_char()
                if hk == "char":
                    members |= {u for u in _UNIVERSE if lo_c <= u <= hi_c}
                    members.update((lo_c, hi_c))
                else:
                    members.add(lo_c)
                    members.add("-")
                    members |= hi_c
            else:
                members.add(lo_c)
        self.i += 1
        return Atom(frozenset(_all() - members) if neg else frozenset(members))

    def _group(self):
        s = self.s
        self.i += 1
        look = False
        atomic = False
        if s.startswith("?", self.i):
            if s.startswith(("?=", "?!", "?<=", "?<!"), self.i):
                look = True
                self.i += 3 if s.startswith(("?<=", "?<!"), self.i) else 2
            elif s.startswith("?:", self.i):
                self.i += 2
            elif s.startswith(("?P<", "?<"), self.i):
                j = s.find(">", self.i)
                self.i = j + 1 if j != -1 else len(s)
            elif s.startswith("?P=", self.i):
                j = s.find(")", self.i)
                self.i = j if j != -1 else len(s)
            elif s.startswith("?>", self.i):
                self.i += 2
                atomic = True
            else:                                           # inline flags `(?i)` / `(?i:`
                j = self.i
                while j < len(s) and s[j] not in ":)":
                    j += 1
                self.i = j + (1 if j < len(s) and s[j] == ":" else 0)
        alts = self._alts()
        if self.i < len(s) and s[self.i] == ")":
            self.i += 1
        if look:
            return None
        return Group(alts, possessive=atomic)


# ---------------------------------------------------------------------------
# analysis
# ---------------------------------------------------------------------------

def _unbounded(n) -> bool:
    return n.hi == INF and not n.possessive


def _classes(n) -> frozenset:
    if isinstance(n, Atom):
        return n.cls
    out: set = set()
    for alt in n.alts:
        for m in alt:
            out |= _classes(m)
    return frozenset(out)


def _unbounded_in(seq: list) -> list[frozenset]:
    """Character classes of the unbounded things directly reachable in `seq`, looking through
    optional/starred groups (`(?:[^>]*?)?` is just a `[^>]*?`) — but not through a group that
    carries its own mandatory delimiter (`(?:"[^"]*")?`, `(?:-[ ]*)?`): when present, the
    delimiter separates what is inside from what is outside."""
    out: list[frozenset] = []
    for n in seq:
        if isinstance(n, Atom):
            if _unbounded(n):
                out.append(n.cls)
            continue
        if _unbounded(n):
            out.append(_classes(n))
            continue
        for alt in n.alts:
            inner = _unbounded_in(alt)
            if inner and (n.lo >= 1 or not _has_delimiter(alt, inner)):
                out.extend(inner)
    return out


def _has_delimiter(alt: list, unbounded: list[frozenset]) -> bool:
    union = frozenset().union(*unbounded) if unbounded else frozenset()
    for n in alt:
        if isinstance(n, Atom) and n.lo >= 1 and not _unbounded(n) and n.cls and not (n.cls & union):
            return True
        if isinstance(n, Group) and n.lo >= 1 and not _unbounded(n):
            # a mandatory sub-group delimits when every alternative is empty (an anchor such as `$`)
            # or starts with a mandatory atom the unbounded part cannot match: `(?:\n|$)`
            if any(a for a in n.alts) and all(
                    (not a) or (isinstance(a[0], Atom) and a[0].lo >= 1 and not (a[0].cls & union))
                    for a in n.alts):
                return True
    return False


def _max_clique(sets: list[frozenset]) -> int:
    n = len(sets)
    best = 1 if n else 0
    for k in range(2, n + 1):
        found = False
        for combo in itertools.combinations(range(n), k):
            if all(sets[a] & sets[b] for a, b in itertools.combinations(combo, 2)):
                found = True
                break
        if not found:
            break
        best = k
    return best


def _walk(alts: list[list], issues: list[Issue]) -> None:
    for alt in alts:
        _runs(alt, issues)
        for n in alt:
            if isinstance(n, Group):
                if _unbounded(n):
                    _exponential(n, issues)
                _walk(n.alts, issues)


def _exponential(g: Group, issues: list[Issue]) -> None:
    singles = [a[0] for a in g.alts if len(a) == 1 and isinstance(a[0], Atom) and a[0].lo == 1 and a[0].hi == 1]
    for x, y in itertools.combinations(singles, 2):
        if x.cls & y.cls and x.cls and y.cls:
            issues.append(Issue("exponential", 99, "an unbounded group of alternatives that can each match "
                                                   "the same character"))
            return
    for alt in g.alts:
        inner = _unbounded_in(alt)
        if inner and not _has_delimiter(alt, inner):
            issues.append(Issue("exponential", 99, "a nested unbounded quantifier with nothing mandatory "
                                                   "between iterations"))
            return


def _runs(seq: list, issues: list[Issue]) -> None:
    run: list[frozenset] = []

    def flush() -> None:
        if len(run) >= 3:
            deg = _max_clique(run)
            if deg >= 3:
                issues.append(Issue("polynomial", deg, f"{deg} adjacent unbounded atoms with overlapping "
                                                       f"character classes"))
        run.clear()

    for n in seq:
        if isinstance(n, Group) and _unbounded(n) and all(
                _has_delimiter(a, _unbounded_in(a) or [frozenset()]) for a in n.alts):
            flush()          # every iteration carries a delimiter: the loop is a separator, not an atom
            continue
        ub = _unbounded_in([n]) if (isinstance(n, Atom) or n.lo == 0 or _unbounded(n)) else []
        if ub and not (isinstance(n, Group) and n.possessive):
            run.extend([ub[0]] if isinstance(n, Atom) else [frozenset().union(*ub)])
            continue
        if isinstance(n, Atom) and n.lo == 0:                # optional, bounded: transparent
            continue
        if isinstance(n, Atom) and n.lo >= 1 and run and (n.cls & frozenset().union(*run)):
            continue                                         # overlaps the run: does not separate it
        flush()
    flush()


def analyze(pattern: str) -> list[Issue]:
    """Super-linear shapes in a regex source string (empty list = none found / unparseable)."""
    try:
        alts = _Parser(pattern).parse()
    except Exception:
        return []
    issues: list[Issue] = []
    _walk(alts, issues)
    seen, out = set(), []
    for it in issues:
        if (it.kind, it.degree) not in seen:
            seen.add((it.kind, it.degree))
            out.append(it)
    return out


# ---------------------------------------------------------------------------
# finding regexes in source
# ---------------------------------------------------------------------------

_JS_EXT = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx")
_PY_EXT = (".py",)
_REGEX_PRECEDER = set("(,=:[!&|?{};+-*%<>~^") | {"", "\n"}
_KEYWORDS_BEFORE_REGEX = ("return", "typeof", "case", "in", "of", "delete", "void", "throw", "else", "do")


def _js_regexes(text: str):
    """(line, pattern) for regex literals and `new RegExp(<literal>)`/`RegExp(<literal>)`."""
    i, n = 0, len(text)
    last = ""                       # last significant character
    last_word = ""
    while i < n:
        c = text[i]
        if c.isspace():
            i += 1
            continue
        if text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j == -1 else j
            continue
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j == -1 else j + 2
            continue
        if c in "\"'":
            j = i + 1
            while j < n and text[j] != c and text[j] != "\n":
                j += 2 if text[j] == "\\" else 1
            i, last, last_word = j + 1, c, ""
            continue
        if c == "`":
            j = i + 1
            depth = 0
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text.startswith("${", j):
                    depth += 1
                    j += 2
                    continue
                if text[j] == "}" and depth:
                    depth -= 1
                elif text[j] == "`" and not depth:
                    break
                j += 1
            i, last, last_word = j + 1, "`", ""
            continue
        if c == "/" and (last in _REGEX_PRECEDER or last_word in _KEYWORDS_BEFORE_REGEX):
            j, in_class = i + 1, False
            while j < n and text[j] != "\n":
                ch = text[j]
                if ch == "\\":
                    j += 2
                    continue
                if ch == "[":
                    in_class = True
                elif ch == "]":
                    in_class = False
                elif ch == "/" and not in_class:
                    break
                j += 1
            if j < n and text[j] == "/":
                yield text.count("\n", 0, i) + 1, text[i + 1:j]
                i, last, last_word = j + 1, ")", ""
                while i < n and text[i].isalpha():
                    i += 1
                continue
        if c.isalnum() or c in "_$":
            j = i
            while j < n and (text[j].isalnum() or text[j] in "_$"):
                j += 1
            word = text[i:j]
            last_word, last = word, "a"
            if word == "RegExp":
                m = re.match(r"\s*\(", text[j:])
                if m:
                    open_idx = j + m.end() - 1
                    close = rk.matching_close(text, open_idx)
                    pat = _js_string_arg(text[open_idx + 1:close if close != -1 else open_idx + 600])
                    if pat:
                        yield text.count("\n", 0, i) + 1, pat
            i = j
            continue
        last, last_word = c, ""
        i += 1


_JS_STR = re.compile(r"`((?:\\.|[^`\\])*)`|\"((?:\\.|[^\"\\\n])*)\"|'((?:\\.|[^'\\\n])*)'", re.S)


def _js_string_arg(arg: str) -> str | None:
    """The regex source inside a `new RegExp(...)` argument: its longest string/template literal,
    with `${...}` replaced by a plain letter and JS string escapes undone."""
    best = None
    for m in _JS_STR.finditer(arg):
        raw = next(g for g in m.groups() if g is not None)
        if best is None or len(raw) > len(best):
            best = raw
    if not best or len(best) < 6:
        return None
    best = re.sub(r"\$\{[^}]*\}", "x", best)
    return best.replace("\\\\", "\x00").replace("\\`", "`").replace("\x00", "\\")


_PY_CALL = re.compile(r"\bre\s*\.\s*(?:compile|search|match|fullmatch|findall|finditer|sub|subn|split)\s*\(\s*"
                      r"([rRbBuU]{0,2})(\"\"\"|'''|\"|')")


def _py_regexes(text: str):
    for m in _PY_CALL.finditer(text):
        prefix, quote = m.group(1).lower(), m.group(2)
        start = m.end()
        end = text.find(quote, start)
        while end != -1 and text[end - 1] == "\\" and "r" not in prefix and text[end - 2] != "\\":
            end = text.find(quote, end + 1)
        if end == -1:
            continue
        body = text[start:end]
        if "r" not in prefix:
            body = body.replace("\\\\", "\x00").replace("\\'", "'").replace('\\"', '"').replace("\x00", "\\")
        yield text.count("\n", 0, m.start()) + 1, body


def _finding(rel: str, line: int, pattern: str, issue: Issue, lang: str, text: str) -> Finding:
    shape = ("exponential (catastrophic backtracking)" if issue.kind == "exponential"
             else f"O(n^{issue.degree})")
    shown = pattern if len(pattern) <= 90 else pattern[:87] + "..."
    return rk.make(
        "redos", f"Regular expression with {shape} worst-case matching",
        "medium", 0.5 if issue.kind == "exponential" else 0.4, rel, line,
        f"This pattern has {issue.detail}, so a crafted subject string makes the match take "
        f"{shape} time: `{shown}`.",
        cwe="CWE-1333", owasp="A05:2021-Security Misconfiguration",
        reasoning="Static analysis of the pattern's structure only (character-class overlap between "
                  "adjacent or nested unbounded quantifiers). Whether an attacker controls the string it "
                  "is matched against, and how long that string can be, is not checked: a pattern run "
                  "only on short trusted input is not exploitable.",
        remediation="Make the quantified parts mutually exclusive (use `[^>\\s]` where whitespace is "
                    "matched separately), bound them (`{0,64}`), match in a single linear pass instead of "
                    "a regex, or cap the length of the input before matching.",
        impact="One request with a long adversarial string pins a CPU core; the event loop (Node) or "
               "worker (Python) is unavailable until the match ends.",
        nist="SC-5", mitre="T1499",
        evidence=[f"{rel}:{line} — {rk.snippet(text, text.find(pattern[:20]) if pattern[:20] in text else 0)}"],
        category="redos", language=lang)


def scan(repo: Path, tracked: list[str] | None = None) -> list[Finding]:
    out: list[Finding] = []
    for rel in (tracked or rk.tracked_files(repo))[:60000]:
        low = rel.lower()
        if rk.is_non_prod(rel):
            continue
        if low.endswith(_JS_EXT):
            finder, lang = _js_regexes, "javascript"
        elif low.endswith(_PY_EXT):
            finder, lang = _py_regexes, "python"
        else:
            continue
        text = rk.read_text(repo, rel)
        if not text or "min.js" in low or len(text) > 600_000:
            continue
        if lang == "javascript" and "/" not in text:
            continue
        seen: set[int] = set()
        for line, pat in finder(text):
            if line in seen or len(pat) < 6 or len(pat) > 2000:
                continue
            issues = analyze(pat)
            if not issues:
                continue
            worst = max(issues, key=lambda i: (i.kind == "exponential", i.degree))
            seen.add(line)
            out.append(_finding(rel, line, pat, worst, lang, text))
    return out
