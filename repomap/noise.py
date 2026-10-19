"""Deterministic proofs that a noisy scanner report is inert.

Used only where a rule fires on the *shape* of a call rather than on a flow of attacker data (Bandit B603 / B607 flag every
`subprocess` call). A finding is suppressed here only when the code itself proves it harmless, and the proof is kept as the reason, so
the suppression is visible for audit rather than silent. Anything not provable stays reported."""
from __future__ import annotations

import re

_CALL = re.compile(r"\bsubprocess\.(run|call|Popen|check_output|check_call)\s*\(")
_STRING = re.compile(r"""^(?:[rRbBuU]?)("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')$""")
_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_VALIDATORS = (
    r"ipaddress\.ip_(?:address|network|interface)\(\s*{v}\b", r"\bint\(\s*{v}\s*\)", r"\bre\.(?:fullmatch|match)\([^)\n]*\b{v}\b",
    r"\b{v}\.(?:isalnum|isdigit|isnumeric|isalpha)\(\)", r"\bif\s+{v}\s+not\s+in\s+[A-Z_][A-Z0-9_]*", r"\bif\s+{v}\s+in\s+[A-Z_][A-Z0-9_]*",
    r"\bsocket\.inet_(?:aton|pton)\([^)\n]*\b{v}\b", r"\buuid\.UUID\(\s*{v}\b")
_WINDOW = 40


def _balanced(text: str, open_at: int) -> int:
    """Index just past the bracket matching text[open_at], or -1. Quotes are honoured."""
    pairs = {"(": ")", "[": "]", "{": "}"}
    stack, quote, i = [], "", open_at
    while i < len(text):
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 1
            elif ch == quote:
                quote = ""
        elif ch in "\"'":
            quote = ch
        elif ch in pairs:
            stack.append(pairs[ch])
        elif stack and ch == stack[-1]:
            stack.pop()
            if not stack:
                return i + 1
        i += 1
    return -1


def _split_top(text: str) -> list[str]:
    parts, depth, quote, cur = [], 0, "", []
    for ch in text:
        if quote:
            cur.append(ch)
            if ch == quote:
                quote = ""
        elif ch in "\"'":
            quote = ch
            cur.append(ch)
        elif ch in "([{":
            depth += 1
            cur.append(ch)
        elif ch in ")]}":
            depth -= 1
            cur.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if "".join(cur).strip():
        parts.append("".join(cur).strip())
    return parts


def inert_subprocess_call(lines: list[str], line: int) -> str:
    """A reason when the subprocess call at `line` (1-based) provably cannot be steered by an attacker, else ''.

    Proven means all of: the first argument is a list literal (never a string, so no shell parsing); `shell=True` is absent; and every list
    element is a plain string literal or a variable that an earlier line in the same file validates (ipaddress, int(), a full-match regex,
    isalnum/isdigit, membership in an allow-list constant, uuid.UUID). Computed elements (f-strings, concatenation, calls) are not proven."""
    if not (1 <= line <= len(lines)):
        return ""
    text = "\n".join(lines[line - 1: min(len(lines), line + 12)])
    m = _CALL.search(text)
    if not m:
        return ""
    open_at = m.end() - 1
    end = _balanced(text, open_at)
    if end < 0:
        return ""
    args = _split_top(text[open_at + 1: end - 1])
    if not args or not args[0].startswith("["):
        return ""
    if any(re.match(r"shell\s*=\s*(?!False\b)", a) for a in args[1:]):
        return ""
    list_end = _balanced(args[0], 0)
    if list_end != len(args[0]):
        return ""
    before = "\n".join(lines[max(0, line - 1 - _WINDOW): line - 1])
    notes = []
    for el in _split_top(args[0][1:-1]):
        if _STRING.match(el):
            continue
        if not _IDENT.match(el):
            return ""
        proof = next((re.search(p.format(v=re.escape(el)), before) for p in _VALIDATORS if re.search(p.format(v=re.escape(el)), before)), None)
        if not proof:
            return ""
        notes.append(f"`{el}` is validated by `{proof.group(0).strip()[:60]}`")
    return ("list-form subprocess call with no shell=True (no shell parsing); every argument is a string literal"
            + (" or validated before use: " + "; ".join(notes) if notes else "") + ".")
