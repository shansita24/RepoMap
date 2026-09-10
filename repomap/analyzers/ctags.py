"""Breadth fallback analyzer built on **Universal Ctags**.

This is the research doc's *Tier B*: for every code language that has no
Python-``ast`` or tree-sitter analyzer, shell out to ``ctags`` and lift its tag
table into the language-neutral IR. It extracts **symbols only** — definitions
with a kind, a scope (→ ``parent`` / qualified name), a line span and, for the
C-family, a signature. No imports, calls or endpoints: those need a real parser.

Everything here degrades to nothing:

* ``ctags`` not on ``PATH``, or not *Universal* Ctags  → :meth:`languages`
  returns ``set()``; affected files stay ``status="unsupported"`` exactly as
  before this analyzer existed. No file is read.
* ``ctags`` present but can't parse a given file       → that file is recorded
  ``status="unsupported"``; the scan never crashes.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from functools import lru_cache

from ..model import FileAnalysis, Symbol
from .base import LanguageAnalyzer

# repomap language id -> (Universal-Ctags --language name, a representative ext)
# The ext is only used to name the temp file we hand to ctags; ``--language-force``
# is what actually selects the parser.
_CTAGS_LANG: dict[str, tuple[str, str]] = {
    # code we *could* also parse natively — kept here so a stripped-down
    # environment (no tree-sitter grammars) still gets symbols
    "python": ("Python", ".py"),
    "javascript": ("JavaScript", ".js"),
    "typescript": ("TypeScript", ".ts"),
    "java": ("Java", ".java"),
    "go": ("Go", ".go"),
    "rust": ("Rust", ".rs"),
    "c": ("C", ".c"),
    "cpp": ("C++", ".cpp"),
    "csharp": ("C#", ".cs"),
    "php": ("PHP", ".php"),
    # the languages this tier actually adds
    "ruby": ("Ruby", ".rb"),
    "kotlin": ("Kotlin", ".kt"),
    "swift": ("Swift", ".swift"),
    "scala": ("Scala", ".scala"),
    "dart": ("Dart", ".dart"),
    "lua": ("Lua", ".lua"),
    "shell": ("Sh", ".sh"),
    "perl": ("Perl", ".pl"),
    "objc": ("ObjectiveC", ".m"),
    "r": ("R", ".r"),
    "elixir": ("Elixir", ".ex"),
    "erlang": ("Erlang", ".erl"),
    "haskell": ("Haskell", ".hs"),
    "clojure": ("Clojure", ".clj"),
    "ocaml": ("OCaml", ".ml"),
    "fsharp": ("FSharp", ".fs"),
    "groovy": ("Groovy", ".groovy"),
    "powershell": ("PowerShell", ".ps1"),
    "julia": ("Julia", ".jl"),
    "fortran": ("Fortran", ".f90"),
    "zig": ("Zig", ".zig"),
    "nim": ("Nim", ".nim"),
    "d": ("D", ".d"),
    "ada": ("Ada", ".adb"),
    "tcl": ("Tcl", ".tcl"),
    "vim": ("Vim", ".vim"),
    "verilog": ("Verilog", ".v"),
    "systemverilog": ("SystemVerilog", ".sv"),
    "vhdl": ("VHDL", ".vhd"),
    "pascal": ("Pascal", ".pas"),
    "cobol": ("COBOL", ".cbl"),
    "scheme": ("Scheme", ".scm"),
    "lisp": ("Lisp", ".lisp"),
    "sml": ("SML", ".sml"),
    "basic": ("Basic", ".bas"),
    "awk": ("Awk", ".awk"),
    "elm": ("elm", ".elm"),
}

# ctags ``kind`` (long name)  ->  IR symbol kind. Unlisted kinds are dropped.
_KIND_MAP: dict[str, str] = {
    "function": "function", "func": "function", "subroutine": "function",
    "singletonMethod": "method", "method": "method", "member": "method",
    "class": "class", "interface": "interface", "struct": "struct",
    "enum": "enum", "enumerator": "constant", "trait": "trait",
    "namespace": "namespace", "module": "namespace", "package": "package",
    "macro": "constant", "constant": "constant", "const": "constant",
    "variable": "variable", "field": "field", "property": "property",
    "typedef": "type_alias", "type": "type_alias", "alias": "type_alias",
    "record": "record", "protocol": "protocol", "object": "class",
    "union": "struct", "prototype": "function", "signature": "function",
}

# scope separators ctags emits, normalised to "."
_SCOPE_SPLIT = str.maketrans({":": ".", "\\": ".", "/": "."})


@lru_cache(maxsize=1)
def _ctags_bin() -> str | None:
    """Path to a *Universal* Ctags executable, or ``None``.

    Exuberant Ctags and the BSD ``ctags`` are rejected — their output format and
    kind names differ and are far poorer.
    """
    for name in ("ctags", "ctags-universal", "universal-ctags"):
        path = shutil.which(name)
        if not path:
            continue
        try:
            out = subprocess.run([path, "--version"], capture_output=True,
                                 text=True, timeout=10)
        except (OSError, subprocess.SubprocessError):
            continue
        if "Universal Ctags" in (out.stdout + out.stderr):
            return path
    return None


@lru_cache(maxsize=1)
def _has_json() -> bool:
    """Whether this ctags build was compiled with libjansson (JSON output)."""
    binp = _ctags_bin()
    if not binp:
        return False
    try:
        out = subprocess.run([binp, "--list-features"], capture_output=True,
                             text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return False
    return "json" in (out.stdout + out.stderr)


class CtagsAnalyzer(LanguageAnalyzer):
    name = "ctags"
    version = 1

    def languages(self) -> set[str]:
        # Capability-dependent, like whether a tree-sitter grammar loads:
        # advertise nothing unless a usable binary is actually present.
        return set(_CTAGS_LANG) if _ctags_bin() else set()

    def analyze(self, path, source, language, sha256, size) -> FileAnalysis:
        lines = source.count(b"\n") + 1
        fa = FileAnalysis(
            path=path, language=language, analyzer=self.name,
            analyzer_version=self.version, status="analyzed",
            sha256=sha256, size=size, lines=lines,
        )
        binp = _ctags_bin()
        spec = _CTAGS_LANG.get(language)
        if binp is None or spec is None:
            fa.status = "unsupported"
            fa.analyzer = None
            return fa

        ctags_lang, ext = spec
        tmp = None
        try:
            fd, tmp = tempfile.mkstemp(suffix=ext, prefix="repomap-ctags-")
            with os.fdopen(fd, "wb") as fh:
                fh.write(source)
            tags = _run_ctags(binp, ctags_lang, tmp)
            if tags is None:
                fa.status = "unsupported"
                fa.analyzer = None
                return fa
            for t in tags:
                sym = _to_symbol(t, path, language)
                if sym is not None:
                    fa.symbols.append(sym)
        except Exception as exc:  # never crash the scan
            fa.status = "error"
            fa.error = f"{type(exc).__name__}: {exc}"[:300]
        finally:
            if tmp and os.path.exists(tmp):
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
        return fa


# ---------------------------------------------------------------------------


def _run_ctags(binp: str, ctags_lang: str, tmpfile: str) -> list[dict] | None:
    """Return a list of raw tag dicts, or ``None`` if ctags produced nothing
    usable for this language (unknown parser, parse failure, empty)."""
    common = [
        binp, "--language-force=" + ctags_lang,
        "--kinds-all=*", "--fields=*", "--extras=+q",
        "-f", "-", tmpfile,
    ]
    if _has_json():
        cmd = common[:1] + ["--output-format=json"] + common[1:]
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=45)
        except (OSError, subprocess.SubprocessError):
            return None
        if out.returncode != 0 and not out.stdout:
            return None
        rows = []
        for line in out.stdout.splitlines():
            line = line.strip()
            if not line or line[0] != "{":
                continue
            try:
                d = json.loads(line)
            except ValueError:
                continue
            if d.get("_type") == "tag":
                rows.append(d)
        return rows or None

    # u-ctags plain format: name<TAB>file<TAB>/pattern/;"<TAB>extension fields
    try:
        out = subprocess.run(common, capture_output=True, text=True, timeout=45)
    except (OSError, subprocess.SubprocessError):
        return None
    if out.returncode != 0 and not out.stdout:
        return None
    rows = []
    for line in out.stdout.splitlines():
        if not line or line.startswith("!_TAG_"):
            continue
        rows.append(_parse_tag_line(line))
    return [r for r in rows if r] or None


def _parse_tag_line(line: str) -> dict | None:
    parts = line.split("\t")
    if len(parts) < 3:
        return None
    d: dict = {"name": parts[0], "path": parts[1]}
    for field in parts[3:]:
        if field in ("", ";\""):
            continue
        if ":" in field:
            k, _, v = field.partition(":")
            d[k] = v
        else:
            d["kind"] = field  # single-letter kind, best effort
    if "line" in d:
        try:
            d["line"] = int(d["line"])
        except ValueError:
            d.pop("line")
    if "end" in d:
        try:
            d["end"] = int(d["end"])
        except ValueError:
            d.pop("end")
    return d


def _to_symbol(t: dict, path: str, language: str) -> Symbol | None:
    name = (t.get("name") or "").strip()
    if not name:
        return None
    kind = _KIND_MAP.get((t.get("kind") or "").strip())
    if kind is None:
        return None

    line = int(t.get("line") or 0)
    end_line = int(t.get("end") or line or 0)

    scope = (t.get("scope") or "").strip()
    parent = re.sub(r"\.{2,}", ".", scope.translate(_SCOPE_SPLIT)).strip(".") or None
    qual = f"{parent}.{name}" if parent else name

    signature = t.get("signature") or ""
    sig = (name + signature) if signature else name

    return Symbol(
        name=name, qualified_name=qual, kind=kind, language=language,
        file=path, line=line or 1, end_line=end_line or line or 1,
        parent=parent,
        visibility="private" if name.startswith("_") else None,
        signature=sig,
    ).finalize()
