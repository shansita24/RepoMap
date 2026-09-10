"""Language detection: extension, filename, and shebang based.

Returns a stable repomap language id (e.g. ``"typescript"``). Whether an
analyzer exists for that id is a separate question answered by the registry.
"""
from __future__ import annotations

import re
from pathlib import PurePosixPath

# repomap language id  ->  file extensions (lower-case, with dot)
_EXT: dict[str, tuple[str, ...]] = {
    "python":     (".py", ".pyi", ".pyw"),
    "javascript": (".js", ".jsx", ".mjs", ".cjs"),
    "typescript": (".ts", ".tsx", ".mts", ".cts"),
    "java":       (".java",),
    "go":         (".go",),
    "rust":       (".rs",),
    "c":          (".c", ".h"),
    "cpp":        (".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx", ".c++", ".h++"),
    "csharp":     (".cs",),
    "php":        (".php", ".php3", ".php4", ".php5", ".phtml"),
    # handled by the ctags breadth fallback when Universal Ctags is installed,
    # otherwise recorded as metadata-only (status=unsupported)
    "ruby":       (".rb", ".rake"),
    "kotlin":     (".kt", ".kts"),
    "swift":      (".swift",),
    "scala":      (".scala", ".sc"),
    "dart":       (".dart",),
    "lua":        (".lua",),
    "shell":      (".sh", ".bash", ".zsh", ".ksh"),
    "perl":       (".pl", ".pm"),
    "r":          (".r",),
    "objc":       (".m", ".mm"),
    "elixir":     (".ex", ".exs"),
    "erlang":     (".erl", ".hrl"),
    "haskell":    (".hs", ".lhs"),
    "clojure":    (".clj", ".cljs", ".cljc", ".edn"),
    "ocaml":      (".ml", ".mli"),
    "fsharp":     (".fs", ".fsi", ".fsx"),
    "groovy":     (".groovy", ".gradle"),
    "powershell": (".ps1", ".psm1", ".psd1"),
    "julia":      (".jl",),
    "fortran":    (".f", ".f90", ".f95", ".f03", ".for"),
    "zig":        (".zig",),
    "nim":        (".nim", ".nims"),
    "d":          (".d",),
    "ada":        (".adb", ".ads"),
    "tcl":        (".tcl",),
    "vim":        (".vim",),
    "verilog":    (".v", ".vh"),
    "systemverilog": (".sv", ".svh"),
    "vhdl":       (".vhd", ".vhdl"),
    "pascal":     (".pas", ".pp"),
    "cobol":      (".cob", ".cbl", ".cpy"),
    "scheme":     (".ss", ".sld"),
    "lisp":       (".lisp", ".lsp", ".cl"),
    "sml":        (".sml", ".sig"),
    "basic":      (".bas", ".vb"),
    "awk":        (".awk",),
    "elm":        (".elm",),
    "html":       (".html", ".htm"),
    "css":        (".css", ".scss", ".sass", ".less"),
    "json":       (".json", ".jsonc"),
    "yaml":       (".yaml", ".yml"),
    "toml":       (".toml",),
    "xml":        (".xml",),
    "markdown":   (".md", ".markdown", ".rst"),
    "sql":        (".sql",),
    "proto":      (".proto",),
    "make":       (".mk",),
    "dockerfile": (),
}

_FILENAME: dict[str, str] = {
    "dockerfile": "dockerfile",
    "makefile": "make",
    "gnumakefile": "make",
    "rakefile": "ruby",
    "gemfile": "ruby",
    "cmakelists.txt": "cmake",
    "go.mod": "gomod",
    "cargo.toml": "toml",
}

# Languages that are *code* we would analyze (have or could have an analyzer).
# Anything outside this set is treated as data/markup -> status "ignored",
# not "unsupported", so config files don't pollute parser-coverage numbers.
CODE_LANGUAGES: frozenset[str] = frozenset({
    "python", "javascript", "typescript", "java", "go", "rust",
    "c", "cpp", "csharp", "php",
    "ruby", "kotlin", "swift", "scala", "dart", "lua", "shell", "perl", "objc", "r",
    "elixir", "erlang", "haskell", "clojure", "ocaml", "fsharp", "groovy",
    "powershell", "julia", "fortran", "zig", "nim", "d", "ada", "tcl", "vim",
    "verilog", "systemverilog", "vhdl", "pascal", "cobol", "scheme", "lisp",
    "sml", "basic", "awk", "elm",
})

_SHEBANG = re.compile(rb"^#!\s*(?:/usr/bin/env\s+)?(\S+)")
_SHEBANG_MAP = {
    "python": "python", "python2": "python", "python3": "python",
    "node": "javascript", "nodejs": "javascript",
    "bash": "shell", "sh": "shell", "zsh": "shell", "dash": "shell",
    "ruby": "ruby", "perl": "perl", "php": "php", "lua": "lua",
    "Rscript": "r",
}

# Reverse index for O(1) extension lookup.
_EXT_INDEX: dict[str, str] = {
    ext: lang for lang, exts in _EXT.items() for ext in exts
}


def detect_language(path: str, head: bytes = b"") -> str | None:
    """Best-effort language id for *path*. *head* is the first few KB of the file."""
    p = PurePosixPath(path.replace("\\", "/"))
    name = p.name.lower()

    if name in _FILENAME:
        return _FILENAME[name]
    if name.startswith("dockerfile"):
        return "dockerfile"

    # Compound extensions like ".d.ts"
    if name.endswith(".d.ts"):
        return "typescript"

    suffix = p.suffix.lower()
    if suffix in _EXT_INDEX:
        return _EXT_INDEX[suffix]

    if head:
        m = _SHEBANG.match(head)
        if m:
            interp = m.group(1).decode("utf-8", "replace").rsplit("/", 1)[-1]
            if interp in _SHEBANG_MAP:
                return _SHEBANG_MAP[interp]

    return None


def looks_binary(head: bytes) -> bool:
    if b"\x00" in head:
        return True
    if not head:
        return False
    # crude: >30% non-text bytes
    text = bytes(range(9, 14)) + bytes(range(32, 127))
    nontext = sum(b not in text for b in head)
    return nontext / len(head) > 0.30
