"""Up-front scan triage — decide *which* files are analysed before reading any.

``build_plan`` classifies every discovered path into

* ``analyze``  — a real source file with an analyzer, within the size budget
* ``skip``     — deliberately excluded (vendored / generated / minified /
                 lockfile / binary extension / too large); recorded, never read
* ignore-as-stub — known but not code we parse (data, markup, no language)

The decision uses only the path and **one ``stat()`` per file**. No file is
opened here except a <=256-byte shebang peek for extension-less candidates.
The pipeline (``core.analyze_repo``) then executes the plan verbatim, so the
set of files that are read / hashed / parsed is fixed and auditable up front
(`repomap plan <repo>`).
"""
from __future__ import annotations

import stat as _stat
from dataclasses import dataclass, field
from pathlib import Path

from .analyzers.registry import get_analyzer
from .languages import CODE_LANGUAGES, detect_language

#: default per-file ceiling for something we would otherwise parse (KiB * 1024).
DEFAULT_MAX_BYTES = 1_500_000

#: directory names whose entire contents are third-party / build output.
#: ``discovery`` already drops the most common ones (node_modules, .venv, …);
#: this catches the rest and is also applied to the ``os.walk`` fallback.
VENDOR_DIRS = frozenset({
    "vendor", "vendored", "third_party", "third-party", "thirdparty",
    "bower_components", "jspm_packages", "Pods", "Carthage", "Godeps",
    ".gradle", ".terraform", ".serverless",
    ".next", ".nuxt", ".svelte-kit", ".angular", ".output", ".parcel-cache",
})

#: exact filenames that are machine-generated dependency lockfiles.
LOCKFILES = frozenset({
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
    "poetry.lock", "Pipfile.lock", "pdm.lock", "uv.lock",
    "Cargo.lock", "composer.lock", "Gemfile.lock", "go.sum", "flake.lock",
    "packages.lock.json", "mix.lock",
})

#: filename suffixes that mark generated / minified output.
GENERATED_SUFFIXES = (
    ".min.js", ".min.mjs", ".min.cjs", ".min.css", "-min.js", "-min.css",
    ".bundle.js", ".bundle.css", ".map",
    "_pb2.py", "_pb2_grpc.py", ".pb.go", ".pb.cc", ".pb.h", "_pb.js", "_pb.ts",
    ".g.dart", ".freezed.dart", ".g.cs", ".designer.cs",
    ".generated.cs", ".generated.go", "_generated.go",
    ".generated.ts", ".generated.js",
)

#: extensions we will never open (binary, opaque, or plainly not source).
BINARY_EXT = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".tif", ".tiff",
    ".svg", ".psd", ".ai", ".eps",
    ".mp3", ".mp4", ".m4a", ".wav", ".flac", ".ogg", ".avi", ".mov", ".mkv",
    ".webm", ".wmv",
    ".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".zst", ".7z", ".rar",
    ".jar", ".war", ".ear", ".whl", ".egg", ".apk", ".aar", ".dmg", ".iso",
    ".deb", ".rpm", ".nupkg",
    ".class", ".pyc", ".pyo", ".o", ".a", ".obj", ".lib", ".so", ".dylib",
    ".dll", ".exe", ".bin", ".wasm", ".node", ".pdb",
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".odt",
    ".db", ".sqlite", ".sqlite3", ".mo", ".dat", ".parquet", ".pkl", ".pickle",
    ".npy", ".npz", ".h5", ".hdf5", ".onnx", ".pt", ".pth", ".bin",
})


@dataclass
class PlannedFile:
    """A file that will be read and parsed."""
    path: str
    language: str
    analyzer_name: str
    size: int
    mtime_ns: int


@dataclass
class Stub:
    """A file recorded without being read."""
    path: str
    language: str | None
    status: str            # "unsupported" | "ignored" | "skipped"
    reason: str            # machine-readable triage reason
    size: int = 0


@dataclass
class ScanPlan:
    analyze: list[PlannedFile] = field(default_factory=list)
    stubs: list[Stub] = field(default_factory=list)
    reasons: dict[str, int] = field(default_factory=dict)

    def _stub(self, path, language, status, reason, size=0):
        self.stubs.append(Stub(path, language, status, reason, size))
        self.reasons[reason] = self.reasons.get(reason, 0) + 1

    # -- reporting ---------------------------------------------------------
    def summary(self) -> dict:
        return {
            "files_discovered": len(self.analyze) + len(self.stubs),
            "to_analyze": len(self.analyze),
            "stubbed": len(self.stubs),
            "skipped": sum(s.status == "skipped" for s in self.stubs),
            "unsupported": sum(s.status == "unsupported" for s in self.stubs),
            "ignored": sum(s.status == "ignored" for s in self.stubs),
            "reasons": dict(sorted(self.reasons.items(),
                                   key=lambda kv: -kv[1])),
        }


def _ext(name_lower: str) -> str:
    dot = name_lower.rfind(".")
    return name_lower[dot:] if dot > 0 else ""


def _shebang_language(path: Path) -> str | None:
    """Peek at most 256 bytes — only for files with no extension / filename hit."""
    try:
        with path.open("rb") as fh:
            head = fh.read(256)
    except OSError:
        return None
    if b"\x00" in head:
        return "\x00binary"          # sentinel: skip as binary
    from .languages import detect_language as _dl
    return _dl(path.name, head)


def build_plan(
    root: Path,
    rel_paths: list[Path],
    *,
    extra_ignores: tuple[str, ...] = (),
    max_bytes: int = DEFAULT_MAX_BYTES,
    include_vendored: bool = False,
) -> ScanPlan:
    root = Path(root)
    plan = ScanPlan()
    vendor = VENDOR_DIRS | set(extra_ignores)

    for rel in rel_paths:
        rel_s = rel.as_posix() if isinstance(rel, Path) else str(rel).replace("\\", "/")
        segs = rel_s.split("/")
        name = segs[-1]
        low = name.lower()

        # 1. inside a vendored / build-output directory
        if not include_vendored and any(seg in vendor for seg in segs[:-1]):
            plan._stub(rel_s, None, "skipped", "vendored-dir")
            continue
        # 2. dependency lockfile
        if name in LOCKFILES:
            plan._stub(rel_s, None, "skipped", "lockfile")
            continue
        # 3. generated / minified output (by suffix)
        if low.endswith(GENERATED_SUFFIXES):
            plan._stub(rel_s, None, "skipped", "generated")
            continue
        # 4. binary / opaque by extension — decided without a stat
        ext = _ext(low)
        if ext in BINARY_EXT:
            plan._stub(rel_s, None, "skipped", "binary-ext")
            continue

        abs_p = root / rel_s
        try:
            st = abs_p.stat()
        except OSError:
            plan._stub(rel_s, None, "skipped", "stat-error")
            continue
        if not _stat.S_ISREG(st.st_mode):
            continue
        size, mtime_ns = st.st_size, st.st_mtime_ns

        # 5. language + analyzer
        language = detect_language(rel_s)
        if language is None and "." not in name:
            language = _shebang_language(abs_p)
            if language == "\x00binary":
                plan._stub(rel_s, None, "skipped", "binary-sniff", size)
                continue

        analyzer = get_analyzer(language)
        if analyzer is None:
            if language in CODE_LANGUAGES:
                # code in a language we don't parse yet — keep as metadata
                plan._stub(rel_s, language, "unsupported", "no-analyzer", size)
            else:
                # data / markup / config / unknown — kept for the security
                # layer's manifest + secret scan, never parsed
                plan._stub(rel_s, language, "ignored", "not-code", size)
            continue

        # 6. size budget (only for files we would actually parse).
        # Empty files are kept — they parse instantly and an empty
        # ``__init__.py`` is a meaningful Python package marker.
        if size > max_bytes:
            plan._stub(rel_s, language, "skipped", "too-large", size)
            continue

        plan.analyze.append(
            PlannedFile(rel_s, language, analyzer.name, size, mtime_ns))

    return plan
