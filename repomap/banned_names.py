"""Keep repository- and organisation-specific names out of RepoMap itself.

RepoMap is tested on real repositories, and their names, table prefixes and hostnames tend to leak into rules,
prompts, fixtures and docs, where they quietly tune the tool to one codebase. This check fails when one appears.

The built-in list is stored as SHA-256 digests, so the list itself does not put the names back into the repository.
A name is normalised before hashing: split into words at any non-alphanumeric character and at camelCase
boundaries, lower-cased, and joined, so ``Acme-Widgets``, ``ACME_WIDGETS_URL`` and ``acmeWidgets`` all contain
``acmewidgets``. Text is checked word by word, and runs of up to three adjacent words are joined and checked too.

Add names without committing them in plain text:

* ``REPOMAP_BANNED_NAMES="Acme Widgets,acme-internal"`` (environment, e.g. from a CI secret), or
* ``--names-file FILE`` (one name per line; keep the file untracked).

To add one to the built-in list, print its digest with ``python -m repomap.banned_names --hash "Acme Widgets"``.

    python -m repomap.banned_names [--root DIR] [--names-file FILE]      # exit 1 when a banned name is found
"""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

#: words of an identifier: "HTTPServerError" -> HTTP, Server, Error; "acme_widgets2" -> acme, widgets, 2
_WORD = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|[0-9]+")
MAX_WORDS = 3            # "unstructured custom object" is three words
MIN_LENGTH = 4           # shorter joined words are too common to ban

#: SHA-256 of normalised names: organisations, products and repositories RepoMap was evaluated on, and table-name
#: prefixes from one of those codebases. Print a digest with `--hash`; never add the plain name here.
BUILTIN_DIGESTS = frozenset({
    "316e517b088916c26ddf05ce88156a9a1cc47edfb56467ff0baac316299a24c2",
    "31a8e1699e4041743e90ec8136ae3a2638b1b203e84a3ad9db07edcba11b8272",
    "340bf79f7d625d1d71440123e418e3e377ec226ed745f778ec8c3d0dbcef0120",
    "37a66ab8a79fe46d5807f55ba50ea6212e9a9e1eb61df8a8fcdc0305dc109743",
    "4287f8ff867f4d3a0dcc1e3a22e0cda181c24db521f05036344e5926123a50df",
    "49a6a54178344b135e47db9061590b175177be30c25b17a00a1dcb9201ede302",
    "6ab5c67640a9b1f875050b158cdbb1d081ee76ff8e703279062ce8652a372332",
    "794d009eccd5cee2138fe3a14d55f584916a77435ac853068ea8f518a9d1fe95",
    "7a1128e4755dfb5cc293a469e4a5b87ad9f22bdb05dd98a79b9365c7c9a14055",
    "815620bcc1276eb170dab9838b2e7b56291e9edac9825eb10713bd4c48785696",
    "84692eeea365d7af67a5c804825e046e8de4487e4904bc97cbd7740ec964b979",
    "9e1d80b47a177fc629bef2b616263ad035670e7c896886bddbd8ca45782be97d",
    "a6d6655be8a437a2fe87ba211a5a4189a7375c71b9091b95afdcff4e64485b47",
    "c6b4b2bbb3ebebad02861ee4abba676eb06c42da5b74b6682c6c1e24a99d47e5",
    "c6fd89b5d3128e8e97206e75860c53cb366e60e22dc95efe4dca282a75cf704c",
    "cfbb6a8fa3b31af76d0053e5f9a71fa3cd0db4e2c74dca473e4f56b3ebb56109",
    "f36212b2829dedca5becd21ed5e497eb50a852ca4f3755bd8979f626e2444551",
    "fd631b54643eeffd19def031749b5e6c869380a69bca2aa00d634d8bf58447a7",
    "fff73c0b1eb31eec36048071c3d4032f107568c59c07061f3d591e6fc21d0790",
})

#: files never checked: this module (digests only) and binary or generated content
_SKIP_SUFFIXES = (".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".gz", ".whl", ".pyc", ".db", ".sqlite", ".woff", ".woff2")
_MAX_BYTES = 4_000_000


def normalize(name: str) -> str:
    return "".join(w.lower() for w in _WORD.findall(name))


def digest(name: str) -> str:
    return hashlib.sha256(normalize(name).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Hit:
    path: str
    line: int
    masked: str          # the matched name with its middle hidden, so a CI log does not repeat it

    def __str__(self) -> str:
        return f"{self.path}:{self.line}: banned name {self.masked}"


def _mask(word: str) -> str:
    return word[0] + "*" * (len(word) - 2) + word[-1] if len(word) > 2 else "*" * len(word)


def load_digests(extra_names: tuple[str, ...] = (), names_file: Path | None = None, env: dict | None = None) -> frozenset[str]:
    env = os.environ if env is None else env
    names = list(extra_names)
    names += [x for x in (env.get("REPOMAP_BANNED_NAMES") or "").split(",")]
    if names_file and Path(names_file).is_file():
        names += Path(names_file).read_text("utf-8").splitlines()
    return BUILTIN_DIGESTS | {digest(n) for n in names if normalize(n)}


def scan_text(text: str, digests: frozenset[str] | None = None, path: str = "<text>") -> list[Hit]:
    digests = load_digests() if digests is None else digests
    hits: list[Hit] = []
    for n, line in enumerate(text.splitlines(), 1):
        words = [w.lower() for w in _WORD.findall(line)]
        for i in range(len(words)):
            joined = ""
            for k in range(MAX_WORDS):
                if i + k >= len(words):
                    break
                joined += words[i + k]
                if len(joined) >= MIN_LENGTH and hashlib.sha256(joined.encode("utf-8")).hexdigest() in digests:
                    hits.append(Hit(path, n, _mask(joined)))
                    break
    return hits


def tracked_files(root: Path) -> list[Path]:
    try:
        out = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], capture_output=True, check=True).stdout
        return [root / p for p in out.decode("utf-8", "replace").split("\0") if p]
    except (OSError, subprocess.CalledProcessError):
        return [p for p in root.rglob("*") if p.is_file() and ".git" not in p.parts]


def scan_tree(root: Path, digests: frozenset[str] | None = None) -> list[Hit]:
    digests = load_digests() if digests is None else digests
    me = Path(__file__).resolve()
    hits: list[Hit] = []
    for p in tracked_files(root):
        if p.suffix.lower() in _SKIP_SUFFIXES or not p.is_file() or p.resolve() == me:
            continue
        data = p.read_bytes()
        if len(data) > _MAX_BYTES or b"\0" in data[:8192]:
            continue
        rel = p.relative_to(root).as_posix()
        hits += scan_text(rel + "\n" + data.decode("utf-8", "replace"), digests, rel)
    # the first "line" checked is the path itself; renumber so file lines stay correct
    return [Hit(h.path, h.line - 1, h.masked) if h.line > 1 else Hit(h.path, 0, h.masked) for h in hits]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m repomap.banned_names", description=__doc__.split("\n\n")[0])
    ap.add_argument("--root", type=Path, default=Path("."))
    ap.add_argument("--names-file", type=Path, default=None, help="extra names, one per line (keep it untracked)")
    ap.add_argument("--hash", nargs="+", metavar="NAME", help="print the digest of each name and exit")
    a = ap.parse_args(argv)
    if a.hash:
        for n in a.hash:
            print(f"{digest(n)}  {normalize(n)}")
        return 0
    hits = scan_tree(a.root.resolve(), load_digests(names_file=a.names_file))
    for h in hits:
        print(h)
    print(f"banned names: {len(hits)} found" if hits else "banned names: none found")
    return 1 if hits else 0


if __name__ == "__main__":
    raise SystemExit(main())
