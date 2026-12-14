"""Settings from a local env file, so a token such as CLAUDE_CODE_OAUTH_TOKEN can live in a file instead of the shell.

Read, in this order (a variable already set in the environment always wins, and an earlier file wins over a later one):

1. the file named by REPOMAP_ENV_FILE;
2. `.env.local`, then `.env`, at the root of RepoMap's own source checkout (both are gitignored there);
3. `~/.repomap/.env`.

Never the repository being scanned: a pull request could add a `.env` there, and settings such as REPOMAP_CLAUDE_BIN choose
which program runs. Values are never printed; a file other users can read is reported so it can be fixed with `chmod 600`.
"""
from __future__ import annotations

import os
import re
import stat
import sys
from pathlib import Path

_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$")


def candidates(env=None) -> list[Path]:
    env = os.environ if env is None else env
    out = []
    if env.get("REPOMAP_ENV_FILE"):
        out.append(Path(env["REPOMAP_ENV_FILE"]).expanduser())
    root = Path(__file__).resolve().parent.parent
    if (root / "pyproject.toml").is_file() and (root / "repomap" / "localenv.py").is_file():
        out += [root / ".env.local", root / ".env"]
    out.append(Path.home() / ".repomap" / ".env")
    return out


def parse(text: str) -> dict[str, str]:
    values = {}
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = _LINE.match(line)
        if not m:
            continue
        key, value = m.groups()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        elif " #" in value:
            value = value.split(" #", 1)[0].rstrip()
        values[key] = value
    return values


def load(env=None, err=sys.stderr) -> list[Path]:
    """Set what the env files define and the environment does not. Returns the files that were read."""
    env = os.environ if env is None else env
    read = []
    for path in candidates(env):
        if not path.is_file():
            continue
        try:
            values = parse(path.read_text("utf-8"))
        except OSError as e:
            print(f"repomap: could not read {path}: {e.strerror}", file=err)
            continue
        read.append(path)
        if os.name == "posix" and stat.S_IMODE(path.stat().st_mode) & 0o077:
            print(f"repomap: {path} can be read by other users; run: chmod 600 {path}", file=err)
        for key, value in values.items():
            if value and key not in env:
                env[key] = value
    return read
