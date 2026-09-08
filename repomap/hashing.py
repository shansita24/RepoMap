"""Content hashing used as the cache key for each file."""
from __future__ import annotations

import hashlib
from pathlib import Path


def sha256_file(path: Path, _bufsize: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(_bufsize):
            h.update(chunk)
    return h.hexdigest()
