"""A dependency-free reader for the subset of the SCIP protobuf we consume.

SCIP (https://github.com/sourcegraph/scip) has a small, stable schema. Rather
than take a hard dependency on ``protobuf`` and a generated ``scip_pb2`` (which
needs ``protoc`` at build time), this module decodes the handful of messages
RepoMap's precise layer needs, straight off the wire.

Only three wire types appear in SCIP: varint (0) and length-delimited (2), plus
packed-varint repeated fields (also encoded as length-delimited). A tiny encoder
is included so tests can round-trip without an external indexer.

Public API:
    parse_index(data: bytes) -> Index
"""
from __future__ import annotations

from dataclasses import dataclass, field

# ---------------------------------------------------------------------------
# wire codec
# ---------------------------------------------------------------------------


def _read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    result = shift = 0
    while True:
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, pos
        shift += 7


def _iter_fields(buf: bytes):
    """Yield ``(field_number, wire_type, value)`` for one message.

    ``value`` is an ``int`` for varints and ``bytes`` for length-delimited.
    """
    pos, n = 0, len(buf)
    while pos < n:
        key, pos = _read_varint(buf, pos)
        fnum, wtype = key >> 3, key & 7
        if wtype == 0:
            val, pos = _read_varint(buf, pos)
            yield fnum, 0, val
        elif wtype == 2:
            ln, pos = _read_varint(buf, pos)
            yield fnum, 2, buf[pos:pos + ln]
            pos += ln
        elif wtype == 5:            # fixed32 — unused by SCIP, skip
            pos += 4
        elif wtype == 1:            # fixed64 — unused by SCIP, skip
            pos += 8
        else:
            raise ValueError(f"unsupported wire type {wtype}")


def _packed_varints(buf: bytes) -> list[int]:
    out, pos, n = [], 0, len(buf)
    while pos < n:
        v, pos = _read_varint(buf, pos)
        out.append(v)
    return out


def _grouped(buf: bytes) -> dict[int, list]:
    g: dict[int, list] = {}
    for fnum, _wt, val in _iter_fields(buf):
        g.setdefault(fnum, []).append(val)
    return g


def _s(b: bytes) -> str:
    return b.decode("utf-8", "replace")


# ---------------------------------------------------------------------------
# minimal encoder (tests only)
# ---------------------------------------------------------------------------


def _enc_varint(v: int) -> bytes:
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _tag(fnum: int, wtype: int) -> bytes:
    return _enc_varint((fnum << 3) | wtype)


def enc_field_varint(fnum: int, v: int) -> bytes:
    return _tag(fnum, 0) + _enc_varint(v)


def enc_field_bytes(fnum: int, v: bytes) -> bytes:
    return _tag(fnum, 2) + _enc_varint(len(v)) + v


def enc_field_str(fnum: int, v: str) -> bytes:
    return enc_field_bytes(fnum, v.encode("utf-8"))


def enc_packed_varints(fnum: int, vals: list[int]) -> bytes:
    body = b"".join(_enc_varint(v) for v in vals)
    return enc_field_bytes(fnum, body)


# ---------------------------------------------------------------------------
# SCIP messages (only the fields we use)
# ---------------------------------------------------------------------------

# SymbolRole bitset
ROLE_DEFINITION = 0x1
ROLE_IMPORT = 0x2
ROLE_WRITE = 0x4
ROLE_READ = 0x8
ROLE_GENERATED = 0x10
ROLE_TEST = 0x20
ROLE_FORWARD_DEFINITION = 0x40

# SymbolInformation.Kind — a subset, mapped to RepoMap IR kinds
_KIND_NAMES = {
    6: "class", 7: "constant", 9: "constructor", 12: "enum", 13: "field",
    17: "function", 21: "interface", 26: "method", 28: "namespace",
    31: "package", 39: "struct", 43: "trait", 46: "type_alias", 47: "variable",
    61: "module", 51: "property", 54: "record",
}


@dataclass
class Occurrence:
    range: list[int] = field(default_factory=list)
    symbol: str = ""
    symbol_roles: int = 0
    enclosing_range: list[int] = field(default_factory=list)

    @property
    def start_line(self) -> int:
        return self.range[0] if self.range else 0

    def is_definition(self) -> bool:
        return bool(self.symbol_roles & ROLE_DEFINITION)

    def is_import(self) -> bool:
        return bool(self.symbol_roles & ROLE_IMPORT)


@dataclass
class SymbolInformation:
    symbol: str = ""
    kind: int = 0
    display_name: str = ""
    documentation: list[str] = field(default_factory=list)

    @property
    def ir_kind(self) -> str | None:
        return _KIND_NAMES.get(self.kind)


@dataclass
class Document:
    relative_path: str = ""
    language: str = ""
    occurrences: list[Occurrence] = field(default_factory=list)
    symbols: list[SymbolInformation] = field(default_factory=list)


@dataclass
class Index:
    project_root: str = ""
    tool_name: str = ""
    documents: list[Document] = field(default_factory=list)
    external_symbols: list[SymbolInformation] = field(default_factory=list)


def _parse_occurrence(buf: bytes) -> Occurrence:
    g = _grouped(buf)
    occ = Occurrence()
    if 1 in g:
        occ.range = _packed_varints(g[1][-1]) if isinstance(g[1][-1], bytes) else list(g[1])
    if 2 in g:
        occ.symbol = _s(g[2][-1])
    if 3 in g:
        occ.symbol_roles = g[3][-1]
    if 9 in g:
        occ.enclosing_range = (_packed_varints(g[9][-1])
                               if isinstance(g[9][-1], bytes) else list(g[9]))
    return occ


def _parse_symbol_information(buf: bytes) -> SymbolInformation:
    g = _grouped(buf)
    si = SymbolInformation()
    if 1 in g:
        si.symbol = _s(g[1][-1])
    if 3 in g:
        si.documentation = [_s(x) for x in g[3] if isinstance(x, bytes)]
    if 5 in g:
        si.kind = g[5][-1]
    if 6 in g:
        si.display_name = _s(g[6][-1])
    return si


def _parse_document(buf: bytes) -> Document:
    g = _grouped(buf)
    doc = Document()
    if 1 in g:
        doc.relative_path = _s(g[1][-1])
    if 4 in g:
        doc.language = _s(g[4][-1])
    for raw in g.get(2, []):
        doc.occurrences.append(_parse_occurrence(raw))
    for raw in g.get(3, []):
        doc.symbols.append(_parse_symbol_information(raw))
    return doc


def _parse_metadata(buf: bytes) -> tuple[str, str]:
    g = _grouped(buf)
    root = _s(g[3][-1]) if 3 in g else ""
    tool = ""
    if 2 in g:
        tg = _grouped(g[2][-1])
        tool = _s(tg[1][-1]) if 1 in tg else ""
    return root, tool


def parse_index(data: bytes) -> Index:
    g = _grouped(data)
    idx = Index()
    if 1 in g:
        idx.project_root, idx.tool_name = _parse_metadata(g[1][-1])
    for raw in g.get(2, []):
        idx.documents.append(_parse_document(raw))
    for raw in g.get(3, []):
        idx.external_symbols.append(_parse_symbol_information(raw))
    return idx


# ---------------------------------------------------------------------------
# SCIP symbol-string -> dotted qualified name
# ---------------------------------------------------------------------------


def descriptor_name(symbol: str) -> str | None:
    """Best-effort dotted name from a SCIP symbol string.

    ``scip-python python . pkg 1.0 foo/Bar#baz().`` -> ``foo.Bar.baz``
    ``local 4``                                     -> ``None``
    """
    if not symbol or symbol.startswith("local "):
        return None
    # symbol := scheme ' ' manager ' ' name ' ' version ' ' descriptors
    parts = symbol.split(" ", 4)
    if len(parts) < 5:
        return None
    descriptors = parts[4]
    out: list[str] = []
    tok = ""
    i, n = 0, len(descriptors)
    while i < n:
        c = descriptors[i]
        if c == "`":                      # backtick-quoted identifier
            j = descriptors.find("`", i + 1)
            if j == -1:
                break
            tok += descriptors[i + 1:j]
            i = j + 1
            continue
        if c in "#/.:!":                   # descriptor terminators
            if tok:
                out.append(tok)
                tok = ""
            i += 1
            continue
        if c == "(":                       # method/param — skip to ')'
            j = descriptors.find(")", i)
            i = (j + 1) if j != -1 else n
            continue
        if c in "[]":
            i += 1
            continue
        tok += c
        i += 1
    if tok:
        out.append(tok)
    return ".".join(out) or None
