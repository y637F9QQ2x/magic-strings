"""Decoding of C strings read from a binary: NUL-terminated, size-capped, strict."""

from __future__ import annotations

import codecs
from dataclasses import dataclass
from types import MappingProxyType
from typing import Union

from .bytereader import ByteReader
from .errors import ParseError

__all__ = [
    "DEFAULT_MAX_CHARS",
    "ENCODINGS",
    "MAX_CHARS_LIMIT",
    "MAX_RAW_BYTES",
    "DecodedString",
    "decode_c_string",
    "guess_utf16_encoding",
    "guess_utf32_encoding",
    "max_bytes_for",
    "normalize_encoding",
]

#: Encodings :func:`decode_c_string` understands, in canonical spelling.
ENCODINGS: tuple[str, ...] = ("ascii", "latin-1", "utf-8", "utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be")

#: Largest raw input accepted.
MAX_RAW_BYTES = 1 << 20
#: Largest ``max_chars`` value accepted.
MAX_CHARS_LIMIT = 1 << 16
DEFAULT_MAX_CHARS = 1024

_UNIT_BYTES = MappingProxyType(
    {
        "ascii": 1,
        "latin-1": 1,
        "utf-8": 1,
        "utf-16-le": 2,
        "utf-16-be": 2,
        "utf-32-le": 4,
        "utf-32-be": 4,
    }
)
# Code units one character can occupy (UTF-8 bytes, UTF-16 surrogate pairs).
_UNITS_PER_CHAR = MappingProxyType(
    {
        "ascii": 1,
        "latin-1": 1,
        "utf-8": 4,
        "utf-16-le": 2,
        "utf-16-be": 2,
        "utf-32-le": 1,
        "utf-32-be": 1,
    }
)
_ALIASES = MappingProxyType(
    {
        "ascii": "ascii",
        "us-ascii": "ascii",
        "latin-1": "latin-1",
        "latin1": "latin-1",
        "iso-8859-1": "latin-1",
        "iso8859-1": "latin-1",
        "utf-8": "utf-8",
        "utf8": "utf-8",
        "utf-16-le": "utf-16-le",
        "utf-16le": "utf-16-le",
        "utf16-le": "utf-16-le",
        "utf16le": "utf-16-le",
        "utf-16-be": "utf-16-be",
        "utf-16be": "utf-16-be",
        "utf16-be": "utf-16-be",
        "utf16be": "utf-16-be",
        "utf-32-le": "utf-32-le",
        "utf-32le": "utf-32-le",
        "utf32-le": "utf-32-le",
        "utf32le": "utf-32-le",
        "utf-32-be": "utf-32-be",
        "utf-32be": "utf-32-be",
        "utf32-be": "utf-32-be",
        "utf32be": "utf-32-be",
    }
)
_BOM_ENCODINGS = frozenset({"utf-8", "utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"})

BytesLike = Union[bytes, bytearray, memoryview]


@dataclass(frozen=True)
class DecodedString:
    """Result of :func:`decode_c_string`.

    ``terminated`` is true when a NUL terminator was found. ``complete`` is
    false when the text was cut at ``max_chars`` or the input ended in the
    middle of a character, i.e. when ``text`` may be a prefix of the string.
    """

    text: str
    terminated: bool
    complete: bool


def normalize_encoding(encoding: object) -> str:
    """Canonical spelling of ``encoding`` (one of :data:`ENCODINGS`)."""
    if not isinstance(encoding, str):
        raise ParseError("encoding must be a string")
    key = encoding.strip().lower().replace("_", "-")
    if key not in _ALIASES:
        raise ParseError(f"unsupported encoding {encoding[:40]!r}")
    return _ALIASES[key]


def _check_max_chars(max_chars: object) -> int:
    if isinstance(max_chars, bool) or not isinstance(max_chars, int):
        raise ParseError("max_chars must be an integer")
    if not 1 <= max_chars <= MAX_CHARS_LIMIT:
        raise ParseError(f"max_chars must be between 1 and {MAX_CHARS_LIMIT}")
    return max_chars


def max_bytes_for(encoding: str, max_chars: int) -> int:
    """Bytes worth reading to decode ``max_chars`` characters (plus BOM and terminator)."""
    enc = normalize_encoding(encoding)
    limit = _check_max_chars(max_chars)
    unit = _UNIT_BYTES[enc]
    return (limit * _UNITS_PER_CHAR[enc] + 2) * unit


def decode_c_string(
    raw: BytesLike,
    encoding: str,
    *,
    max_chars: int = DEFAULT_MAX_CHARS,
    strict: bool = True,
) -> DecodedString:
    """Decode the C string at the start of ``raw``.

    Decoding stops at the first NUL code unit, after ``max_chars``
    characters, or at the end of the input. A leading byte order mark is
    dropped. With ``strict`` (the default) invalid or truncated data raises
    :class:`ParseError`; otherwise it is replaced with U+FFFD.
    """
    enc = normalize_encoding(encoding)
    limit = _check_max_chars(max_chars)
    reader = ByteReader(raw, max_size=MAX_RAW_BYTES)
    unit = _UNIT_BYTES[enc]
    max_units = limit * _UNITS_PER_CHAR[enc] + (1 if enc in _BOM_ENCODINGS else 0)
    body, terminated = reader.read_units_until_zero(unit, max_units)
    if not terminated and reader.remaining >= unit and reader.peek(unit) == bytes(unit):
        # The terminator sits right after the last unit we were allowed to read.
        reader.skip(unit)
        terminated = True
    leftover = reader.remaining
    cut_by_limit = not terminated and leftover >= unit
    partial_tail = not terminated and 0 < leftover < unit
    if partial_tail and strict:
        raise ParseError(f"input ends inside a {unit}-byte code unit")
    decoder = codecs.getincrementaldecoder(enc)(errors="strict" if strict else "replace")
    try:
        text = decoder.decode(body, final=not cut_by_limit)
    except UnicodeDecodeError as exc:
        raise ParseError(f"invalid {enc} data at byte {exc.start}: {exc.reason}") from None
    if enc in _BOM_ENCODINGS and text.startswith("\ufeff"):
        text = text[1:]
    complete = not cut_by_limit and not partial_tail
    if len(text) > limit:
        text = text[:limit]
        complete = False
    return DecodedString(text, terminated, complete)


def guess_utf16_encoding(raw: BytesLike, *, big_endian: bool = False) -> str:
    """Byte order of UTF-16 text: BOM first, then the position of zero bytes.

    Mostly-ASCII UTF-16LE text has its zero bytes at odd offsets. Without a
    usable signal the view's byte order (``big_endian``) decides.
    """
    data = bytes(raw[:512])
    if data[:2] == b"\xff\xfe":
        return "utf-16-le"
    if data[:2] == b"\xfe\xff":
        return "utf-16-be"
    usable = len(data) - (len(data) % 2)
    even_zero = data[0:usable:2].count(0)
    odd_zero = data[1:usable:2].count(0)
    if odd_zero > even_zero:
        return "utf-16-le"
    if even_zero > odd_zero:
        return "utf-16-be"
    return "utf-16-be" if big_endian else "utf-16-le"


def guess_utf32_encoding(raw: BytesLike, *, big_endian: bool = False) -> str:
    """Byte order of UTF-32 text: BOM first, then the layout of the first unit."""
    data = bytes(raw[:4])
    if data == b"\xff\xfe\x00\x00":
        return "utf-32-le"
    if data == b"\x00\x00\xfe\xff":
        return "utf-32-be"
    if len(data) == 4:
        if data[0] != 0 and data[2:] == b"\x00\x00":
            return "utf-32-le"
        if data[3] != 0 and data[:2] == b"\x00\x00":
            return "utf-32-be"
    return "utf-32-be" if big_endian else "utf-32-le"
