from __future__ import annotations

import pytest

from magic_strings.core import textdecode
from magic_strings.core.errors import ParseError
from magic_strings.core.textdecode import (
    ENCODINGS,
    DecodedString,
    decode_c_string,
    guess_utf16_encoding,
    guess_utf32_encoding,
    max_bytes_for,
    normalize_encoding,
)

# Worked out by hand from the UTF-8 bit layout defined in RFC 3629 section 3
# (one, two, three and four byte sequences).
UTF8_VECTORS = [
    ("41 C3 A9 E2 82 AC F0 9D 84 9E", "Aé€\U0001d11e"),
    ("D0 96 C3 9F", "\u0416ß"),
    ("E5 90 8D", "\u540d"),
    ("EF BB BF E2 82 AC", "€"),  # with a byte order mark, which is dropped
]


@pytest.mark.parametrize("hex_bytes,expected", UTF8_VECTORS)
def test_utf8_known_answer_vectors(hex_bytes, expected):
    assert decode_c_string(bytes.fromhex(hex_bytes), "utf-8") == DecodedString(expected, False, True)


def test_utf16_surrogate_pair_and_utf32():
    # U+1D11E as a UTF-16 surrogate pair (RFC 2781 section 2.1 algorithm):
    # 0x1D11E - 0x10000 = 0xD11E; 0xD800 + (0xD11E >> 10) = 0xD834; 0xDC00 + (0xD11E & 0x3FF) = 0xDD1E.
    assert decode_c_string(bytes.fromhex("D834DD1E"), "utf-16-be").text == "\U0001d11e"
    assert decode_c_string(bytes.fromhex("34D81EDD"), "utf-16-le").text == "\U0001d11e"
    assert decode_c_string(bytes.fromhex("0001D11E"), "utf-32-be").text == "\U0001d11e"
    assert decode_c_string(bytes.fromhex("1ED10100"), "utf-32-le").text == "\U0001d11e"


def test_nul_terminator():
    assert decode_c_string(b"parse\x00junk", "ascii") == DecodedString("parse", True, True)
    assert decode_c_string("hi".encode("utf-16-le") + b"\x00\x00rest", "utf-16-le") == DecodedString("hi", True, True)
    assert decode_c_string("hi".encode("utf-32-be") + bytes(4), "utf-32-be") == DecodedString("hi", True, True)
    assert decode_c_string(b"\x00abc", "latin-1") == DecodedString("", True, True)


def test_misaligned_zero_bytes_are_not_terminators_in_utf16():
    raw = "ĀA".encode("utf-16-be")  # 01 00 00 41: zero pair at offset 1
    assert decode_c_string(raw, "utf-16-be").text == "ĀA"


def test_byte_order_marks_are_dropped():
    assert decode_c_string(b"\xff\xfeh\x00i\x00", "utf-16-le").text == "hi"
    assert decode_c_string(b"\xfe\xff\x00h\x00i", "utf-16-be").text == "hi"
    assert decode_c_string(b"\xef\xbb\xbfhi", "utf-8").text == "hi"
    assert decode_c_string(b"\xef\xbb\xbfhi", "latin-1").text == "ï»¿hi"


@pytest.mark.parametrize(
    "raw,encoding",
    [
        (b"caf\xc3", "utf-8"),  # truncated two-byte sequence
        (b"\xc0\xaf", "utf-8"),  # overlong encoding
        (b"\xed\xa0\x80", "utf-8"),  # encoded surrogate
        (b"\xff", "utf-8"),
        (b"\x80abc", "ascii"),
        (b"\x00\xd8\x41\x00", "utf-16-le"),  # lone high surrogate
        (b"\x00\xdc", "utf-16-le"),  # lone low surrogate
        (b"\x41\x00\x42", "utf-16-le"),  # ends inside a code unit
        (b"\x00\x00\x11\x00", "utf-32-le"),  # beyond U+10FFFF
        (b"\x41\x00\x00", "utf-32-le"),  # ends inside a code unit
    ],
)
def test_invalid_data_raises_in_strict_mode(raw, encoding):
    with pytest.raises(ParseError):
        decode_c_string(raw, encoding)


def test_replace_mode_never_raises_for_bad_data():
    assert decode_c_string(b"caf\xc3", "utf-8", strict=False).text == "caf\ufffd"
    assert decode_c_string(b"\x80abc", "ascii", strict=False).text == "\ufffdabc"
    assert decode_c_string(b"\x41\x00\x42", "utf-16-le", strict=False) == DecodedString("A", False, False)


def test_max_chars_cuts_and_marks_incomplete():
    assert decode_c_string(b"abcdef", "ascii", max_chars=3) == DecodedString("abc", False, False)
    assert decode_c_string(b"abc", "ascii", max_chars=3) == DecodedString("abc", False, True)
    assert decode_c_string(b"abc\x00", "ascii", max_chars=3) == DecodedString("abc", True, True)
    # Cutting inside a multi-byte sequence is not an error.
    raw = "\u65e5\u672c\u8a9e".encode("utf-8")
    result = decode_c_string(raw, "utf-8", max_chars=1)
    assert result.text == "\u65e5" and not result.complete
    assert decode_c_string(("x" * 100).encode("utf-16-le"), "utf-16-le", max_chars=10).text == "x" * 10


@pytest.mark.parametrize("max_chars", [0, -1, textdecode.MAX_CHARS_LIMIT + 1, 1.5, True, "10"])
def test_max_chars_is_validated(max_chars):
    with pytest.raises(ParseError):
        decode_c_string(b"abc", "ascii", max_chars=max_chars)


def test_input_size_limit():
    with pytest.raises(ParseError):
        decode_c_string(bytes(textdecode.MAX_RAW_BYTES + 1), "ascii")


@pytest.mark.parametrize("raw", ["text", None, 5])
def test_input_type_is_validated(raw):
    with pytest.raises(ParseError):
        decode_c_string(raw, "ascii")  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "alias,canonical",
    [
        ("UTF8", "utf-8"),
        ("utf_16_le", "utf-16-le"),
        ("UTF-16BE", "utf-16-be"),
        ("latin1", "latin-1"),
        ("ISO-8859-1", "latin-1"),
        ("us-ascii", "ascii"),
        (" utf-32le ", "utf-32-le"),
    ],
)
def test_encoding_aliases(alias, canonical):
    assert normalize_encoding(alias) == canonical
    assert canonical in ENCODINGS


@pytest.mark.parametrize("encoding", ["utf-16", "cp1252", "", None, 8])
def test_unsupported_encodings(encoding):
    with pytest.raises(ParseError):
        decode_c_string(b"abc", encoding)  # type: ignore[arg-type]


def test_guess_utf16_encoding():
    assert guess_utf16_encoding(b"\xff\xfeA\x00") == "utf-16-le"
    assert guess_utf16_encoding(b"\xfe\xff\x00A") == "utf-16-be"
    assert guess_utf16_encoding("hello".encode("utf-16-le")) == "utf-16-le"
    assert guess_utf16_encoding("hello".encode("utf-16-be")) == "utf-16-be"
    assert guess_utf16_encoding(b"") == "utf-16-le"
    assert guess_utf16_encoding(b"", big_endian=True) == "utf-16-be"
    assert guess_utf16_encoding("\u65e5\u672c".encode("utf-16-be"), big_endian=True) == "utf-16-be"
    assert guess_utf16_encoding(memoryview(b"h\x00i\x00")) == "utf-16-le"


def test_guess_utf32_encoding():
    assert guess_utf32_encoding(b"\xff\xfe\x00\x00") == "utf-32-le"
    assert guess_utf32_encoding(b"\x00\x00\xfe\xff") == "utf-32-be"
    assert guess_utf32_encoding("A".encode("utf-32-le")) == "utf-32-le"
    assert guess_utf32_encoding("A".encode("utf-32-be")) == "utf-32-be"
    assert guess_utf32_encoding(b"\x00\x00") == "utf-32-le"
    assert guess_utf32_encoding(b"\x00\x00", big_endian=True) == "utf-32-be"


def test_max_bytes_for():
    assert max_bytes_for("ascii", 10) == 12
    assert max_bytes_for("utf-8", 10) == 42
    assert max_bytes_for("utf-16-le", 10) == 44
    assert max_bytes_for("utf-32-be", 10) == 48
    with pytest.raises(ParseError):
        max_bytes_for("utf-8", 0)
