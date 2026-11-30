from __future__ import annotations

import pytest

from magic_strings.core.bytereader import ByteReader
from magic_strings.core.errors import ParseError


def test_integers_little_and_big_endian():
    reader = ByteReader(bytes.fromhex("01 0203 04050607 08090a0b0c0d0e0f"))
    assert reader.u8() == 0x01
    assert reader.u16() == 0x0302
    assert reader.u32() == 0x07060504
    assert reader.u64() == 0x0F0E0D0C0B0A0908
    assert reader.at_end() and reader.remaining == 0
    reader.seek(1)
    assert reader.u16(big_endian=True) == 0x0203
    assert reader.u32(big_endian=True) == 0x04050607
    assert reader.u64(big_endian=True) == 0x08090A0B0C0D0E0F


def test_read_peek_skip_seek():
    reader = ByteReader(b"abcdef")
    assert reader.size == 6
    assert reader.peek(2) == b"ab" and reader.offset == 0
    assert reader.read(3) == b"abc" and reader.offset == 3
    reader.skip(1)
    assert reader.read(0) == b""
    assert reader.read(2) == b"ef"
    reader.seek(6)
    assert reader.at_end()
    reader.seek(0)
    assert reader.remaining == 6


@pytest.mark.parametrize(
    "operation",
    [
        lambda r: r.read(7),
        lambda r: r.peek(7),
        lambda r: r.skip(7),
        lambda r: r.seek(7),
        lambda r: r.read(-1),
        lambda r: r.seek(-1),
        lambda r: r.read(1.5),
        lambda r: r.read(True),
        lambda r: r.seek("1"),
        lambda r: r.u64(),
    ],
)
def test_out_of_bounds_and_bad_arguments_raise_parse_error(operation):
    reader = ByteReader(b"abcdef")
    reader.skip(0)
    with pytest.raises(ParseError):
        operation(reader)
    assert reader.offset == 0


def test_failed_reads_leave_the_position_unchanged():
    reader = ByteReader(b"\x01\x02\x03")
    reader.u8()
    with pytest.raises(ParseError):
        reader.u32()
    assert reader.offset == 1
    assert reader.u16() == 0x0302


def test_accepts_bytearray_and_memoryview_and_copies_them():
    source = bytearray(b"xyz")
    reader = ByteReader(source)
    source[0] = 0
    assert reader.read(3) == b"xyz"
    assert ByteReader(memoryview(b"abc")[1:]).read(2) == b"bc"


@pytest.mark.parametrize("data", ["text", None, 5, [1, 2]])
def test_rejects_non_bytes(data):
    with pytest.raises(ParseError):
        ByteReader(data)  # type: ignore[arg-type]


def test_size_limit():
    with pytest.raises(ParseError):
        ByteReader(b"12345", max_size=4)
    with pytest.raises(ParseError):
        ByteReader(memoryview(b"12345"), max_size=4)
    with pytest.raises(ParseError):
        ByteReader(b"", max_size=-1)
    assert ByteReader(b"1234", max_size=4).size == 4


def test_units_until_zero_bytes():
    reader = ByteReader(b"abc\x00def")
    assert reader.read_units_until_zero(1, 100) == (b"abc", True)
    assert reader.offset == 4
    assert reader.read_units_until_zero(1, 100) == (b"def", False)
    assert reader.at_end()


def test_units_until_zero_respects_alignment():
    # The zero pair at offset 1 straddles two UTF-16 units and is not a terminator.
    data = b"\x41\x00\x00\x42\x00\x00"
    reader = ByteReader(data)
    assert reader.read_units_until_zero(2, 100) == (b"\x41\x00\x00\x42", True)
    assert reader.at_end()
    wide = ByteReader(b"\x41\x00\x00\x00\x00\x00\x00\x00")
    assert wide.read_units_until_zero(4, 100) == (b"\x41\x00\x00\x00", True)


def test_units_until_zero_limit_and_partial_unit():
    reader = ByteReader(b"abcdef")
    assert reader.read_units_until_zero(1, 2) == (b"ab", False)
    assert reader.offset == 2
    odd = ByteReader(b"\x41\x00\x42")
    assert odd.read_units_until_zero(2, 10) == (b"\x41\x00", False)
    assert odd.remaining == 1
    assert ByteReader(b"").read_units_until_zero(2, 10) == (b"", False)
    assert ByteReader(b"\x00").read_units_until_zero(1, 0) == (b"", False)


@pytest.mark.parametrize("unit,limit", [(3, 1), (0, 1), (2, -1), ("2", 1), (2, 1.0)])
def test_units_until_zero_bad_arguments(unit, limit):
    with pytest.raises(ParseError):
        ByteReader(b"ab").read_units_until_zero(unit, limit)
