"""Bounds-checked sequential reader over an immutable byte buffer."""

from __future__ import annotations

from typing import Union

from .errors import ParseError

__all__ = ["MAX_BUFFER_BYTES", "ByteReader"]

#: Largest buffer a :class:`ByteReader` accepts.
MAX_BUFFER_BYTES = 64 << 20

BytesLike = Union[bytes, bytearray, memoryview]


def _count(value: object, what: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ParseError(f"{what} must be an integer")
    if value < 0:
        raise ParseError(f"{what} must not be negative")
    return value


class ByteReader:
    """Reads integers and byte runs without ever indexing past the buffer.

    Every failure (reading past the end, bad offsets, bad arguments) raises
    :class:`ParseError`; the reader position is unchanged after a failed call.
    """

    __slots__ = ("_data", "_pos")

    def __init__(self, data: BytesLike, *, max_size: int = MAX_BUFFER_BYTES) -> None:
        limit = _count(max_size, "max_size")
        if isinstance(data, memoryview):
            if data.nbytes > limit:
                raise ParseError(f"buffer of {data.nbytes} bytes exceeds the {limit} byte limit")
            data = data.tobytes()
        elif isinstance(data, bytearray):
            data = bytes(data)
        elif not isinstance(data, bytes):
            raise ParseError("ByteReader needs bytes, bytearray or memoryview")
        if len(data) > limit:
            raise ParseError(f"buffer of {len(data)} bytes exceeds the {limit} byte limit")
        self._data = data
        self._pos = 0

    @property
    def size(self) -> int:
        return len(self._data)

    @property
    def offset(self) -> int:
        return self._pos

    @property
    def remaining(self) -> int:
        return len(self._data) - self._pos

    def at_end(self) -> bool:
        return self._pos >= len(self._data)

    def seek(self, offset: int) -> None:
        position = _count(offset, "offset")
        if position > len(self._data):
            raise ParseError(f"offset {position} is past the end of a {len(self._data)} byte buffer")
        self._pos = position

    def _need(self, length: int) -> None:
        if length > self.remaining:
            raise ParseError(f"need {length} bytes at offset {self._pos}, only {self.remaining} left")

    def peek(self, length: int) -> bytes:
        size = _count(length, "length")
        self._need(size)
        return self._data[self._pos : self._pos + size]

    def read(self, length: int) -> bytes:
        chunk = self.peek(length)
        self._pos += len(chunk)
        return chunk

    def skip(self, length: int) -> None:
        size = _count(length, "length")
        self._need(size)
        self._pos += size

    def _uint(self, width: int, big_endian: bool) -> int:
        return int.from_bytes(self.read(width), "big" if big_endian else "little")

    def u8(self) -> int:
        return self._uint(1, False)

    def u16(self, big_endian: bool = False) -> int:
        return self._uint(2, big_endian)

    def u32(self, big_endian: bool = False) -> int:
        return self._uint(4, big_endian)

    def u64(self, big_endian: bool = False) -> int:
        return self._uint(8, big_endian)

    def read_units_until_zero(self, unit: int, max_units: int) -> tuple[bytes, bool]:
        """Read whole ``unit``-byte code units up to the first all-zero unit.

        Returns ``(data, terminated)``. ``data`` excludes the terminator, which
        is consumed. At most ``max_units`` units are read; reading stops early
        at the end of the buffer. A trailing partial unit is left unread, so
        ``remaining`` tells the caller whether the input was cut mid-unit.
        """
        width = _count(unit, "unit")
        if width not in (1, 2, 4):
            raise ParseError("unit must be 1, 2 or 4 bytes")
        limit = _count(max_units, "max_units")
        data = self._data
        start = self._pos
        whole_units = min(self.remaining // width, limit)
        stop = start + whole_units * width
        zero = bytes(width)
        found = data.find(zero, start, stop)
        while found != -1 and (found - start) % width:
            # A zero run that straddles two code units is not a terminator.
            found = data.find(zero, found + 1, stop)
        if found != -1:
            self._pos = found + width
            return data[start:found], True
        self._pos = stop
        return data[start:stop], False
