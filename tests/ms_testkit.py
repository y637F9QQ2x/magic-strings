"""Builders for fake Binary Ninja views used by the adapter and plugin tests."""

from __future__ import annotations

import binaryninja as bn

BASE = 0x400000
PARSE = 0x401000
READ = 0x401100
MAIN = 0x401200
SHARED_A = 0x401300
SHARED_B = 0x401400
LOGGER = 0x401800
IAT_PRINTF = 0x402F00

S_PARSE = 0x403000
S_READ = 0x403040
S_MAIN = 0x403080
S_SHARED = 0x4030C0


def make_view(**kwargs: object) -> bn.BinaryView:
    return bn.BinaryView(bytes(0x4000), start=BASE, **kwargs)  # type: ignore[arg-type]


def add_ref_string(
    bv: bn.BinaryView,
    function: bn.Function,
    address: int,
    text: str,
    string_type: bn.StringType = bn.StringType.AsciiString,
    *,
    offset: int = 0x10,
) -> bn.StringReference:
    ref = bv.add_string(address, text, string_type)
    bv.add_code_ref(function.start, function.start + offset, address)
    return ref


def sample_view() -> bn.BinaryView:
    """Five functions and four strings:

    * ``sub_401000`` references ``"parse_header: bad magic"``
    * ``sub_401100`` passes the UTF-16 string ``"read_block"`` to ``log_error``
    * ``main`` (an auto symbol from the binary) references ``"main: usage"``
    * ``sub_401300`` and ``sub_401400`` share ``"shared_helper: oops"``
    """
    bv = make_view()
    parse = bv.create_function(PARSE)
    read = bv.create_function(READ)
    main = bv.create_function(MAIN, "main")
    shared_a = bv.create_function(SHARED_A)
    shared_b = bv.create_function(SHARED_B)
    bv.create_function(LOGGER, "log_error")
    add_ref_string(bv, parse, S_PARSE, "parse_header: bad magic")
    add_ref_string(bv, read, S_READ, "read_block", bn.StringType.Utf16String)
    read.add_call(READ + 0x20, LOGGER, [S_READ, "rsi"])
    add_ref_string(bv, main, S_MAIN, "main: usage")
    add_ref_string(bv, shared_a, S_SHARED, "shared_helper: oops")
    bv.add_code_ref(SHARED_B, SHARED_B + 0x10, S_SHARED)
    return bv


def names(bv: bn.BinaryView) -> dict[int, str]:
    return {function.start: function.name for function in bv.functions}
