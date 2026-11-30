from __future__ import annotations

import pytest

from magic_strings.core.libnames import COMMON_LIBRARY_FUNCTIONS, is_common_library_function


@pytest.mark.parametrize("name", ["malloc", "_malloc", "__malloc", "socket", "CreateFileW", "GetProcAddress", "printf"])
def test_library_functions(name):
    assert is_common_library_function(name)


@pytest.mark.parametrize("name", ["parse_header", "Malloc", "malloc_wrapper", "Net::socket", "", None, 5, b"malloc"])
def test_not_library_functions(name):
    assert not is_common_library_function(name)


def test_table_is_plain_identifiers():
    assert len(COMMON_LIBRARY_FUNCTIONS) > 200
    assert all(name.isidentifier() and not name.startswith("_") for name in COMMON_LIBRARY_FUNCTIONS)
