from __future__ import annotations

import pytest

from magic_strings.core.checks import MAX_ADDRESS, is_address, is_finite_number, is_unit_interval


@pytest.mark.parametrize("value", [0, 1, -5, 10**40, 0.0, -1.5, 1e308])
def test_finite_numbers(value):
    assert is_finite_number(value)


@pytest.mark.parametrize("value", [True, False, float("nan"), float("inf"), float("-inf"), "1", None, [1], 1j])
def test_not_finite_numbers(value):
    assert not is_finite_number(value)


def test_huge_integers_do_not_overflow():
    assert is_finite_number(10**400) and not is_unit_interval(10**400)


@pytest.mark.parametrize("value,expected", [(0, True), (1, True), (0.5, True), (1.0, True), (-0.0, True),
                                            (1.0000001, False), (-0.1, False), (2, False), (True, False),
                                            (float("nan"), False), ("0.5", False)])  # fmt: skip
def test_unit_interval(value, expected):
    assert is_unit_interval(value) is expected


def test_addresses():
    assert MAX_ADDRESS == (1 << 64) - 1
    assert is_address(0) and is_address(MAX_ADDRESS) and is_address(0x401000)
    for value in (-1, MAX_ADDRESS + 1, True, False, 1.0, "0x10", None):
        assert not is_address(value), value
