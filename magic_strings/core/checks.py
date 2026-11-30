"""Small value checks shared by the core modules; none of them ever raises."""

from __future__ import annotations

import math

__all__ = ["MAX_ADDRESS", "is_address", "is_finite_number", "is_unit_interval"]

#: Addresses are unsigned 64-bit values.
MAX_ADDRESS = (1 << 64) - 1


def is_finite_number(value: object) -> bool:
    """True for an ``int`` or finite ``float`` (``bool`` excluded).

    Integers are accepted without converting them to float, so huge values
    never raise ``OverflowError``.
    """
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return True
    return isinstance(value, float) and math.isfinite(value)


def is_unit_interval(value: object) -> bool:
    """True for a finite number in ``[0, 1]``."""
    return is_finite_number(value) and 0 <= value <= 1  # type: ignore[operator]


def is_address(value: object) -> bool:
    """True for an ``int`` (not ``bool``) in ``[0, 2**64)``."""
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= MAX_ADDRESS
