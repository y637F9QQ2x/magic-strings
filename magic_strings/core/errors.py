"""Exception types raised by the Magic Strings core."""

from __future__ import annotations

__all__ = ["ParseError"]


class ParseError(ValueError):
    """Malformed, truncated or oversized input.

    The core parsers (:mod:`.bytereader`, :mod:`.textdecode`, :mod:`.journal`)
    raise only this type for bad data. ``IndexError``, ``struct.error``,
    ``UnicodeError``, ``RecursionError`` and ``json.JSONDecodeError`` never
    reach the caller.
    """
