"""The rename journal: the renames this extension applied, so they can be reverted.

The journal is stored as a JSON string in the view's metadata under
:data:`JOURNAL_METADATA_KEY` (the first release used
:data:`LEGACY_JOURNAL_METADATA_KEY`; the adapter still reads a journal stored
there and moves it on its next write)::

    {"entries": [{"address": "0x401000", "comment": "...", "new": "parse_header",
                  "old": "sub_401000", "run": 1, "score": 0.85}],
     "format": "magic-strings-journal", "version": 1}

:func:`parse_journal` is strict: it rejects anything :func:`dump_journal`
would not produce (unknown or duplicate keys, wrong types, NaN, oversized or
deeply nested documents) with :class:`ParseError`, and a journal written by a
newer version of the extension with :class:`NewerJournalError`.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any, Optional, Union

from .checks import is_address as _is_address
from .checks import is_unit_interval
from .errors import ParseError
from .sanitizer import is_valid_function_name

__all__ = [
    "JOURNAL_FORMAT",
    "JOURNAL_METADATA_KEY",
    "JOURNAL_VERSION",
    "LEGACY_JOURNAL_METADATA_KEY",
    "MAX_JOURNAL_BYTES",
    "MAX_JOURNAL_ENTRIES",
    "Journal",
    "JournalEntry",
    "NewerJournalError",
    "dump_journal",
    "parse_journal",
]

#: The view metadata key of the journal (the extension's per-view state).
JOURNAL_METADATA_KEY = "magic_strings.state"
#: Where the first release stored the same journal.
LEGACY_JOURNAL_METADATA_KEY = "magicStrings.journal"
JOURNAL_FORMAT = "magic-strings-journal"
JOURNAL_VERSION = 1
MAX_JOURNAL_BYTES = 16 << 20
MAX_JOURNAL_ENTRIES = 100_000
#: Nesting of a valid journal: document object, entries list, entry object.
MAX_JSON_DEPTH = 3
MAX_DIGIT_RUN = 32
MAX_OLD_NAME_CHARS = 1024
MAX_COMMENT_CHARS = 4096
MAX_RUN = (1 << 31) - 1

_ADDRESS_RE = re.compile(r"0x[0-9a-f]{1,16}")
_ENTRY_KEYS = frozenset({"address", "old", "new", "score", "run", "comment"})
_TOP_KEYS = frozenset({"format", "version", "entries"})


class NewerJournalError(ParseError):
    """The journal was written by a newer version of the extension (its format version is unknown)."""


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


@dataclass(frozen=True)
class JournalEntry:
    """One applied rename; ``comment`` is the function comment that was added ("" for none)."""

    address: int
    old_name: str
    new_name: str
    score: float
    run: int
    comment: str = ""

    def __post_init__(self) -> None:
        if not _is_address(self.address):
            raise ValueError("address must be an integer in [0, 2**64)")
        if not isinstance(self.old_name, str) or not 1 <= len(self.old_name) <= MAX_OLD_NAME_CHARS:
            raise ValueError(f"old_name must be a str of 1 to {MAX_OLD_NAME_CHARS} characters")
        if not is_valid_function_name(self.new_name):
            raise ValueError("new_name must be a valid function name")
        score = self.score
        if isinstance(score, bool) or not isinstance(score, (int, float)) or not is_unit_interval(score):
            raise ValueError("score must be a finite number in [0, 1]")
        object.__setattr__(self, "score", float(score))
        if not _is_int(self.run) or not 1 <= self.run <= MAX_RUN:
            raise ValueError(f"run must be an integer in [1, {MAX_RUN}]")
        if not isinstance(self.comment, str) or len(self.comment) > MAX_COMMENT_CHARS:
            raise ValueError(f"comment must be a str of at most {MAX_COMMENT_CHARS} characters")


@dataclass(frozen=True)
class Journal:
    """An ordered (oldest first) list of :class:`JournalEntry`."""

    entries: tuple[JournalEntry, ...] = ()

    def __post_init__(self) -> None:
        entries = tuple(self.entries)
        if not all(isinstance(entry, JournalEntry) for entry in entries):
            raise TypeError("entries must be JournalEntry objects")
        if len(entries) > MAX_JOURNAL_ENTRIES:
            raise ValueError(f"a journal holds at most {MAX_JOURNAL_ENTRIES} entries")
        object.__setattr__(self, "entries", entries)

    def __len__(self) -> int:
        return len(self.entries)

    @property
    def next_run(self) -> int:
        """Run number for the next batch of renames."""
        if not self.entries:
            return 1
        return min(MAX_RUN, max(entry.run for entry in self.entries) + 1)

    def with_entries(self, entries: Iterable[JournalEntry]) -> tuple[Journal, int]:
        """A journal with ``entries`` appended and the number of oldest entries dropped to fit.

        Both limits of :func:`parse_journal` are kept: at most
        :data:`MAX_JOURNAL_ENTRIES` entries, and a :func:`dump_journal` text
        of at most :data:`MAX_JOURNAL_BYTES` characters, so the stored journal
        can always be read back.
        """
        combined = self.entries + tuple(entries)
        drop = max(0, len(combined) - MAX_JOURNAL_ENTRIES)
        if len(dump_journal(Journal(combined[drop:]))) > MAX_JOURNAL_BYTES:
            # The dump is the empty document plus each entry's JSON, separated by commas.
            sizes = [len(_entry_json(entry)) for entry in combined]
            kept = len(combined) - drop
            total = len(dump_journal(Journal())) + sum(sizes[drop:]) + max(0, kept - 1)
            while total > MAX_JOURNAL_BYTES and kept > 0:
                total -= sizes[drop] + (1 if kept > 1 else 0)
                drop += 1
                kept -= 1
        return Journal(combined[drop:]), drop

    def latest_for(self, address: int) -> Optional[JournalEntry]:
        for entry in reversed(self.entries):
            if entry.address == address:
                return entry
        return None


def _dumps(value: object) -> str:
    """The canonical JSON options of the journal (sorted keys, no whitespace, ASCII only)."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def _entry_dict(entry: JournalEntry) -> dict[str, Any]:
    return {
        "address": f"{entry.address:#x}",
        "old": entry.old_name,
        "new": entry.new_name,
        "score": entry.score,
        "run": entry.run,
        "comment": entry.comment,
    }


def _entry_json(entry: JournalEntry) -> str:
    """The text one entry takes inside :func:`dump_journal`'s output."""
    return _dumps(_entry_dict(entry))


def dump_journal(journal: Journal) -> str:
    """Canonical JSON text for ``journal`` (sorted keys, no whitespace, ASCII only)."""
    if not isinstance(journal, Journal):
        raise TypeError("dump_journal() expects a Journal")
    document = {
        "format": JOURNAL_FORMAT,
        "version": JOURNAL_VERSION,
        "entries": [_entry_dict(entry) for entry in journal.entries],
    }
    return _dumps(document)


def _check_shape(text: str) -> None:
    """Reject deep nesting and long digit runs before handing ``text`` to ``json``."""
    depth = 0
    in_string = False
    escaped = False
    digits = 0
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if "0" <= ch <= "9":
            digits += 1
            if digits > MAX_DIGIT_RUN:
                raise ParseError("number too long")
            continue
        digits = 0
        if ch == '"':
            in_string = True
        elif ch in "[{":
            depth += 1
            if depth > MAX_JSON_DEPTH:
                raise ParseError("journal is nested too deeply")
        elif ch in "]}":
            depth -= 1


def _reject_constant(name: str) -> Any:
    raise ParseError(f"{name} is not allowed in a journal")


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ParseError(f"duplicate key {key[:40]!r}")
        result[key] = value
    return result


def _entry(raw: object, index: int) -> JournalEntry:
    where = f"entry {index}"
    if not isinstance(raw, dict):
        raise ParseError(f"{where} is not an object")
    keys = set(raw)
    if keys - _ENTRY_KEYS:
        raise ParseError(f"{where} has unknown keys")
    if keys != _ENTRY_KEYS:
        raise ParseError(f"{where} is missing keys")
    address = raw["address"]
    if not isinstance(address, str) or _ADDRESS_RE.fullmatch(address) is None:
        raise ParseError(f"{where} has an invalid address")
    score, run = raw["score"], raw["run"]
    if isinstance(score, bool) or not isinstance(score, (int, float)):
        raise ParseError(f"{where} has a non-numeric score")
    if not _is_int(run):
        raise ParseError(f"{where} has a non-integer run")
    try:
        return JournalEntry(int(address, 16), raw["old"], raw["new"], score, run, raw["comment"])
    except (TypeError, ValueError) as exc:
        raise ParseError(f"{where}: {exc}") from None


def parse_journal(data: Union[str, bytes, bytearray]) -> Journal:
    """Parse journal JSON produced by :func:`dump_journal`."""
    if isinstance(data, (bytes, bytearray)):
        if len(data) > MAX_JOURNAL_BYTES:
            raise ParseError("journal is too large")
        try:
            text = bytes(data).decode("utf-8")
        except UnicodeDecodeError:
            raise ParseError("journal is not valid UTF-8") from None
    elif isinstance(data, str):
        text = data
    else:
        raise ParseError("journal must be str or bytes")
    if len(text) > MAX_JOURNAL_BYTES:
        raise ParseError("journal is too large")
    _check_shape(text)
    try:
        document = json.loads(text, parse_constant=_reject_constant, object_pairs_hook=_unique_keys)
    except ParseError:
        raise
    except (ValueError, RecursionError) as exc:
        raise ParseError(f"journal is not valid JSON: {str(exc)[:120]}") from None
    if not isinstance(document, dict):
        raise ParseError("journal is not a JSON object")
    version = document.get("version")
    if document.get("format") == JOURNAL_FORMAT and _is_int(version) and version > JOURNAL_VERSION:
        # Checked before the layout, which a newer version may have changed.
        raise NewerJournalError(f"unsupported journal version {version}")
    if set(document) != _TOP_KEYS:
        raise ParseError("journal has unexpected or missing keys")
    if document["format"] != JOURNAL_FORMAT:
        raise ParseError("not a Magic Strings journal")
    if not _is_int(version):
        raise ParseError("journal version must be an integer")
    if version != JOURNAL_VERSION:
        raise ParseError(f"unsupported journal version {version}")
    entries = document["entries"]
    if not isinstance(entries, list):
        raise ParseError("journal entries must be a list")
    if len(entries) > MAX_JOURNAL_ENTRIES:
        raise ParseError(f"journal has more than {MAX_JOURNAL_ENTRIES} entries")
    return Journal(tuple(_entry(raw, index) for index, raw in enumerate(entries)))
