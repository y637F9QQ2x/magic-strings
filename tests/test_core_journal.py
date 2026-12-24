from __future__ import annotations

import json

import pytest

from magic_strings.core import journal as journal_module
from magic_strings.core.errors import ParseError
from magic_strings.core.journal import (
    JOURNAL_FORMAT,
    JOURNAL_VERSION,
    Journal,
    JournalEntry,
    NewerJournalError,
    dump_journal,
    parse_journal,
)

ENTRY = JournalEntry(0x401000, "sub_401000", "parse_header", 0.85, 1, "Magic Strings: named")


def document(entries=None, **overrides):
    base = {
        "format": JOURNAL_FORMAT,
        "version": JOURNAL_VERSION,
        "entries": entries
        if entries is not None
        else [{"address": "0x401000", "old": "sub_401000", "new": "parse_header", "score": 0.85, "run": 1, "comment": ""}],
    }
    base.update(overrides)
    return json.dumps(base)


def test_known_answer_serialization():
    text = dump_journal(Journal((ENTRY,)))
    assert text == (
        '{"entries":[{"address":"0x401000","comment":"Magic Strings: named","new":"parse_header",'
        '"old":"sub_401000","run":1,"score":0.85}],"format":"magic-strings-journal","version":1}'
    )
    assert dump_journal(Journal()) == '{"entries":[],"format":"magic-strings-journal","version":1}'


@pytest.mark.parametrize(
    "entries",
    [
        (),
        (ENTRY,),
        (
            ENTRY,
            JournalEntry(0x0, "sub_0", "Net::Socket::connect", 1.0, 2),
            JournalEntry((1 << 64) - 1, "\u65e5\u672c \"quoted\" \\ name\n", "x_y", 0.0, 3, "line1\nline2\t\"q\""),
            JournalEntry(0x10, "o" * 1024, "a" * 64, 1, 2**31 - 1, "c" * 4096),
        ),
    ],
)
def test_round_trip(entries):
    original = Journal(entries)
    text = dump_journal(original)
    parsed = parse_journal(text)
    assert parsed == original
    assert dump_journal(parsed) == text
    assert parse_journal(text.encode("utf-8")) == original
    assert parse_journal(bytearray(text.encode("utf-8"))) == original
    assert text.isascii()


def test_parse_accepts_whitespace_and_key_order():
    text = json.dumps(
        {"version": 1, "entries": [{"run": 1, "score": 1, "new": "a_b", "old": "sub_1", "comment": "", "address": "0x1"}], "format": JOURNAL_FORMAT},
        indent=4,
    )
    parsed = parse_journal(text)
    assert parsed.entries == (JournalEntry(1, "sub_1", "a_b", 1.0, 1),)


@pytest.mark.parametrize(
    "text",
    [
        "",
        "not json",
        "[]",
        "null",
        '"journal"',
        "{}",
        document(format="other"),
        document(version=2),
        document(version=True),
        document(version="1"),
        document(entries={}),
        document(extra=1),
        '{"format":"magic-strings-journal","version":1}',
        document(entries=[5]),
        document(entries=[{}]),
        document(entries=[{"address": "0x1", "old": "a", "new": "b_c", "score": 0.5, "run": 1}]),
        document(entries=[{"address": "0x1", "old": "a", "new": "b_c", "score": 0.5, "run": 1, "comment": "", "x": 1}]),
    ],
)
def test_structural_errors(text):
    with pytest.raises(ParseError):
        parse_journal(text)


def entry(**overrides):
    base = {"address": "0x401000", "old": "sub_401000", "new": "parse_header", "score": 0.85, "run": 1, "comment": ""}
    base.update(overrides)
    return document(entries=[base])


@pytest.mark.parametrize(
    "text",
    [
        entry(address="401000"),
        entry(address="0X401000"),
        entry(address="0x"),
        entry(address="0x" + "1" * 17),
        entry(address="0xABC"),
        entry(address="-0x1"),
        entry(address=4198400),
        entry(old=""),
        entry(old="o" * 1025),
        entry(old=5),
        entry(new="sub_401000 x"),
        entry(new="1abc"),
        entry(new="a" * 257),
        entry(new=None),
        entry(score=1.5),
        entry(score=-0.1),
        entry(score=True),
        entry(score="0.5"),
        entry(score=None),
        entry(run=0),
        entry(run=-1),
        entry(run=1.0),
        entry(run=True),
        entry(run=2**31),
        entry(comment="c" * 4097),
        entry(comment=None),
    ],
)
def test_field_errors(text):
    with pytest.raises(ParseError):
        parse_journal(text)


@pytest.mark.parametrize(
    "text",
    [
        document().replace("0.85", "NaN"),
        document().replace("0.85", "Infinity"),
        document().replace("0.85", "-Infinity"),
        document().replace("0.85", "1e999"),
        document().replace('"run": 1', '"run": ' + "1" * 40),
        '{"format":"magic-strings-journal","format":"x","version":1,"entries":[]}',
        "[" * 100 + "]" * 100,
        '{"a":{"b":{"c":{}}}}',
        document() + "garbage",
        "{" * 100000,
    ],
)
def test_hostile_json(text):
    with pytest.raises(ParseError):
        parse_journal(text)


def test_input_type_size_and_encoding():
    with pytest.raises(ParseError):
        parse_journal(None)  # type: ignore[arg-type]
    with pytest.raises(ParseError):
        parse_journal(42)  # type: ignore[arg-type]
    with pytest.raises(ParseError):
        parse_journal(b"\xff\xfe{}")
    with pytest.raises(ParseError):
        parse_journal(" " * (journal_module.MAX_JOURNAL_BYTES + 1))
    with pytest.raises(ParseError):
        parse_journal(b" " * (journal_module.MAX_JOURNAL_BYTES + 1))


def test_entry_count_limit(monkeypatch):
    monkeypatch.setattr(journal_module, "MAX_JOURNAL_ENTRIES", 2)
    rows = [
        {"address": f"0x{i:x}", "old": "sub_1", "new": f"name_{i}", "score": 0.5, "run": 1, "comment": ""}
        for i in range(3)
    ]
    with pytest.raises(ParseError):
        parse_journal(document(entries=rows))
    with pytest.raises(ValueError):
        Journal(tuple(JournalEntry(i, "sub_1", f"name_{i}", 0.5, 1) for i in range(3)))


def test_journal_helpers(monkeypatch):
    empty = Journal()
    assert len(empty) == 0 and empty.next_run == 1 and empty.latest_for(1) is None
    first = JournalEntry(0x10, "sub_10", "alpha", 0.5, 1)
    second = JournalEntry(0x10, "sub_10", "beta", 0.6, 4)
    journal, dropped = empty.with_entries([first, second])
    assert dropped == 0 and journal.next_run == 5 and journal.latest_for(0x10) == second
    monkeypatch.setattr(journal_module, "MAX_JOURNAL_ENTRIES", 2)
    third = JournalEntry(0x20, "sub_20", "gamma", 0.7, 5)
    trimmed, dropped = journal.with_entries([third])
    assert dropped == 1 and trimmed.entries == (second, third)
    capped = Journal((JournalEntry(1, "a", "b_c", 0.5, journal_module.MAX_RUN),))
    assert capped.next_run == journal_module.MAX_RUN


@pytest.mark.parametrize(
    "kwargs",
    [
        {"address": -1},
        {"address": True},
        {"old_name": ""},
        {"old_name": None},
        {"new_name": "not valid"},
        {"score": float("nan")},
        {"score": 2},
        {"score": True},
        {"run": 0},
        {"run": 1.5},
        {"comment": None},
    ],
)
def test_entry_validation(kwargs):
    values = {"address": 1, "old_name": "sub_1", "new_name": "ok_name", "score": 0.5, "run": 1, "comment": ""}
    values.update(kwargs)
    with pytest.raises(ValueError):
        JournalEntry(**values)


def test_journal_type_checks():
    with pytest.raises(TypeError):
        Journal(("not an entry",))  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        dump_journal("x")  # type: ignore[arg-type]


# --------------------------------------------------------------------------
# The writer keeps the reader's limits
# --------------------------------------------------------------------------


def cjk_entry(index: int, chars: int = 1000) -> JournalEntry:
    # Each CJK character takes six bytes in the ASCII-only dump (U+65E5 is written as \u65e5).
    return JournalEntry(0x400000 + index * 16, f"sub_{0x400000 + index * 16:x}", f"name_{index}", 0.5, 1, "\u65e5" * chars)


def test_with_entries_keeps_the_journal_readable_with_non_ascii_comments():
    entries = [cjk_entry(index) for index in range(3000)]
    assert len(dump_journal(Journal(tuple(entries)))) > journal_module.MAX_JOURNAL_BYTES  # would be unreadable
    journal, dropped = Journal().with_entries(entries)
    text = dump_journal(journal)
    assert len(text) <= journal_module.MAX_JOURNAL_BYTES
    assert parse_journal(text) == journal
    assert dropped > 0 and len(journal) == len(entries) - dropped
    assert journal.entries == tuple(entries[dropped:])  # the newest entries are kept


def test_with_entries_drops_exactly_the_oldest_entries_that_do_not_fit(monkeypatch):
    monkeypatch.setattr(journal_module, "MAX_JOURNAL_BYTES", 4096)
    old = Journal(tuple(cjk_entry(index, 40 + index) for index in range(10)))
    new = [cjk_entry(100 + index, 30) for index in range(3)]
    journal, dropped = old.with_entries(new)
    combined = old.entries + tuple(new)
    assert 0 < dropped < len(combined)
    assert journal.entries == combined[dropped:]
    assert len(dump_journal(journal)) <= 4096
    # Keeping one more (older) entry would not fit: nothing was dropped needlessly.
    assert len(dump_journal(Journal(combined[dropped - 1 :]))) > 4096
    # The size estimate is exactly the dump's length: the empty document, each entry and the commas.
    empty = len(dump_journal(Journal()))
    sizes = [len(journal_module._entry_json(entry)) for entry in journal.entries]
    assert len(dump_journal(journal)) == empty + sum(sizes) + len(sizes) - 1


def test_with_entries_within_both_limits_drops_nothing(monkeypatch):
    entries = [cjk_entry(index, 10) for index in range(5)]
    assert Journal().with_entries(entries) == (Journal(tuple(entries)), 0)
    monkeypatch.setattr(journal_module, "MAX_JOURNAL_BYTES", len(dump_journal(Journal(tuple(entries)))))
    assert Journal().with_entries(entries) == (Journal(tuple(entries)), 0)  # exactly at the limit
    monkeypatch.setattr(journal_module, "MAX_JOURNAL_BYTES", 10)  # not even the empty document fits
    assert Journal().with_entries(entries) == (Journal(), 5)


def test_a_journal_from_a_newer_version_is_recognised():
    with pytest.raises(NewerJournalError, match="unsupported journal version 2"):
        parse_journal(document(version=2))
    # A newer version may change the layout; it is still recognised as newer, not as damaged.
    with pytest.raises(NewerJournalError):
        parse_journal('{"format":"magic-strings-journal","version":3,"items":{"a":1}}')
    assert issubclass(NewerJournalError, ParseError)
    for text in (document(version=0), document(version=-1), document(version=True), document(format="other", version=2)):
        with pytest.raises(ParseError) as caught:
            parse_journal(text)
        assert not isinstance(caught.value, NewerJournalError)
