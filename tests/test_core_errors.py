from __future__ import annotations

import pytest

from magic_strings.core.errors import ParseError
from magic_strings.core.journal import NewerJournalError, parse_journal


def test_parse_error_is_a_value_error():
    assert issubclass(ParseError, ValueError)
    with pytest.raises(ValueError, match="bad data"):
        raise ParseError("bad data")


def test_newer_journal_error_is_a_parse_error():
    assert issubclass(NewerJournalError, ParseError)
    with pytest.raises(ParseError):
        parse_journal('{"entries":[],"format":"magic-strings-journal","version":99}')
