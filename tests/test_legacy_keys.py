"""Upgrading from the first release, which used the settings keys ``magicStrings.*`` and kept the
rename journal under ``magicStrings.journal``: saved values and journals must carry over."""

from __future__ import annotations

import json

import binaryninja as bn
import pytest
from ms_testkit import MAIN, PARSE, READ, names, sample_view

import magic_strings
from magic_strings import bn_adapter as adapter
from magic_strings import plugin
from magic_strings.core import config
from magic_strings.core.classifiers import Kind
from magic_strings.core.journal import (
    JOURNAL_METADATA_KEY,
    LEGACY_JOURNAL_METADATA_KEY,
    Journal,
    JournalEntry,
    dump_journal,
    parse_journal,
)
from magic_strings.core.models import NamingOptions, NamingPlan
from magic_strings.core.resolver import RenameAction

#: The setting keys the first release registered, spelled out: values users saved under them must keep working.
FIRST_RELEASE_KEYS = (
    "magicStrings.threshold",
    "magicStrings.kinds",
    "magicStrings.keepScope",
    "magicStrings.detectLogCalls",
    "magicStrings.extraLogFunctions",
    "magicStrings.addComments",
    "magicStrings.maxStrings",
    "magicStrings.maxStringLength",
    "magicStrings.maxRefsPerString",
    "magicStrings.maxNameLength",
    "magicStrings.margin",
    "magicStrings.maxClaimants",
    "magicStrings.nameLogFactor",
    "magicStrings.messageLogFactor",
    "magicStrings.inferLogFunctions",
    "magicStrings.followDataRefs",
    "magicStrings.addTags",
)

RENAME_PARSE = RenameAction(PARSE, "parse_header", 0.9, "sub_401000")
RENAME_READ = RenameAction(READ, "read_block", 0.9, "sub_401100")


def register(monkeypatch) -> None:
    monkeypatch.setattr(plugin, "_REGISTERED", False)
    assert plugin.register() is True


def first_release_journal(bv: bn.BinaryView) -> str:
    """Leave the journal where the first release kept it (and no entry count, which it did not write)."""
    text = bv.query_metadata(JOURNAL_METADATA_KEY)
    bv.remove_metadata(JOURNAL_METADATA_KEY)
    bv.remove_metadata(adapter.JOURNAL_COUNT_KEY)
    bv.store_metadata(LEGACY_JOURNAL_METADATA_KEY, text)
    return text


# --------------------------------------------------------------------------
# Names
# --------------------------------------------------------------------------


def test_group_and_keys_follow_the_package_name():
    package = magic_strings.__name__.rpartition(".")[2]
    assert config.SETTINGS_GROUP == package == "magic_strings"
    assert all(key.startswith(package + ".") for key in config.SETTINGS_SCHEMA)
    assert JOURNAL_METADATA_KEY == package + ".state"
    assert adapter.JOURNAL_COUNT_KEY.startswith(package + ".") and adapter.JOURNAL_BACKUP_KEY.startswith(package + ".")
    assert LEGACY_JOURNAL_METADATA_KEY == "magicStrings.journal"


def test_every_setting_declares_its_first_release_key_as_an_alias():
    assert sorted(config.LEGACY_KEYS.values()) == sorted(FIRST_RELEASE_KEYS)
    for key in config.SETTINGS_SCHEMA:
        legacy = config.LEGACY_KEYS[key]
        assert legacy == config.legacy_key(key) == "magicStrings." + key.partition(".")[2]
        assert json.loads(config.setting_properties(key))["aliases"] == [legacy]


@pytest.mark.parametrize("key", ["other.threshold", "magic_strings", "magic_strings.", "magicStrings.threshold"])
def test_legacy_key_rejects_foreign_keys(key):
    with pytest.raises(ValueError):
        config.legacy_key(key)


def test_the_fake_settings_validate_aliases():
    settings = bn.Settings()
    settings.register_group("probe", "Probe")
    base = {"title": "t", "type": "boolean", "default": True, "description": "d"}
    assert not settings.register_setting("probe.a", json.dumps({**base, "aliases": "old.a"}))
    assert not settings.register_setting("probe.b", json.dumps({**base, "aliases": [3]}))
    assert not settings.register_setting("probe.c", json.dumps({**base, "aliases": ["probe.c"]}))
    assert settings.register_setting("probe.d", json.dumps({**base, "aliases": ["old.d"]}))


# --------------------------------------------------------------------------
# Settings
# --------------------------------------------------------------------------


def test_values_saved_under_the_first_release_keys_still_apply(monkeypatch):
    # The user's settings file as the first release left it.
    bn.Settings.values.update(
        {
            "magicStrings.threshold": 0.8,
            "magicStrings.kinds": ["ASSERT", "LOG_PREFIX"],
            "magicStrings.addComments": False,
            "magicStrings.extraLogFunctions": ["emit_*"],
            "magicStrings.maxStrings": 10,
        }
    )
    register(monkeypatch)
    assert not [message for level, message in bn.LOG if level == "warn"]
    options, warnings = adapter.read_settings(None)
    assert warnings == []
    assert options.threshold == 0.8 and options.kinds == frozenset({Kind.ASSERT, Kind.LOG_PREFIX})
    assert options.add_comments is False and options.extra_log_functions == ("emit_*",) and options.max_strings == 10
    # A value set under the current key wins over the old one.
    bn.Settings().set_double(config.KEY_THRESHOLD, 0.6)
    assert adapter.read_settings(None)[0].threshold == 0.6


def test_only_the_first_release_keys_registered_are_read():
    # A copy of the first release loaded in the same process registered the old keys; the current ones are missing.
    settings = bn.Settings()
    settings.register_group(config.LEGACY_SETTINGS_GROUP, config.SETTINGS_GROUP_TITLE)
    for key, legacy in config.LEGACY_KEYS.items():
        properties = json.loads(config.setting_properties(key))
        del properties["aliases"]
        assert settings.register_setting(legacy, json.dumps(properties))
    settings.set_double("magicStrings.threshold", 0.7)
    settings.set_bool("magicStrings.keepScope", False)
    options, warnings = adapter.read_settings(None)
    assert warnings == []
    assert options.threshold == 0.7 and options.keep_scope is False
    assert options == NamingOptions(threshold=0.7, keep_scope=False)


# --------------------------------------------------------------------------
# Journal
# --------------------------------------------------------------------------


def test_a_journal_only_under_the_first_release_key_is_the_journal():
    bv = sample_view()
    entry = JournalEntry(MAIN, "sub_401200", "old_main", 0.9, 4)
    bv.store_metadata(LEGACY_JOURNAL_METADATA_KEY, dump_journal(Journal((entry,))))
    adapter.apply_plan(bv, NamingPlan(actions=(RENAME_PARSE,)))
    # Its entries are kept (main is not back at sub_401200, so nothing says that rename was undone).
    assert stored_entries(bv) == [(MAIN, "old_main", 4), (PARSE, "parse_header", 5)]
    assert LEGACY_JOURNAL_METADATA_KEY not in bv.metadata


def test_a_first_release_journal_is_found_and_restored():
    bv = sample_view()
    assert adapter.apply_plan(bv, NamingPlan(actions=(RENAME_PARSE, RENAME_READ))).error is None
    text = first_release_journal(bv)
    assert adapter.has_journal(bv)
    assert adapter.load_journal(bv) == (parse_journal(text), [])
    result = adapter.revert_journal(bv)
    assert result.error is None and sorted(entry.address for entry in result.reverted) == [PARSE, READ]
    assert names(bv)[PARSE] == "sub_401000" and names(bv)[READ] == "sub_401100"
    assert not {JOURNAL_METADATA_KEY, LEGACY_JOURNAL_METADATA_KEY, adapter.JOURNAL_COUNT_KEY} & set(bv.metadata)
    assert not adapter.has_journal(bv)


def test_a_partial_restore_moves_the_rest_of_a_first_release_journal():
    bv = sample_view()
    adapter.apply_plan(bv, NamingPlan(actions=(RENAME_PARSE,)))
    adapter.apply_plan(bv, NamingPlan(actions=(RENAME_READ,)))
    text = first_release_journal(bv)
    result = adapter.revert_journal(bv, {2})
    assert [entry.address for entry in result.reverted] == [READ]
    assert LEGACY_JOURNAL_METADATA_KEY not in bv.metadata
    assert stored_entries(bv) == [(PARSE, "parse_header", 1)]
    assert bv.query_metadata(adapter.JOURNAL_COUNT_KEY) == 1
    # One undo step brings back the old key exactly as it was.
    bv.undo()
    assert bv.query_metadata(LEGACY_JOURNAL_METADATA_KEY) == text
    assert JOURNAL_METADATA_KEY not in bv.metadata and adapter.JOURNAL_COUNT_KEY not in bv.metadata


def stored_entries(bv: bn.BinaryView) -> list[tuple[int, str, int]]:
    journal = parse_journal(bv.query_metadata(JOURNAL_METADATA_KEY))
    return [(entry.address, entry.new_name, entry.run) for entry in journal.entries]


def test_apply_carries_a_first_release_journal_over():
    bv = sample_view()
    adapter.apply_plan(bv, NamingPlan(actions=(RENAME_PARSE,)))
    text = first_release_journal(bv)
    result = adapter.apply_plan(bv, NamingPlan(actions=(RENAME_READ,)))
    assert result.error is None and result.warnings == [] and len(result.applied) == 1
    assert stored_entries(bv) == [(PARSE, "parse_header", 1), (READ, "read_block", 2)]
    assert bv.query_metadata(adapter.JOURNAL_COUNT_KEY) == 2
    assert LEGACY_JOURNAL_METADATA_KEY not in bv.metadata
    bv.undo()
    assert bv.query_metadata(LEGACY_JOURNAL_METADATA_KEY) == text and JOURNAL_METADATA_KEY not in bv.metadata
    assert names(bv)[READ] == "sub_401100" and names(bv)[PARSE] == "parse_header"


def test_the_current_journal_wins_over_a_leftover_first_release_journal():
    bv = sample_view()
    adapter.apply_plan(bv, NamingPlan(actions=(RENAME_PARSE,)))
    # For example written by the first release after a newer one had run on the same database.
    leftover = dump_journal(Journal((JournalEntry(MAIN, "sub_401200", "old_main", 0.9, 1),)))
    bv.store_metadata(LEGACY_JOURNAL_METADATA_KEY, leftover)
    assert adapter.load_journal(bv)[0].entries == parse_journal(bv.query_metadata(JOURNAL_METADATA_KEY)).entries
    adapter.apply_plan(bv, NamingPlan(actions=(RENAME_READ,)))
    # Read from the current key: the leftover is neither merged nor removed.
    assert stored_entries(bv) == [(PARSE, "parse_header", 1), (READ, "read_block", 2)]
    assert bv.query_metadata(LEGACY_JOURNAL_METADATA_KEY) == leftover
    adapter.revert_journal(bv)
    assert bv.query_metadata(LEGACY_JOURNAL_METADATA_KEY) == leftover
    assert names(bv)[MAIN] == "main"


def test_a_damaged_first_release_journal_is_kept_as_a_backup():
    bv = sample_view()
    bv.store_metadata(LEGACY_JOURNAL_METADATA_KEY, "{broken")
    result = adapter.apply_plan(bv, NamingPlan(actions=(RENAME_PARSE,)))
    assert result.error is None and "damaged" in result.warnings[0]
    assert any(adapter.JOURNAL_BACKUP_KEY in warning for warning in result.warnings)
    assert bv.query_metadata(adapter.JOURNAL_BACKUP_KEY) == "{broken"
    assert LEGACY_JOURNAL_METADATA_KEY not in bv.metadata
    assert stored_entries(bv) == [(PARSE, "parse_header", 1)]


def test_apply_names_the_first_release_key_when_it_cannot_keep_a_backup():
    bv = sample_view()
    bv.store_metadata(LEGACY_JOURNAL_METADATA_KEY, "{broken")
    bv.store_metadata(adapter.JOURNAL_BACKUP_KEY, "{older")
    before = bv.metadata
    result = adapter.apply_plan(bv, NamingPlan(actions=(RENAME_PARSE,)))
    assert result.error and LEGACY_JOURNAL_METADATA_KEY in result.error and adapter.JOURNAL_BACKUP_KEY in result.error
    assert result.applied == [] and bv.metadata == before


def test_a_newer_journal_under_the_first_release_key_is_not_touched():
    bv = sample_view()
    newer = '{"entries":[],"format":"magic-strings-journal","version":2}'
    bv.store_metadata(LEGACY_JOURNAL_METADATA_KEY, newer)
    before = bv.metadata
    result = adapter.apply_plan(bv, NamingPlan(actions=(RENAME_PARSE,)))
    assert result.error and "newer version" in result.error
    assert bv.metadata == before and names(bv)[PARSE] == "sub_401000"


def test_the_restore_commands_find_a_first_release_journal(monkeypatch):
    register(monkeypatch)
    commands = {entry["name"]: entry for entry in bn.PluginCommand.registered}
    bv = sample_view()
    adapter.apply_plan(bv, NamingPlan(actions=(RENAME_PARSE, RENAME_READ)))
    first_release_journal(bv)
    restore = commands[plugin.CMD_REVERT]
    assert restore["is_valid"](bv) is True
    task = restore["action"](bv)
    assert task.error is None and len(task.result.reverted) == 2
    assert names(bv)[PARSE] == "sub_401000" and restore["is_valid"](bv) is False
