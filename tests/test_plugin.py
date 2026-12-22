from __future__ import annotations

import binaryninja as bn
import pytest
from ms_testkit import MAIN, PARSE, READ, names, sample_view

from magic_strings import bn_adapter as adapter
from magic_strings import plugin
from magic_strings.core import config
from magic_strings.core.journal import JOURNAL_METADATA_KEY


@pytest.fixture
def registered(monkeypatch):
    """Settings and commands registered as Binary Ninja would do it."""
    monkeypatch.setattr(plugin, "_REGISTERED", False)
    assert plugin.register() is True
    return {entry["name"]: entry for entry in bn.PluginCommand.registered}


def test_register_is_idempotent(registered):
    assert plugin.register() is False
    assert set(registered) == {
        plugin.CMD_PREVIEW,
        plugin.CMD_APPLY,
        plugin.CMD_APPLY_ONE,
        plugin.CMD_EXPLAIN,
        plugin.CMD_REVERT_LAST,
        plugin.CMD_REVERT,
        plugin.CMD_EXPORT,
    }
    assert registered[plugin.CMD_EXPLAIN]["kind"] == "function"
    assert registered[plugin.CMD_APPLY_ONE]["kind"] == "function"
    view_commands = (plugin.CMD_PREVIEW, plugin.CMD_APPLY, plugin.CMD_REVERT_LAST, plugin.CMD_REVERT, plugin.CMD_EXPORT)
    assert {registered[name]["kind"] for name in view_commands} == {"default"}
    assert set(bn.Settings.schema) == set(config.SETTINGS_SCHEMA)
    assert bn.Settings.groups == {config.SETTINGS_GROUP: config.SETTINGS_GROUP_TITLE}
    assert all(entry["description"] for entry in registered.values())


def test_preview_shows_a_report_and_changes_nothing(registered):
    bv = sample_view()
    task = registered[plugin.CMD_PREVIEW]["action"](bv)
    assert task.finished and task.error is None
    assert {a.address for a in task.result.actions} == {PARSE, READ}
    report = bn.REPORTS[-1]
    assert report["kind"] == "markdown" and report["title"] == "Magic Strings - fake.bin"
    assert "parse_header" in report["plaintext"] and "parse\\_header" in report["contents"]
    assert names(bv)[PARSE] == "sub_401000"
    assert ("info", "[Magic Strings] 2 rename(s) proposed from 4 string(s)") in bn.LOG
    assert task.progress_history[0] == "Magic Strings: preview"
    assert any(text.startswith("Magic Strings: reading strings (") for text in task.progress_history)


def test_apply_and_revert_commands(registered):
    bv = sample_view()
    revert = registered[plugin.CMD_REVERT]
    assert revert["is_valid"](bv) is False
    task = registered[plugin.CMD_APPLY]["action"](bv)
    assert task.error is None and len(task.result.applied) == 2
    assert names(bv)[PARSE] == "parse_header" and names(bv)[READ] == "read_block"
    report = bn.REPORTS[-1]
    assert "Magic Strings: renamed 2 function(s)" in report["plaintext"]
    assert "Planned renames: 2, applied: 2, skipped: 0" in report["plaintext"]
    assert report["view"] is bv  # attached to the view, so its links navigate
    assert "](binaryninja://?expr=0x401000)" in report["contents"]
    assert ("info", "[Magic Strings] Renamed 2 function(s).") in bn.LOG
    assert "Rename 2 functions in fake.bin?" in bn.MESSAGES[0][1]  # asked before renaming
    assert revert["is_valid"](bv) is True
    task = revert["action"](bv)
    assert task.error is None and len(task.result.reverted) == 2
    assert names(bv)[PARSE] == "sub_401000"
    assert "Restore the previous names of 2 functions" in bn.MESSAGES[-1][1]
    assert "Magic Strings: restored 2 name(s)" in bn.REPORTS[-1]["plaintext"]
    assert revert["is_valid"](bv) is False


def test_apply_reports_a_rollback(registered, monkeypatch):
    bv = sample_view()
    monkeypatch.setattr(bv, "store_metadata", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("disk full")))
    task = registered[plugin.CMD_APPLY]["action"](bv)
    assert task.error is None and task.result.error == "RuntimeError: disk full"
    assert ("error", "[Magic Strings] Nothing was changed: RuntimeError: disk full") in bn.LOG
    assert names(bv)[PARSE] == "sub_401000"


def test_explain_command(registered):
    bv = sample_view()
    action = registered[plugin.CMD_EXPLAIN]["action"]
    task = action(bv, bv.get_function_at(PARSE))
    assert task.error is None
    report = bn.REPORTS[-1]
    assert report["title"] == "Magic Strings - 0x401000"
    assert "Would be renamed to parse_header" in report["plaintext"]
    action(bv, bv.get_function_at(MAIN))
    text = bn.REPORTS[-1]["plaintext"]
    assert "already carries one of the candidate names" in text and "current name" in text

    class Broken:
        @property
        def start(self):
            raise RuntimeError("stale function")

    before = len(bn.REPORTS)
    task = action(bv, Broken())
    assert task.error is None and len(bn.REPORTS) == before
    assert any("cannot read the selected function" in message for level, message in bn.LOG if level == "error")


def test_cancelled_commands_do_nothing(registered, monkeypatch):
    monkeypatch.setattr(plugin.MagicStringsTask, "is_cancelled", lambda self: True)
    bv = sample_view()
    for name in (plugin.CMD_PREVIEW, plugin.CMD_APPLY):
        task = registered[name]["action"](bv)
        assert task.error is None
    registered[plugin.CMD_EXPLAIN]["action"](bv, bv.get_function_at(PARSE))
    assert bn.REPORTS == []
    assert names(bv)[PARSE] == "sub_401000"
    warnings = [message for level, message in bn.LOG if level == "warn"]
    assert warnings == [
        "[Magic Strings] preview cancelled",
        "[Magic Strings] apply cancelled; nothing was renamed",
        "[Magic Strings] explain cancelled",
    ]


def test_failures_are_logged_not_raised(registered, monkeypatch):
    def explode(*args, **kwargs):
        raise RuntimeError("kaboom")

    monkeypatch.setattr(adapter, "build_plan", explode)
    task = registered[plugin.CMD_PREVIEW]["action"](sample_view())
    assert isinstance(task.error, RuntimeError) and task.finished
    errors = [message for level, message in bn.LOG if level == "error"]
    assert errors and errors[0].startswith("[Magic Strings] preview failed: kaboom")
    assert "Traceback" in errors[0]


def test_setting_warnings_are_logged(registered):
    bn.Settings().set_double(config.KEY_THRESHOLD, 3.0)
    registered[plugin.CMD_PREVIEW]["action"](sample_view())
    assert ("warn", "[Magic Strings] magic_strings.threshold: clamped to 1.0") in bn.LOG
    assert "No function qualifies" in bn.REPORTS[-1]["plaintext"]


def test_collection_warnings_are_logged(registered):
    bn.Settings().set_string_list(config.KEY_EXTRA_LOG_FUNCTIONS, ["x" * 200])
    registered[plugin.CMD_PREVIEW]["action"](sample_view())
    assert any("longer than" in message for level, message in bn.LOG if level == "warn")


def test_rejected_settings_are_logged(monkeypatch):
    monkeypatch.setattr(plugin, "_REGISTERED", False)
    monkeypatch.setattr(bn.Settings, "register_setting", lambda self, key, properties: False)
    assert plugin.register() is True
    warnings = [message for level, message in bn.LOG if level == "warn"]
    assert len(warnings) == len(config.SETTINGS_SCHEMA)
    assert len(bn.PluginCommand.registered) == len(plugin.COMMANDS)


def test_revert_with_damaged_journal_reports_it(registered):
    bv = sample_view()
    bv.store_metadata(JOURNAL_METADATA_KEY, "not json")
    task = registered[plugin.CMD_REVERT]["action"](bv)
    assert task.result.reverted == []
    assert "damaged" in bn.MESSAGES[-1][1]


def test_task_helpers():
    seen = []
    task = plugin.MagicStringsTask("demo", lambda t: seen.append(t.is_cancelled()))
    task.set_progress("halfway")
    assert task.progress == "Magic Strings: halfway"
    task.start()
    assert seen == [False] and task.finished
    task.cancel()
    assert task.is_cancelled()
