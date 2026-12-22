"""The command workflow: confirmations, plan reuse, single-function apply, scoped restore, busy guard."""

from __future__ import annotations

import binaryninja as bn
import pytest
from ms_testkit import MAIN, PARSE, READ, names, sample_view

from magic_strings import bn_adapter as adapter
from magic_strings import plugin
from magic_strings.core import config
from magic_strings.core.models import NamingPlan
from magic_strings.core.resolver import RenameAction

NO = bn.MessageBoxButtonResult.NoButton


@pytest.fixture
def registered(monkeypatch):
    monkeypatch.setattr(plugin, "_REGISTERED", False)
    monkeypatch.setattr(plugin, "_PLANS", {})
    monkeypatch.setattr(plugin, "_BUSY", set())
    assert plugin.register() is True
    return {entry["name"]: entry for entry in bn.PluginCommand.registered}


def run(registered, name, *args):
    return registered[name]["action"](*args)


def count_builds(monkeypatch):
    calls = []
    original = adapter.build_plan

    def counting(*args, **kwargs):
        calls.append(1)
        return original(*args, **kwargs)

    monkeypatch.setattr(adapter, "build_plan", counting)
    return calls


def test_preview_report_is_attached_to_the_view_and_suggests_the_next_step(registered):
    bv = sample_view()
    run(registered, plugin.CMD_PREVIEW, bv)
    report = bn.REPORTS[-1]
    assert report["view"] is bv
    assert "[0x401000](binaryninja://?expr=0x401000)" in report["contents"]
    assert "To rename these 2 functions, run Plugins > Magic Strings > Apply function names" in report["plaintext"]
    assert bn.MESSAGES == []  # previews never ask anything


def test_apply_reuses_the_previewed_plan(registered, monkeypatch):
    bv = sample_view()
    builds = count_builds(monkeypatch)
    run(registered, plugin.CMD_PREVIEW, bv)
    task = run(registered, plugin.CMD_APPLY, bv)
    assert len(builds) == 1 and len(task.result.applied) == 2
    assert "Used the plan from the preview at" in bn.REPORTS[-1]["plaintext"]
    # Applying updates the cached plan instead of discarding it: nothing is left to rename.
    task = run(registered, plugin.CMD_APPLY, bv)
    assert len(builds) == 1 and task.result.applied == []
    assert "Magic Strings: nothing to rename" in bn.REPORTS[-1]["plaintext"]


def test_changed_settings_or_functions_force_a_new_plan(registered, monkeypatch):
    bv = sample_view()
    builds = count_builds(monkeypatch)
    run(registered, plugin.CMD_PREVIEW, bv)
    bn.Settings().set_double(config.KEY_THRESHOLD, 0.6)
    run(registered, plugin.CMD_APPLY, bv)
    assert len(builds) == 2
    assert "Computed a new plan: the plan from the preview at" in bn.REPORTS[-1]["plaintext"]
    assert "(2 renames) was not reused because the settings changed." in bn.REPORTS[-1]["plaintext"]
    other = sample_view()
    run(registered, plugin.CMD_PREVIEW, other)
    other.create_function(0x401A00)
    run(registered, plugin.CMD_APPLY, other)
    assert len(builds) == 4


def test_apply_asks_first_and_can_be_declined(registered):
    bv = sample_view()
    bn.MESSAGE_ANSWERS.append(NO)
    task = run(registered, plugin.CMD_APPLY, bv)
    assert task.result is None and names(bv)[PARSE] == "sub_401000"
    title, text, buttons, icon = bn.MESSAGE_DETAILS[-1]
    assert title == "Magic Strings" and buttons == bn.MessageBoxButtonSet.YesNoButtonSet
    assert icon == bn.MessageBoxIcon.QuestionIcon and "Rename 2 functions in fake.bin?" in text
    assert "one undo step" in text
    assert task.progress == "Magic Strings: apply cancelled"
    assert ("warn", "[Magic Strings] apply cancelled by the user; nothing was renamed") in bn.LOG
    assert not adapter.has_journal(bv)


def test_headless_runs_do_not_ask(registered):
    bn.UI_ENABLED[0] = False
    bv = sample_view()
    task = run(registered, plugin.CMD_APPLY, bv)
    assert len(task.result.applied) == 2 and bn.MESSAGES == []
    run(registered, plugin.CMD_REVERT_LAST, bv)
    assert names(bv)[PARSE] == "sub_401000" and bn.MESSAGES == []
    run(registered, plugin.CMD_REVERT, bv)
    assert ("info", "There are no names to restore.") in [(level, m.split("] ", 1)[-1]) for level, m in bn.LOG]


def test_apply_with_nothing_to_rename(registered):
    bn.Settings().set_double(config.KEY_THRESHOLD, 1.0)
    bv = sample_view()
    task = run(registered, plugin.CMD_APPLY, bv)
    assert task.result.applied == [] and bn.MESSAGES == []
    assert "Magic Strings: nothing to rename" in bn.REPORTS[-1]["plaintext"]
    assert "Explain names for this function" in bn.REPORTS[-1]["plaintext"]


def test_apply_failure_is_reported_in_a_dialog(registered, monkeypatch):
    bv = sample_view()
    monkeypatch.setattr(bv, "store_metadata", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("disk full")))
    run(registered, plugin.CMD_APPLY, bv)
    assert bn.REPORTS[-1]["plaintext"].startswith("Magic Strings: apply failed, nothing changed")
    title, text, _buttons, icon = bn.MESSAGE_DETAILS[-1]
    assert icon == bn.MessageBoxIcon.ErrorIcon and "disk full" in text


def test_apply_report_separates_renamed_and_skipped(registered, monkeypatch):
    bv = sample_view()
    run(registered, plugin.CMD_PREVIEW, bv)
    bv.get_function_at(READ).name = "analyst_name"  # a user rename after the preview
    run(registered, plugin.CMD_APPLY, bv)
    text = bn.REPORTS[-1]["plaintext"]
    assert "Planned renames: 2, applied: 1, skipped: 1" in text
    assert "the function was renamed after the plan was made" in text.split("Skipped (1)")[1]
    assert "read_block" not in text.split("Renamed (1)")[1].split("Skipped (1)")[0]


def test_apply_name_to_one_function(registered):
    bv = sample_view()
    task = run(registered, plugin.CMD_APPLY_ONE, bv, bv.get_function_at(PARSE))
    assert [a.address for a in task.result.applied] == [PARSE]
    assert names(bv)[PARSE] == "parse_header" and names(bv)[READ] == "sub_401100"
    assert ("info", "[Magic Strings] renamed sub_401000 to parse_header (score 0.85)") in bn.LOG
    assert bn.MESSAGES == []


def test_apply_name_explains_why_not(registered, monkeypatch):
    bv = sample_view()
    task = run(registered, plugin.CMD_APPLY_ONE, bv, bv.get_function_at(MAIN))
    assert task.result.applied == []
    assert bn.MESSAGES[-1][1].startswith("main already has a name. Magic Strings only renames functions")
    bn.Settings().set_double(config.KEY_THRESHOLD, 0.9)
    run(registered, plugin.CMD_APPLY_ONE, bv, bv.get_function_at(PARSE))
    assert (
        "sub_401000 was not renamed: its best candidate parse_header (0.85) was not used: "
        "below-threshold (the score is below the threshold)" in bn.MESSAGES[-1][1]
    )
    bn.Settings().set_double(config.KEY_THRESHOLD, 0.5)
    bv.create_function(0x401A00)
    run(registered, plugin.CMD_APPLY_ONE, bv, bv.get_function_at(0x401A00))
    assert "no debug or log string it references carries a usable name" in bn.MESSAGES[-1][1]
    # A rename that does not take effect is reported too.
    monkeypatch.setattr(bv, "define_user_symbol", lambda sym: None)
    run(registered, plugin.CMD_APPLY_ONE, bv, bv.get_function_at(PARSE))
    assert "sub_401000 was not renamed: the new name did not take effect." in bn.MESSAGES[-1][1]


def test_apply_name_with_a_broken_function_or_cancel(registered, monkeypatch):
    class Broken:
        @property
        def start(self):
            raise RuntimeError("stale")

    task = run(registered, plugin.CMD_APPLY_ONE, sample_view(), Broken())
    assert task.error is None and task.result is None
    monkeypatch.setattr(plugin.MagicStringsTask, "is_cancelled", lambda self: True)
    bv = sample_view()
    task = run(registered, plugin.CMD_APPLY_ONE, bv, bv.get_function_at(PARSE))
    assert task.progress == "Magic Strings: rename cancelled" and names(bv)[PARSE] == "sub_401000"


def test_explain_lists_strings_and_log_calls(registered, monkeypatch):
    bv = sample_view()
    builds = count_builds(monkeypatch)
    run(registered, plugin.CMD_PREVIEW, bv)
    run(registered, plugin.CMD_EXPLAIN, bv, bv.get_function_at(READ))
    assert len(builds) == 1  # reused the preview
    text = bn.REPORTS[-1]["plaintext"]
    assert "Calls these logging functions: log_error." in text
    assert "Strings referenced by this function (1)" in text and "used: IDENTIFIER: read_block" in text
    assert "Used the plan from the preview" in text
    run(registered, plugin.CMD_EXPLAIN, bv, bv.get_function_at(PARSE))
    assert "Calls no recognised logging function." in bn.REPORTS[-1]["plaintext"]
    bn.Settings().set_bool(config.KEY_DETECT_LOG_CALLS, False)
    run(registered, plugin.CMD_EXPLAIN, bv, bv.get_function_at(PARSE))
    assert "Log-call detection is off" in bn.REPORTS[-1]["plaintext"]


def test_explain_reports_the_function_reference_limit(registered, monkeypatch):
    bv = sample_view()
    run(registered, plugin.CMD_EXPLAIN, bv, bv.get_function_at(PARSE))
    assert "Limit reached" not in bn.REPORTS[-1]["plaintext"]
    monkeypatch.setattr(adapter, "MAX_FUNCTION_REFS", 0)
    run(registered, plugin.CMD_EXPLAIN, bv, bv.get_function_at(PARSE))
    assert "Limit reached: only the first 0 code references" in bn.REPORTS[-1]["plaintext"]
    assert any(
        level == "warn" and "only the first 0 code references" in message for level, message in bn.LOG
    )


def two_runs(registered):
    bv = sample_view()
    run(registered, plugin.CMD_APPLY_ONE, bv, bv.get_function_at(PARSE))
    run(registered, plugin.CMD_APPLY_ONE, bv, bv.get_function_at(READ))
    return bv


def test_restore_last_apply_only(registered):
    bv = two_runs(registered)
    bn.MESSAGES.clear()
    task = run(registered, plugin.CMD_REVERT_LAST, bv)
    question = bn.MESSAGES[0][1]
    assert "Restore the previous names of 1 function renamed by the last Magic Strings apply (run 2)?" in question
    assert "1 earlier apply run stays applied" in question and "one undo step" in question
    assert [entry.address for entry in task.result.reverted] == [READ]
    assert names(bv)[READ] == "sub_401100" and names(bv)[PARSE] == "parse_header"
    report = bn.REPORTS[-1]["plaintext"]
    assert "Restoring the names changed by the last apply (run 2)." in report
    assert registered[plugin.CMD_REVERT_LAST]["is_valid"](bv)
    run(registered, plugin.CMD_REVERT, bv)
    assert names(bv)[PARSE] == "sub_401000" and not adapter.has_journal(bv)


def test_restore_all_asks_with_the_totals_and_can_be_declined(registered):
    bv = two_runs(registered)
    bn.MESSAGE_ANSWERS.append(NO)
    task = run(registered, plugin.CMD_REVERT, bv)
    assert "Restore the previous names of 2 functions renamed by 2 Magic Strings apply runs?" in bn.MESSAGES[-1][1]
    assert task.result is None and task.progress == "Magic Strings: restore cancelled"
    assert names(bv)[PARSE] == "parse_header"
    run(registered, plugin.CMD_REVERT, bv)
    assert "Restoring the names changed by all 2 apply runs." in bn.REPORTS[-1]["plaintext"]


def test_restore_without_a_journal(registered):
    bv = sample_view()
    assert registered[plugin.CMD_REVERT]["is_valid"](bv) is False
    run(registered, plugin.CMD_REVERT_LAST, bv)
    assert bn.MESSAGES[-1] == ("Magic Strings", "There are no names to restore.")


def test_busy_views_refuse_new_commands(registered):
    bv = sample_view()
    plugin._BUSY.add(adapter.view_key(bv))
    for name in (plugin.CMD_PREVIEW, plugin.CMD_APPLY, plugin.CMD_REVERT):
        assert registered[name]["is_valid"](bv) is False
    assert registered[plugin.CMD_EXPLAIN]["is_valid"](bv, bv.get_function_at(PARSE)) is False
    assert run(registered, plugin.CMD_PREVIEW, bv) is None
    assert "still running on this binary" in bn.MESSAGES[-1][1]
    plugin._BUSY.clear()
    assert registered[plugin.CMD_PREVIEW]["is_valid"](bv) is True
    task = run(registered, plugin.CMD_PREVIEW, bv)
    assert task is not None and adapter.view_key(bv) not in plugin._BUSY  # released when done


def test_task_start_failure_releases_the_view(registered, monkeypatch):
    bv = sample_view()
    monkeypatch.setattr(plugin.MagicStringsTask, "start", lambda self: (_ for _ in ()).throw(RuntimeError("no thread")))
    with pytest.raises(RuntimeError):
        run(registered, plugin.CMD_PREVIEW, bv)
    assert plugin._BUSY == set()


def test_failures_show_a_dialog(registered, monkeypatch):
    monkeypatch.setattr(adapter, "build_plan", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("kaboom")))
    task = run(registered, plugin.CMD_PREVIEW, sample_view())
    assert isinstance(task.error, RuntimeError)
    title, text, _buttons, icon = bn.MESSAGE_DETAILS[-1]
    assert icon == bn.MessageBoxIcon.ErrorIcon and text.startswith("Preview failed: kaboom")
    assert "See the log for details." in text


def test_cancel_sets_a_final_progress_text(registered, monkeypatch):
    monkeypatch.setattr(plugin.MagicStringsTask, "is_cancelled", lambda self: True)
    task = run(registered, plugin.CMD_PREVIEW, sample_view())
    assert task.progress == "Magic Strings: preview cancelled"


def test_progress_shows_every_phase(registered):
    task = run(registered, plugin.CMD_PREVIEW, sample_view())
    history = task.progress_history
    assert any("reading strings" in text for text in history)
    assert any("inspecting call sites" in text for text in history)
    assert "Magic Strings: resolving names" in history and "Magic Strings: preparing the report" in history


def test_plan_cache_is_bounded(registered):
    views = [sample_view() for _ in range(plugin.MAX_CACHED_PLANS + 3)]
    for view in views:
        run(registered, plugin.CMD_PREVIEW, view)
    assert len(plugin._PLANS) == plugin.MAX_CACHED_PLANS
    assert adapter.view_key(views[-1]) in plugin._PLANS and adapter.view_key(views[0]) not in plugin._PLANS


def test_dialog_helpers_survive_host_errors(monkeypatch):
    monkeypatch.setattr(bn.interaction, "show_message_box", lambda *a, **k: (_ for _ in ()).throw(RuntimeError()))
    assert plugin._confirm("x?") is False
    plugin._message("hello")  # swallowed
    monkeypatch.setattr(bn, "core_ui_enabled", lambda: (_ for _ in ()).throw(RuntimeError()))
    assert plugin._ui() is False and plugin._confirm("x?") is True


def test_token_tolerates_odd_views():
    class Odd:
        @property
        def functions(self):
            raise RuntimeError("closed")

    assert plugin._token(Odd()) is None
    assert plugin._token(sample_view()) == 6


def test_single_rename_in_a_plan_keeps_the_evidence(registered):
    bv = sample_view()
    plan = adapter.build_plan(bv, adapter.read_settings(bv)[0])[0]
    task = plugin.MagicStringsTask("x", lambda t: None)
    options = adapter.read_settings(bv)[0]
    result = plugin._apply(bv, task, NamingPlan(actions=(plan.action_for(PARSE),), candidates=plan.candidates), options)
    assert result.applied == [RenameAction(PARSE, "parse_header", 0.85, "sub_401000")]
    assert "LOG_PREFIX string at 0x403000" in bv.get_function_at(PARSE).comment
    assert bv.get_function_at(PARSE).get_function_tags(tag_type=adapter.TAG_TYPE)


def test_restore_failure_is_reported_in_a_dialog(registered, monkeypatch):
    bv = sample_view()
    run(registered, plugin.CMD_APPLY, bv)
    monkeypatch.setattr(bv, "remove_metadata", lambda key: (_ for _ in ()).throw(RuntimeError("locked")))
    run(registered, plugin.CMD_REVERT, bv)
    assert bn.REPORTS[-1]["plaintext"].startswith("Magic Strings: restore failed, nothing changed")
    title, text, _buttons, icon = bn.MESSAGE_DETAILS[-1]
    assert icon == bn.MessageBoxIcon.ErrorIcon and "locked" in text
    assert names(bv)[PARSE] == "parse_header"


def test_plan_cache_eviction_tolerates_concurrent_changes(registered):
    class Racing(dict):
        def __iter__(self):
            raise RuntimeError("dictionary changed size during iteration")

    plugin._PLANS = Racing({("x", i): None for i in range(plugin.MAX_CACHED_PLANS)})
    try:
        run(registered, plugin.CMD_PREVIEW, sample_view())
        assert len(plugin._PLANS) == plugin.MAX_CACHED_PLANS + 1  # eviction skipped, no failure
    finally:
        plugin._PLANS = {}
