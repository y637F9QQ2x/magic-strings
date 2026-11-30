"""Report features: navigation links, apply and restore reports, reasons spelled out, Explain diagnostics."""

from __future__ import annotations

import re

import pytest

from magic_strings.core.callsites import ROLE_EXPRESSION, ROLE_FILE, ROLE_LOG, ROLE_NAME
from magic_strings.core.classifiers import Kind
from magic_strings.core.engine import plan_names
from magic_strings.core.journal import JournalEntry
from magic_strings.core.models import (
    Candidate,
    Evidence,
    FunctionRecord,
    LoggerInfo,
    NamingPlan,
    StringDiagnostic,
    StringRecord,
)
from magic_strings.core.report import (
    LINK_PREFIX,
    link_for,
    render_apply_report,
    render_function_report,
    render_plan_report,
    render_revert_report,
)
from magic_strings.core.resolver import Rejection, RenameAction

F1, F2, F3 = 0x1000, 0x2000, 0x3000
LINK_RE = re.compile(r"\]\(([^)]*)\)")


def only_our_links(markdown: str) -> bool:
    return all(re.fullmatch(r"binaryninja://\?expr=0x[0-9a-f]+", target) for target in LINK_RE.findall(markdown))


def test_link_for():
    assert link_for(0x401000) == LINK_PREFIX + "0x401000" == "binaryninja://?expr=0x401000"
    for bad in (-1, 1 << 64, "0x10", True):
        with pytest.raises(ValueError):
            link_for(bad)  # type: ignore[arg-type]


def test_addresses_are_links_only_when_asked():
    plan = plan_names([StringRecord(0x9000, "parse_header: bad magic", (F1,))], [FunctionRecord(F1, "sub_1000")])
    plain, text = render_plan_report(plan)
    linked, linked_text = render_plan_report(plan, links=True)
    assert "](" not in plain
    assert "| [0x1000](binaryninja://?expr=0x1000) | sub\\_1000 | parse\\_header |" in linked
    assert text == linked_text  # the plain-text version never carries links
    assert only_our_links(linked)


def conflict_plan() -> NamingPlan:
    strings = [
        StringRecord(0x9000, "parse_header: bad magic", (F1,)),
        StringRecord(0x9010, "parse_header: also bad", (F1,)),
        StringRecord(0x9100, "parse_header: once", (F2,)),
        StringRecord(0x9200, "main_loop: usage", (F3,)),
        StringRecord(0x9300, "read_block: short", (F2,)),
        StringRecord(0x9400, "write_block: short", (F2,)),
    ]
    functions = [FunctionRecord(F1, "sub_1000"), FunctionRecord(F2, "sub_2000"), FunctionRecord(F3, "main_loop")]
    return plan_names(strings, functions)


def test_not_renamed_table_spells_out_the_reasons():
    plan = conflict_plan()
    _, text = render_plan_report(plan, threshold=0.5)
    assert "Candidate name" in text and "Current name" in text
    assert "conflict: another function has a higher score for this name (won by sub_1000 at 0x1000, score 0.98)" in text
    assert "competing-names: another name fits this function about as well (" in text
    assert "main_loop" not in text.split("Not renamed")[1].split("Rejections")[0]  # already named: not listed
    assert "1 candidate(s) for functions that already have a real or user-defined name are not listed" in text
    assert "already-named" in text.split("Rejections by reason")[1]  # but still counted


def test_reason_details_for_superseded_and_threshold():
    plan = NamingPlan(
        actions=(RenameAction(F1, "best_name", 0.9, "sub_1000"),),
        candidates=(Candidate(F1, "best_name", 0.9, ()), Candidate(F1, "other_name", 0.6, ())),
        rejected=(
            Rejection(F1, "other_name", 0.6, "superseded"),
            Rejection(F2, "weak_name", 0.3, "below-threshold"),
            Rejection(F2, "weird", 0.2, "invalid-name"),
            Rejection(F2, "lonely", 0.7, "competing-names"),
        ),
    )
    _, text = render_plan_report(plan, threshold=0.5)
    assert "superseded: the function got a name with a higher score (named best_name instead)" in text
    assert "below-threshold: the score is below the threshold (needs 0.50)" in text
    assert "competing-names: another name fits this function about as well" in text
    assert "weird" not in text.split("Not renamed")[1].split("Rejections")[0]
    _, text = render_plan_report(plan)
    assert "below-threshold: the score is below the threshold" in text and "(needs" not in text


def test_inferred_loggers_and_footer():
    plan = NamingPlan(inferred_loggers=(LoggerInfo(0x8000, "sub_8000", 4, "function name in argument 2"),))
    markdown, text = render_plan_report(plan, links=True, footer=["Run Apply next."])
    assert "Logging functions recognised by how they are called (1)" in text
    assert "sub_8000" in text and "function name in argument 2" in text
    assert "[0x8000](binaryninja://?expr=0x8000)" in markdown
    assert text.rstrip().endswith("Run Apply next.")


def evidence(**kwargs) -> Evidence:
    values = dict(
        string_address=0x9000, excerpt="parse_header: x", kind=Kind.LOG_PREFIX, confidence=0.85, log_call=False, shared_by=1
    )
    values.update(kwargs)
    return Evidence(**values)  # type: ignore[arg-type]


def apply_plan_with(actions) -> NamingPlan:
    return NamingPlan(
        actions=tuple(actions),
        candidates=tuple(Candidate(a.address, a.new_name, a.score, (evidence(),)) for a in actions),
    )


def test_apply_report_lists_what_was_done():
    done = RenameAction(F1, "parse_header", 0.85, "sub_1000")
    skipped = RenameAction(F2, "read_block", 0.8, "sub_2000")
    plan = apply_plan_with([done, skipped])
    markdown, text = render_apply_report(
        plan,
        [done],
        [(skipped, "the function was renamed after the plan was made")],
        comments_added=1,
        tags_added=1,
        journal_entries_dropped=3,
        warnings=["journal warning"],
        view_name="a.bin",
        threshold=0.5,
        source="Used the plan from the preview.",
        links=True,
    )
    assert text.startswith("Magic Strings: renamed 1 function(s)")
    assert "Planned renames: 2, applied: 1, skipped: 1" in text
    assert "1 function comment(s) added, 1 function tag(s) added." in text
    assert "3 oldest entries were dropped" in text and "journal warning" in text
    assert "Used the plan from the preview." in text and "Binary: a.bin" in text and "Threshold: 0.50" in text
    renamed = text.split("Renamed (1)")[1].split("Skipped (1)")[0]
    assert "parse_header" in renamed and "read_block" not in renamed
    assert "the function was renamed after the plan was made" in text.split("Skipped (1)")[1]
    assert "Edit > Undo" in text
    assert only_our_links(markdown) and "[0x2000](binaryninja://?expr=0x2000)" in markdown


def test_apply_report_after_a_rollback():
    action = RenameAction(F1, "parse_header", 0.85, "sub_1000")
    _, text = render_apply_report(apply_plan_with([action]), [], [(action, "rolled back")], error="RuntimeError: disk full")
    assert text.startswith("Magic Strings: apply failed, nothing changed")
    assert "The step failed and was rolled back: RuntimeError: disk full" in text
    assert "Renamed (" not in text and "Skipped (" not in text and "Edit > Undo" not in text


def test_apply_report_with_nothing_applied():
    action = RenameAction(F1, "parse_header", 0.85, "sub_1000")
    _, text = render_apply_report(apply_plan_with([action]), [], [(action, "invalid name")])
    assert "Planned renames: 1, applied: 0, skipped: 1" in text and "Renamed (" not in text
    assert "Edit > Undo" not in text


def test_revert_report():
    restored = JournalEntry(F1, "sub_1000", "parse_header", 0.9, 2)
    left = JournalEntry(F2, "sub_2000", "read_block", 0.9, 2)
    again = JournalEntry(F3, "sub_3000", "write_block", 0.9, 1)
    markdown, text = render_revert_report(
        [restored],
        [(left, "the function was renamed after Magic Strings named it")],
        already_restored=[again],
        warnings=["w"],
        view_name="a.bin",
        scope="Restoring the names changed by the last apply (run 2).",
        links=True,
    )
    assert text.startswith("Magic Strings: restored 1 name(s)")
    assert "Restoring the names changed by the last apply (run 2)." in text
    assert "1 function(s) already had their original name again" in text
    assert "Restored (1)" in text and "Left alone (1)" in text and "read_block" in text
    assert only_our_links(markdown)
    _, empty = render_revert_report([], [])
    assert "There was nothing to restore." in empty
    _, failed = render_revert_report([], [(restored, "rolled back")], error="RuntimeError: locked")
    assert failed.startswith("Magic Strings: restore failed, nothing changed") and "Left alone" not in failed


def test_function_report_with_diagnostics_and_roles():
    items = (
        evidence(role=ROLE_NAME, log_call=True),
        evidence(string_address=0x9100, role=ROLE_EXPRESSION, log_call=True),
        evidence(string_address=0x9200, role=ROLE_FILE, log_call=True, via_data=True),
        evidence(string_address=0x9300, role=ROLE_LOG, log_call=True, full_name="Outer::Inner::parse_header"),
        evidence(
            string_address=0x9400,
            kind=Kind.QUALIFIED_NAME,
            confidence=0.9,
            excerpt="int parse_header(const char *)",
            text="int parse_header(const char *)",
        ),
    )
    plan = NamingPlan(
        candidates=(Candidate(F1, "parse_header", 0.95, items),),
        rejected=(Rejection(F1, "parse_header", 0.95, "conflict", F2),),
        function_names=((F2, "sub_2000"),),
    )
    strings = [
        StringDiagnostic(0x9000, "parse_header", "IDENTIFIER: parse_header (confidence 0.45)", used=True),
        StringDiagnostic(0x9500, "Error: oops", "a message label (Error:), not a function name"),
        StringDiagnostic(0x9600, "parse_header", "via a structure", via_data=True),
    ]
    markdown, text = render_function_report(
        plan, F1, current_name="sub_1000", strings=strings, notes=["Calls these logging functions: printf."], links=True
    )
    assert "yes (function-name argument)" in text and "yes (assertion expression)" in text
    assert "yes (source-file argument); via data" in text
    assert "| yes | parse\\_header: x |" in markdown  # the plain log role
    assert "Shortened to the name length limit from Outer::Inner::parse_header." in text
    assert "Recovered signature: int parse_header(const char *)" in text
    assert "Strings referenced by this function (3)" in text
    assert "used: IDENTIFIER: parse_header" in text and "a message label (Error:)" in text and "(via data)" in text
    assert "Calls these logging functions: printf." in text
    assert "won by sub_2000 at 0x2000" in text  # the Why column
    assert only_our_links(markdown) and "[0x9500](binaryninja://?expr=0x9500)" in markdown


def test_function_report_signature_and_empty_states():
    best = evidence(
        string_address=0x9400,
        kind=Kind.QUALIFIED_NAME,
        confidence=0.9,
        excerpt="int parse_header(const char *)",
        text="int parse_header(const char *)",
    )
    plan = NamingPlan(candidates=(Candidate(F1, "parse_header", 0.9, (best,)),))
    _, text = render_function_report(plan, F1)
    assert "Recovered signature: int parse_header(const char *)" in text
    _, text = render_function_report(NamingPlan(), F1, strings=[StringDiagnostic(0x9000, "hello", "no form")])
    assert "None of the strings this function references gives a usable name" in text
    _, text = render_function_report(NamingPlan(), F1)
    assert "No debug or log string referenced by this function carries a usable name." in text


HOSTILE = '<img src=x onerror=alert(1)>![a](http://evil/x.png)[link](javascript:alert(1))|`code`\n# heading'


def test_hostile_strings_with_links_enabled():
    strings = [StringRecord(0x9000, "parse_header: " + HOSTILE, (F1,)), StringRecord(0x9100, HOSTILE, (F2,))]
    plan = plan_names(strings, [FunctionRecord(F1, "sub_1000"), FunctionRecord(F2, "sub_<b>2000</b>")])
    action = plan.actions[0]
    outputs = [
        render_plan_report(plan, links=True, notes=[HOSTILE])[0],
        render_function_report(
            plan, F1, links=True, strings=[StringDiagnostic(0x9000, HOSTILE, HOSTILE)], notes=[HOSTILE]
        )[0],
        render_apply_report(plan, [action], [(action, HOSTILE)], warnings=[HOSTILE], links=True, source=HOSTILE)[0],
        render_revert_report(
            [JournalEntry(F1, "<b>old</b>", "parse_header", 0.9, 1)],
            [(JournalEntry(F2, "x", "y_z", 0.5, 1), HOSTILE)],
            warnings=[HOSTILE],
            scope=HOSTILE,
            links=True,
        )[0],
    ]
    for output in outputs:
        assert "<img" not in output and "<b>" not in output and "![" not in output
        assert only_our_links(output)
        assert "\n# heading" not in output


def test_function_report_for_already_named_functions():
    other = Candidate(F1, "parse_header", 0.9, (evidence(),))
    plan = NamingPlan(candidates=(other,), rejected=(Rejection(F1, "parse_header", 0.9, "already-named"),))
    _, text = render_function_report(plan, F1, current_name="main_loop")
    assert "The function already has a name (main_loop); functions with a real or user-defined name are never renamed." in text
    same = NamingPlan(candidates=(Candidate(F1, "main_loop", 0.9, (evidence(),)),))
    _, text = render_function_report(same, F1, current_name="main_loop")
    assert "already carries one of the candidate names. Functions with a real or user-defined name are never" in text
    row = [line for line in text.splitlines() if line.startswith("main_loop")][0]
    assert row.split()[-2:] == ["current", "name"]  # no "Why" text for the current name
    _, text = render_function_report(plan, F1, current_name="sub_1000")
    assert "The function already has a name (" not in text and "Would not be renamed" in text


def test_shortened_names_are_shown_with_their_full_name():
    item = evidence(full_name="Outer::Inner::parse_header")
    action = RenameAction(F1, "Inner::parse_header", 0.85, "sub_1000")
    plan = NamingPlan(actions=(action,), candidates=(Candidate(F1, action.new_name, 0.85, (item,)),))
    _, text = render_plan_report(plan)
    assert "Inner::parse_header (shortened from Outer::Inner::parse_header)" in text
    _, text = render_apply_report(plan, [action], [])
    assert "Inner::parse_header (shortened from Outer::Inner::parse_header)" in text


def test_restore_tables_are_in_address_order():
    entries = [JournalEntry(F3, "sub_3000", "c_c", 0.9, 1), JournalEntry(F1, "sub_1000", "a_a", 0.9, 1)]
    _, text = render_revert_report(entries, [(entries[0], "x"), (entries[1], "y")])
    restored = text.split("Restored (2)")[1].split("Left alone")[0]
    assert restored.index("0x1000") < restored.index("0x3000")
    left = text.split("Left alone (2)")[1]
    assert left.index("0x1000") < left.index("0x3000")
