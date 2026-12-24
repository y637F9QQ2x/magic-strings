from __future__ import annotations

import re

import pytest

from magic_strings.core.classifiers import Kind
from magic_strings.core.engine import plan_names
from magic_strings.core.models import Candidate, Evidence, FunctionRecord, NamingOptions, NamingPlan, StringRecord
from magic_strings.core.report import (
    describe_rejection,
    md_escape,
    printable,
    rejection_meaning,
    render_function_report,
    render_plan_report,
)
from magic_strings.core.resolver import Rejection, RenameAction

F1, F2 = 0x1000, 0x2000


@pytest.mark.parametrize(
    "text,expected",
    [
        ("plain", "plain"),
        ("a\nb", "a\\nb"),
        ("tab\there", "tab\\there"),
        ("cr\r", "cr\\r"),
        ("back\\slash", "back\\\\slash"),
        ("nul\x00", "nul\\x00"),
        ("esc\x1b[31m", "esc\\x1b[31m"),
        ("rtl\u202eevil", "rtl\\u202eevil"),
        ("line\u2028sep", "line\\u2028sep"),
        ("nb\u00a0sp", "nb\\xa0sp"),
        ("private\U000f0000", "private\\U000f0000"),
        ("café \u65e5\u672c", "café \u65e5\u672c"),
        (42, "42"),
    ],
)
def test_printable(text, expected):
    assert printable(text) == expected


def test_printable_truncates_without_splitting_escapes():
    assert printable("abcdef", 4) == "abcd..."
    assert printable("ab\ncd", 3) == "ab..."
    assert printable("ab\ncd", 4) == "ab\\n..."
    assert printable("abcd", 4) == "abcd"
    assert printable("", 4) == ""


def test_md_escape():
    assert md_escape("<b>&</b>") == "&lt;b&gt;&amp;&lt;/b&gt;"
    assert md_escape("a|b") == "a\\|b"
    assert md_escape("[x](y)") == "\\[x\\]\\(y\\)"
    assert md_escape("![img](u)") == "\\!\\[img\\]\\(u\\)"
    assert md_escape("_*`#~+-.") == "\\_\\*\\`\\#\\~\\+\\-\\."
    assert md_escape("plain text 123") == "plain text 123"


F3 = 0x3000


def sample_plan() -> NamingPlan:
    strings = [
        StringRecord(0x9000, "parse_header: bad magic", (F1,)),
        StringRecord(0x9100, "parse_header: also", (F2,)),
        StringRecord(0x9200, "helper: odd state", (F1, F2)),
        StringRecord(0x9300, "read_block(): short read", (F3,)),
    ]
    functions = [FunctionRecord(F1, "sub_1000"), FunctionRecord(F2, "sub_2000"), FunctionRecord(F3, "sub_3000")]
    return plan_names(strings, functions)


def test_plan_report_lists_renames_and_rejections():
    plan = sample_plan()
    markdown, text = render_plan_report(plan, view_name="sample.bin", threshold=0.5, notes=["Note one"])
    assert "Renames (1)" in text
    assert "0x3000   sub_3000      read_block" in text
    assert 'LOG_PREFIX at 0x9300: "read_block(): short read"' in text
    assert "0x1000" in text and "0x2000" in text
    assert "ambiguous" in text and "below-threshold" in text
    assert "Binary: sample.bin" in text and "Threshold: 0.50" in text and "Note one" in text
    assert "## Renames \\(1\\)" in markdown and "| Address | Current name | New name |" in markdown
    assert "| 0x3000 | sub\\_3000 | read\\_block | 0\\.90 |" in markdown
    assert markdown.endswith("\n") and text.endswith("\n")


def test_plan_report_without_renames():
    markdown, text = render_plan_report(NamingPlan(), title="T")
    assert "No function qualifies for a new name." in text
    assert markdown.startswith("# T\n")
    cancelled = NamingPlan(cancelled=True, truncated=True)
    _, text = render_plan_report(cancelled)
    assert "cancelled" in text and "Limits were reached" in text


def test_plan_report_counts_are_lower_bounds_when_truncated():
    strings = [StringRecord(0x9000 + i, f"func_{i}: oops", (F1 + i,)) for i in range(5)]
    plan = plan_names(strings, options=NamingOptions(max_strings=3))
    assert plan.truncated
    _, text = render_plan_report(plan)
    assert f"at least {plan.strings_used} carry a name" in text
    assert f"Candidates: at least {len(plan.candidates)}," in text
    assert f"renames: {len(plan.actions)}" in text
    assert "not considered for renaming" not in text
    _, exact = render_plan_report(plan_names(strings))
    assert "at least" not in exact and "Candidates: 5," in exact


def test_plan_report_row_limit():
    strings = [StringRecord(0x9000 + i, f"name_{i}: broken", (F1 + i,)) for i in range(5)]
    plan = plan_names(strings)
    markdown, text = render_plan_report(plan, max_rows=2)
    assert "... 3 more not shown" in text
    assert "3 more not shown" in markdown


def test_function_report():
    plan = sample_plan()
    markdown, text = render_function_report(plan, F1, current_name="sub_1000", threshold=0.5, view_name="s.bin")
    assert "Magic Strings: sub_1000 at 0x1000" in text
    assert "parse_header" in text and "helper" in text
    assert "ambiguous" in text and "below-threshold" in text
    assert "Evidence for parse_header" in text
    assert "# Magic Strings: sub\\_1000 at 0x1000" in markdown


def test_function_report_statuses():
    evidence = (Evidence(0x9000, "parse_header: x", Kind.LOG_PREFIX, 0.85, True, 2),)
    plan = NamingPlan(
        actions=(RenameAction(F1, "parse_header", 0.85, "sub_1000"),),
        candidates=(Candidate(F1, "parse_header", 0.85, evidence), Candidate(F1, "other", 0.6, evidence)),
        rejected=(Rejection(F1, "other", 0.6, "superseded"),),
    )
    _, text = render_function_report(plan, F1)
    assert "Would be renamed to parse_header" in text and "chosen" in text and "superseded" in text
    assert "yes" in text  # log call column
    winner = NamingPlan(
        candidates=(Candidate(F2, "parse_header", 0.7, evidence),),
        rejected=(Rejection(F2, "parse_header", 0.7, "conflict", F1),),
    )
    _, text = render_function_report(winner, F2)
    assert "conflict (won by 0x1000)" in text and "Would not be renamed" in text
    current = NamingPlan(candidates=(Candidate(F2, "parse_header", 0.7, evidence),))
    _, text = render_function_report(current, F2, current_name="parse_header")
    assert "current name" in text and "already carries" in text
    _, text = render_function_report(current, F2)
    assert "not chosen" in text
    _, text = render_function_report(NamingPlan(), F1)
    assert "No debug or log string" in text


HOSTILE = '<img src=x onerror=alert(1)>![a](http://evil/x.png)[link](javascript:alert(1))|`code`\n# heading'


def test_untrusted_strings_cannot_inject_markup():
    strings = [
        StringRecord(0x9000, "parse_header: " + HOSTILE, (F1,)),
        StringRecord(0x9100, "<b>x</b>_y: " + HOSTILE, (F2,)),
    ]
    plan = plan_names(strings, [FunctionRecord(F1, "sub_1000"), FunctionRecord(F2, "sub_<b>2000</b>")])
    assert plan.action_for(F1) is not None
    markdown, text = render_plan_report(plan, view_name="<script>", notes=[HOSTILE])
    assert "img src" in markdown  # the text is shown, but inert
    function_markdown, _ = render_function_report(plan, F1, current_name="<b>x</b>")
    for output in (markdown, function_markdown):
        assert "<img" not in output and "<script" not in output and "<b>" not in output
        assert "![" not in output and "](" not in output
        assert not re.search(r"(?m)^#+ (?!Magic Strings|Renames|Not renamed|Rejections|Candidates|Evidence)", output)
    assert "\n# heading" not in text


def test_rejection_helpers():
    assert rejection_meaning("conflict").startswith("another function")
    assert rejection_meaning("unknown-reason") == "unknown-reason"
    assert describe_rejection(Rejection(F1, "x", 0.5, "conflict", F2)) == (
        "0x1000 x: another function has a higher score for this name (0x2000)"
    )
    assert describe_rejection(Rejection(None, "junk", 0.0, "invalid")).startswith("- junk")


def test_plan_report_without_candidate_details():
    plan = NamingPlan(actions=(RenameAction(F1, "parse_header", 0.9, None),))
    _, text = render_plan_report(plan, current_names={F1: "sub_1000"})
    assert "0x1000   sub_1000      parse_header  0.90" in text
