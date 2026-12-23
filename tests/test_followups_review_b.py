"""Reviewed follow-ups: C++ keywords as names, the MSVC invalid-parameter APIs, ``%s(%d):`` name slots,
the possible-value and argument caps as warnings, and the plan export (core renderers and command)."""

from __future__ import annotations

import csv
import io
import json

import binaryninja as bn
import pytest
from ms_testkit import PARSE, READ, add_ref_string, make_view, names, sample_view

from magic_strings import bn_adapter as adapter
from magic_strings import plugin
from magic_strings.core.callsites import KNOWN_APIS, ROLE_EXPRESSION, ROLE_FILE, ROLE_NAME, ApiSpec, CallSite
from magic_strings.core.callsites import analyze_calls, api_spec, format_name_slots
from magic_strings.core.classifiers import classify_string, is_name_like, name_quality, name_shape, rejection_reason
from magic_strings.core.engine import classify_for_naming
from magic_strings.core.models import Candidate, Evidence, LoggerInfo, NamingOptions, NamingPlan
from magic_strings.core.classifiers import Kind
from magic_strings.core.report import (
    EXPORT_COLUMNS,
    EXPORT_FORMAT,
    EXPORT_FORMAT_VERSION,
    MAX_REPORT_ROWS,
    plan_export_rows,
    render_plan_csv,
    render_plan_json,
)
from magic_strings.core.resolver import REASON_ALREADY_NAMED, REASON_BELOW_THRESHOLD, REASON_CONFLICT, Rejection
from magic_strings.core.resolver import RenameAction
from magic_strings.core.classifiers import STOPWORDS
from magic_strings.core.sanitizer import C_KEYWORDS, CXX_KEYWORDS, CXX_SYNTAX_PREFIXES, sanitize_name

OPTIONS = NamingOptions()
F1 = 0x401000
LOGGER = 0x401800

# --------------------------------------------------------------------------
# C++ keywords
# --------------------------------------------------------------------------

#: ISO/IEC 14882:2024 (C++23) [lex.key] Table 5 keywords, and [lex.digraph] alternative tokens.
CXX23_KEYWORDS = """
alignas alignof asm auto bool break case catch char char8_t char16_t char32_t class co_await co_return co_yield
concept const consteval constexpr constinit const_cast continue decltype default delete do double dynamic_cast
else enum explicit export extern false float for friend goto if inline int long mutable namespace new noexcept
nullptr operator private protected public register reinterpret_cast requires return short signed sizeof static
static_assert static_cast struct switch template this thread_local throw true try typedef typeid typename union
unsigned using virtual void volatile wchar_t while
""".split()
ALTERNATIVE_TOKENS = "and and_eq bitand bitor compl not not_eq or or_eq xor xor_eq".split()
CONTEXTUAL = ["final", "override", "import", "module"]


def test_cxx_keyword_table_matches_the_standard():
    assert len(CXX23_KEYWORDS) == 81 and len(CXX23_KEYWORDS) + len(ALTERNATIVE_TOKENS) == 92
    expected = (frozenset(CXX23_KEYWORDS) | frozenset(ALTERNATIVE_TOKENS)) - C_KEYWORDS
    assert CXX_KEYWORDS == expected
    assert not CXX_KEYWORDS & C_KEYWORDS
    assert not CXX_KEYWORDS & frozenset(CONTEXTUAL)


#: C++ syntax that is never a compiled function's own name (access specifiers, character types, casts,
#: coroutine keywords, alternative tokens).
CXX_SYNTAX = """
public private protected wchar_t char8_t char16_t char32_t const_cast dynamic_cast reinterpret_cast static_cast
co_await co_return co_yield
""".split() + ALTERNATIVE_TOKENS


def test_cxx_syntax_prefixes_are_the_narrow_subset():
    assert CXX_SYNTAX_PREFIXES == frozenset(CXX_SYNTAX)
    assert CXX_SYNTAX_PREFIXES <= CXX_KEYWORDS
    assert not CXX_SYNTAX_PREFIXES & C_KEYWORDS


@pytest.mark.parametrize("word", sorted(CXX_SYNTAX_PREFIXES))
def test_cxx_syntax_words_are_never_names(word):
    assert name_shape(word) == 0.0
    assert name_quality(word) == 0.0
    assert not is_name_like(word)
    assert classify_for_naming(f"{word}: something went wrong") is None
    assert classify_string(word) is None


@pytest.mark.parametrize("word", sorted(CXX_KEYWORDS - CXX_SYNTAX_PREFIXES))
def test_other_cxx_keywords_stay_usable_names(word):
    # Rust methods (Builder::new), C functions and qualified-name components may be spelled like these.
    assert name_shape(word) > 0.0 or word.lower() in STOPWORDS
    assert name_quality(f"Builder::{word}") > 0.0
    assert name_quality(f"{word}::bar_baz") > 0.0


@pytest.mark.parametrize(
    "text,name",
    [
        ("Builder::new", "Builder::new"),
        ("Foo::delete", "Foo::delete"),
        ("Box::new: allocation failed", "Box::new"),
        ("alloc::vec::Vec::new", "alloc::vec::Vec::new"),
        ("new", "new"),
        ("int new(void)", "new"),
        ("export: failed to write", "export"),
        ("private: struct _GUID __cdecl Foo::id(void)", "Foo::id"),
    ],
)
def test_names_spelled_like_cxx_keywords_are_found(text, name):
    found = classify_for_naming(text)
    assert found is not None and found[1] == name, text
    assert rejection_reason(text) == ""


@pytest.mark.parametrize(
    "text,reason",
    [
        ("protected", "a C++ keyword"),
        ("dynamic_cast", "a C++ keyword"),
        ("private: something went wrong", "the prefix (private) is a C or C++ keyword, not a function name"),
        ("wchar_t: bad value", "the prefix (wchar_t) is a C or C++ keyword, not a function name"),
        ("co_await: bad value", "the prefix (co_await) is a C or C++ keyword, not a function name"),
    ],
)
def test_cxx_keyword_rejection_reasons(text, reason):
    assert rejection_reason(text) == reason


@pytest.mark.parametrize("word", CONTEXTUAL)
def test_contextual_identifiers_stay_valid_names(word):
    found = classify_for_naming(f"{word}: something went wrong")
    assert found is not None and found[1] == word


def test_msvc_funcsig_with_an_access_specifier_names_the_method_not_the_specifier():
    for text, name in [
        ("private: struct _GUID __cdecl Foo::id(void)", "Foo::id"),
        ("public: class std::basic_string<char> __cdecl Foo::name(void) const", "Foo::name"),
        ("public: void __thiscall Foo::Bar::baz(void)", "Foo::Bar::baz"),
    ]:
        found = classify_for_naming(text)
        assert found is not None and found[1] == name, text


def test_sanitizer_behaviour_for_c_keywords_is_unchanged():
    assert sanitize_name("int") == "fn_int"
    assert sanitize_name("delete") == "delete"  # sanitizing is about C identifiers; the classifiers reject it


# --------------------------------------------------------------------------
# MSVC _invalid_parameter / _invoke_watson
# --------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["_invalid_parameter", "__imp__invalid_parameter", "_invoke_watson", "j__invoke_watson"])
def test_invalid_parameter_api_layout(name):
    assert api_spec(name) == ApiSpec(name_args=(1,), expression_args=(0,), file_args=(2,))


@pytest.mark.parametrize("name", ["_invalid_parameter_noinfo", "_invalid_parameter_noinfo_noreturn"])
def test_argumentless_invalid_parameter_variants_are_not_listed(name):
    assert name not in KNOWN_APIS and api_spec(name) is None


def test_invalid_parameter_call_gives_each_argument_its_role():
    expr, func, path = 0x403000, 0x403040, 0x403080
    texts = {expr: "(buffer != nullptr)", func: "parse_header", path: "d:\\src\\parser.cpp"}
    site = CallSite(F1, F1 + 0x20, LOGGER, ("_invalid_parameter",), (expr, func, path, 12, 0))
    analysis = analyze_calls([site], texts)
    assert analysis.role(F1, func) == ROLE_NAME
    assert analysis.role(F1, expr) == ROLE_EXPRESSION
    assert analysis.role(F1, path) == ROLE_FILE


# --------------------------------------------------------------------------
# "%s(%d):" name slots
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "fmt,slots",
    [
        ("%s(%d): bad magic", (0,)),
        ("%hs(%d): hr=0x%08x", (0,)),
        ("%ws(%u): failed", (0,)),
        ("%S(%i): x", (0,)),
        ("%ls(%ld) : x", (0,)),
        ("%s(%lu)\t: x", (0,)),
        # Without a colon "(%d)" is a count or index in a message, not a line number after a name.
        ("%ws(%u) failed", ()),
        ("%s(%lu) x", ()),
        ("%s(%d) failed", ()),
        ("%s(%u) retries", ()),
        ("%s(%d)x", ()),
        ("%s(%d)", ()),
        ("%s(%x): x", ()),
        ("%s(%d)::x", ()),
        ("%hs(%u)\\%hs!%p:", ()),  # WIL: file(line)\module!address
        ("%d(%d): x", ()),
        ("x" * 100 + " %s(%d): late", ()),
    ],
)
def test_paren_line_name_slot(fmt, slots):
    assert format_name_slots(fmt) == slots


def test_paren_line_slot_gives_the_name_bonus_but_a_path_stays_a_path():
    fmt, name, path = 0x403000, 0x403040, 0x403080
    texts = {fmt: "%hs(%d): hr=0x%08x", name: "parse_header", path: "src/parser.c"}
    site = CallSite(F1, F1 + 0x20, 0x401900, (), (fmt, name, 12, 5))
    assert analyze_calls([site], texts).role(F1, name) == ROLE_NAME
    site = CallSite(F1, F1 + 0x20, 0x401900, (), (fmt, path, 12, 5))
    # A __FILE__ path in the slot ("%hs(%u)" is often file(line)) is not a function name: no name role.
    assert analyze_calls([site], texts).role(F1, path) != ROLE_NAME


# --------------------------------------------------------------------------
# Possible-value budget and argument caps (adapter)
# --------------------------------------------------------------------------


def logged_view(params):
    bv = make_view()
    caller = bv.create_function(F1)
    bv.create_function(LOGGER, "log_error")
    add_ref_string(bv, caller, 0x403000, "parse_header")
    caller.add_call(F1 + 0x20, LOGGER, params)
    return bv


def test_possible_value_budget_is_reported_when_it_runs_out(monkeypatch):
    bv = logged_view([bn.mlil_var("rdi", possible=0x403000), bn.mlil_var("rsi", possible=0x403000)])
    data = adapter.collect(bv, OPTIONS)
    assert not any("possible-value" in warning for warning in data.warnings)
    monkeypatch.setattr(adapter, "MAX_POSSIBLE_VALUE_QUERIES", 1)
    data = adapter.collect(bv, OPTIONS)
    assert any(
        "possible-value analysis stopped after 1 queries" in warning
        and "at least 1 function(s)" in warning
        and f"{F1:#x}" in warning
        for warning in data.warnings
    )
    plan, warnings = adapter.build_plan(bv, OPTIONS)
    assert any("possible-value" in warning for warning in warnings)


def test_spending_the_whole_budget_without_needing_more_is_not_reported(monkeypatch):
    monkeypatch.setattr(adapter, "MAX_POSSIBLE_VALUE_QUERIES", 1)
    bv = logged_view([bn.mlil_var("rdi", possible=0x403000), bn.mlil_const(3)])
    assert not any("possible-value" in warning for warning in adapter.collect(bv, OPTIONS).warnings)


def test_constant_value_marks_an_exhausted_budget():
    budget = [0]
    assert adapter._constant_value(bn.mlil_var("rdi", possible=0x403000), budget) is None
    assert budget == [-1]
    budget = [1]
    assert adapter._constant_value(bn.mlil_var("rdi", possible=0x403000), budget) == 0x403000
    assert budget == [0]


def test_calls_with_more_arguments_than_examined_are_reported():
    padding = [bn.mlil_const(0)] * adapter.MAX_CALL_PARAMS
    data = adapter.collect(logged_view([0x403000] + padding[:-1]), OPTIONS)
    assert not any("arguments were examined" in warning for warning in data.warnings)
    data = adapter.collect(logged_view([0x403000] + padding), OPTIONS)
    assert any(
        f"only the first {adapter.MAX_CALL_PARAMS} arguments were examined in 1 call(s)" in warning
        and f"{F1 + 0x20:#x}" in warning
        for warning in data.warnings
    )
    assert data.strings[0].log_call_functions == (F1,)


# --------------------------------------------------------------------------
# Plan export: core renderers
# --------------------------------------------------------------------------

EVIDENCE = Evidence(0x403000, "parse_header: bad magic", Kind.LOG_PREFIX, 0.85, True, 1, role=ROLE_NAME)


def export_plan_fixture() -> NamingPlan:
    return NamingPlan(
        actions=(RenameAction(0x401000, "parse_header", 0.9, "sub_401000"),),
        candidates=(
            Candidate(0x401000, "parse_header", 0.9, (EVIDENCE,)),
            Candidate(0x401100, "parse_header", 0.6, (EVIDENCE,)),
        ),
        rejected=(
            Rejection(0x401100, "parse_header", 0.6, REASON_CONFLICT, winner=0x401000),
            Rejection(0x401200, "=cmd|' /C calc'!A0", 0.3, REASON_BELOW_THRESHOLD),
            Rejection(0x401300, "main_loop", 0.7, REASON_ALREADY_NAMED),
            Rejection(None, "broken", 0.1, "invalid"),
        ),
        inferred_loggers=(LoggerInfo(0x401800, "sub_401800", 5, "function name in argument 2"),),
        function_names=((0x401000, "sub_401000"), (0x401100, "sub_401100"), (0x401300, "main")),
        strings_total=10,
        strings_scanned=10,
        strings_used=3,
    )


def test_export_rows_list_everything_in_order():
    rows = plan_export_rows(export_plan_fixture(), threshold=0.5)
    assert all(tuple(row) == EXPORT_COLUMNS for row in rows)
    assert [row["section"] for row in rows] == ["rename", "not-renamed", "not-renamed", "not-renamed", "not-renamed", "logger"]
    rename = rows[0]
    assert rename["address"] == "0x401000" and rename["current_name"] == "sub_401000"
    assert rename["name"] == "parse_header" and rename["score"] == 0.9
    assert rename["evidence_address"] == "0x403000" and rename["evidence_kind"] == "LOG_PREFIX"
    assert rename["evidence_role"] == ROLE_NAME and rename["evidence_text"] == "parse_header: bad magic"
    # Highest score first, every reason (also those the report only counts), malformed ones last.
    assert [row["name"] for row in rows[1:5]] == ["main_loop", "parse_header", "=cmd|' /C calc'!A0", "broken"]
    assert rows[1]["reason"] == REASON_ALREADY_NAMED and rows[1]["current_name"] == "main"
    assert "won by sub_401000 at 0x401000" in rows[2]["detail"] and rows[2]["evidence_kind"] == "LOG_PREFIX"
    assert rows[3]["detail"].endswith("(needs 0.50)") and rows[3]["evidence_address"] == ""
    assert rows[4]["address"] == "" and rows[4]["current_name"] == ""
    logger = rows[5]
    assert logger["address"] == "0x401800" and logger["score"] is None
    assert logger["detail"] == "5 caller(s); function name in argument 2"


def test_export_is_not_capped_at_the_report_rows():
    count = MAX_REPORT_ROWS + 5
    actions = tuple(RenameAction(0x500000 + 16 * i, f"func_{i}", 0.8) for i in range(count))
    rows = plan_export_rows(NamingPlan(actions=actions), current_names={0x500000: "sub_500000"})
    assert len(rows) == count and rows[0]["current_name"] == "sub_500000" and rows[1]["current_name"] == ""
    assert render_plan_csv(NamingPlan(actions=actions)).count("\n") == count + 1


def test_export_shortened_names_and_unusual_text():
    evidence = Evidence(0x403000, "x\ny", Kind.QUALIFIED_NAME, 0.8, False, 1, full_name="A::" + "b" * 300)
    plan = NamingPlan(
        actions=(RenameAction(0x401000, "-[Foo bar:]", 0.8),),
        candidates=(Candidate(0x401000, "-[Foo bar:]", 0.8, (evidence,)),),
    )
    row = plan_export_rows(plan)[0]
    assert row["detail"].startswith("shortened from A::bbb") and row["evidence_text"] == "x\\ny"
    assert row["evidence_role"] == ""
    logged = Evidence(0x403000, "abc", Kind.IDENTIFIER, 0.8, True, 1)
    plan = NamingPlan(
        actions=(RenameAction(0x401000, "abc_def", 0.8),),
        candidates=(Candidate(0x401000, "abc_def", 0.8, (logged,)),),
    )
    assert plan_export_rows(plan)[0]["evidence_role"] == "log"
    text = render_plan_csv(NamingPlan(actions=(RenameAction(0x401000, "-[Foo bar:]", 0.8),)))
    assert list(csv.reader(io.StringIO(text)))[1][3] == "'-[Foo bar:]"


def test_csv_export_round_trips_and_defuses_formulas():
    text = render_plan_csv(export_plan_fixture(), threshold=0.5)
    assert "\r" not in text and text.endswith("\n")
    table = list(csv.reader(io.StringIO(text)))
    assert tuple(table[0]) == EXPORT_COLUMNS and len(table) == 7
    assert table[1][:5] == ["rename", "0x401000", "sub_401000", "parse_header", "0.9000"]
    formula = next(row for row in table if row[3].startswith("'="))
    assert formula[3] == "'=cmd|' /C calc'!A0"
    assert all(not cell.startswith(("=", "+", "-", "@")) for row in table for cell in row)
    assert table[-1][4] == ""  # logger rows have no score


def test_json_export_document():
    document = json.loads(render_plan_json(export_plan_fixture(), view_name="fake.bin", threshold=0.5))
    assert document["format"] == EXPORT_FORMAT == "magic-strings-plan"
    assert document["version"] == EXPORT_FORMAT_VERSION == 1
    assert document["binary"] == "fake.bin" and document["threshold"] == 0.5
    assert document["summary"] == {
        "strings_total": 10,
        "strings_scanned": 10,
        "strings_used": 3,
        "candidates": 2,
        "renames": 1,
        "not_renamed": 4,
        "inferred_loggers": 1,
        "truncated": False,
        "candidates_not_considered": 0,
    }
    assert document["rows"] == plan_export_rows(export_plan_fixture(), threshold=0.5)
    assert render_plan_json(NamingPlan()).isascii()


# --------------------------------------------------------------------------
# Plan export: command
# --------------------------------------------------------------------------


@pytest.fixture
def registered(monkeypatch):
    monkeypatch.setattr(plugin, "_REGISTERED", False)
    monkeypatch.setattr(plugin, "_PLANS", {})
    monkeypatch.setattr(plugin, "_BUSY", set())
    assert plugin.register() is True
    return {entry["name"]: entry for entry in bn.PluginCommand.registered}


def test_export_command_is_registered_for_views(registered):
    entry = registered[plugin.CMD_EXPORT]
    assert entry["kind"] == "default" and entry["description"]
    assert entry["is_valid"](sample_view()) is True


def test_export_asks_for_a_file_and_writes_csv(registered, tmp_path):
    bv = sample_view()
    target = tmp_path / "plan.csv"
    bn.SAVE_ANSWERS.append(str(target))
    task = registered[plugin.CMD_EXPORT]["action"](bv)
    assert task.finished and task.error is None and task.result == str(target)
    prompt, ext, default = bn.SAVE_PROMPTS[-1]
    assert ext == plugin.EXPORT_FILTER and default == "fake.bin.magic_strings.csv" and prompt
    table = list(csv.reader(io.StringIO(target.read_text(encoding="utf-8"))))
    renames = {row[3] for row in table[1:] if row[0] == "rename"}
    assert renames == {"parse_header", "read_block"}
    assert names(bv)[PARSE] == "sub_401000"  # changes nothing
    assert any("exported 2 proposed renames" in message for _level, message in bn.LOG)
    assert any("Exported 2 proposed renames" in text for _title, text in bn.MESSAGES)


def test_export_reuses_the_previewed_plan_and_writes_json(registered, tmp_path, monkeypatch):
    bv = sample_view()
    registered[plugin.CMD_PREVIEW]["action"](bv)
    calls = []
    original = adapter.build_plan
    monkeypatch.setattr(adapter, "build_plan", lambda *a, **k: calls.append(1) or original(*a, **k))
    target = tmp_path / "plan.json"
    task = plugin.export_plan(bv, str(target))
    assert task.error is None and calls == []
    document = json.loads(target.read_text(encoding="utf-8"))
    assert document["binary"] == "fake.bin"
    assert {row["address"] for row in document["rows"] if row["section"] == "rename"} == {f"{PARSE:#x}", f"{READ:#x}"}
    assert any("Used the plan from the preview" in message for _level, message in bn.LOG)


@pytest.mark.parametrize(
    "answer,suffix",
    [("plan", "plan.csv"), (b"plan.JSON", "plan.JSON"), ("plan.txt", "plan.txt.csv")],
)
def test_export_file_names(registered, tmp_path, answer, suffix):
    base = str(tmp_path) + "/"
    bn.SAVE_ANSWERS.append(base.encode() + answer if isinstance(answer, bytes) else base + answer)
    task = registered[plugin.CMD_EXPORT]["action"](sample_view())
    assert task.result == base + suffix
    written = (tmp_path / suffix).read_text(encoding="utf-8")
    assert written.startswith("{") == suffix.lower().endswith(".json")


@pytest.mark.parametrize("answer", [None, "", "   ", 7, RuntimeError("dialog gone")])
def test_export_dialog_cancelled_or_failing_writes_nothing(registered, answer):
    bn.SAVE_ANSWERS.append(answer)
    assert registered[plugin.CMD_EXPORT]["action"](sample_view()) is None
    assert any("no file was written" in message for _level, message in bn.LOG)
    if isinstance(answer, BaseException):
        assert any("cannot ask for a file name" in message for _level, message in bn.LOG)


def test_export_without_ui_needs_a_path(registered, tmp_path):
    bn.UI_ENABLED[0] = False
    assert registered[plugin.CMD_EXPORT]["action"](sample_view()) is None
    assert bn.SAVE_PROMPTS == []
    assert any(level == "error" and "no file name given" in message for level, message in bn.LOG)
    task = plugin.export_plan(sample_view(), str(tmp_path / "plan.csv"))
    assert task.error is None and (tmp_path / "plan.csv").is_file()


def test_export_cancelled_while_planning_or_before_writing(registered, tmp_path, monkeypatch):
    target = tmp_path / "plan.csv"
    monkeypatch.setattr(plugin.MagicStringsTask, "is_cancelled", lambda self: True)
    task = plugin.export_plan(sample_view(), str(target))
    assert task.result is None and not target.exists()
    assert any("export cancelled" in message for _level, message in bn.LOG)
    # Planned (from the cache), then cancelled before the file is written.
    monkeypatch.setattr(plugin.MagicStringsTask, "is_cancelled", lambda self: False)
    bv = sample_view()
    registered[plugin.CMD_PREVIEW]["action"](bv)
    monkeypatch.setattr(plugin.MagicStringsTask, "is_cancelled", lambda self: True)
    task = plugin.export_plan(bv, str(target))
    assert task.result is None and not target.exists()


def test_export_write_failure_is_reported(registered, tmp_path):
    task = plugin.export_plan(sample_view(), str(tmp_path / "missing" / "plan.csv"))
    assert task.error is not None
    assert any(level == "error" and "export failed" in message for level, message in bn.LOG)
