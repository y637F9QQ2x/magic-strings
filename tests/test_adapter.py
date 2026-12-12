from __future__ import annotations

import binaryninja as bn
import pytest
from ms_testkit import (
    IAT_PRINTF,
    LOGGER,
    MAIN,
    PARSE,
    READ,
    S_PARSE,
    S_READ,
    S_SHARED,
    SHARED_A,
    SHARED_B,
    add_ref_string,
    make_view,
    names,
    sample_view,
)

from magic_strings import bn_adapter as adapter
from magic_strings.core import config
from magic_strings.core import journal as journal_module
from magic_strings.core.classifiers import Kind
from magic_strings.core.journal import JOURNAL_METADATA_KEY, Journal, JournalEntry, dump_journal, parse_journal
from magic_strings.core.models import Candidate, Evidence, NamingOptions, NamingPlan
from magic_strings.core.resolver import RenameAction

OPTIONS = NamingOptions()


def plan_for(bv: bn.BinaryView, options: NamingOptions = OPTIONS) -> NamingPlan:
    plan, warnings = adapter.build_plan(bv, options)
    assert warnings == []
    return plan


def stored_journal(bv: bn.BinaryView) -> Journal:
    return parse_journal(bv.query_metadata(JOURNAL_METADATA_KEY))


# --------------------------------------------------------------------------
# Reading the view
# --------------------------------------------------------------------------


def test_view_name():
    assert adapter.view_name(make_view(filename="/samples/fake.bin")) == "fake.bin"
    assert adapter.view_name(make_view(filename="C:\\cases\\x\\y.exe")) == "y.exe"
    assert adapter.view_name(make_view(filename="")) == "binary"
    view = make_view()
    view.file = None  # type: ignore[assignment]
    assert adapter.view_name(view) == "binary"
    assert adapter.view_name(object()) == "binary"


def test_string_encoding():
    kinds = bn.StringType
    assert adapter.string_encoding(kinds.AsciiString, b"abc") == "latin-1"
    assert adapter.string_encoding(kinds.Utf8String, b"abc") == "utf-8"
    assert adapter.string_encoding(kinds.Utf16String, "ab".encode("utf-16-le")) == "utf-16-le"
    assert adapter.string_encoding(kinds.Utf16String, "ab".encode("utf-16-be")) == "utf-16-be"
    assert adapter.string_encoding(kinds.Utf16String, b"\x30\x42", big_endian=True) == "utf-16-be"
    assert adapter.string_encoding(kinds.Utf32String, "a".encode("utf-32-be")) == "utf-32-be"
    assert adapter.string_encoding(kinds.Utf32String, "a".encode("utf-32-le")) == "utf-32-le"


@pytest.mark.parametrize(
    "text,kind,big_endian",
    [
        ("parse_header: bad magic", bn.StringType.AsciiString, False),
        ("caf\u00e9_init: x", bn.StringType.Utf8String, False),
        ("read_block", bn.StringType.Utf16String, False),
        ("read_block", bn.StringType.Utf16String, True),
        ("\u65e5\u672c: x", bn.StringType.Utf32String, False),
        ("\u65e5\u672c: x", bn.StringType.Utf32String, True),
    ],
)
def test_read_string_decodes_every_string_type(text, kind, big_endian):
    endianness = bn.Endianness.BigEndian if big_endian else bn.Endianness.LittleEndian
    bv = make_view(endianness=endianness)
    ref = bv.add_string(0x401000, text, kind, big_endian=big_endian)
    assert adapter.read_string(bv, ref, 100, big_endian=big_endian) == (text, True)


def test_read_string_limits_and_failures():
    bv = make_view()
    long_ref = bv.add_string(0x401000, "x" * 2000)
    text, complete = adapter.read_string(bv, long_ref, 100)  # type: ignore[misc]
    assert text == "x" * 100 and complete is False
    assert max(length for _addr, length in bv.read_calls) <= 4 * 100 + 8
    embedded = bv.add_raw_string(0x402000, b"abc\x00def")
    assert adapter.read_string(bv, embedded, 100) == ("abc", True)
    bad_utf8 = bv.add_raw_string(0x402100, b"ab\xc3", bn.StringType.Utf8String)
    assert adapter.read_string(bv, bad_utf8, 100) is None
    assert adapter.read_string(bv, bn.StringReference(bv, bn.StringType.AsciiString, 0x401000, 0), 100) is None
    assert adapter.read_string(bv, bn.StringReference(bv, bn.StringType.AsciiString, 0x900000, 8), 100) is None
    assert adapter.read_string(bv, bn.StringReference(bv, bn.StringType.AsciiString, -8, 8), 100) is None

    class Broken:
        @property
        def start(self):
            raise RuntimeError("boom")

    assert adapter.read_string(bv, Broken(), 100) is None


def test_referencing_functions():
    bv = make_view()
    f1 = bv.create_function(0x401000)
    f2 = bv.create_function(0x401100)
    bv.add_code_ref(f2.start, 0x401110, 0x403000)
    bv.add_code_ref(f1.start, 0x401010, 0x403000)
    bv.add_code_ref(f1.start, 0x401020, 0x403000)
    assert adapter.referencing_functions(bv, 0x403000, 8) == (0x401000, 0x401100)
    assert adapter.referencing_functions(bv, 0x403000, 1) is None
    assert adapter.referencing_functions(bv, 0x404000, 8) == ()
    gone = bv.create_function(0x401200)
    bv.add_code_ref(gone.start, 0x401210, 0x403100)
    bv.remove_function(gone)
    assert adapter.referencing_functions(bv, 0x403100, 8) == ()


def test_referencing_functions_limits_the_core_lookup(monkeypatch):
    bv = make_view()
    f1 = bv.create_function(0x401000)
    bv.add_code_ref(f1.start, 0x401010, 0x403000)
    seen = []
    original = bv.get_code_refs

    def spy(addr, length=None, max_items=None):
        seen.append(max_items)
        return original(addr, length, max_items)

    monkeypatch.setattr(bv, "get_code_refs", spy)
    assert adapter.referencing_functions(bv, 0x403000, 8) == (0x401000,)
    assert seen == [adapter.MAX_CODE_REFS_SCANNED]


def test_referencing_functions_survives_api_errors(monkeypatch):
    bv = make_view()
    f1 = bv.create_function(0x401000)
    bv.add_code_ref(f1.start, 0x401010, 0x403000)

    def failing(addr, length=None, max_items=None):
        yield bn.ReferenceSource(f1, f1.arch, 0x401010)
        raise RuntimeError("analysis went away")

    monkeypatch.setattr(bv, "get_code_refs", failing)
    assert adapter.referencing_functions(bv, 0x403000, 8) == (0x401000,)
    monkeypatch.setattr(bv, "get_code_refs", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("x")))
    assert adapter.referencing_functions(bv, 0x403000, 8) == ()


def test_function_record_and_symbol_names(monkeypatch):
    bv = sample_view()
    assert adapter.function_record(bv, PARSE) == adapter.FunctionRecord(PARSE, "sub_401000", True)
    assert adapter.function_record(bv, MAIN) == adapter.FunctionRecord(MAIN, "main", True)
    bv.get_function_at(PARSE).name = "user_name"
    assert adapter.function_record(bv, PARSE) == adapter.FunctionRecord(PARSE, "user_name", False)
    assert adapter.function_record(bv, 0x1234) is None
    reserved = adapter.symbol_names(bv)
    assert {"main", "log_error", "user_name"} <= reserved and "sub_401100" not in reserved
    monkeypatch.setattr(bv, "get_function_at", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("x")))
    assert adapter.function_record(bv, PARSE) is None
    monkeypatch.setattr(bv, "get_symbols", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("x")))
    assert adapter.symbol_names(bv) == frozenset()


def test_symbol_names_skips_broken_symbols(monkeypatch):
    class OddSymbol:
        short_name = "fine_name"

        @property
        def name(self):
            raise RuntimeError("raw name unavailable")

    bv = make_view()
    monkeypatch.setattr(bv, "get_symbols", lambda *a, **k: [OddSymbol(), object()])
    assert adapter.symbol_names(bv) == frozenset({"fine_name"})


def test_collect_sample_view():
    bv = sample_view()
    bv.add_string(0x403200, "hello world, nothing to see")
    calls = []
    limits = []
    original = bv.get_code_refs

    def spy(addr, length=None, max_items=None):
        calls.append(addr)
        limits.append(max_items)
        return original(addr, length, max_items)

    bv.get_code_refs = spy  # type: ignore[method-assign]
    progress = []
    data = adapter.collect(bv, OPTIONS, progress=lambda done, total: progress.append((done, total)))
    # The core is told how many references are wanted, so it does not build all of them first.
    assert limits and set(limits) == {adapter.MAX_CODE_REFS_SCANNED}
    assert [record.address for record in data.strings] == [S_PARSE, S_READ, 0x403080, S_SHARED]
    read = next(record for record in data.strings if record.address == S_READ)
    assert read.text == "read_block" and read.log_call_functions == (READ,)
    shared = next(record for record in data.strings if record.address == S_SHARED)
    assert shared.ref_functions == (SHARED_A, SHARED_B) and shared.log_call_functions == ()
    assert [record.address for record in data.functions] == [PARSE, READ, MAIN, SHARED_A, SHARED_B]
    assert {"main", "log_error"} <= data.reserved_names
    assert data.strings_total == 5 and data.strings_scanned == 5
    assert not data.truncated and not data.cancelled and data.warnings == []
    # An unreferenced string costs one range lookup, and no decoding of its inside or IL.
    assert calls.count(0x403200) == 1
    assert progress[0] == (0, 5) and progress[-1] == (5, 5)


def test_collect_limits_cancel_and_failures(monkeypatch):
    bv = sample_view()
    limited = adapter.collect(bv, NamingOptions(max_strings=2))
    assert limited.truncated and limited.strings_scanned == 2 and len(limited.strings) == 2
    crowded = adapter.collect(bv, NamingOptions(max_refs_per_string=1))
    assert S_SHARED not in [record.address for record in crowded.strings]
    cancelled = adapter.collect(bv, OPTIONS, should_cancel=lambda: True)
    assert cancelled.cancelled and cancelled.strings == []
    no_logs = adapter.collect(bv, NamingOptions(detect_log_calls=False))
    assert all(record.log_call_functions == () for record in no_logs.strings)
    bv.add_string(0x403300, "orphan_name: nobody references me")
    assert 0x403300 not in [record.address for record in adapter.collect(bv, OPTIONS).strings]
    monkeypatch.setattr(bv, "get_strings", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("no strings")))
    broken = adapter.collect(bv, OPTIONS)
    assert broken.strings == [] and "no strings" in broken.warnings[0]


def test_collect_reports_bad_extra_log_functions():
    data = adapter.collect(sample_view(), NamingOptions(extra_log_functions=("x" * 500,)))
    assert data.warnings and "longer than" in data.warnings[0]


def test_strings_in_code_sections_give_no_names(monkeypatch):
    # Instruction bytes that happen to decode as text ("fD95" inside PrintHeaderFooter of
    # notepad.exe) are not strings: they neither name the function nor show up in Explain.
    bv = make_view()
    bv.add_user_section(".text", 0x401000, 0x1000, bn.SectionSemantics.ReadOnlyCodeSectionSemantics)
    bv.add_user_section(".rdata", 0x403000, 0x1000, bn.SectionSemantics.ReadOnlyDataSectionSemantics)
    function = bv.create_function(PARSE)
    for offset, address in ((0x53, 0x4011A7), (0x75, 0x4011F0), (0xB8, 0x401282)):
        add_ref_string(bv, function, address, "fD95", offset=offset)
    data = adapter.collect(bv, OPTIONS)
    assert data.strings == [] and data.strings_total == 3
    plan = plan_for(bv)
    assert plan.actions == () and plan.candidates == ()
    assert adapter.function_strings(bv, function, OPTIONS, plan) == []
    # The same text in a data section still names the function.
    add_ref_string(bv, function, S_PARSE, "parse_header: bad magic", offset=0x20)
    assert [action.new_name for action in plan_for(bv).actions] == ["parse_header"]
    assert [item.text for item in adapter.function_strings(bv, function, OPTIONS, plan_for(bv))] == ["parse_header: bad magic"]
    # A view whose sections cannot be listed keeps every string.
    monkeypatch.setattr(bv, "get_sections_at", lambda addr: (_ for _ in ()).throw(RuntimeError("no sections")))
    assert len(adapter.collect(bv, OPTIONS).strings) == 4


# --------------------------------------------------------------------------
# Log call detection
# --------------------------------------------------------------------------


def log_view(callee_name: str, *, through_import: bool = False, il: bool = True) -> tuple[bn.BinaryView, int]:
    bv = make_view()
    caller = bv.create_function(0x401000)
    add_ref_string(bv, caller, 0x403000, "parse_header")
    if through_import:
        bv.define_auto_symbol(bn.Symbol(bn.SymbolType.ImportAddressSymbol, IAT_PRINTF, callee_name))
        caller.add_call(0x401020, None, [0x403000], dest=bn.mlil_import(IAT_PRINTF), il=il)
    else:
        bv.create_function(0x401800, callee_name)
        caller.add_call(0x401020, 0x401800, ["rdi", 0x403000], il=il)
    return bv, caller.start


@pytest.mark.parametrize(
    "callee,through_import,expected",
    [
        ("log_error", False, True),
        ("j_log_error", False, True),
        ("__imp_printf", True, True),
        ("printf@plt", False, True),
        ("_NSLog", False, True),
        ("compute_crc", False, False),
        ("memcpy", True, False),
    ],
)
def test_log_call_detection(callee, through_import, expected):
    bv, caller = log_view(callee, through_import=through_import)
    data = adapter.collect(bv, OPTIONS)
    assert data.strings[0].log_call_functions == ((caller,) if expected else ())


def test_log_call_needs_il_and_the_pointer_as_argument():
    bv, _ = log_view("log_error", il=False)
    assert adapter.collect(bv, OPTIONS).strings[0].log_call_functions == ()
    bv = make_view()
    caller = bv.create_function(0x401000)
    bv.create_function(0x401800, "log_error")
    add_ref_string(bv, caller, 0x403000, "parse_header")
    caller.add_call(0x401020, 0x401800, [0x403999, "rsi", bn.mlil_const(5)])
    assert adapter.collect(bv, OPTIONS).strings[0].log_call_functions == ()


def test_extra_log_functions_are_used():
    bv, caller = log_view("emit_message")
    assert adapter.collect(bv, OPTIONS).strings[0].log_call_functions == ()
    custom = NamingOptions(extra_log_functions=("emit_*",))
    assert adapter.collect(bv, custom).strings[0].log_call_functions == (caller,)


def test_log_call_detection_survives_api_errors(monkeypatch):
    bv, caller = log_view("log_error")
    monkeypatch.setattr(bv, "get_callees", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("x")))
    # The MLIL call destination still identifies the callee.
    assert adapter.collect(bv, OPTIONS).strings[0].log_call_functions == (caller,)
    function = bv.get_function_at(caller)

    class BrokenSite:
        address = 0x401020
        arch = None

        @property
        def mlil(self):
            raise RuntimeError("no IL")

    monkeypatch.setattr(type(function), "call_sites", property(lambda self: [BrokenSite()]))
    assert adapter.collect(bv, OPTIONS).strings[0].log_call_functions == ()
    monkeypatch.setattr(type(function), "call_sites", property(lambda self: (_ for _ in ()).throw(RuntimeError())))
    assert adapter.collect(bv, OPTIONS).strings[0].log_call_functions == ()


def test_callee_lookup_failures_are_not_log_calls(monkeypatch):
    bv, _ = log_view("log_error")
    original = bv.get_function_at

    def picky(addr, plat=None):
        if addr == 0x401800:
            raise RuntimeError("callee unavailable")
        return original(addr, plat)

    monkeypatch.setattr(bv, "get_function_at", picky)
    monkeypatch.setattr(bv, "get_symbol_at", lambda *a, **k: (_ for _ in ()).throw(RuntimeError()))
    assert adapter.collect(bv, OPTIONS).strings[0].log_call_functions == ()


# --------------------------------------------------------------------------
# Planning
# --------------------------------------------------------------------------


def test_build_plan_sample_view():
    plan = plan_for(sample_view())
    assert {a.address: a.new_name for a in plan.actions} == {PARSE: "parse_header", READ: "read_block"}
    assert plan.action_for(READ).score == 0.72
    assert plan.strings_total == 4 and plan.strings_scanned == 4 and plan.strings_used == 4
    reasons = {(item.address, item.reason) for item in plan.rejected}
    assert (MAIN, "below-threshold") in reasons  # single word, one string
    assert (SHARED_A, "below-threshold") in reasons and (SHARED_B, "below-threshold") in reasons


def test_build_plan_cancelled():
    plan, _ = adapter.build_plan(sample_view(), OPTIONS, should_cancel=lambda: True)
    assert plan.cancelled and plan.actions == () and plan.strings_total == 4


def test_existing_symbols_block_names():
    bv = sample_view()
    bv.define_auto_symbol(bn.Symbol(bn.SymbolType.DataSymbol, 0x403F00, "parse_header"))
    plan = plan_for(bv)
    assert plan.action_for(PARSE) is None
    assert any(item.reason == "name-taken" for item in plan.rejections_for(PARSE))


# --------------------------------------------------------------------------
# Applying
# --------------------------------------------------------------------------


def test_apply_renames_comments_and_records():
    bv = sample_view()
    plan = plan_for(bv)
    result = adapter.apply_plan(bv, plan)
    assert result.error is None and result.skipped == [] and result.comments_added == 2
    assert [a.address for a in result.applied] == [PARSE, READ]
    assert names(bv)[PARSE] == "parse_header" and names(bv)[READ] == "read_block"
    function = bv.get_function_at(PARSE)
    assert not function.symbol.auto
    assert function.comment.startswith(adapter.COMMENT_PREFIX) and "0x403000" in function.comment
    journal = stored_journal(bv)
    assert [(e.address, e.old_name, e.new_name, e.run) for e in journal.entries] == [
        (PARSE, "sub_401000", "parse_header", 1),
        (READ, "sub_401100", "read_block", 1),
    ]
    assert journal.entries[0].comment == function.comment
    assert bv.transactions == ["committed"]
    # A second run finds nothing left to rename.
    assert plan_for(bv).actions == ()


def test_apply_can_be_undone():
    bv = sample_view()
    adapter.apply_plan(bv, plan_for(bv))
    bv.undo()
    assert names(bv)[PARSE] == "sub_401000" and bv.get_function_at(PARSE).comment == ""
    assert not adapter.has_journal(bv)


def test_apply_respects_existing_comments_and_the_comment_option():
    bv = sample_view()
    bv.get_function_at(PARSE).comment = "analyst note"
    result = adapter.apply_plan(bv, plan_for(bv))
    assert bv.get_function_at(PARSE).comment == "analyst note"
    assert result.comments_added == 1
    assert stored_journal(bv).entries[0].comment == ""
    other = sample_view()
    adapter.apply_plan(other, plan_for(other), add_comments=False)
    assert other.get_function_at(PARSE).comment == ""


def test_apply_skips_stale_actions():
    bv = sample_view()
    plan = plan_for(bv)
    bv.get_function_at(PARSE).name = "analyst_name"
    bv.remove_function(bv.get_function_at(READ))
    result = adapter.apply_plan(bv, plan)
    assert result.applied == []
    reasons = {action.address: reason for action, reason in result.skipped}
    assert "renamed after the plan" in reasons[PARSE] and "no longer exists" in reasons[READ]
    assert names(bv)[PARSE] == "analyst_name"
    assert not adapter.has_journal(bv)


def test_apply_skips_user_symbols_and_invalid_names():
    bv = sample_view()
    bv.get_function_at(PARSE).name = "sub_401000"  # user-defined, even though it looks automatic
    plan = NamingPlan(
        actions=(
            RenameAction(PARSE, "parse_header", 0.9, "sub_401000"),
            RenameAction(READ, "not valid", 0.9, "sub_401100"),
        )
    )
    result = adapter.apply_plan(bv, plan)
    reasons = {action.address: reason for action, reason in result.skipped}
    assert "user-defined" in reasons[PARSE] and reasons[READ] == "invalid name"


def test_apply_isolates_a_failing_rename(monkeypatch):
    bv = sample_view()
    plan = plan_for(bv)
    original = bv.define_user_symbol

    def flaky(sym):
        if sym.address == PARSE:
            raise RuntimeError("core refused")
        original(sym)

    monkeypatch.setattr(bv, "define_user_symbol", flaky)
    result = adapter.apply_plan(bv, plan)
    assert [a.address for a in result.applied] == [READ]
    assert result.skipped[0][1] == "error: core refused"


def test_apply_rolls_back_when_the_journal_cannot_be_stored(monkeypatch):
    bv = sample_view()
    plan = plan_for(bv)
    monkeypatch.setattr(bv, "store_metadata", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("disk full")))
    result = adapter.apply_plan(bv, plan)
    assert result.applied == [] and result.comments_added == 0
    assert result.error == "RuntimeError: disk full"
    assert {reason for _a, reason in result.skipped} == {"rolled back"}
    assert names(bv)[PARSE] == "sub_401000" and bv.get_function_at(PARSE).comment == ""
    assert bv.transactions == ["reverted"]


def test_apply_without_undoable_transaction(monkeypatch):
    bv = sample_view()
    plan = plan_for(bv)
    monkeypatch.setattr(bv, "undoable_transaction", None)
    result = adapter.apply_plan(bv, plan)
    assert result.error is None and len(result.applied) == 2
    assert bv.transactions == ["committed"]
    other = sample_view()
    plan = plan_for(other)
    monkeypatch.setattr(other, "undoable_transaction", None)
    monkeypatch.setattr(other, "store_metadata", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("x")))
    result = adapter.apply_plan(other, plan)
    assert result.error and names(other)[PARSE] == "sub_401000"
    assert other.transactions == ["reverted"]


def test_apply_with_legacy_undo_api(monkeypatch):
    bv = sample_view()
    plan = plan_for(bv)
    calls = []
    monkeypatch.setattr(bv, "undoable_transaction", None)
    monkeypatch.setattr(bv, "begin_undo_actions", lambda: calls.append("begin"))
    monkeypatch.setattr(bv, "commit_undo_actions", lambda: calls.append("commit"))
    assert adapter.apply_plan(bv, plan).error is None
    assert calls == ["begin", "commit"]
    other = sample_view()
    plan = plan_for(other)
    for name in ("undoable_transaction", "begin_undo_actions", "commit_undo_actions", "revert_undo_actions"):
        monkeypatch.setattr(other, name, None)
    assert len(adapter.apply_plan(other, plan).applied) == 2


def test_apply_appends_runs_and_trims_the_journal(monkeypatch):
    bv = sample_view()
    adapter.apply_plan(bv, NamingPlan(actions=(RenameAction(PARSE, "first_name", 0.9, "sub_401000"),)))
    adapter.apply_plan(bv, NamingPlan(actions=(RenameAction(READ, "second_name", 0.9, "sub_401100"),)))
    assert [(e.new_name, e.run) for e in stored_journal(bv).entries] == [("first_name", 1), ("second_name", 2)]
    monkeypatch.setattr(journal_module, "MAX_JOURNAL_ENTRIES", 2)
    result = adapter.apply_plan(bv, NamingPlan(actions=(RenameAction(SHARED_A, "third_name", 0.9, "sub_401300"),)))
    assert result.journal_entries_dropped == 1
    assert [e.new_name for e in stored_journal(bv).entries] == ["second_name", "third_name"]


def test_apply_replaces_a_damaged_journal_with_a_warning():
    bv = sample_view()
    bv.store_metadata(JOURNAL_METADATA_KEY, "{broken")
    result = adapter.apply_plan(bv, plan_for(bv))
    assert result.warnings and "damaged" in result.warnings[0]
    assert len(stored_journal(bv).entries) == 2
    # The damaged journal is not lost: it is kept next to the new one, in the same undo step.
    assert bv.query_metadata("magic_strings.state.unreadable") == "{broken"
    assert any("magic_strings.state.unreadable" in warning for warning in result.warnings)
    bv.undo()
    assert bv.query_metadata(JOURNAL_METADATA_KEY) == "{broken"
    assert "magic_strings.state.unreadable" not in bv.metadata


def test_apply_refuses_a_journal_written_by_a_newer_version():
    bv = sample_view()
    newer = '{"entries":[],"format":"magic-strings-journal","version":2}'
    bv.store_metadata(JOURNAL_METADATA_KEY, newer)
    before = bv.metadata
    result = adapter.apply_plan(bv, plan_for(bv))
    assert result.error and "newer version of Magic Strings" in result.error and "nothing was renamed" in result.error
    assert result.applied == [] and names(bv)[PARSE] == "sub_401000" and names(bv)[READ] == "sub_401100"
    assert bv.metadata == before and bv.query_metadata(JOURNAL_METADATA_KEY) == newer
    assert bv.transactions == []
    assert any("Nothing was changed" in line for line in adapter.describe_apply(result))


def test_apply_keeps_an_oversized_journal_and_proceeds(monkeypatch):
    bv = sample_view()
    old = Journal(tuple(JournalEntry(0x409000 + i * 16, f"sub_{0x409000 + i * 16:x}", f"old_{i}", 0.9, 1, "c" * 2000) for i in range(3)))
    oversized = dump_journal(old)
    bv.store_metadata(JOURNAL_METADATA_KEY, oversized)
    monkeypatch.setattr(journal_module, "MAX_JOURNAL_BYTES", 4096)
    assert len(oversized) > 4096
    result = adapter.apply_plan(bv, plan_for(bv))
    assert result.error is None and len(result.applied) == 2 and result.journal_entries_dropped == 0
    assert "too large" in result.warnings[0]
    assert bv.query_metadata(adapter.JOURNAL_BACKUP_KEY) == oversized
    assert [entry.new_name for entry in stored_journal(bv).entries] == ["parse_header", "read_block"]
    assert adapter.load_journal(bv)[1] == []


def test_apply_refuses_when_an_unreadable_journal_is_already_kept():
    bv = sample_view()
    bv.store_metadata(JOURNAL_METADATA_KEY, "{broken")
    bv.store_metadata(adapter.JOURNAL_BACKUP_KEY, "{older")
    result = adapter.apply_plan(bv, plan_for(bv))
    assert result.error and JOURNAL_METADATA_KEY in result.error and adapter.JOURNAL_BACKUP_KEY in result.error
    assert result.applied == [] and names(bv)[PARSE] == "sub_401000"
    assert bv.query_metadata(JOURNAL_METADATA_KEY) == "{broken"
    assert bv.query_metadata(adapter.JOURNAL_BACKUP_KEY) == "{older"


def test_apply_refuses_when_the_journal_cannot_be_queried(monkeypatch):
    bv = sample_view()
    plan = plan_for(bv)
    monkeypatch.setattr(bv, "query_metadata", lambda key: (_ for _ in ()).throw(RuntimeError("db closed")))
    result = adapter.apply_plan(bv, plan)
    assert result.error and "could not be read" in result.error
    assert result.applied == [] and names(bv)[PARSE] == "sub_401000" and bv.transactions == []


def test_apply_with_a_nearly_full_journal_keeps_it_readable(monkeypatch):
    bv = sample_view()
    old = Journal(tuple(JournalEntry(0x409000 + i * 16, f"sub_{0x409000 + i * 16:x}", f"old_{i}", 0.9, 1, "c" * 300) for i in range(8)))
    bv.store_metadata(JOURNAL_METADATA_KEY, dump_journal(old))
    monkeypatch.setattr(journal_module, "MAX_JOURNAL_BYTES", len(dump_journal(old)) + 100)
    result = adapter.apply_plan(bv, plan_for(bv))
    assert result.error is None and len(result.applied) == 2 and result.journal_entries_dropped > 0
    journal, warnings = adapter.load_journal(bv)
    assert warnings == [] and [entry.new_name for entry in journal.entries[-2:]] == ["parse_header", "read_block"]
    assert journal.entries[:-2] == old.entries[result.journal_entries_dropped :]
    assert any("oldest entries were dropped" in line for line in adapter.describe_apply(result))


def test_the_entry_count_is_stored_next_to_the_journal(monkeypatch):
    bv = sample_view()
    adapter.apply_plan(bv, NamingPlan(actions=(RenameAction(PARSE, "first_name", 0.9, "sub_401000"),)))
    adapter.apply_plan(bv, NamingPlan(actions=(RenameAction(READ, "second_name", 0.9, "sub_401100"),)))
    assert bv.query_metadata(adapter.JOURNAL_COUNT_KEY) == len(stored_journal(bv).entries) == 2
    # has_journal answers from the count without copying the journal.
    queried = []
    original = bv.query_metadata

    def spy(key):
        queried.append(key)
        return original(key)

    monkeypatch.setattr(bv, "query_metadata", spy)
    assert adapter.has_journal(bv) and queried == [adapter.JOURNAL_COUNT_KEY]
    monkeypatch.setattr(bv, "query_metadata", original)
    adapter.revert_journal(bv, {2})
    assert bv.query_metadata(adapter.JOURNAL_COUNT_KEY) == len(stored_journal(bv).entries) == 1
    adapter.revert_journal(bv)
    assert JOURNAL_METADATA_KEY not in bv.metadata and adapter.JOURNAL_COUNT_KEY not in bv.metadata
    assert not adapter.has_journal(bv)


def test_a_journal_without_an_entry_count_is_still_found():
    bv = sample_view()  # as written by version 1.0.0: the journal key only
    bv.store_metadata(JOURNAL_METADATA_KEY, dump_journal(Journal((JournalEntry(PARSE, "sub_401000", "x_y", 0.9, 1),))))
    assert adapter.has_journal(bv)
    bv.store_metadata(adapter.JOURNAL_COUNT_KEY, 0)  # a count that says nothing falls back to the journal
    assert adapter.has_journal(bv)
    bv.remove_metadata(JOURNAL_METADATA_KEY)
    assert not adapter.has_journal(bv)


def test_apply_takes_back_a_rename_that_did_not_take_effect(monkeypatch):
    bv = sample_view()
    plan = plan_for(bv)
    journal_text = dump_journal(Journal((JournalEntry(MAIN, "sub_401200", "x_y", 0.9, 1),)))
    bv.store_metadata(JOURNAL_METADATA_KEY, journal_text)
    original = bv.define_user_symbol

    def other_name(sym):  # the core stores a different name than the one asked for
        original(bn.Symbol(bn.SymbolType.FunctionSymbol, sym.address, sym.name + "_2"))

    monkeypatch.setattr(bv, "define_user_symbol", other_name)
    result = adapter.apply_plan(bv, plan)
    assert result.applied == [] and {reason for _a, reason in result.skipped} == {"the new name did not take effect"}
    assert names(bv)[PARSE] == "sub_401000" and names(bv)[READ] == "sub_401100"
    assert bv.get_function_at(PARSE).symbol.auto
    assert bv.query_metadata(JOURNAL_METADATA_KEY) == journal_text


def test_apply_takes_back_a_rename_when_a_later_step_fails(monkeypatch):
    bv = sample_view()
    plan = plan_for(bv)
    monkeypatch.setattr(adapter, "JournalEntry", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("no entry")))
    result = adapter.apply_plan(bv, plan, add_comments=False)
    assert result.applied == [] and {reason for _a, reason in result.skipped} == {"error: no entry"}
    assert names(bv)[PARSE] == "sub_401000" and bv.get_function_at(PARSE).symbol.auto


def test_apply_without_the_old_name_still_needs_a_placeholder_name():
    bv = sample_view()
    bv.create_function(0x401600, "CreateFileW")  # an automatic, real name (an export)
    result = adapter.apply_plan(bv, NamingPlan(actions=(RenameAction(0x401600, "open_config", 0.9),)))
    assert result.applied == [] and result.skipped[0][1] == "the function already has a name"
    assert names(bv)[0x401600] == "CreateFileW"
    unknown = adapter.apply_plan(bv, NamingPlan(actions=(RenameAction(PARSE, "parse_header", 0.9),)))
    assert [action.address for action in unknown.applied] == [PARSE]


def test_apply_nothing():
    bv = sample_view()
    assert adapter.apply_plan(bv, NamingPlan()) == adapter.ApplyResult()
    assert adapter.apply_plan(bv, NamingPlan(actions=(RenameAction(PARSE, "x_y", 0.9),), cancelled=True)).applied == []
    assert bv.transactions == []


# --------------------------------------------------------------------------
# Reverting
# --------------------------------------------------------------------------


def test_revert_restores_names_and_comments():
    bv = sample_view()
    adapter.apply_plan(bv, plan_for(bv))
    result = adapter.revert_journal(bv)
    assert result.error is None and result.skipped == []
    assert [e.address for e in result.reverted] == [READ, PARSE]
    assert names(bv)[PARSE] == "sub_401000" and names(bv)[READ] == "sub_401100"
    assert bv.get_function_at(PARSE).symbol.auto
    assert bv.get_function_at(PARSE).comment == ""
    assert not adapter.has_journal(bv)
    assert adapter.revert_journal(bv) == adapter.RevertResult()


def test_revert_leaves_user_changes_alone():
    bv = sample_view()
    adapter.apply_plan(bv, plan_for(bv))
    bv.get_function_at(PARSE).name = "analyst_name"
    bv.get_function_at(READ).comment = "analyst comment"
    result = adapter.revert_journal(bv)
    assert [e.address for e in result.reverted] == [READ]
    assert "renamed after" in result.skipped[0][1]
    assert names(bv)[PARSE] == "analyst_name" and names(bv)[READ] == "sub_401100"
    assert bv.get_function_at(READ).comment == "analyst comment"
    assert not adapter.has_journal(bv)


def test_revert_edge_cases():
    bv = sample_view()
    entries = (
        JournalEntry(MAIN, "sub_401200", "main", 0.9, 1),
        JournalEntry(0x409000, "sub_409000", "gone_func", 0.9, 1),
        JournalEntry(PARSE, "sub_401000", "older_name", 0.9, 1),
        JournalEntry(PARSE, "sub_401000", "parse_header", 0.9, 2),
    )
    bv.get_function_at(PARSE).name = "parse_header"
    bv.store_metadata(JOURNAL_METADATA_KEY, dump_journal(Journal(entries)))
    result = adapter.revert_journal(bv)
    assert [e.new_name for e in result.reverted] == ["parse_header"]
    reasons = {entry.new_name: reason for entry, reason in result.skipped}
    assert reasons["older_name"] == "superseded by a later rename"
    assert "no longer exists" in reasons["gone_func"]
    assert "not a user-defined symbol" in reasons["main"]
    assert names(bv)[MAIN] == "main"


def test_revert_leaves_a_damaged_journal_untouched():
    bv = sample_view()
    bv.store_metadata(JOURNAL_METADATA_KEY, '{"format":"other"}')
    result = adapter.revert_journal(bv)
    assert result.reverted == [] and result.warnings
    assert bv.query_metadata(JOURNAL_METADATA_KEY) == '{"format":"other"}'


def test_revert_rolls_back_on_failure(monkeypatch):
    bv = sample_view()
    adapter.apply_plan(bv, plan_for(bv))
    monkeypatch.setattr(bv, "remove_metadata", lambda key: (_ for _ in ()).throw(RuntimeError("locked")))
    result = adapter.revert_journal(bv)
    assert result.error == "RuntimeError: locked" and result.reverted == []
    assert names(bv)[PARSE] == "parse_header"
    assert adapter.has_journal(bv)


def test_revert_isolates_a_failing_entry(monkeypatch):
    bv = sample_view()
    adapter.apply_plan(bv, plan_for(bv))
    original = bv.undefine_user_symbol

    def flaky(sym):
        if sym.address == READ:
            raise RuntimeError("busy")
        original(sym)

    monkeypatch.setattr(bv, "undefine_user_symbol", flaky)
    result = adapter.revert_journal(bv)
    assert [e.address for e in result.reverted] == [PARSE]
    assert result.skipped[0][1] == "error: busy"


# --------------------------------------------------------------------------
# Journal access and settings
# --------------------------------------------------------------------------


def test_load_journal_variants(monkeypatch):
    bv = make_view()
    assert adapter.load_journal(bv) == (Journal(), [])
    assert not adapter.has_journal(bv)
    bv.store_metadata(JOURNAL_METADATA_KEY, 42)
    journal, warnings = adapter.load_journal(bv)
    assert journal == Journal() and "unexpected type" in warnings[0]
    assert adapter.has_journal(bv)
    valid = Journal((JournalEntry(PARSE, "sub_401000", "parse_header", 0.9, 1),))
    bv.store_metadata(JOURNAL_METADATA_KEY, dump_journal(valid).encode("utf-8"))
    assert adapter.load_journal(bv) == (valid, [])
    monkeypatch.setattr(bv, "query_metadata", lambda key: (_ for _ in ()).throw(RuntimeError("db closed")))
    journal, warnings = adapter.load_journal(bv)
    assert journal == Journal() and "db closed" in warnings[0]
    assert adapter.has_journal(bv) is False


def register_settings() -> None:
    settings = bn.Settings()
    settings.register_group(config.SETTINGS_GROUP, config.SETTINGS_GROUP_TITLE)
    for key in config.SETTINGS_SCHEMA:
        assert settings.register_setting(key, config.setting_properties(key))


def test_read_settings_defaults_and_values():
    register_settings()
    assert adapter.read_settings(make_view()) == (NamingOptions(), [])
    settings = bn.Settings()
    settings.set_double(config.KEY_THRESHOLD, 0.8)
    settings.set_string_list(config.KEY_KINDS, ["assert", "log_prefix"])
    settings.set_bool(config.KEY_ADD_COMMENTS, False)
    settings.set_string_list(config.KEY_EXTRA_LOG_FUNCTIONS, ["emit_*"])
    settings.set_integer(config.KEY_MAX_STRINGS, 10)
    options, warnings = adapter.read_settings(make_view())
    assert warnings == []
    assert options.threshold == 0.8 and options.kinds == frozenset({Kind.ASSERT, Kind.LOG_PREFIX})
    assert options.add_comments is False and options.extra_log_functions == ("emit_*",) and options.max_strings == 10


def test_read_settings_falls_back_on_errors():
    # Nothing registered: the core would answer 0.0/False/[]; the defaults must be used instead.
    assert bn.Settings().get_double(config.KEY_THRESHOLD) == 0.0
    options, warnings = adapter.read_settings(make_view())
    assert options == NamingOptions() and len(warnings) == len(config.SETTING_READERS)
    assert all("not registered" in warning for warning in warnings)
    register_settings()
    bn.Settings().set_double(config.KEY_THRESHOLD, 7.0)
    bn.Settings().set_bool(config.KEY_KEEP_SCOPE, "yes")  # type: ignore[arg-type]
    options, warnings = adapter.read_settings(make_view())
    assert options.threshold == 1.0 and options.keep_scope is True
    assert len(warnings) == 2

    class Custom:
        def __getattr__(self, name):
            def getter(key, resource=None):
                raise ValueError("unavailable")

            return getter

    options, warnings = adapter.read_settings(None, Custom())
    assert options == NamingOptions() and all("could not be read" in w for w in warnings)


# --------------------------------------------------------------------------
# Summaries
# --------------------------------------------------------------------------


def test_comment_for():
    evidence = (Evidence(0x403000, "parse_header: bad\nmagic", Kind.LOG_PREFIX, 0.85, False, 1),)
    action = RenameAction(PARSE, "parse_header", 0.85, "sub_401000")
    plan = NamingPlan(actions=(action,), candidates=(Candidate(PARSE, "parse_header", 0.85, evidence),))
    assert adapter.comment_for(plan, action) == (
        'Magic Strings: named from LOG_PREFIX string at 0x403000 "parse_header: bad\\nmagic" (score 0.85)'
    )
    assert adapter.comment_for(NamingPlan(), action) == "Magic Strings: named parse_header (score 0.85)"


def test_describe_results():
    action = RenameAction(PARSE, "parse_header", 0.85, "sub_401000")
    applied = adapter.ApplyResult(
        applied=[action], skipped=[(action, "why")], comments_added=1, journal_entries_dropped=2, error="E", warnings=["W"]
    )
    lines = adapter.describe_apply(applied)
    assert lines[0] == "Renamed 1 function(s)." and "Added 1 function comment(s)." in lines
    assert "Skipped 0x401000 (parse_header): why" in lines and lines[-1] == "W"
    assert any("2 oldest" in line for line in lines) and "Nothing was changed: E" in lines
    entry = JournalEntry(PARSE, "sub_401000", "parse_header", 0.85, 1)
    reverted = adapter.RevertResult(reverted=[entry], skipped=[(entry, "why")], error="E", warnings=["W"])
    lines = adapter.describe_revert(reverted)
    assert lines[0] == "Restored 1 function name(s)." and "Left 0x401000 (parse_header) alone: why" in lines
    assert "Nothing was changed: E" in lines and lines[-1] == "W"
    plan = NamingPlan(actions=(action, RenameAction(READ, "x_y", 0.7)))
    assert adapter.current_names(plan) == {PARSE: "sub_401000"}


def test_logger_function_is_not_renamed():
    bv = sample_view()
    adapter.apply_plan(bv, plan_for(bv))
    assert names(bv)[LOGGER] == "log_error" and names(bv)[SHARED_A] == "sub_401300"
    assert S_PARSE != S_READ  # sanity: distinct strings


# --------------------------------------------------------------------------
# Defensive paths
# --------------------------------------------------------------------------


def test_collect_skips_undecodable_strings_and_reuses_call_analysis(monkeypatch):
    bv, caller = log_view("log_error")
    function = bv.get_function_at(caller)
    add_ref_string(bv, function, 0x403100, "parse_header: second string", offset=0x30)
    function.add_call(0x401040, 0x401800, [0x403100])
    bv.add_raw_string(0x403200, b"bad\xc3", bn.StringType.Utf8String)
    bv.add_code_ref(caller, 0x401050, 0x403200)
    scans = []
    original = type(function).call_sites

    def counting(self):
        scans.append(self.start)
        return original.fget(self)

    monkeypatch.setattr(type(function), "call_sites", property(counting))
    data = adapter.collect(bv, OPTIONS)
    assert [record.address for record in data.strings] == [0x403000, 0x403100]
    assert all(record.log_call_functions == (caller,) for record in data.strings)
    assert scans == [caller]  # the call sites of a function are inspected once per run


def test_call_inspection_tolerates_odd_il(monkeypatch):
    bv = make_view()
    caller = bv.create_function(0x401000)
    bv.create_function(0x401800, "log_error")
    add_ref_string(bv, caller, 0x403000, "parse_header")
    caller.add_call(0x401020, 0x401800, [])
    caller._call_il[0x401020] = bn.MediumLevelILInstruction(
        bn.MediumLevelILOperation.MLIL_CALL, 0x401020, dest=bn.mlil_const_ptr(0x401800)
    )  # no params operand at all
    assert adapter.collect(bv, OPTIONS).strings[0].log_call_functions == ()

    class ExplodingParam:
        @property
        def constant(self):
            raise RuntimeError("operand unavailable")

    caller._call_il[0x401020] = bn.mlil_call(bn.mlil_const_ptr(0x401800), [ExplodingParam(), 0x403000])
    assert adapter.collect(bv, OPTIONS).strings[0].log_call_functions == ()


def test_odd_views_are_tolerated(monkeypatch):
    class OddView(bn.BinaryView):
        @property
        def endianness(self):
            raise RuntimeError("no endianness")

        @endianness.setter
        def endianness(self, value):
            pass

    bv = OddView(bytes(0x4000), start=0x400000)
    function = bv.create_function(0x401000)
    add_ref_string(bv, function, 0x403000, "parse_header: bad magic")
    assert adapter._big_endian(bv) is False
    assert adapter.collect(bv, OPTIONS).strings[0].text == "parse_header: bad magic"

    class NoStart:
        start = None

    monkeypatch.setattr(bv, "get_code_refs", lambda *a, **k: iter([bn.ReferenceSource(NoStart(), None, 1)]))  # type: ignore[arg-type]
    assert adapter.referencing_functions(bv, 0x403000, 8) == ()
    monkeypatch.setattr(type(function), "name", property(lambda self: None))
    assert adapter.function_record(bv, 0x401000) is None


def test_apply_detects_renames_that_do_not_stick(monkeypatch):
    bv = sample_view()
    plan = plan_for(bv)
    monkeypatch.setattr(bv, "define_user_symbol", lambda sym: None)
    result = adapter.apply_plan(bv, plan)
    assert result.applied == [] and {reason for _a, reason in result.skipped} == {"the new name did not take effect"}


def test_comment_failures_do_not_block_renames(monkeypatch):
    bv = sample_view()
    plan = plan_for(bv)
    function_type = type(bv.get_function_at(PARSE))

    def broken_comment(self):
        raise RuntimeError("comments unavailable")

    monkeypatch.setattr(function_type, "comment", property(broken_comment, lambda self, value: None))
    result = adapter.apply_plan(bv, plan)
    assert len(result.applied) == 2 and result.comments_added == 0
    assert all(entry.comment == "" for entry in stored_journal(bv).entries)
    entries = Journal((JournalEntry(PARSE, "sub_401000", "parse_header", 0.9, 1, "Magic Strings: x"),))
    bv.store_metadata(JOURNAL_METADATA_KEY, dump_journal(entries))
    assert [e.address for e in adapter.revert_journal(bv).reverted] == [PARSE]


def test_fallback_undo_survives_a_failing_revert(monkeypatch):
    bv = sample_view()
    plan = plan_for(bv)
    monkeypatch.setattr(bv, "undoable_transaction", None)
    monkeypatch.setattr(bv, "begin_undo_actions", lambda: "id-1")
    monkeypatch.setattr(bv, "revert_undo_actions", lambda ident: (_ for _ in ()).throw(RuntimeError("revert failed")))
    monkeypatch.setattr(bv, "store_metadata", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("store failed")))
    result = adapter.apply_plan(bv, plan)
    assert result.error == "RuntimeError: store failed" and result.applied == []


def test_collect_orders_strings_by_address_and_skips_broken_references(monkeypatch):
    bv = sample_view()
    refs = list(reversed(bv.get_strings()))

    class BrokenRef:
        @property
        def start(self):
            raise RuntimeError("stale reference")

    class NegativeRef:
        start = -1

    monkeypatch.setattr(bv, "get_strings", lambda *a, **k: [BrokenRef(), NegativeRef(), *refs])
    data = adapter.collect(bv, NamingOptions(max_strings=2))
    assert data.strings_total == 4 and data.truncated
    assert [record.address for record in data.strings] == [S_PARSE, S_READ]


def _journal_text(*entries: JournalEntry) -> str:
    return dump_journal(Journal(entries))


def test_apply_keeps_entries_written_by_a_concurrent_run(monkeypatch):
    bv = sample_view()
    plan = plan_for(bv)
    other = JournalEntry(SHARED_A, "sub_401300", "other_run", 0.9, 7)
    answers = iter([KeyError(JOURNAL_METADATA_KEY), _journal_text(other)])
    original = bv.query_metadata

    def racing(key):
        if key != JOURNAL_METADATA_KEY:  # the old key of the first release, the entry count: as stored
            return original(key)
        answer = next(answers, None)
        if answer is None:
            return original(key)
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(bv, "query_metadata", racing)
    adapter.apply_plan(bv, plan)
    monkeypatch.setattr(bv, "query_metadata", original)
    entries = stored_journal(bv).entries
    assert [e.new_name for e in entries] == ["other_run", "parse_header", "read_block"]
    assert {e.run for e in entries[1:]} == {1}


def test_revert_keeps_entries_written_by_a_concurrent_run(monkeypatch):
    bv = sample_view()
    adapter.apply_plan(bv, plan_for(bv))
    original_text = bv.query_metadata(JOURNAL_METADATA_KEY)
    newcomer = JournalEntry(SHARED_A, "sub_401300", "newcomer", 0.9, 2)
    concurrent = dump_journal(Journal(parse_journal(original_text).entries + (newcomer,)))
    answers = iter([original_text, concurrent])
    original = bv.query_metadata
    monkeypatch.setattr(bv, "query_metadata", lambda key: next(answers, None) or original(key))
    result = adapter.revert_journal(bv)
    monkeypatch.setattr(bv, "query_metadata", original)
    assert len(result.reverted) == 2
    assert stored_journal(bv).entries == (newcomer,)
