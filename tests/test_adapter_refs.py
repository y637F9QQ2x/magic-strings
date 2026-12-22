"""Adapter features: references into strings, data-indirect references, call values, inferred loggers,
tags, scoped restore and the Explain diagnostics."""

from __future__ import annotations

import binaryninja as bn
import pytest
from ms_testkit import PARSE, READ, add_ref_string, make_view, names, sample_view

from magic_strings import bn_adapter as adapter
from magic_strings.core.callsites import ROLE_EXPRESSION, ROLE_NAME
from magic_strings.core.journal import JOURNAL_METADATA_KEY, Journal, JournalEntry, dump_journal, parse_journal
from magic_strings.core.models import NamingOptions, NamingPlan
from magic_strings.core.resolver import RenameAction

OPTIONS = NamingOptions()
F1, F2, F3, F4, F5 = 0x401000, 0x401100, 0x401200, 0x401300, 0x401400
LOGGER = 0x401800
ASSERT_IAT = 0x402F00


def plan_for(bv, options=OPTIONS) -> NamingPlan:
    plan, warnings = adapter.build_plan(bv, options)
    assert warnings == []
    return plan


def record_at(data, address):
    return next(record for record in data.strings if record.address == address)


# --------------------------------------------------------------------------
# References into the inside of a string
# --------------------------------------------------------------------------


def test_tail_merged_string_is_read_at_its_reference():
    bv = make_view()
    whole = bv.create_function(F1)
    tail = bv.create_function(F2)
    bv.create_function(LOGGER, "log_error")
    bv.add_string(0x403000, "my_parse_header")
    bv.add_code_ref(whole.start, F1 + 0x10, 0x403000)
    bv.add_code_ref(tail.start, F2 + 0x10, 0x403003)  # "parse_header" = "my_parse_header" + 3
    tail.add_call(F2 + 0x20, LOGGER, [0x403003])
    data = adapter.collect(bv, OPTIONS)
    start, inner = record_at(data, 0x403000), record_at(data, 0x403003)
    assert start.text == "my_parse_header" and start.ref_functions == (F1,)
    assert inner.text == "parse_header" and inner.ref_functions == (F2,) and inner.log_call_functions == (F2,)
    plan = adapter.build_plan(bv, OPTIONS)[0]
    assert plan.action_for(F2).new_name == "parse_header"


def test_interior_references_that_cannot_be_resolved_are_skipped(monkeypatch):
    bv = make_view()
    function = bv.create_function(F1)
    bv.add_string(0x403000, "my_parse_header")
    bv.add_code_ref(function.start, F1 + 0x10, 0x403003)
    monkeypatch.setattr(bv, "get_code_refs_from", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("no")))
    assert adapter.collect(bv, OPTIONS).strings == []
    monkeypatch.setattr(bv, "get_code_refs_from", lambda *a, **k: [0x403000, 0x999999, -4])
    assert adapter.collect(bv, OPTIONS).strings == []


def test_rust_string_blob_is_cut_at_the_slice_length():
    bv = make_view()
    function = bv.create_function(F1)
    bv.create_function(LOGGER, "panic_fmt")
    blob = b"parse_headersrc/main.rsbad magic"
    bv.add_raw_string(0x403000, blob)
    function.add_call(F1 + 0x10, LOGGER, [0x403000, bn.mlil_const(12)])
    bv.add_code_ref(function.start, F1 + 0x10, 0x403000)
    function.add_call(F1 + 0x20, LOGGER, [0x40300C, bn.mlil_const(11)])
    bv.add_code_ref(function.start, F1 + 0x20, 0x40300C)
    data = adapter.collect(bv, OPTIONS)
    assert record_at(data, 0x403000).text == "parse_header"
    assert record_at(data, 0x40300C).text == "src/main.rs"


def test_utf16_string_blob_is_cut_at_the_slice_length_in_characters():
    bv = make_view()
    function = bv.create_function(F1)
    bv.create_function(LOGGER, "panic_fmt")
    blob = "parse_headersrc/main.rsbad magic".encode("utf-16-le")
    bv.add_raw_string(0x403000, blob, bn.StringType.Utf16String)
    function.add_call(F1 + 0x10, LOGGER, [0x403000, bn.mlil_const(12)])  # lengths count characters
    bv.add_code_ref(function.start, F1 + 0x10, 0x403000)
    function.add_call(F1 + 0x20, LOGGER, [0x403000 + 12 * 2, bn.mlil_const(11)])
    bv.add_code_ref(function.start, F1 + 0x20, 0x403000 + 12 * 2)
    data = adapter.collect(bv, OPTIONS)
    assert record_at(data, 0x403000).text == "parse_header"
    assert record_at(data, 0x403000 + 12 * 2).text == "src/main.rs"


@pytest.mark.parametrize(
    "params",
    [
        [0x403000],  # puts("...") : the string is the only argument
        [bn.mlil_const(3), 0x403000],  # log(level, "...") : the string is the last argument
    ],
)
def test_unnamed_string_passed_as_the_last_call_argument_does_not_abort_the_run(params):
    bv = make_view()
    function = bv.create_function(F1)
    bv.create_function(LOGGER, "puts")
    bv.add_string(0x403000, "Hello world, something went wrong")
    function.add_call(F1 + 0x10, LOGGER, params)
    bv.add_code_ref(function.start, F1 + 0x10, 0x403000)
    assert adapter._slice_length(bv.get_code_refs(0x403000), 0x403000, 100) is None
    adapter.collect(bv, OPTIONS)
    plan, _warnings = adapter.build_plan(bv, OPTIONS)
    assert plan.action_for(F1) is None or plan.action_for(F1).new_name != "Hello world, something went wrong"


def test_slice_length_still_pairs_a_pointer_with_the_next_argument_at_the_window_edge():
    bv = make_view()
    function = bv.create_function(F1)
    bv.create_function(LOGGER, "panic_fmt")
    bv.add_raw_string(0x403000, b"parse_headersrc/main.rs")
    padding = [bn.mlil_const(0)] * (adapter.MAX_CALL_PARAMS - 2)
    function.add_call(F1 + 0x10, LOGGER, padding + [0x403000, bn.mlil_const(12)])
    bv.add_code_ref(function.start, F1 + 0x10, 0x403000)
    assert adapter._slice_length(bv.get_code_refs(0x403000), 0x403000, 100) == 12


def test_read_string_at_and_exact_bytes():
    bv = make_view()
    ascii_ref = bv.add_string(0x403000, "my_parse_header")
    assert adapter.read_string(bv, ascii_ref, 100, at=0x403003) == ("parse_header", True)
    assert adapter.read_string(bv, ascii_ref, 100, at=0x403003, exact_bytes=5) == ("parse", True)
    assert adapter.read_string(bv, ascii_ref, 100, at=0x403000 + 15) is None  # past the end
    assert adapter.read_string(bv, ascii_ref, 100, at=0x402FFF) is None
    assert adapter.read_string(bv, ascii_ref, 100, exact_bytes=0) is None
    assert adapter.read_string(bv, ascii_ref, 100, exact_bytes=99) is None
    assert adapter.read_string(bv, ascii_ref, 3, exact_bytes=10) == ("my_", False)
    wide = bv.add_string(0x403100, "read_block", bn.StringType.Utf16String)
    assert adapter.read_string(bv, wide, 100, at=0x403100 + 10) == ("block", True)
    assert adapter.read_string(bv, wide, 100, at=0x403101) is None  # not on a character boundary


# --------------------------------------------------------------------------
# Strings referenced through data
# --------------------------------------------------------------------------


def source_location_view():
    """``std::source_location::__impl`` at 0x403800: {file, function, line 42, column 5}."""
    bv = make_view()
    function = bv.create_function(F1)
    bv.add_string(0x403000, "src/parse.cpp")
    bv.add_string(0x403040, "int parse_header(const char *)")
    bv.write_pointer(0x403800, 0x403000)
    bv.write_pointer(0x403808, 0x403040)
    bv.write(0x403810, (42).to_bytes(4, "little") + (5).to_bytes(4, "little"))
    bv.add_data_ref(0x403800, 0x403000)
    bv.add_data_ref(0x403808, 0x403040)
    bv.add_code_ref(function.start, F1 + 0x10, 0x403800)
    return bv


def test_std_source_location_is_followed_and_recognised():
    bv = source_location_view()
    data = adapter.collect(bv, OPTIONS)
    name = record_at(data, 0x403040)
    assert name.ref_functions == (F1,) and name.data_ref_functions == (F1,) and name.source_location
    path = record_at(data, 0x403000)
    assert path.data_ref_functions == (F1,) and not path.source_location
    plan = plan_for(bv)
    action = plan.action_for(F1)
    assert action.new_name == "parse_header" and action.score >= 0.85
    assert plan.candidate(F1, "parse_header").best_evidence.via_data
    assert not adapter.collect(bv, NamingOptions(follow_data_refs=False)).strings


def descriptor_view(*, data_var: bool, field_offset: int = 8):
    """A dynamic-debug style descriptor at 0x403900 whose ``function`` field points to a name."""
    bv = make_view()
    function = bv.create_function(F2)
    bv.add_string(0x403040, "parse_header: bad magic")
    bv.write_pointer(0x403900 + field_offset, 0x403040)
    bv.add_data_ref(0x403900 + field_offset, 0x403040)
    if data_var:
        bv.define_data_var_of_size(0x403900, 40)
    bv.add_code_ref(function.start, F2 + 0x10, 0x403900)
    return bv


@pytest.mark.parametrize("data_var,offset", [(True, 8), (True, 24), (False, 8), (False, 16), (False, 24)])
def test_descriptors_credit_the_function_that_references_them(data_var, offset):
    bv = descriptor_view(data_var=data_var, field_offset=offset)
    record = record_at(adapter.collect(bv, OPTIONS), 0x403040)
    assert record.data_ref_functions == (F2,) and not record.source_location
    plan = plan_for(bv)
    assert plan.action_for(F2).new_name == "parse_header"
    assert plan.action_for(F2).score == pytest.approx(0.85 * 0.85, abs=1e-6)


def test_descriptor_too_far_from_its_start_is_not_found():
    bv = descriptor_view(data_var=False, field_offset=40)
    assert adapter.collect(bv, OPTIONS).strings == []


def test_tables_of_descriptors_are_followed_one_more_level():
    bv = make_view()
    function = bv.create_function(F3)
    bv.add_string(0x403040, "parse_header: bad magic")
    bv.add_data_ref(0x403908, 0x403040)  # descriptor field
    bv.define_data_var_of_size(0x403900, 32)
    bv.add_data_ref(0x403A00, 0x403900)  # a table entry pointing at the descriptor
    bv.add_code_ref(function.start, F3 + 0x10, 0x403A00)
    assert record_at(adapter.collect(bv, OPTIONS), 0x403040).data_ref_functions == (F3,)


def test_data_reference_lookups_are_limited_in_the_core(monkeypatch):
    bv = make_view()
    function = bv.create_function(F3)
    bv.add_string(0x403040, "parse_header: bad magic")
    bv.add_data_ref(0x403908, 0x403040)
    bv.define_data_var_of_size(0x403900, 32)
    bv.add_data_ref(0x403A00, 0x403900)
    bv.add_code_ref(function.start, F3 + 0x10, 0x403A00)
    seen = []
    original = bv.get_data_refs

    def spy(addr, length=None, max_items=None):
        seen.append((addr, max_items))
        return original(addr, length, max_items)

    monkeypatch.setattr(bv, "get_data_refs", spy)
    assert record_at(adapter.collect(bv, OPTIONS), 0x403040).data_ref_functions == (F3,)
    # Both levels: the string's own data references and those of the descriptor.
    assert {addr for addr, _limit in seen} >= {0x403040, 0x403900}
    assert {limit for _addr, limit in seen} == {adapter.MAX_DATA_REFS}


def test_data_references_respect_the_function_limit():
    bv = make_view()
    bv.add_string(0x403040, "parse_header: bad magic")
    bv.add_data_ref(0x403908, 0x403040)
    bv.define_data_var_of_size(0x403900, 32)
    for index in range(3):
        bv.create_function(F1 + index * 0x100)
        bv.add_code_ref(F1 + index * 0x100, F1 + index * 0x100 + 0x10, 0x403900)
    assert adapter.collect(bv, NamingOptions(max_refs_per_string=2)).strings == []
    assert len(adapter.collect(bv, OPTIONS).strings[0].ref_functions) == 3


def test_data_reference_failures_are_tolerated(monkeypatch):
    bv = descriptor_view(data_var=True)
    monkeypatch.setattr(bv, "get_data_var_at", lambda *a: (_ for _ in ()).throw(RuntimeError("x")))
    assert record_at(adapter.collect(bv, OPTIONS), 0x403040).data_ref_functions == (F2,)  # look-back fallback
    monkeypatch.setattr(bv, "get_data_refs", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("x")))
    assert adapter.collect(bv, OPTIONS).strings == []


def test_strings_with_code_references_do_not_use_data_references():
    bv = descriptor_view(data_var=True)
    other = bv.create_function(F4)
    bv.add_code_ref(other.start, F4 + 0x10, 0x403040)
    record = record_at(adapter.collect(bv, OPTIONS), 0x403040)
    assert record.ref_functions == (F4,) and record.data_ref_functions == ()


# --------------------------------------------------------------------------
# Call arguments and callees
# --------------------------------------------------------------------------


def logged_view(param, *, dest=None):
    bv = make_view()
    caller = bv.create_function(F1)
    bv.create_function(LOGGER, "log_error")
    add_ref_string(bv, caller, 0x403000, "parse_header")
    caller.add_call(F1 + 0x20, LOGGER if dest is None else None, [param], dest=dest)
    return bv


@pytest.mark.parametrize(
    "param",
    [
        bn.mlil_var("rdi", value=0x403000),
        bn.mlil_var("rdi", value=0x403000, value_type=bn.RegisterValueType.ConstantValue),
        bn.mlil_add(bn.mlil_const_ptr(0x402FF0), bn.mlil_const(0x10)),
        bn.mlil_var("rdi", possible=0x403000),
    ],
)
def test_argument_values_beyond_constant_operands(param):
    data = adapter.collect(logged_view(param), OPTIONS)
    assert data.strings[0].log_call_functions == (F1,)


def test_single_value_sets_and_the_query_budget(monkeypatch):
    param = bn.mlil_var("rdi")
    param.possible_values = bn.PossibleValueSet(type=bn.RegisterValueType.InSetOfValues, values={0x403000})
    assert adapter.collect(logged_view(param), OPTIONS).strings[0].log_call_functions == (F1,)
    two = bn.mlil_var("rdi")
    two.possible_values = bn.PossibleValueSet(type=bn.RegisterValueType.InSetOfValues, values={0x403000, 0x403010})
    assert adapter.collect(logged_view(two), OPTIONS).strings[0].log_call_functions == ()
    monkeypatch.setattr(adapter, "MAX_POSSIBLE_VALUE_QUERIES", 0)
    assert adapter.collect(logged_view(bn.mlil_var("rdi", possible=0x403000)), OPTIONS).strings[0].log_call_functions == ()
    unknown = bn.mlil_add(bn.mlil_var("rax"), bn.mlil_const(4))
    assert adapter.collect(logged_view(unknown), OPTIONS).strings[0].log_call_functions == ()


def test_indirect_calls_are_resolved_through_their_value():
    bv = logged_view(0x403000, dest=bn.mlil_var("fp", value=LOGGER))
    assert adapter.collect(bv, OPTIONS).strings[0].log_call_functions == (F1,)
    bv = logged_view(0x403000, dest=bn.mlil_var("fp"))
    assert adapter.collect(bv, OPTIONS).strings[0].log_call_functions == ()


def stripped_logger_view():
    """Five unnamed functions each call the unnamed logger sub_401800(level, __func__, fmt)."""
    bv = make_view()
    bv.create_function(LOGGER)
    funcs = {F1: "parse_header", F2: "read_block", F3: "write_block", F4: "open_device", F5: "close_device"}
    formats = [0x403600, 0x403620, 0x403640]
    for index, text in enumerate(["bad magic %d", "short read of %u bytes", "disk full"]):
        bv.add_string(formats[index], text)
    for index, (start, text) in enumerate(funcs.items()):
        function = bv.create_function(start)
        address = 0x403000 + index * 0x40
        add_ref_string(bv, function, address, text)
        bv.add_code_ref(start, start + 0x18, formats[index % 3])
        function.add_call(start + 0x20, LOGGER, [bn.mlil_const(3), address, formats[index % 3]])
    return bv, funcs


def test_stripped_binary_logger_is_inferred_and_names_every_caller():
    bv, funcs = stripped_logger_view()
    plan = plan_for(bv)
    assert {a.address: a.new_name for a in plan.actions} == funcs
    (logger,) = plan.inferred_loggers
    assert logger.address == LOGGER and logger.callers == 5
    assert logger.description == "function name in argument 2, format string in argument 3"
    assert plan.candidate(F1, "parse_header").evidence[0].role == ROLE_NAME
    assert plan_for(bv, NamingOptions(infer_log_functions=False)).actions == ()
    assert plan_for(bv, NamingOptions(detect_log_calls=False)).inferred_loggers == ()


def test_assert_fail_names_the_function_not_the_expression():
    bv = make_view()
    function = bv.create_function(F1)
    bv.define_auto_symbol(bn.Symbol(bn.SymbolType.ImportAddressSymbol, ASSERT_IAT, "__assert_fail"))
    add_ref_string(bv, function, 0x403000, "is_ready")
    add_ref_string(bv, function, 0x403040, "src/a.c", offset=0x14)
    add_ref_string(bv, function, 0x403080, "parse_header", offset=0x18)
    function.add_call(
        F1 + 0x20, None, [0x403000, 0x403040, bn.mlil_const(12), 0x403080], dest=bn.mlil_import(ASSERT_IAT)
    )
    data = adapter.collect(bv, OPTIONS)
    assert record_at(data, 0x403000).expression_arg_functions == (F1,)
    assert record_at(data, 0x403080).name_arg_functions == (F1,)
    plan = plan_for(bv)
    assert plan.action_for(F1).new_name == "parse_header"
    assert plan.candidate(F1, "is_ready").evidence[0].role == ROLE_EXPRESSION


def test_format_string_slot_names_the_caller_of_any_function():
    bv = make_view()
    function = bv.create_function(F1)
    bv.create_function(0x401900)  # unnamed callee
    add_ref_string(bv, function, 0x403000, "%s: bad magic")
    add_ref_string(bv, function, 0x403040, "parse_header", offset=0x14)
    function.add_call(F1 + 0x20, 0x401900, [0x403000, 0x403040])
    plan = plan_for(bv)
    assert plan.action_for(F1).new_name == "parse_header" and plan.action_for(F1).score == 0.72


def test_argument_slices_are_cut_but_format_strings_stay_whole():
    bv = make_view()
    index = adapter._StringIndex(adapter._by_address([bv.add_raw_string(0x403000, b"parse_headerXYZ")]))
    sites = [
        adapter.CallSite(F1, F1 + 4, LOGGER, (), (0x403000, 12)),
        adapter.CallSite(F1, F1 + 8, LOGGER, (), (0x403000, 99)),
    ]
    assert adapter._argument_texts(bv, sites, index, 100, False) == {0x403000: "parse_header"}
    bv.add_string(0x403100, "bad magic %d in %s")
    bv.add_string(0x403200, "read_block", bn.StringType.Utf16String)
    index = adapter._StringIndex(adapter._by_address(bv.get_strings()))
    sites = [
        adapter.CallSite(F1, F1 + 4, LOGGER, (), (0x403100, 4)),  # log(fmt, errno): not a slice
        adapter.CallSite(F1, F1 + 8, None, (), (None, 7)),
        adapter.CallSite(F1, F1 + 12, None, (), (0x403200, 4, 0x999999)),
    ]
    texts = adapter._argument_texts(bv, sites, index, 100, False)
    assert texts == {0x403100: "bad magic %d in %s", 0x403200: "read"}


PRETTY = "virtual bool Net::Socket::connect(int)"


def test_a_function_signature_followed_by_a_small_number_stays_whole():
    # printf("%s: bad magic\n", __PRETTY_FUNCTION__, __LINE__): 17 is a line number, not a slice length.
    bv = make_view()
    bv.add_string(0x403000, PRETTY)
    index = adapter._StringIndex(adapter._by_address(bv.get_strings()))
    sites = [adapter.CallSite(F1, F1 + 4, LOGGER, (), (0x403000, 17))]
    assert adapter._argument_texts(bv, sites, index, 100, False) == {0x403000: PRETTY}


def pretty_view(line):
    bv = make_view()
    function = bv.create_function(F1)
    bv.create_function(LOGGER, "printf")
    add_ref_string(bv, function, 0x403000, "%s: bad magic\n")
    add_ref_string(bv, function, 0x403040, PRETTY, offset=0x14)
    function.add_call(F1 + 0x20, LOGGER, [0x403000, 0x403040, bn.mlil_const(line)])
    return bv


def test_the_role_of_a_signature_does_not_depend_on_the_line_number():
    plans = {line: plan_for(pretty_view(line)) for line in (17, 500)}
    for plan in plans.values():
        evidence = [item for candidate in plan.candidates for item in candidate.evidence if item.string_address == 0x403040]
        assert evidence and {item.role for item in evidence} == {ROLE_NAME}
    assert plans[17].actions == plans[500].actions
    assert [(c.address, c.name, c.score) for c in plans[17].candidates] == [
        (c.address, c.name, c.score) for c in plans[500].candidates
    ]


# --------------------------------------------------------------------------
# Progress, cancellation and limits
# --------------------------------------------------------------------------


def test_status_phases_are_reported_and_failures_ignored():
    seen = []
    adapter.build_plan(sample_view(), OPTIONS, status=seen.append)
    assert seen[0].startswith("reading strings") and "resolving names" in seen
    assert any(text.startswith("inspecting call sites") for text in seen)
    assert "collecting symbol names" in seen

    def broken(text):
        raise RuntimeError("ui gone")

    assert adapter.build_plan(sample_view(), OPTIONS, status=broken)[0].actions


def test_cancel_during_call_site_inspection():
    calls = iter([False, True])
    data = adapter.collect(sample_view(), OPTIONS, should_cancel=lambda: next(calls, True))
    assert data.cancelled and data.strings == []


def entering(monkeypatch, name, flag):
    """Wrap ``adapter.<name>`` so that cancellation is requested as soon as that phase starts."""
    original = getattr(adapter, name)

    def wrapper(*args, **kwargs):
        flag[0] = True
        return original(*args, **kwargs)

    monkeypatch.setattr(adapter, name, wrapper)


@pytest.mark.parametrize("phase", ["_argument_texts", "analyze_calls"])
def test_cancel_during_call_analysis(monkeypatch, phase):
    flag = [False]
    entering(monkeypatch, phase, flag)
    data = adapter.collect(sample_view(), OPTIONS, should_cancel=lambda: flag[0])
    assert flag[0] and data.cancelled and data.strings == []
    flag[0] = False
    plan, _ = adapter.build_plan(sample_view(), OPTIONS, should_cancel=lambda: flag[0])
    assert plan.cancelled and plan.actions == ()


@pytest.mark.parametrize("phase", ["reading function names", "collecting symbol names"])
def test_cancel_while_reading_names(phase):
    flag = [False]

    def status(text):
        if text == phase:
            flag[0] = True

    data = adapter.collect(sample_view(), OPTIONS, should_cancel=lambda: flag[0], status=status)
    assert flag[0] and data.cancelled and data.reserved_names == frozenset()
    flag[0] = False
    plan, _ = adapter.build_plan(sample_view(), OPTIONS, should_cancel=lambda: flag[0], status=status)
    assert plan.cancelled and plan.actions == ()


def test_symbol_names_can_be_cancelled():
    bv = sample_view()
    assert adapter.symbol_names(bv, should_cancel=lambda: True) is None
    assert adapter.symbol_names(bv, should_cancel=lambda: False) == adapter.symbol_names(bv)


def test_argument_texts_can_be_cancelled():
    bv = make_view()
    bv.add_raw_string(0x403000, b"parse_headerXYZ")
    index = adapter._StringIndex(adapter._by_address(bv.get_strings()))
    sites = [adapter.CallSite(F1, F1 + 4, LOGGER, (), (0x403000, 12))]
    assert adapter._argument_texts(bv, sites, index, 100, False, lambda: True) is None
    answers = iter([False])  # cancelled between reading the texts and cutting the slices
    assert adapter._argument_texts(bv, sites, index, 100, False, lambda: next(answers, True)) is None
    assert adapter._argument_texts(bv, sites, index, 100, False, lambda: False) == {0x403000: "parse_header"}


def test_total_call_site_limit(monkeypatch):
    monkeypatch.setattr(adapter, "MAX_TOTAL_CALL_SITES", 1)
    data = adapter.collect(sample_view(), OPTIONS)
    assert any("call sites were examined" in warning for warning in data.warnings)


def test_per_function_call_site_limit_is_reported(monkeypatch):
    bv = make_view()
    function = bv.create_function(F1)
    bv.create_function(LOGGER, "log_error")
    add_ref_string(bv, function, 0x403000, "parse_header: bad magic")
    function.add_call(F1 + 0x20, LOGGER, [0x403000])
    function.add_call(F1 + 0x30, LOGGER, [0x403000])
    assert not any("of each function" in warning for warning in adapter.collect(bv, OPTIONS).warnings)
    monkeypatch.setattr(adapter, "MAX_CALL_SITES", 1)
    data = adapter.collect(bv, OPTIONS)
    assert any(
        "only the first 1 call sites of each function" in warning and "1 function(s)" in warning and f"{F1:#x}" in warning
        for warning in data.warnings
    )
    plan, warnings = adapter.build_plan(bv, OPTIONS)
    assert any("of each function" in warning for warning in warnings)


def test_interior_reference_limit_is_reported(monkeypatch):
    bv = make_view()
    first = bv.create_function(F1)
    second = bv.create_function(F2)
    bv.add_string(0x403000, "my_parse_header")
    bv.add_code_ref(first.start, F1 + 0x10, 0x403003)
    bv.add_code_ref(second.start, F2 + 0x10, 0x403006)
    assert not any("inside of a string" in warning for warning in adapter.collect(bv, OPTIONS).warnings)
    monkeypatch.setattr(adapter, "MAX_INTERIOR_REFS", 1)
    data = adapter.collect(bv, OPTIONS)
    assert any(
        "only the first 1 references into the inside of a string" in warning and "0x403000" in warning
        for warning in data.warnings
    )


def test_symbol_limit_is_reported(monkeypatch):
    bv = sample_view()
    assert len(bv.get_symbols()) > 1
    quiet: list[str] = []
    assert adapter.symbol_names(bv, warnings=quiet) and quiet == []
    monkeypatch.setattr(adapter, "MAX_SYMBOLS", len(bv.get_symbols()))
    assert adapter.symbol_names(bv, warnings=quiet) and quiet == []  # exactly at the cap: nothing dropped
    monkeypatch.setattr(adapter, "MAX_SYMBOLS", 1)
    noted: list[str] = []
    assert len(adapter.symbol_names(bv, warnings=noted)) >= 1
    assert len(noted) == 1 and "only the first 1 symbols" in noted[0]
    assert adapter.symbol_names(bv) is not None  # no list given: nothing to note into
    data = adapter.collect(bv, OPTIONS)
    assert any("symbols were collected as reserved names" in warning for warning in data.warnings)


def test_candidate_overflow_is_logged_by_the_adapter(monkeypatch):
    from magic_strings.core import engine, resolver

    monkeypatch.setattr(engine, "MAX_CANDIDATES", 1)
    monkeypatch.setattr(resolver, "MAX_CANDIDATES", 1)
    plan, warnings = adapter.build_plan(sample_view(), OPTIONS)
    assert plan.truncated and plan.candidates_not_considered >= 1
    assert any(
        f"at least {plan.candidates_not_considered} candidate(s) were not considered" in warning for warning in warnings
    )


# --------------------------------------------------------------------------
# Applying, tags and restoring
# --------------------------------------------------------------------------


def test_tags_are_added_and_removed():
    bv = sample_view()
    result = adapter.apply_plan(bv, plan_for(bv), add_tags=True)
    assert result.tags_added == 2 and bv.get_tag_type(adapter.TAG_TYPE) is not None
    tags = bv.get_function_at(PARSE).get_function_tags(tag_type=adapter.TAG_TYPE)
    assert len(tags) == 1 and tags[0].data.startswith(adapter.COMMENT_PREFIX)
    adapter.revert_journal(bv)
    assert bv.get_function_at(PARSE).get_function_tags(tag_type=adapter.TAG_TYPE) == []
    other = sample_view()
    assert adapter.apply_plan(other, plan_for(other)).tags_added == 0
    assert other.get_tag_type(adapter.TAG_TYPE) is None


def test_tag_failures_do_not_block_renames(monkeypatch):
    bv = sample_view()
    monkeypatch.setattr(bv, "create_tag_type", lambda *a: (_ for _ in ()).throw(RuntimeError("x")))
    result = adapter.apply_plan(bv, plan_for(bv), add_tags=True)
    assert len(result.applied) == 2 and result.tags_added == 0
    other = sample_view()
    plan = plan_for(other)
    monkeypatch.setattr(type(other.get_function_at(PARSE)), "add_tag", lambda *a, **k: (_ for _ in ()).throw(RuntimeError()))
    assert adapter.apply_plan(other, plan, add_tags=True).tags_added == 0


def test_rollback_clears_the_tag_count(monkeypatch):
    bv = sample_view()
    plan = plan_for(bv)
    monkeypatch.setattr(bv, "store_metadata", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("disk full")))
    result = adapter.apply_plan(bv, plan, add_tags=True)
    assert result.error and result.tags_added == 0
    assert bv.get_function_at(PARSE).get_function_tags() == []


def test_apply_skips_names_that_appeared_since_the_plan():
    bv = sample_view()
    plan = plan_for(bv)
    bv.define_user_symbol(bn.Symbol(bn.SymbolType.DataSymbol, 0x403F00, "parse_header"))
    result = adapter.apply_plan(bv, plan)
    reasons = {action.address: reason for action, reason in result.skipped}
    assert reasons == {PARSE: "the name now exists elsewhere in the binary"}
    assert names(bv)[READ] == "read_block"


def test_apply_tolerates_a_failing_symbol_lookup(monkeypatch):
    bv = sample_view()
    plan = plan_for(bv)
    monkeypatch.setattr(bv, "get_symbols_by_name", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("x")))
    assert len(adapter.apply_plan(bv, plan).applied) == 2


def test_comment_keeps_the_whole_source_string():
    bv = make_view()
    function = bv.create_function(F1)
    text = "virtual bool Net::Socket::connect_to_remote_host(const std::string &, unsigned short, int) const"
    add_ref_string(bv, function, 0x403000, text)
    adapter.apply_plan(bv, plan_for(bv))
    assert text in function.comment and len(text) > 60


def two_runs():
    bv = sample_view()
    adapter.apply_plan(bv, NamingPlan(actions=(RenameAction(PARSE, "first_name", 0.9, "sub_401000"),)))
    adapter.apply_plan(bv, NamingPlan(actions=(RenameAction(READ, "second_name", 0.9, "sub_401100"),)))
    return bv


def test_restore_only_the_last_run():
    bv = two_runs()
    assert adapter.journal_runs(adapter.load_journal(bv)[0]) == {1: 1, 2: 1}
    result = adapter.revert_journal(bv, {2})
    assert [entry.new_name for entry in result.reverted] == ["second_name"]
    assert names(bv)[READ] == "sub_401100" and names(bv)[PARSE] == "first_name"
    remaining = parse_journal(bv.query_metadata(JOURNAL_METADATA_KEY)).entries
    assert [entry.new_name for entry in remaining] == ["first_name"]
    assert [entry.new_name for entry in adapter.revert_journal(bv).reverted] == ["first_name"]
    assert not adapter.has_journal(bv)


def test_restore_after_undo_reports_already_restored():
    bv = sample_view()
    adapter.apply_plan(bv, plan_for(bv))
    for address in (PARSE, READ):
        function = bv.get_function_at(address)
        bv.undefine_user_symbol(function.symbol)  # what Edit > Undo does to the names
    result = adapter.revert_journal(bv)
    assert {entry.address for entry in result.already_restored} == {PARSE, READ}
    assert result.reverted == [] and result.skipped == []
    assert not adapter.has_journal(bv)
    assert "2 function(s) already had their original name again." in adapter.describe_revert(result)


def test_apply_forgets_journal_entries_that_were_undone():
    bv = sample_view()
    adapter.apply_plan(bv, plan_for(bv))
    bv.undefine_user_symbol(bv.get_function_at(PARSE).symbol)
    bv.undefine_user_symbol(bv.get_function_at(READ).symbol)
    adapter.apply_plan(bv, NamingPlan(actions=(RenameAction(PARSE, "parse_header", 0.9, "sub_401000"),)))
    entries = parse_journal(bv.query_metadata(JOURNAL_METADATA_KEY)).entries
    assert [(entry.address, entry.run) for entry in entries] == [(PARSE, 2)]


def test_describe_apply_mentions_tags():
    lines = adapter.describe_apply(adapter.ApplyResult(tags_added=3))
    assert "Added 3 function tag(s)." in lines


# --------------------------------------------------------------------------
# Reports and view identity
# --------------------------------------------------------------------------


def test_show_report_prefers_the_view(monkeypatch):
    bv = sample_view()
    adapter.show_report(bv, "T", "# md", "text")
    assert bn.REPORTS[-1]["view"] is bv and bn.REPORTS[-1]["title"] == "T"
    monkeypatch.setattr(bv, "show_markdown_report", lambda *a: (_ for _ in ()).throw(RuntimeError("closed")))
    adapter.show_report(bv, "T2", "# md", "text")
    assert bn.REPORTS[-1]["title"] == "T2" and "view" not in bn.REPORTS[-1]
    adapter.show_report(object(), "T3", "# md", "text")
    assert bn.REPORTS[-1]["title"] == "T3"


def test_view_key():
    first, second = make_view(), make_view()
    assert adapter.view_key(first) == adapter.view_key(first) != adapter.view_key(second)
    assert adapter.view_key(first)[0] == "session"
    odd = object()
    assert adapter.view_key(odd) == ("object", id(odd))


def test_pointer_size_and_reads(monkeypatch):
    bv = make_view()
    assert adapter._pointer_size(bv) == 8
    assert adapter._pointer_size(make_view(arch="x86")) == 4
    monkeypatch.setattr(type(bv), "address_size", property(lambda self: 3))
    assert adapter._pointer_size(bv) == 8
    assert adapter._read_uint(bv, -1, 4, False) is None
    assert adapter._read_uint(bv, 0x900000, 4, False) is None
    monkeypatch.setattr(bv, "read", lambda *a: (_ for _ in ()).throw(RuntimeError("x")))
    assert adapter._read_uint(bv, 0x401000, 4, False) is None


# --------------------------------------------------------------------------
# Explain diagnostics
# --------------------------------------------------------------------------


def explain_view():
    bv = make_view()
    function = bv.create_function(F1)
    add_ref_string(bv, function, 0x403000, "parse_header: bad magic")
    add_ref_string(bv, function, 0x403040, "Error: something broke", offset=0x14)
    add_ref_string(bv, function, 0x403080, "shared_helper: oops", offset=0x18)
    for index in range(3):
        other = bv.create_function(F2 + index * 0x100)
        bv.add_code_ref(other.start, other.start + 0x10, 0x403080)
    # A name reached through a descriptor.
    bv.add_string(0x4030C0, "read_block: short read")
    bv.add_data_ref(0x403908, 0x4030C0)
    bv.define_data_var_of_size(0x403900, 32)
    bv.add_code_ref(function.start, F1 + 0x1C, 0x403900)
    return bv, function


def test_function_strings_explains_every_string():
    bv, function = explain_view()
    options = NamingOptions(max_refs_per_string=2)
    plan = plan_for(bv, options)
    found = {item.address: item for item in adapter.function_strings(bv, function, options, plan)}
    assert set(found) == {0x403000, 0x403040, 0x403080, 0x4030C0}
    assert found[0x403000].used and found[0x403000].status.startswith("LOG_PREFIX: parse_header")
    assert "message label (Error:)" in found[0x403040].status and not found[0x403040].used
    assert "referenced by more than 2 functions" in found[0x403080].status
    assert found[0x4030C0].via_data and found[0x4030C0].status.startswith("LOG_PREFIX: read_block")
    limited = NamingOptions(max_strings=1)
    beyond = {item.address: item for item in adapter.function_strings(bv, function, limited, plan)}
    assert "beyond Maximum strings (1)" in beyond[0x403040].status
    disabled = NamingOptions(kinds=frozenset())
    off = {item.address: item for item in adapter.function_strings(bv, function, disabled, plan)}
    assert "disabled in the settings" in off[0x403000].status


def test_function_reference_limit_is_reported(monkeypatch):
    bv, function = explain_view()
    plan = plan_for(bv)
    quiet: list[str] = []
    assert len(adapter.function_strings(bv, function, OPTIONS, plan, warnings=quiet)) == 4 and quiet == []
    monkeypatch.setattr(adapter, "MAX_FUNCTION_REFS", 1)
    noted: list[str] = []
    found = adapter.function_strings(bv, function, OPTIONS, plan, warnings=noted)
    assert len(found) <= 1
    assert len(noted) == 1 and "only the first 1 code references" in noted[0]
    assert adapter.function_strings(bv, function, OPTIONS, plan) == found


def test_function_strings_tolerates_failures(monkeypatch):
    bv, function = explain_view()
    monkeypatch.setattr(bv, "get_code_refs_from", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("x")))
    assert adapter.function_strings(bv, function, OPTIONS, NamingPlan()) == []
    bv, function = explain_view()
    monkeypatch.setattr(bv, "get_data_refs_from", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("x")))
    assert 0x4030C0 not in {item.address for item in adapter.function_strings(bv, function, OPTIONS, NamingPlan())}
    bv, function = explain_view()
    monkeypatch.setattr(bv, "get_strings", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("x")))
    assert adapter.function_strings(bv, function, OPTIONS, NamingPlan()) == []


def test_logging_calls_of():
    bv, _funcs = stripped_logger_view()
    plan = plan_for(bv)
    assert adapter.logging_calls_of(bv, bv.get_function_at(F1), OPTIONS, plan) == [
        "sub_401800 (recognised from its callers)"
    ]
    sample = sample_view()
    assert adapter.logging_calls_of(sample, sample.get_function_at(READ), OPTIONS, NamingPlan()) == ["log_error"]
    assert adapter.logging_calls_of(sample, sample.get_function_at(PARSE), OPTIONS, NamingPlan()) == []

    class Broken:
        @property
        def start(self):
            raise RuntimeError("gone")

    assert adapter.logging_calls_of(sample, Broken(), OPTIONS, NamingPlan()) == []


def test_string_index():
    bv = make_view()
    refs = adapter._by_address([bv.add_string(0x403000, "abc"), bv.add_string(0x403100, "defgh")])
    index = adapter._StringIndex(refs)
    assert index.containing(0x403000).start == 0x403000 and index.containing(0x403104).start == 0x403100
    assert index.containing(0x402FFF) is None and index.containing(0x403050) is None and index.containing(-1) is None
    assert index.rank(0x403100) == 1 and index.rank(0x500000) == 2
    assert index.text_at(bv, 0x403102, 100, False) == "fgh" and index.text_at(bv, 0x403050, 100, False) is None
    assert index.text_at(bv, 0x403102, 100, False) == "fgh"  # cached


def test_journal_entries_for_unknown_runs_are_kept():
    bv = sample_view()
    entry = JournalEntry(PARSE, "sub_401000", "parse_header", 0.9, 3)
    bv.get_function_at(PARSE).name = "parse_header"
    bv.store_metadata(JOURNAL_METADATA_KEY, dump_journal(Journal((entry,))))
    result = adapter.revert_journal(bv, {7})
    assert result.reverted == [] and adapter.has_journal(bv)


def test_pointer_sized_data_variables_do_not_hide_the_descriptor():
    bv = descriptor_view(data_var=False, field_offset=8)
    for offset in range(0, 40, 8):
        bv.define_data_var_of_size(0x403900 + offset, 8)  # one auto-defined pointer per field
    assert record_at(adapter.collect(bv, OPTIONS), 0x403040).data_ref_functions == (F2,)
    # A typed structure larger than a pointer gives the start directly, even far from the field.
    bv = descriptor_view(data_var=False, field_offset=48)
    bv.define_data_var_of_size(0x403900, 64)
    assert record_at(adapter.collect(bv, OPTIONS), 0x403040).data_ref_functions == (F2,)
    # A structure larger than the descriptor limit is not trusted.
    bv = descriptor_view(data_var=False, field_offset=48)
    bv.define_data_var_of_size(0x403900, adapter.MAX_DESCRIPTOR_SIZE + 8)
    assert adapter.collect(bv, OPTIONS).strings == []


def test_an_unnamed_logger_can_be_named_in_the_settings():
    bv, funcs = stripped_logger_view()
    options = NamingOptions(infer_log_functions=False, extra_log_functions=("sub_401800",))
    plan = plan_for(bv, options)
    assert {a.address: a.new_name for a in plan.actions} == funcs and plan.inferred_loggers == ()
