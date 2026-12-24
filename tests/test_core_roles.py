"""Engine, scorer, models, settings and log-matcher behaviour for call roles and data references."""

from __future__ import annotations

import json

import pytest

from magic_strings.core import config
from magic_strings.core.callsites import ROLE_EXPRESSION, ROLE_LOG, ROLE_NAME
from magic_strings.core.classifiers import Classification, Kind
from magic_strings.core.engine import build_name, classify_all_for_naming, diagnose_string, plan_names
from magic_strings.core.logfuncs import (
    DEFAULT_LOG_MATCHER,
    MATCH_BUILTIN,
    MATCH_USER,
    MATCH_WEAK_WORD,
    MATCH_WORD,
    build_log_matcher,
)
from magic_strings.core.models import FunctionRecord, LoggerInfo, NamingOptions, NamingPlan, StringRecord
from magic_strings.core.resolver import RenameAction
from magic_strings.core.scorer import DEFAULT_WEIGHTS, MAX_FACTOR, ScoreWeights, score_candidate

F1, F2, F3, F4 = 0x1000, 0x2000, 0x3000, 0x4000


def placeholder(address: int) -> FunctionRecord:
    return FunctionRecord(address, f"sub_{address:x}")


def renames(plan: NamingPlan) -> dict[int, str]:
    return {action.address: action.new_name for action in plan.actions}


# --------------------------------------------------------------------------
# Name slots, assertion expressions, log roles and data references
# --------------------------------------------------------------------------


def test_bare_func_string_needs_a_log_call_and_gets_it_from_the_name_slot():
    alone = plan_names([StringRecord(0x9000, "parse_header", (F1,))], [placeholder(F1)])
    assert alone.actions == () and alone.candidates[0].score == 0.45
    named = plan_names([StringRecord(0x9000, "parse_header", (F1,), name_arg_functions=(F1,))], [placeholder(F1)])
    assert renames(named) == {F1: "parse_header"} and named.actions[0].score == 0.72
    assert named.candidates[0].evidence[0].role == ROLE_NAME and named.candidates[0].evidence[0].log_call


def test_assert_fail_expression_no_longer_competes_with_the_function_name():
    strings = [
        StringRecord(0x9000, "is_ready", (F1,), expression_arg_functions=(F1,)),
        StringRecord(0x9100, "parse_header", (F1,), name_arg_functions=(F1,)),
        StringRecord(0x9200, "src/a.c", (F1,), (F1,)),
    ]
    plan = plan_names(strings, [placeholder(F1)])
    assert renames(plan) == {F1: "parse_header"}
    scores = {candidate.name: candidate.score for candidate in plan.candidates}
    assert scores["is_ready"] == pytest.approx(0.045) and scores["parse_header"] == 0.72
    roles = {item.excerpt: item.role for candidate in plan.candidates for item in candidate.evidence}
    assert roles == {"is_ready": ROLE_EXPRESSION, "parse_header": ROLE_NAME}


def test_generic_log_role_keeps_the_kind_based_factor():
    plan = plan_names([StringRecord(0x9000, "parse_header: bad", (F1,), (F1,))], [placeholder(F1)])
    evidence = plan.candidates[0].evidence[0]
    assert evidence.role == ROLE_LOG
    assert plan.actions[0].score == pytest.approx(0.85 * 1.15, abs=1e-6)


def test_prefix_chain_module_tags_are_dropped_by_the_shared_name_rule():
    strings = [
        StringRecord(0x9000, "my_driver: parse_header: bad magic", (F1,)),
        StringRecord(0x9100, "my_driver: read_block: short read", (F2,)),
        StringRecord(0x9200, "my_driver: write_block: disk full", (F3,)),
    ]
    plan = plan_names(strings, [placeholder(F1), placeholder(F2), placeholder(F3)])
    assert renames(plan) == {F1: "parse_header", F2: "read_block", F3: "write_block"}
    assert {item.reason for item in plan.rejected if item.name == "my_driver"} == {"shared-name"}
    assert plan.strings_used == 3


def test_data_references_count_less_unless_the_layout_was_recognised():
    weak = plan_names([StringRecord(0x9000, "parse_header: bad magic", (F1,), data_ref_functions=(F1,))], [placeholder(F1)])
    assert weak.candidates[0].score == pytest.approx(0.85 * 0.85, abs=1e-6)
    assert weak.candidates[0].evidence[0].via_data
    exact = plan_names(
        [StringRecord(0x9000, "parse_header: bad magic", (F1,), data_ref_functions=(F1,), source_location=True)],
        [placeholder(F1)],
    )
    assert exact.candidates[0].score == 0.85 and exact.candidates[0].evidence[0].via_data


def test_evidence_keeps_the_full_text_and_the_unshortened_name():
    long_text = "virtual void " + "::".join(f"Space{i}" for i in range(6)) + "::method(int)"
    plan = plan_names([StringRecord(0x9000, long_text, (F1,))], [placeholder(F1)], NamingOptions(max_name_length=24))
    candidate = plan.candidates[0]
    assert len(candidate.name) <= 24 and candidate.name.endswith("::method")
    evidence = candidate.evidence[0]
    assert evidence.text == long_text and evidence.full_name.startswith("Space0::")
    full = plan_names([StringRecord(0x9000, long_text, (F1,))], [placeholder(F1)])
    assert full.candidates[0].evidence[0].full_name == "" and full.candidates[0].name.startswith("Space0::")


def test_plan_records_the_names_of_candidate_functions():
    plan = plan_names([StringRecord(0x9000, "parse_header: bad magic", (F1, F2))], [placeholder(F1), FunctionRecord(F2, "main")])
    assert plan.function_names == ((F1, "sub_1000"), (F2, "main"))
    assert plan.name_of(F2) == "main" and plan.name_of(0x7777) == "" and plan.name_of(None) == ""
    fallback = NamingPlan(actions=(RenameAction(F3, "x_y", 0.9, "sub_3000"),))
    assert fallback.name_of(F3) == "sub_3000"


# --------------------------------------------------------------------------
# classify_all_for_naming / build_name / diagnose_string
# --------------------------------------------------------------------------


def test_classify_all_for_naming():
    found = classify_all_for_naming("mydrv: parse_header: bad magic")
    assert [name for _c, name, _full in found] == ["parse_header", "mydrv"]
    assert classify_all_for_naming("mydrv: parse_header: bad", NamingOptions(kinds=frozenset())) == ()
    assert classify_all_for_naming(None) == ()
    flat = classify_all_for_naming("Foo::~Foo()", NamingOptions(keep_scope=False))
    assert flat and flat[0][1] == "Foo_dtor"
    # Two classifications that give the same name keep only the first (most confident).
    dup = classify_all_for_naming("[parse_header] parse_header: x")
    assert [name for _c, name, _f in dup] == ["parse_header"]


def test_build_name_for_objective_c_and_limits():
    method = Classification(Kind.QUALIFIED_NAME, "-[Foo bar:]", 0.9)
    assert build_name(method) == "-[Foo bar:]"
    assert build_name(method, max_length=8) == ""
    assert build_name(Classification(Kind.QUALIFIED_NAME, "Foo::~Foo", 0.9), keep_scope=False) == "Foo_dtor"
    assert build_name(Classification(Kind.IDENTIFIER, "parse_header_now", 0.9), max_length=8) == "parse_he"


@pytest.mark.parametrize(
    "text,options,fragment",
    [
        ("parse_header: bad", NamingOptions(), "LOG_PREFIX: parse_header (confidence 0.85)"),
        ("mydrv: parse_header: bad", NamingOptions(), "; also mydrv"),
        ("parse_header: bad", NamingOptions(kinds=frozenset({Kind.ASSERT})), "LOG_PREFIX strings are disabled"),
        ("Error: broken", NamingOptions(), "a message label"),
        ("virtual void Aaaa::Bbbb::cccc(int)", NamingOptions(max_name_length=10), "shortened from Aaaa::Bbbb::cccc"),
    ],
)
def test_diagnose_string(text, options, fragment):
    assert fragment in diagnose_string(text, options)


def test_diagnose_string_edge_cases(monkeypatch):
    assert diagnose_string(42) == "not a string"  # type: ignore[arg-type]
    from magic_strings.core import engine

    monkeypatch.setattr(engine, "build_name", lambda classification, **kwargs: "")
    assert "cannot be used as a function name" in diagnose_string("parse_header: bad")


# --------------------------------------------------------------------------
# Models
# --------------------------------------------------------------------------


def test_string_record_role_tuples_are_subsets_of_the_references():
    record = StringRecord(
        0x9000,
        "x",
        (F2, F1),
        log_call_functions=(F1, F3),
        name_arg_functions=(F2, F2, F4),
        expression_arg_functions=(F1,),
        data_ref_functions=(F3, F2),
        source_location=1,  # type: ignore[arg-type]
    )
    assert record.ref_functions == (F1, F2) and record.log_call_functions == (F1,)
    assert record.name_arg_functions == (F2,) and record.expression_arg_functions == (F1,)
    assert record.data_ref_functions == (F2,) and record.source_location is True
    with pytest.raises(ValueError):
        StringRecord(0x9000, "x", (F1,), name_arg_functions=(-1,))
    with pytest.raises(TypeError):
        StringRecord(0x9000, "x", (F1,), data_ref_functions="abc")  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "kwargs,error",
    [
        ({"max_name_length": 7}, ValueError),
        ({"max_name_length": 257}, ValueError),
        ({"max_name_length": 64.0}, TypeError),
        ({"max_name_length": True}, TypeError),
    ],
)
def test_naming_options_validate_the_name_length(kwargs, error):
    with pytest.raises(error):
        NamingOptions(**kwargs)


def test_naming_options_new_flags():
    options = NamingOptions(infer_log_functions=0, follow_data_refs="", add_tags=None)  # type: ignore[arg-type]
    assert (options.infer_log_functions, options.follow_data_refs, options.add_tags) == (False, False, False)
    assert NamingOptions().max_name_length == 128
    assert LoggerInfo(1, "sub_1", 3, "x").callers == 3


# --------------------------------------------------------------------------
# Scorer
# --------------------------------------------------------------------------


def test_score_weights_new_factors():
    assert DEFAULT_WEIGHTS.expression_arg_factor == 0.1 and DEFAULT_WEIGHTS.data_ref_factor == 0.85
    for kind in (Kind.IDENTIFIER, Kind.QUALIFIED_NAME, None):
        assert DEFAULT_WEIGHTS.name_arg_factor(kind) == 1.6
    assert DEFAULT_WEIGHTS.name_arg_factor(Kind.LOG_PREFIX) == 1.15
    assert DEFAULT_WEIGHTS.name_arg_factor(Kind.FILE_PATH) == 1.0
    for name in ("expression_arg_factor", "data_ref_factor"):
        with pytest.raises(ValueError):
            ScoreWeights(**{name: MAX_FACTOR + 1})
        with pytest.raises(ValueError):
            ScoreWeights(**{name: float("nan")})


def test_score_candidate_roles():
    refs = {0x9000: [F1]}
    kinds = {0x9000: Kind.IDENTIFIER}
    base = score_candidate("parse_header", F1, refs, confidence=0.45, kinds=kinds)
    named = score_candidate("parse_header", F1, refs, confidence=0.45, kinds=kinds, name_arg_strings=[0x9000])
    expression = score_candidate("parse_header", F1, refs, confidence=0.45, kinds=kinds, expression_arg_strings=[0x9000])
    indirect = score_candidate("parse_header", F1, refs, confidence=0.45, kinds=kinds, data_ref_strings=[0x9000])
    both = score_candidate(
        "parse_header", F1, refs, confidence=0.45, kinds=kinds, name_arg_strings=[0x9000], log_param_strings=[0x9000]
    )
    assert base == 0.45 and named == 0.72 and expression == 0.045 and indirect == pytest.approx(0.3825)
    assert both == named  # the name role wins over the plain log role
    assert score_candidate("parse_header", F1, refs, confidence=0.45, name_arg_strings="ab") == 0.45


# --------------------------------------------------------------------------
# Settings
# --------------------------------------------------------------------------


def test_array_settings_have_an_element_type_and_kinds_an_enum():
    for key in (config.KEY_KINDS, config.KEY_EXTRA_LOG_FUNCTIONS):
        properties = json.loads(config.setting_properties(key))
        assert properties["type"] == "array" and properties["elementType"] == "string"
    kinds = json.loads(config.setting_properties(config.KEY_KINDS))
    assert kinds["enum"] == [kind.value for kind in Kind] == kinds["default"]
    assert len(kinds["enumDescriptions"]) == len(kinds["enum"])


@pytest.mark.parametrize(
    "name,value,attribute,expected,warns",
    [
        ("margin", 0.2, "margin", 0.2, False),
        ("margin", 3, "margin", 1.0, True),
        ("margin", -1, "margin", 0.0, True),
        ("margin", "x", "margin", 0.05, True),
        ("max_claimants", 5, "max_claimants", 5, False),
        ("max_claimants", 0, "max_claimants", 1, True),
        ("max_refs_per_string", 100, "max_refs_per_string", 100, False),
        ("max_refs_per_string", 10**9, "max_refs_per_string", 4096, True),
        ("max_name_length", 64, "max_name_length", 64, False),
        ("max_name_length", 4, "max_name_length", 8, True),
        ("max_name_length", 1000, "max_name_length", 256, True),
        ("add_tags", False, "add_tags", False, False),
        ("add_tags", "no", "add_tags", True, True),
        ("infer_log_functions", False, "infer_log_functions", False, False),
        ("follow_data_refs", False, "follow_data_refs", False, False),
    ],
)
def test_new_setting_values(name, value, attribute, expected, warns):
    options, warnings = config.options_from_values(**{name: value})
    assert getattr(options, attribute) == expected
    assert bool(warnings) is warns


@pytest.mark.parametrize(
    "name,value,expected,warns",
    [
        ("name_log_factor", 2.0, 2.0, False),
        ("name_log_factor", 99, MAX_FACTOR, True),
        ("message_log_factor", 1, 1.0, False),
        ("message_log_factor", float("nan"), 1.15, True),
        ("message_log_factor", -3, 0.0, True),
    ],
)
def test_log_factor_settings(name, value, expected, warns):
    options, warnings = config.options_from_values(**{name: value})
    assert getattr(options.weights, name) == expected
    assert bool(warnings) is warns


# --------------------------------------------------------------------------
# Log function matcher
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name,kind",
    [
        ("printf", MATCH_BUILTIN),
        ("netdev_err", MATCH_BUILTIN),
        ("luaL_error", MATCH_BUILTIN),
        ("qCritical", MATCH_BUILTIN),
        ("__dynamic_pr_debug", MATCH_BUILTIN),
        ("_CrtDbgReport", MATCH_BUILTIN),
        ("std::__glibcxx_assert_fail", MATCH_BUILTIN),
        ("errfinish", MATCH_BUILTIN),
        ("log_error", MATCH_WORD),
        ("MyLogger", MATCH_WORD),
        ("print_usage", MATCH_WEAK_WORD),
        ("debug_dump_state", MATCH_WEAK_WORD),
        ("trace_id_alloc", MATCH_WEAK_WORD),
        ("report_bug", MATCH_WEAK_WORD),
        ("debug_log", MATCH_WORD),
        ("compute_crc", None),
        ("", None),
        (None, None),
    ],
)
def test_match_kind(name, kind):
    assert DEFAULT_LOG_MATCHER.match_kind(name) == kind
    assert DEFAULT_LOG_MATCHER.matches(name) is (kind is not None)


def test_user_entries_match_first():
    matcher, _ = build_log_matcher(["print_usage", "emit_*"])
    assert matcher.match_kind("print_usage") == MATCH_USER
    assert matcher.match_kind("emit_event") == MATCH_USER
    plain, _ = build_log_matcher(builtin=False)
    assert plain.match_kind("printf") is None
