from __future__ import annotations

import pytest

from magic_strings.core import callsites
from magic_strings.core.callsites import (
    KNOWN_APIS,
    ROLE_EXPRESSION,
    ROLE_FILE,
    ROLE_LOG,
    ROLE_NAME,
    ROLE_VALUE,
    ROLES,
    ApiSpec,
    CallSite,
    InferredLogger,
    analyze_calls,
    api_spec,
    format_name_slots,
    is_function_text,
    role_meaning,
)
from magic_strings.core.logfuncs import build_log_matcher

LOGGER = 0x9000
F1, F2, F3, F4, F5, F6 = 0x1000, 0x2000, 0x3000, 0x4000, 0x5000, 0x6000

# String addresses and their texts.
EXPR, FILE, FUNC = 0x100, 0x200, 0x300
FMT_A, FMT_B, FMT_C = 0x400, 0x410, 0x420
TEXTS = {
    EXPR: "is_ready",
    FILE: "src/a.c",
    FUNC: "parse_header",
    FMT_A: "%s: bad magic %d",
    FMT_B: "read %u bytes",
    FMT_C: "[%s] short read",
    0x500: "read_block",
    0x510: "write_block",
    0x520: "open_file",
    0x530: "close_file",
    0x540: "seek_file",
    0x550: "flush_file",
    0x600: "virtual bool Net::Socket::connect(int)",
    0x700: "hello world",
}


def site(caller, callee, args, names=(), address=None):
    return CallSite(caller, address if address is not None else caller + 0x10, callee, tuple(names), tuple(args))


# --------------------------------------------------------------------------
# CallSite validation
# --------------------------------------------------------------------------


def test_call_site_normalizes_and_validates():
    record = CallSite(F1, F1 + 4, LOGGER, ["log", "x" * 900], [1, None, 2])
    assert record.callee_names == ("log", "x" * 512) and record.args == (1, None, 2)
    assert len(CallSite(F1, F1, None, (), range(100)).args) == callsites.MAX_CALL_ARGS
    assert len(CallSite(F1, F1, None, [str(i) for i in range(20)]).callee_names) == callsites.MAX_NAMES_PER_SITE
    for kwargs, error in [
        ({"caller": -1, "address": 0}, ValueError),
        ({"caller": 0, "address": 1 << 64}, ValueError),
        ({"caller": 0, "address": 0, "callee": "x"}, ValueError),
        ({"caller": 0, "address": 0, "callee_names": "log"}, TypeError),
        ({"caller": 0, "address": 0, "callee_names": [3]}, TypeError),
        ({"caller": 0, "address": 0, "args": b"ab"}, TypeError),
        ({"caller": 0, "address": 0, "args": [-1]}, ValueError),
        ({"caller": 0, "address": 0, "args": [True]}, ValueError),
    ]:
        with pytest.raises(error):
            CallSite(**kwargs)


# --------------------------------------------------------------------------
# Known APIs
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name,spec",
    [
        ("__assert_fail", ApiSpec((3,), (0,), (1,))),
        ("__imp___assert_fail", ApiSpec((3,), (0,), (1,))),
        ("j___assert_fail", ApiSpec((3,), (0,), (1,))),
        ("__assert_fail@GLIBC_2.2.5", ApiSpec((3,), (0,), (1,))),
        ("___assert_rtn", ApiSpec((0,), (3,), (1,))),  # Mach-O adds an underscore
        ("__assert2", ApiSpec((2,), (3,), (0,))),
        ("__assert_func", ApiSpec((2,), (3,), (0,))),
        ("_assert", ApiSpec((), (0,), (1,))),
        ("__imp__wassert", ApiSpec((), (0,), (1,))),
        ("g_assertion_message_expr", ApiSpec((3,), (4,), (1,))),
        ("g_return_if_fail_warning", ApiSpec((1,), (2,), ())),
        ("qt_assert_x", ApiSpec((0,), (), (2,))),
        ("QMessageLogger::QMessageLogger", ApiSpec((3,), (), (1,))),
        ("std::__glibcxx_assert_fail", ApiSpec((2,), (3,), (0,))),
        ("errfinish", ApiSpec((2,), (), (0,))),
    ],
)
def test_api_spec(name, spec):
    assert api_spec(name) == spec


@pytest.mark.parametrize("name", ["printf", "assert_fail_helper", "", "   ", None, 7, "sub_401000"])
def test_api_spec_unknown(name):
    assert api_spec(name) is None


def test_known_api_table_is_consistent():
    for name, spec in KNOWN_APIS.items():
        positions = spec.name_args + spec.expression_args + spec.file_args
        assert len(positions) == len(set(positions)), name
        assert all(0 <= index < callsites.MAX_CALL_ARGS for index in positions)


# --------------------------------------------------------------------------
# Format strings
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "fmt,slots",
    [
        ("%s: bad magic", (0,)),
        ("%s(): bad magic", (0,)),
        ("[%s] bad magic", (0,)),
        ("<%s> bad magic", (0,)),
        ("%s - bad magic", (0,)),
        ("--> %s", (0,)),
        ("Entering %s", (0,)),
        ("leaving %s with %d", (0,)),
        ("error in function %s", (0,)),
        ("%d: %s: bad", (1,)),
        ("%*d %s: x", (2,)),
        ("%.*s: x", (1,)),
        ("%2$s: %1$d", (1,)),
        ("%s:%d: %s: bad magic", (0, 2)),
        ("%%s: literal", ()),
        ("value is %s", ()),
        ("%s", ()),
        ("%s::x", ()),
        ("x" * 100 + " %s: late", ()),
        ("%d items", ()),
    ],
)
def test_format_name_slots(fmt, slots):
    assert format_name_slots(fmt) == slots


def test_format_name_slots_rejects_non_strings_and_caps_work():
    assert format_name_slots(None) == ()
    assert format_name_slots(42) == ()
    many = "%d" * 500 + "%s: x"
    assert format_name_slots(many) == ()


@pytest.mark.parametrize(
    "text,expected",
    [
        ("parse_header", True),
        ("Net::Socket::connect", True),
        ("-[Foo bar:]", True),
        ("virtual bool Net::Socket::connect(int)", True),
        ("int parse_header(const char *)", True),
        ("hello world", False),
        ("Error", False),
        ("%s: x", False),
        ("", False),
        (None, False),
    ],
)
def test_is_function_text(text, expected):
    assert is_function_text(text) is expected


def test_roles_have_meanings():
    assert [role for role, _text in ROLES] == [ROLE_NAME, ROLE_EXPRESSION, ROLE_LOG, ROLE_FILE, ROLE_VALUE]
    assert "no name bonus" in role_meaning(ROLE_VALUE)
    assert role_meaning(ROLE_EXPRESSION).startswith("passed as the expression")
    assert role_meaning("other") == "other"


# --------------------------------------------------------------------------
# analyze_calls
# --------------------------------------------------------------------------


def test_assert_fail_roles_follow_the_argument_positions():
    sites = [site(F1, 0x8000, [EXPR, FILE, 12, FUNC], names=["__assert_fail"])]
    analysis = analyze_calls(sites, TEXTS)
    assert analysis.role(F1, FUNC) == ROLE_NAME
    assert analysis.role(F1, EXPR) == ROLE_EXPRESSION
    assert analysis.role(F1, FILE) == ROLE_FILE
    assert analysis.log_functions == (0x8000,)
    assert analysis.inferred == () and analysis.sites_examined == 1 and not analysis.truncated


def test_known_api_name_slot_with_a_non_name_is_a_plain_log_argument():
    sites = [site(F1, 0x8000, [FILE, 3, EXPR], names=["__assert"])]  # newlib __assert(file, line, expr)
    analysis = analyze_calls(sites, TEXTS)
    assert analysis.role(F1, FILE) == ROLE_LOG
    assert analysis.role(F1, EXPR) == ROLE_EXPRESSION


def test_named_log_function_roles_depend_on_the_position_relative_to_the_format():
    sites = [site(F1, 0x8000, [3, FMT_B, FUNC, 0x700], names=["syslog"])]
    analysis = analyze_calls(sites, TEXTS)
    # The values after the format fill its conversions: data, not the caller's name.
    assert analysis.role(F1, FUNC) == ROLE_VALUE
    assert analysis.role(F1, 0x700) == ROLE_VALUE
    assert analysis.role(F1, FMT_B) == ROLE_LOG
    assert analysis.role(F1, 3) is None  # not a string
    # Without a format string, or before it (a tag), a string keeps the plain log role.
    assert analyze_calls([site(F1, 0x8000, [3, FUNC], names=["syslog"])], TEXTS).role(F1, FUNC) == ROLE_LOG
    tagged = analyze_calls([site(F1, 0x8000, [3, FUNC, FMT_B, 0x700], names=["__android_log_print"])], TEXTS)
    assert tagged.role(F1, FUNC) == ROLE_LOG and tagged.role(F1, 0x700) == ROLE_VALUE


def test_format_linkage_names_the_caller_whatever_the_callee_is_called():
    sites = [site(F1, 0x8000, [2, FMT_A, FUNC, 7], names=["sub_8000"])]
    analysis = analyze_calls(sites, TEXTS)
    assert analysis.role(F1, FUNC) == ROLE_NAME
    assert analysis.role(F1, FMT_A) is None  # an unknown callee is not a logger
    # The slot must hold a name: a message there is not promoted.
    sites = [site(F1, 0x8000, [FMT_A, 0x700])]
    assert analyze_calls(sites, TEXTS).role(F1, 0x700) is None
    # The slot beyond the last argument is ignored.
    assert analyze_calls([site(F1, 0x8000, [FMT_A])], TEXTS).roles == {}


def test_word_matched_names_need_confirmation():
    strong = [site(F1, 0x8000, [FUNC], names=["log_error"])]
    assert analyze_calls(strong, TEXTS).role(F1, FUNC) == ROLE_LOG
    unconfirmed = [site(F1, 0x8000, [5, None], names=["log_level_set"])]
    assert analyze_calls(unconfirmed, TEXTS).log_functions == ()
    weak_identifier = [site(F1, 0x8000, [FUNC], names=["debug_dump_state"])]
    assert analyze_calls(weak_identifier, TEXTS).role(F1, FUNC) is None
    weak_message = [site(F1, 0x8000, [FMT_B]), site(F2, 0x8000, [FUNC], names=["print_status"])]
    analysis = analyze_calls(weak_message, TEXTS)
    assert analysis.role(F2, FUNC) == ROLE_LOG and analysis.log_functions == (0x8000,)
    assert analyze_calls([site(F1, 0x8000, [0x700], names=["trace_out"])], TEXTS).role(F1, 0x700) == ROLE_LOG


def test_user_patterns_are_log_functions():
    matcher, _ = build_log_matcher(["emit_*"])
    sites = [site(F1, 0x8000, [FUNC], names=["emit_event"])]
    assert analyze_calls(sites, TEXTS, matcher).role(F1, FUNC) == ROLE_LOG
    assert analyze_calls(sites, TEXTS).role(F1, FUNC) is None


def func_slot_sites(count, *, with_format=False, with_message=False):
    names = [0x500, 0x510, 0x520, 0x530, 0x540, 0x550]
    callers = [F1, F2, F3, F4, F5, F6]
    sites = []
    for index in range(count):
        third = FMT_B if with_format else (0x700 if with_message else None)
        args = [1, names[index], third, 4]
        sites.append(site(callers[index], LOGGER, args, names=[f"sub_{LOGGER:x}"]))
    return sites


def test_inferred_logger_from_a_func_slot_with_messages():
    analysis = analyze_calls(func_slot_sites(3, with_message=True), TEXTS)
    assert analysis.inferred == (InferredLogger(LOGGER, "sub_9000", 3, 3, name_arg=1, format_arg=None),)
    assert analysis.inferred[0].description == "function name in argument 2"
    assert analysis.role(F1, 0x500) == ROLE_NAME and analysis.role(F3, 0x520) == ROLE_NAME
    assert analysis.role(F2, 0x700) == ROLE_LOG
    assert analysis.log_functions == (LOGGER,)


def test_identifier_only_helpers_are_not_loggers():
    # register_option(cfg, "max_size", 4) from six callers: a different identifier each, but no messages.
    assert analyze_calls(func_slot_sites(6), TEXTS).inferred == ()
    half = func_slot_sites(4, with_message=True)[:2] + func_slot_sites(6)[2:6]
    assert analyze_calls(half, TEXTS).inferred == ()


def test_func_slot_needs_three_callers():
    assert analyze_calls(func_slot_sites(2, with_message=True), TEXTS).inferred == ()
    analysis = analyze_calls(func_slot_sites(3, with_format=True), TEXTS)
    (logger,) = analysis.inferred
    assert logger.name_arg == 1 and logger.format_arg == 2
    assert logger.description == "function name in argument 2, format string in argument 3"
    assert analysis.role(F2, 0x510) == ROLE_NAME and analysis.role(F2, FMT_B) == ROLE_LOG


def test_inferred_logger_from_format_strings_only():
    sites = [
        site(F1, LOGGER, [FMT_A, FUNC]),
        site(F1, LOGGER, [FMT_B], address=F1 + 0x20),
        site(F2, LOGGER, [FMT_C, 0x500]),
    ]
    analysis = analyze_calls(sites, TEXTS)
    (logger,) = analysis.inferred
    assert logger.format_arg == 0 and logger.name_arg is None and logger.callers == 2 and logger.sites == 3
    assert logger.name == "sub_9000"
    assert analysis.role(F1, FUNC) == ROLE_NAME  # fills "%s:" of FMT_A
    assert analysis.role(F2, 0x500) == ROLE_NAME  # fills "[%s]" of FMT_C
    # Format strings from a single caller are not enough.
    one_caller = [site(F1, LOGGER, [FMT_B], address=F1 + i) for i in range(5)]
    assert analyze_calls(one_caller, TEXTS).inferred == ()


def test_func_slot_needs_one_distinct_name_per_caller():
    sites = func_slot_sites(5, with_message=True)
    # A dispatcher passing many names from one caller is not a __func__ slot.
    sites[0] = site(F1, LOGGER, [1, 0x550, 0x700, 4], names=["sub_9000"])
    noisy = sites + [site(F1, LOGGER, [1, 0x500, 0x700, 4], names=["sub_9000"], address=F1 + 0x40)]
    assert analyze_calls(noisy, TEXTS).inferred == ()
    # The same name from every caller is not __func__ either.
    same = [site(caller, LOGGER, [1, 0x500, 0x700]) for caller in (F1, F2, F3, F4, F5)]
    assert analyze_calls(same, TEXTS).inferred == ()


def test_inference_only_for_unnamed_functions_and_can_be_disabled():
    named = [site(s.caller, s.callee, s.args, names=["dlsym"]) for s in func_slot_sites(5, with_message=True)]
    assert analyze_calls(named, TEXTS).inferred == ()
    assert analyze_calls(func_slot_sites(5, with_message=True), TEXTS, infer=False).inferred == ()
    unresolved = [CallSite(s.caller, s.address, None, (), s.args) for s in func_slot_sites(5, with_message=True)]
    assert analyze_calls(unresolved, TEXTS).inferred == ()


def test_role_precedence_and_unknown_callees():
    sites = [
        site(F1, 0x8000, [FUNC], names=["printf"]),
        site(F1, 0x8100, [FUNC, FILE, 1, FUNC], names=["__assert_fail"], address=F1 + 0x30),
    ]
    analysis = analyze_calls(sites, TEXTS)
    assert analysis.role(F1, FUNC) == ROLE_NAME  # the strongest role wins
    sites = [CallSite(F1, F1 + 4, None, ("printf",), (FUNC,))]
    assert analyze_calls(sites, TEXTS).role(F1, FUNC) == ROLE_LOG  # callee known only by name


def test_analysis_tolerates_bad_input_and_caps_sites():
    analysis = analyze_calls([object(), site(F1, 0x8000, [FUNC], names=["printf"])], "not a mapping")  # type: ignore[list-item, arg-type]
    assert analysis.roles == {} and analysis.sites_examined == 1
    many = [site(F1, 0x8000, [FUNC], names=["printf"], address=F1 + i) for i in range(10)]
    capped = analyze_calls(many, TEXTS, max_sites=4)
    assert capped.truncated and capped.sites_examined == 4
    assert analyze_calls([], TEXTS).roles == {}


def test_qualified_signature_in_a_name_slot():
    sites = [site(F1, 0x8000, [FMT_A, 0x600], names=["sub_8000"])]
    assert analyze_calls(sites, TEXTS).role(F1, 0x600) == ROLE_NAME


def test_analysis_can_be_cancelled(monkeypatch):
    sites = [site(F1, 0x8000, [FMT_A, FUNC], names=["printf"]), site(F2, 0x8100, [FUNC], names=["log_error"])]
    full = analyze_calls(sites, TEXTS, should_cancel=lambda: False)
    assert not full.cancelled and full.role(F1, FUNC) == ROLE_NAME
    assert full == analyze_calls(sites, TEXTS)
    assert not callsites.EMPTY_ANALYSIS.cancelled
    stopped = analyze_calls(sites, TEXTS, should_cancel=lambda: True)  # while grouping the sites
    assert stopped.cancelled and stopped.roles == {} and stopped.inferred == ()
    for calls_before_cancel in (1, 2):  # before the first callee, before the second callee
        answers = iter([False] * calls_before_cancel)
        stopped = analyze_calls(sites, TEXTS, should_cancel=lambda: next(answers, True))
        assert stopped.cancelled and stopped.roles == {}
    # Inside one callee with many call sites.
    monkeypatch.setattr(callsites, "CANCEL_SITES", 2)
    many = [site(F1, 0x8000, [FMT_A, FUNC], names=["printf"], address=F1 + i) for i in range(5)]
    polls = []

    def late():
        polls.append(1)
        return len(polls) > 4  # three polls while grouping, one before the callee, then inside it

    stopped = analyze_calls(many, TEXTS, should_cancel=late)
    assert stopped.cancelled and len(polls) == 5
