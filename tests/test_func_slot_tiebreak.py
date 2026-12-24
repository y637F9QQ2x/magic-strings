"""Identifiers beside the caller's name in a log call get no name bonus; ties between claimants that lost their alternative."""

from __future__ import annotations

import itertools

from ms_testkit import make_view

from magic_strings import bn_adapter as adapter
from magic_strings.core.callsites import ROLE_LOG, ROLE_NAME, ROLE_VALUE, CallSite, analyze_calls, role_meaning
from magic_strings.core.models import NamingOptions
from magic_strings.core.resolver import REASON_AMBIGUOUS, REASON_TIE, Rejection, resolve

F1, F2, F3, F4 = 0x1000, 0x2000, 0x3000, 0x4000
LOG_MSG, TRACE, LOG_ERROR = 0x8000, 0x8100, 0x8200
TAG, FMT_SLOT, FMT_PLAIN, CONFIG, DISK, MSG = 0x100, 0x110, 0x120, 0x130, 0x140, 0x150
OWN = {F1: 0x500, F2: 0x510, F3: 0x520, F4: 0x530}
TEXTS = {
    TAG: "net",
    FMT_SLOT: "%s: timeout",
    FMT_PLAIN: "timeout after %d ms",
    CONFIG: "config_file",
    DISK: "disk",
    MSG: "connection reset by peer",
    OWN[F1]: "connect_peer",
    OWN[F2]: "accept_peer",
    OWN[F3]: "close_peer",
    OWN[F4]: "reset_peer",
}


def call(caller, callee, args, names=(), offset=0x10):
    return CallSite(caller, caller + offset, callee, tuple(names), tuple(args))


# --------------------------------------------------------------------------
# 1. A call passes __func__ once: other identifiers before the format are data
# --------------------------------------------------------------------------


def test_identifier_before_the_format_beside_a_filled_name_slot_is_data():
    # log_msg("net", "%s: timeout", "connect_peer"): the name slot holds the caller's name, "net" is a tag.
    sites = [call(F1, LOG_MSG, [TAG, FMT_SLOT, OWN[F1]], ["log_msg"])]
    analysis = analyze_calls(sites, TEXTS)
    assert analysis.role(F1, OWN[F1]) == ROLE_NAME
    assert analysis.role(F1, TAG) == ROLE_VALUE
    assert analysis.role(F1, FMT_SLOT) == ROLE_LOG


def test_identifier_before_the_format_without_name_evidence_keeps_the_log_role():
    # Nothing says where the name is: "net" could be __func__ (log_msg(__func__, "timeout after %d ms", ms)).
    sites = [call(F1, LOG_MSG, [TAG, FMT_PLAIN, None], ["log_msg"])]
    assert analyze_calls(sites, TEXTS).role(F1, TAG) == ROLE_LOG
    # log_error("config_file") looks exactly like log_error(__func__).
    sites = [call(F1, LOG_ERROR, [CONFIG], ["log_error"])]
    assert analyze_calls(sites, TEXTS).role(F1, CONFIG) == ROLE_LOG


def trace_sites():
    """trace(own_name, tag, message) from four callers; the tags repeat, the names do not."""
    tags = {F1: TAG, F2: TAG, F3: DISK, F4: TAG}
    return [call(caller, TRACE, [OWN[caller], tags[caller], MSG], ["trace_event"]) for caller in (F1, F2, F3, F4)]


def test_named_logger_func_slot_is_learned_from_its_callers():
    analysis = analyze_calls(trace_sites(), TEXTS)
    for caller in (F1, F2, F3, F4):
        assert analysis.role(caller, OWN[caller]) == ROLE_NAME
    assert analysis.role(F1, TAG) == ROLE_VALUE and analysis.role(F3, DISK) == ROLE_VALUE
    assert analysis.role(F1, MSG) == ROLE_LOG  # messages keep the message bonus
    # A call from one of them without its name in the slot: an identifier elsewhere is still not the name.
    odd = [*trace_sites(), call(F1, TRACE, [None, CONFIG, MSG], ["trace_event"], offset=0x40)]
    assert analyze_calls(odd, TEXTS).role(F1, CONFIG) == ROLE_VALUE


def test_func_slot_needs_enough_distinct_callers():
    two = trace_sites()[:2]
    analysis = analyze_calls(two, TEXTS)
    assert analysis.role(F1, OWN[F1]) == ROLE_LOG and analysis.role(F1, TAG) == ROLE_LOG
    # The same identifier from every caller is a tag, not __func__: no slot, nothing demoted.
    shared = [call(caller, TRACE, [TAG, CONFIG, MSG], ["trace_event"]) for caller in (F1, F2, F3)]
    analysis = analyze_calls(shared, TEXTS)
    assert analysis.role(F1, TAG) == ROLE_LOG and analysis.role(F1, CONFIG) == ROLE_LOG


def test_two_equally_good_func_slots_are_not_guessed():
    other = {F1: 0x600, F2: 0x610, F3: 0x620}
    texts = {**TEXTS, 0x600: "alpha_key", 0x610: "beta_key", 0x620: "gamma_key"}
    sites = [call(caller, TRACE, [OWN[caller], other[caller], MSG], ["trace_event"]) for caller in (F1, F2, F3)]
    analysis = analyze_calls(sites, texts)
    assert analysis.role(F1, OWN[F1]) == ROLE_LOG and analysis.role(F1, 0x600) == ROLE_LOG


def test_func_slot_only_before_the_format():
    # printf-like named logger: identifiers after the format are values whatever the callers pass there.
    fmt = 0x700
    texts = {**TEXTS, fmt: "%s/%s"}
    sites = [call(caller, LOG_MSG, [fmt, OWN[caller], TAG], ["log_msg"]) for caller in (F1, F2, F3)]
    analysis = analyze_calls(sites, texts)
    assert analysis.role(F1, OWN[F1]) == ROLE_VALUE and analysis.role(F1, TAG) == ROLE_VALUE
    # With the __func__ slot before the format, the tag before it is data and the slot names the caller.
    sites = [call(caller, LOG_MSG, [OWN[caller], TAG, FMT_PLAIN], ["log_msg"]) for caller in (F1, F2, F3)]
    analysis = analyze_calls(sites, TEXTS)
    assert analysis.role(F2, OWN[F2]) == ROLE_NAME and analysis.role(F2, TAG) == ROLE_VALUE


def test_known_api_positions_are_not_relearned():
    # __assert_fail(expr, file, line, func) keeps its fixed positions even with many callers.
    expr = {F1: 0x800, F2: 0x810, F3: 0x820}
    texts = {**TEXTS, 0x800: "is_ready", 0x810: "has_data", 0x820: "is_open"}
    sites = [call(caller, 0x8800, [expr[caller], None, None, OWN[caller]], ["__assert_fail"]) for caller in expr]
    analysis = analyze_calls(sites, texts)
    assert analysis.role(F1, 0x800) != ROLE_VALUE and analysis.role(F1, OWN[F1]) == ROLE_NAME


def test_role_meaning_describes_the_data_role():
    text = role_meaning(ROLE_VALUE)
    assert "no name bonus" in text and "beside the call's function-name argument" in text


def test_adapter_marks_a_tag_beside_the_name_slot_as_data():
    bv = make_view()
    function = bv.create_function(0x401000)
    bv.create_function(0x401800, "log_msg")
    bv.add_string(0x403000, "net")
    bv.add_string(0x403040, "%s: timeout")
    bv.add_string(0x403080, "connect_peer")
    for offset, address in ((0x10, 0x403000), (0x14, 0x403040), (0x18, 0x403080)):
        bv.add_code_ref(function.start, function.start + offset, address)
    function.add_call(0x401020, 0x401800, [0x403000, 0x403040, 0x403080])
    data = adapter.collect(bv, NamingOptions())
    tag = next(item for item in data.strings if item.address == 0x403000)
    name = next(item for item in data.strings if item.address == 0x403080)
    assert tag.format_value_functions == (0x401000,) and tag.log_call_functions == ()
    assert name.name_arg_functions == (0x401000,)
    plan, _warnings = adapter.build_plan(bv, NamingOptions())
    assert plan.action_for(0x401000).new_name == "connect_peer"
    assert plan.candidate(0x401000, "net") is None or plan.candidate(0x401000, "net").score < 0.5


# --------------------------------------------------------------------------
# 2. A claimant that stepped aside in one tie does not make the next name ambiguous
# --------------------------------------------------------------------------


def outcome(candidates, **kwargs):
    resolution = resolve(candidates, {}, max_claimants=None, **kwargs)
    return {action.address: action.new_name for action in resolution.actions}, resolution


def test_chained_ties_give_each_name_to_its_only_claimant():
    # F2 inlined the logging of both F1 ("x") and F3 ("y").
    candidates = [(F1, "x", 0.85), (F2, "x", 0.85), (F2, "y", 0.85), (F3, "y", 0.85)]
    chosen, resolution = outcome(candidates)
    assert chosen == {F1: "x", F3: "y"}
    assert Rejection(F2, "x", 0.85, REASON_TIE, F1) in resolution.rejected
    assert Rejection(F2, "y", 0.85, REASON_TIE, F3) in resolution.rejected


def test_chained_ties_do_not_depend_on_addresses_or_input_order():
    for one, both, other in itertools.permutations((F1, F2, F3)):
        candidates = [(one, "x", 0.85), (both, "x", 0.85), (both, "y", 0.85), (other, "y", 0.85)]
        for permutation in itertools.permutations(candidates):
            chosen, _resolution = outcome(list(permutation))
            assert chosen == {one: "x", other: "y"}, (one, both, other)


def test_chained_ties_within_the_margin():
    candidates = [(F1, "x", 0.85), (F2, "x", 0.85), (F2, "y", 0.82), (F3, "y", 0.82)]
    assert outcome(candidates)[0] == {F1: "x", F3: "y"}
    # Without the margin "y" is no alternative for "x", so x is ambiguous; on y, F3 has no other name.
    chosen, resolution = outcome(candidates, margin=None)
    assert chosen == {F3: "y"}
    assert Rejection(F1, "x", 0.85, REASON_AMBIGUOUS) in resolution.rejected


def test_claimants_that_never_had_an_alternative_stay_ambiguous():
    # F2's "x" was lost to a higher score, never an alternative: F2 and F3 are symmetric on "y".
    candidates = [(F4, "x", 0.9), (F2, "x", 0.85), (F2, "y", 0.85), (F3, "y", 0.85)]
    chosen, resolution = outcome(candidates)
    assert chosen == {F4: "x"}
    assert {item.reason for item in resolution.rejected if item.name == "y"} == {REASON_AMBIGUOUS}
    # Two sole claimants and one that stepped aside: still ambiguous between the sole claimants.
    candidates = [(F1, "x", 0.85), (F2, "x", 0.85), (F2, "y", 0.85), (F3, "y", 0.85), (F4, "y", 0.85)]
    chosen, _resolution = outcome(candidates)
    assert chosen == {F1: "x"}
