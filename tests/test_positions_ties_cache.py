"""Position-aware log bonus, tie resolution, the Apply confirmation's plan source and the plan cache after renames."""

from __future__ import annotations

import itertools

import binaryninja as bn
import pytest
from ms_testkit import MAIN, PARSE, READ, make_view, names, sample_view

from magic_strings import bn_adapter as adapter
from magic_strings import plugin
from magic_strings.core.callsites import ROLE_LOG, ROLE_NAME, ROLE_VALUE, CallSite, analyze_calls
from magic_strings.core.classifiers import Kind
from magic_strings.core.engine import plan_names
from magic_strings.core.models import Candidate, Evidence, FunctionRecord, NamingOptions, NamingPlan, StringRecord
from magic_strings.core.report import render_function_report, render_plan_report
from magic_strings.core.resolver import (
    REASON_AMBIGUOUS,
    REASON_COMPETING,
    REASON_CONFLICT,
    REASON_LIMIT,
    REASON_SUPERSEDED,
    REASON_TIE,
    Rejection,
    RenameAction,
    resolve,
)
from magic_strings.core.scorer import DEFAULT_WEIGHTS, ScoreWeights, score_candidate

F1, F2, F3 = 0x1000, 0x2000, 0x3000
SPRINTF, SNPRINTF, LOGGER = 0x8000, 0x8100, 0x9000
FMT_PATH, CONFIG, FMT_SQL, TABLE, FMT_NAME, FUNC, MESSAGE, DIR = 0x100, 0x110, 0x120, 0x130, 0x140, 0x150, 0x160, 0x170
TEXTS = {
    FMT_PATH: "%s/%s",
    CONFIG: "config_file",
    FMT_SQL: "SELECT * FROM %s",
    TABLE: "user_table",
    FMT_NAME: "%s: cannot open %s",
    FUNC: "parse_header",
    MESSAGE: "parse_header: short read",
    DIR: "etc",
}

NO = bn.MessageBoxButtonResult.NoButton


def call(caller, callee, args, names=(), offset=0x10):
    return CallSite(caller, caller + offset, callee, tuple(names), tuple(args))


def placeholder(address):
    return FunctionRecord(address, f"sub_{address:x}")


def renames(plan):
    return {action.address: action.new_name for action in plan.actions}


# --------------------------------------------------------------------------
# 1. Arguments that fill a non-name %s get no name bonus
# --------------------------------------------------------------------------


def test_sprintf_value_argument_is_not_a_name():
    sites = [call(F1, SPRINTF, [None, FMT_PATH, None, CONFIG], ["sprintf"])]
    analysis = analyze_calls(sites, TEXTS)
    assert analysis.role(F1, CONFIG) == ROLE_VALUE
    assert analysis.role(F1, FMT_PATH) == ROLE_LOG
    # Regression: this string used to name the function config_file at 0.72.
    record = StringRecord(CONFIG, "config_file", (F1,), format_value_functions=(F1,))
    plan = plan_names([record], [placeholder(F1)])
    assert plan.actions == ()
    assert plan.candidates[0].score == 0.45 and plan.candidates[0].evidence[0].role == ROLE_VALUE


def test_snprintf_query_value_and_every_value_position():
    sites = [call(F1, SNPRINTF, [None, None, FMT_SQL, TABLE], ["snprintf"])]
    assert analyze_calls(sites, TEXTS).role(F1, TABLE) == ROLE_VALUE
    # Both values of "%s/%s" are data, the directory as much as the file.
    sites = [call(F1, SPRINTF, [None, FMT_PATH, DIR, CONFIG], ["sprintf"])]
    analysis = analyze_calls(sites, TEXTS)
    assert analysis.role(F1, DIR) == ROLE_VALUE and analysis.role(F1, CONFIG) == ROLE_VALUE


def test_name_slot_of_the_same_format_still_gets_the_name_role():
    sites = [call(F1, SPRINTF, [None, FMT_NAME, FUNC, CONFIG], ["sprintf"])]
    analysis = analyze_calls(sites, TEXTS)
    assert analysis.role(F1, FUNC) == ROLE_NAME  # "%s:" is the name slot
    assert analysis.role(F1, CONFIG) == ROLE_VALUE  # "cannot open %s" is data


def test_a_stronger_role_from_another_call_wins_over_the_value_role():
    sites = [
        call(F1, SPRINTF, [None, FMT_PATH, DIR, FUNC], ["sprintf"]),
        call(F1, SPRINTF, [None, FMT_NAME, FUNC, DIR], ["sprintf"], offset=0x20),
    ]
    assert analyze_calls(sites, TEXTS).role(F1, FUNC) == ROLE_NAME
    sites = [call(F1, SPRINTF, [None, FMT_PATH, DIR, FUNC], ["sprintf"]), call(F1, 0x8200, [FUNC], ["log_error"])]
    assert analyze_calls(sites, TEXTS).role(F1, FUNC) == ROLE_LOG


def test_inferred_logger_uses_its_format_argument_and_name_argument():
    texts = dict(TEXTS)
    names_at = {0x500 + i: f"handler_{i}" for i in range(3)}
    texts.update(names_at)
    sites = [
        call(caller, LOGGER, [address, FMT_PATH, DIR, CONFIG], offset=0x10)
        for caller, address in zip((F1, F2, F3), names_at)
    ]
    analysis = analyze_calls(sites, texts)
    assert [(item.name_arg, item.format_arg) for item in analysis.inferred] == [(0, 1)]
    assert analysis.role(F1, 0x500) == ROLE_NAME  # the __func__ slot before the format
    assert analysis.role(F1, CONFIG) == ROLE_VALUE and analysis.role(F2, DIR) == ROLE_VALUE
    # A call that does not pass a format at the inferred position falls back to the first format it passes.
    odd = [*sites, call(F1, LOGGER, [None, None, FMT_PATH, CONFIG], offset=0x40)]
    assert analyze_calls(odd, texts).role(F1, CONFIG) == ROLE_VALUE


def test_known_api_argument_positions_are_not_taken_for_the_format():
    texts = {0x700: "hello world", FUNC: "parse_header", 0x710: "%s is null", 0x720: "read_block"}
    # g_return_if_fail_warning(domain, func, expr): the expression is not the call's format.
    sites = [call(F1, 0x8300, [0x700, FUNC, 0x710, 0x720], ["g_return_if_fail_warning"])]
    analysis = analyze_calls(sites, texts)
    assert analysis.role(F1, FUNC) == ROLE_NAME and analysis.role(F1, 0x720) == ROLE_LOG


def test_value_arg_factor():
    weights = DEFAULT_WEIGHTS
    assert weights.value_arg_factor(Kind.IDENTIFIER) == 1.0
    assert weights.value_arg_factor(Kind.QUALIFIED_NAME) == 1.0
    assert weights.value_arg_factor(None) == 1.0
    assert weights.value_arg_factor(Kind.LOG_PREFIX) == weights.message_log_factor
    assert weights.value_arg_factor(Kind.ASSERT) == weights.message_log_factor
    assert weights.value_arg_factor(Kind.FILE_PATH) == weights.path_log_factor
    custom = ScoreWeights(message_log_factor=2.0, path_log_factor=0.5)
    assert custom.value_arg_factor(Kind.LOG_PREFIX) == 2.0 and custom.value_arg_factor(Kind.FILE_PATH) == 0.5
    assert custom.value_arg_factor(Kind.IDENTIFIER) == 1.0


def test_score_candidate_value_strings():
    refs = {CONFIG: [F1]}
    kinds = {CONFIG: Kind.IDENTIFIER}
    plain = score_candidate("config_file", F1, refs, confidence=0.45, kinds=kinds)
    value = score_candidate("config_file", F1, refs, confidence=0.45, kinds=kinds, value_arg_strings=[CONFIG])
    logged = score_candidate("config_file", F1, refs, confidence=0.45, kinds=kinds, log_param_strings=[CONFIG])
    assert plain == value == 0.45 and logged == 0.72
    message = score_candidate(
        "parse_header", F1, {MESSAGE: [F1]}, confidence=0.85, kinds={MESSAGE: Kind.LOG_PREFIX}, value_arg_strings=[MESSAGE]
    )
    assert message == pytest.approx(0.85 * 1.15, abs=1e-6)
    # The stronger role wins when a string is listed twice; junk is ignored.
    both = score_candidate(
        "config_file", F1, refs, confidence=0.45, kinds=kinds, name_arg_strings=[CONFIG], value_arg_strings=[CONFIG]
    )
    assert both == 0.72
    assert score_candidate("config_file", F1, refs, confidence=0.45, value_arg_strings="junk") == 0.45


def test_engine_report_and_record_for_value_arguments():
    record = StringRecord(MESSAGE, "parse_header: short read", (F1, F2), format_value_functions=(F2, F1, F1, F3))
    assert record.format_value_functions == (F1, F2)  # sorted, unique, restricted to the references
    plan = plan_names([StringRecord(MESSAGE, "parse_header: short read", (F1,), format_value_functions=(F1,))])
    assert renames(plan) == {F1: "parse_header"}
    assert plan.actions[0].score == pytest.approx(0.85 * 1.15, abs=1e-6)
    _markdown, text = render_plan_report(plan)
    assert "(data argument)" in text
    _markdown, text = render_function_report(plan, F1, current_name="sub_1000")
    assert "yes (data argument: format value or tag, no name bonus)" in text


def test_adapter_marks_sprintf_values():
    bv = make_view()
    function = bv.create_function(0x401000)
    bv.create_function(0x401800, "sprintf")
    bv.add_string(0x403000, "%s/%s")
    bv.add_string(0x403040, "config_file")
    for offset, address in ((0x10, 0x403000), (0x14, 0x403040)):
        bv.add_code_ref(function.start, function.start + offset, address)
    function.add_call(0x401020, 0x401800, ["rdi", 0x403000, "rdx", 0x403040])
    data = adapter.collect(bv, NamingOptions())
    record = next(item for item in data.strings if item.address == 0x403040)
    assert record.format_value_functions == (0x401000,) and record.log_call_functions == ()
    plan, _warnings = adapter.build_plan(bv, NamingOptions())
    assert plan.action_for(0x401000) is None and plan.candidate(0x401000, "config_file").score == 0.45


# --------------------------------------------------------------------------
# 3. Ties: the claimant without an alternative gets the name
# --------------------------------------------------------------------------


def outcome(candidates, **kwargs):
    resolution = resolve(candidates, {}, max_claimants=None, **kwargs)
    return {action.address: action.new_name for action in resolution.actions}, resolution


def test_tie_goes_to_the_claimant_without_an_alternative():
    candidates = [(F1, "parse_header", 0.85), (F2, "parse_header", 0.85), (F2, "read_body", 0.85)]
    chosen, resolution = outcome(candidates)
    assert chosen == {F1: "parse_header", F2: "read_body"}
    lost = [item for item in resolution.rejected if item.address == F2]
    assert lost == [Rejection(F2, "parse_header", 0.85, REASON_TIE, F1)]


def test_tie_outcome_does_not_depend_on_addresses_or_input_order():
    for low, high in ((F1, F2), (F2, F1)):
        candidates = [(low, "parse_header", 0.85), (high, "parse_header", 0.85), (high, "read_body", 0.85)]
        for permutation in itertools.permutations(candidates):
            chosen, resolution = outcome(list(permutation))
            assert chosen == {low: "parse_header", high: "read_body"}
            assert Rejection(high, "parse_header", 0.85, REASON_TIE, low) in resolution.rejected


def test_tie_within_the_margin_and_with_the_margin_rule_off():
    near = [(F1, "parse_header", 0.85), (F2, "parse_header", 0.85), (F2, "read_body", 0.82)]
    assert outcome(near)[0] == {F1: "parse_header", F2: "read_body"}
    # Without a margin only an equally scored alternative counts.
    assert outcome(near, margin=None)[0] == {F2: "read_body"}
    equal = [(F1, "parse_header", 0.85), (F2, "parse_header", 0.85), (F2, "read_body", 0.85)]
    assert outcome(equal, margin=None)[0] == {F1: "parse_header", F2: "read_body"}
    # Outside the margin it is not an alternative.
    far = [(F1, "parse_header", 0.85), (F2, "parse_header", 0.85), (F2, "read_body", 0.7)]
    chosen, resolution = outcome(far)
    assert chosen == {F2: "read_body"}
    assert Rejection(F1, "parse_header", 0.85, REASON_AMBIGUOUS) in resolution.rejected


def test_ties_that_stay_ambiguous():
    # Nobody has an alternative: nobody gets the name.
    chosen, resolution = outcome([(F1, "x", 0.85), (F2, "x", 0.85)])
    assert chosen == {} and {item.reason for item in resolution.rejected} == {REASON_AMBIGUOUS}
    # Everybody has one: the name stays unassigned and each takes its alternative.
    chosen, _ = outcome([(F1, "x", 0.85), (F1, "y", 0.85), (F2, "x", 0.85), (F2, "z", 0.85)])
    assert chosen == {F1: "y", F2: "z"}
    # Two of three have none.
    chosen, _ = outcome([(F1, "x", 0.85), (F2, "x", 0.85), (F3, "x", 0.85), (F3, "w", 0.85)])
    assert chosen == {F3: "w"}


def test_an_undecided_rival_does_not_make_a_name_ambiguous():
    # F1 cannot choose between its two best names, so it takes neither; F2 is then the only claimant of "c".
    candidates = [(F1, "a", 0.9), (F1, "b", 0.9), (F1, "c", 0.86), (F2, "c", 0.86)]
    chosen, resolution = outcome(candidates)
    assert chosen == {F2: "c"}
    assert {item.reason for item in resolution.rejected if item.address == F1} == {REASON_COMPETING}


def test_lower_scored_claimant_after_a_tie_is_a_conflict():
    candidates = [(F1, "parse_header", 0.85), (F2, "parse_header", 0.85), (F2, "read_body", 0.85), (F3, "parse_header", 0.6)]
    chosen, resolution = outcome(candidates)
    assert chosen == {F1: "parse_header", F2: "read_body"}
    assert Rejection(F3, "parse_header", 0.6, REASON_CONFLICT, F1) in resolution.rejected


def test_tie_winner_still_obeys_the_rename_limit():
    candidates = [(F1, "parse_header", 0.85), (F2, "parse_header", 0.85), (F2, "read_body", 0.85)]
    chosen, resolution = outcome(candidates, max_actions=0)
    assert chosen == {}
    assert Rejection(F1, "parse_header", 0.85, REASON_LIMIT) in resolution.rejected
    assert Rejection(F2, "parse_header", 0.85, REASON_TIE, F1) in resolution.rejected


def test_tie_through_the_engine_with_inlined_logging():
    strings = [
        StringRecord(0x9000, "parse_header: bad magic", (F1,)),
        StringRecord(0x9100, "parse_header: short read", (F2,)),
        StringRecord(0x9200, "read_body: eof", (F2,)),
    ]
    plan = plan_names(strings, [placeholder(F1), placeholder(F2)])
    assert renames(plan) == {F1: "parse_header", F2: "read_body"}
    _markdown, text = render_function_report(plan, F2, current_name="sub_2000")
    assert "tie (won by 0x1000)" in text


# --------------------------------------------------------------------------
# 4. NamingPlan.after_renames
# --------------------------------------------------------------------------


def two_action_plan():
    evidence = (Evidence(0x9000, "parse_header: x", Kind.LOG_PREFIX, 0.85, False, 1),)
    return NamingPlan(
        actions=(RenameAction(F1, "parse_header", 0.85, "sub_1000"), RenameAction(F2, "read_body", 0.85, "sub_2000")),
        candidates=(
            Candidate(F1, "parse_header", 0.85, evidence),
            Candidate(F1, "parse", 0.6, evidence),
            Candidate(F2, "read_body", 0.85, evidence),
        ),
        rejected=(Rejection(F1, "parse", 0.6, REASON_SUPERSEDED),),
        function_names=((F1, "sub_1000"), (F2, "sub_2000")),
    )


def test_after_renames_drops_the_applied_action_and_records_the_name():
    plan = two_action_plan()
    updated = plan.after_renames([plan.actions[0]])
    assert updated.actions == (plan.actions[1],)
    assert updated.renamed == ((F1, "parse_header"),) and updated.name_of(F1) == "parse_header"
    assert updated.candidates == plan.candidates and updated.rejected == plan.rejected
    again = updated.after_renames([plan.actions[1]])
    assert again.actions == () and again.renamed == ((F1, "parse_header"), (F2, "read_body"))
    _markdown, text = render_function_report(updated, F1, current_name="parse_header")
    assert "already carries one of the candidate names" in text and "renamed parse_header instead" in text


def test_after_renames_ignores_what_is_not_part_of_the_plan():
    plan = two_action_plan()
    assert plan.after_renames([]) is plan
    assert plan.after_renames([RenameAction(F1, "other_name", 0.85, "sub_1000")]) is plan
    assert plan.after_renames(["junk", None]) is plan  # type: ignore[list-item]
    # A function missing from function_names gets an entry.
    bare = NamingPlan(actions=(RenameAction(F3, "x_y", 0.9),))
    assert bare.after_renames(bare.actions).function_names == ((F3, "x_y"),)


# --------------------------------------------------------------------------
# 2 and 4. The Apply confirmation names the plan's source; renames keep the plan cached
# --------------------------------------------------------------------------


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


def declined_question(registered, bv):
    bn.MESSAGE_ANSWERS.append(NO)
    run(registered, plugin.CMD_APPLY, bv)
    return bn.MESSAGE_DETAILS[-1][1]


def test_confirmation_says_the_previewed_plan_is_applied(registered):
    bv = sample_view()
    run(registered, plugin.CMD_PREVIEW, bv)
    question = declined_question(registered, bv)
    assert question.startswith("Rename 2 functions in fake.bin?")
    assert "Used the plan from the preview at" in question and "settings and function list unchanged" in question


def test_confirmation_says_why_the_preview_was_not_used(registered):
    bv = sample_view()
    run(registered, plugin.CMD_PREVIEW, bv)
    bv.create_function(0x401A00)
    question = declined_question(registered, bv)
    assert "Computed a new plan: the plan from the preview at" in question
    assert "(2 renames) was not reused because the function list changed (6 -> 7 functions)." in question
    from magic_strings.core import config

    bn.Settings().set_double(config.KEY_THRESHOLD, 0.6)
    assert "was not reused because the settings changed." in declined_question(registered, bv)


def test_confirmation_without_an_earlier_plan(registered):
    question = declined_question(registered, sample_view())
    assert "\n\nComputed a new plan.\n\n" in question


def test_one_function_at_a_time_plans_only_once(registered, monkeypatch):
    bv = sample_view()
    builds = count_builds(monkeypatch)
    run(registered, plugin.CMD_EXPLAIN, bv, bv.get_function_at(PARSE))
    run(registered, plugin.CMD_APPLY_ONE, bv, bv.get_function_at(PARSE))
    run(registered, plugin.CMD_EXPLAIN, bv, bv.get_function_at(READ))
    assert "less the 1 function renamed from it since" in bn.REPORTS[-1]["plaintext"]
    task = run(registered, plugin.CMD_APPLY_ONE, bv, bv.get_function_at(READ))
    assert [action.address for action in task.result.applied] == [READ]
    assert names(bv)[PARSE] == "parse_header" and names(bv)[READ] == "read_block"
    assert len(builds) == 1
    entry = plugin._PLANS[adapter.view_key(bv)]
    assert entry.plan.actions == () and dict(entry.plan.renamed) == {PARSE: "parse_header", READ: "read_block"}
    run(registered, plugin.CMD_EXPLAIN, bv, bv.get_function_at(PARSE))
    assert "already carries one of the candidate names" in bn.REPORTS[-1]["plaintext"]
    assert len(builds) == 1


def test_undoing_a_rename_makes_the_cached_plan_stale(registered, monkeypatch):
    bv = sample_view()
    builds = count_builds(monkeypatch)
    run(registered, plugin.CMD_APPLY_ONE, bv, bv.get_function_at(PARSE))
    bv.undo()
    assert names(bv)[PARSE] == "sub_401000"
    question = declined_question(registered, bv)
    assert len(builds) == 2 and "Rename 2 functions" in question
    assert "was not reused because the rename of the function at 0x401000 to parse_header was undone or changed" in question


def test_function_that_disappeared_makes_the_cached_plan_stale(registered, monkeypatch):
    bv = sample_view()
    run(registered, plugin.CMD_APPLY_ONE, bv, bv.get_function_at(PARSE))
    entry = plugin._PLANS[adapter.view_key(bv)]
    monkeypatch.setattr(adapter, "function_record", lambda view, start: None)
    assert "was undone or changed" in plugin._stale_reason(bv, entry, entry.options)
    assert plugin._cached(bv, entry.options) is None


def test_skipped_or_failed_renames_discard_the_cached_plan(registered, monkeypatch):
    bv = sample_view()
    run(registered, plugin.CMD_PREVIEW, bv)
    key = adapter.view_key(bv)
    bv.get_function_at(READ).name = "analyst_name"  # this rename will be skipped
    run(registered, plugin.CMD_APPLY, bv)
    assert key not in plugin._PLANS
    bv = sample_view()
    key = adapter.view_key(bv)
    run(registered, plugin.CMD_PREVIEW, bv)
    assert key in plugin._PLANS
    monkeypatch.setattr(bv, "store_metadata", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("disk full")))
    task = run(registered, plugin.CMD_APPLY_ONE, bv, bv.get_function_at(PARSE))
    assert task.result.error and key not in plugin._PLANS


def test_after_apply_with_another_plan_cached_forgets_it(registered):
    bv = sample_view()
    run(registered, plugin.CMD_PREVIEW, bv)
    key = adapter.view_key(bv)
    stale = plugin._PLANS[key].plan
    plugin._PLANS[key] = plugin._PLANS[key].__class__(
        plugin._PLANS[key].options, plugin._PLANS[key].token, NamingPlan(), 0.0, "preview"
    )
    plugin._after_apply(bv, stale, adapter.ApplyResult(applied=[stale.actions[0]]))
    assert key not in plugin._PLANS
    # Nothing applied and nothing skipped: the cache is kept as it is.
    run(registered, plugin.CMD_PREVIEW, bv)
    entry = plugin._PLANS[key]
    plugin._after_apply(bv, entry.plan, adapter.ApplyResult())
    assert plugin._PLANS[key] is entry


def test_stale_reason_without_a_function_count(registered, monkeypatch):
    bv = sample_view()
    run(registered, plugin.CMD_PREVIEW, bv)
    entry = plugin._PLANS[adapter.view_key(bv)]
    monkeypatch.setattr(plugin, "_token", lambda view: None)
    assert plugin._stale_reason(bv, entry, entry.options) == "the function list changed"
    assert names(bv)[MAIN] == "main"


def test_cached_plans_are_bounded_by_their_evidence(registered, monkeypatch):
    first, second = sample_view(), sample_view()
    run(registered, plugin.CMD_PREVIEW, first)
    entry = plugin._PLANS[adapter.view_key(first)]
    weight = sum(len(candidate.evidence) for candidate in entry.plan.candidates)
    assert entry.weight == weight > 0
    # Room for one plan only: planning another view drops the older plan, never the new one.
    monkeypatch.setattr(plugin, "MAX_CACHED_EVIDENCE", weight)
    run(registered, plugin.CMD_PREVIEW, second)
    assert adapter.view_key(first) not in plugin._PLANS
    assert adapter.view_key(second) in plugin._PLANS
    # A plan larger than the whole budget is still kept (it is the newest).
    monkeypatch.setattr(plugin, "MAX_CACHED_EVIDENCE", 0)
    run(registered, plugin.CMD_PREVIEW, first)
    assert list(plugin._PLANS) == [adapter.view_key(first)]
    # Applying keeps the weight of the cached plan.
    run(registered, plugin.CMD_APPLY_ONE, first, first.get_function_at(PARSE))
    assert plugin._PLANS[adapter.view_key(first)].weight == weight
