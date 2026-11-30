from __future__ import annotations

import random

import pytest

from magic_strings.core import resolver
from magic_strings.core.resolver import (
    REASON_ALREADY_NAMED,
    REASON_AMBIGUOUS,
    REASON_BELOW_THRESHOLD,
    REASON_CONFLICT,
    REASON_DUPLICATE,
    REASON_INVALID,
    REASON_INVALID_NAME,
    REASON_LIMIT,
    REASON_COMPETING,
    REASON_NAME_TAKEN,
    REASON_SHARED,
    REASON_SUPERSEDED,
    REASON_TIE,
    REASONS,
    RenameAction,
    resolve,
    resolve_names,
)

F1, F2, F3, F4 = 0x1000, 0x2000, 0x3000, 0x4000


def reasons(resolution):
    return {(item.address, item.name): item.reason for item in resolution.rejected}


def test_highest_score_wins_a_name():
    result = resolve([(F1, "parse_header", 0.6), (F2, "parse_header", 0.9)], {})
    assert result.actions == (RenameAction(F2, "parse_header", 0.9, None),)
    loser = [item for item in result.rejected if item.address == F1]
    assert loser[0].reason == REASON_CONFLICT and loser[0].winner == F2


def test_a_function_gets_its_best_name():
    result = resolve([(F1, "parse", 0.6), (F1, "parse_header", 0.9)], {})
    assert [action.new_name for action in result.actions] == ["parse_header"]
    assert reasons(result)[(F1, "parse")] == REASON_SUPERSEDED


def test_losers_fall_back_to_their_next_name():
    candidates = [(F1, "parse_header", 0.9), (F2, "parse_header", 0.8), (F2, "read_header", 0.7)]
    actions = resolve_names(candidates, {})
    assert [(a.address, a.new_name) for a in actions] == [(F1, "parse_header"), (F2, "read_header")]


def test_equal_scores_make_a_name_ambiguous():
    candidates = [(F1, "helper", 0.8), (F2, "helper", 0.8), (F3, "helper", 0.6), (F3, "other", 0.55)]
    result = resolve(candidates, {}, max_claimants=None)
    assert [(a.address, a.new_name) for a in result.actions] == [(F3, "other")]
    found = reasons(result)
    assert found[(F1, "helper")] == found[(F2, "helper")] == found[(F3, "helper")] == REASON_AMBIGUOUS


def test_tie_is_not_ambiguous_when_the_rival_is_already_named_better():
    candidates = [(F1, "helper", 0.8), (F2, "helper", 0.8), (F2, "better", 0.95)]
    actions = resolve_names(candidates, {})
    assert [(a.address, a.new_name) for a in actions] == [(F1, "helper"), (F2, "better")]


def test_threshold_filtering():
    candidates = [(F1, "low", 0.49), (F2, "edge", 0.5), (F3, "high", 0.51)]
    result = resolve(candidates, {}, threshold=0.5)
    assert [a.new_name for a in result.actions] == ["edge", "high"]
    assert reasons(result)[(F1, "low")] == REASON_BELOW_THRESHOLD
    assert [a.new_name for a in resolve_names(candidates, {}, threshold=0.0)] == ["low", "edge", "high"]
    assert resolve_names(candidates, {}, threshold=1.0) == []


def test_never_renames_named_functions():
    existing = {F1: "main", F2: "sub_2000", F3: "FUN_00003000", F4: "j_sub_4000"}
    candidates = [(F1, "parse_header", 0.99), (F2, "read_block", 0.9), (F3, "write_block", 0.9), (F4, "jump", 0.9)]
    result = resolve(candidates, existing)
    assert [(a.address, a.old_name, a.new_name) for a in result.actions] == [
        (F2, "sub_2000", "read_block"),
        (F3, "FUN_00003000", "write_block"),
        (F4, "j_sub_4000", "jump"),
    ]
    assert reasons(result)[(F1, "parse_header")] == REASON_ALREADY_NAMED


def test_locked_functions_are_never_renamed():
    result = resolve([(F1, "parse_header", 0.9)], {F1: "sub_1000"}, locked=[F1])
    assert result.actions == ()
    assert reasons(result)[(F1, "parse_header")] == REASON_ALREADY_NAMED


def test_existing_and_reserved_names_are_not_reused():
    existing = {F1: "sub_1000", F2: "parse_header"}
    result = resolve([(F1, "parse_header", 0.9), (F1, "printf", 0.8)], existing, reserved_names={"printf"})
    assert result.actions == ()
    found = reasons(result)
    assert found[(F1, "parse_header")] == found[(F1, "printf")] == REASON_NAME_TAKEN


@pytest.mark.parametrize(
    "candidate",
    [
        (F1, "name"),
        (F1, "name", 0.9, "extra"),
        ("0x1000", "name", 0.9),
        (-1, "name", 0.9),
        (True, "name", 0.9),
        (1 << 64, "name", 0.9),
        (F1, None, 0.9),
        (F1, "name", float("nan")),
        (F1, "name", 1.5),
        (F1, "name", -0.1),
        (F1, "name", True),
        (F1, "name", "0.9"),
        "garbage",
        None,
        42,
    ],
)
def test_malformed_candidates_are_rejected(candidate):
    result = resolve([candidate, (F2, "good_name", 0.9)], {})
    assert [a.new_name for a in result.actions] == ["good_name"]
    assert any(item.reason == REASON_INVALID for item in result.rejected)


@pytest.mark.parametrize("name", ["", "1abc", "has space", "int", "a" * 257, "sub_401000", "FUN_1", "a::b::c::d::e::f::g::h::i"])
def test_invalid_names_are_rejected(name):
    result = resolve([(F1, name, 0.9)], {})
    assert result.actions == ()
    assert result.rejected[0].reason == REASON_INVALID_NAME


def test_duplicates_keep_the_highest_score():
    result = resolve([(F1, "parse_header", 0.6), (F1, "parse_header", 0.9), (F1, "parse_header", 0.7)], {})
    assert result.actions == (RenameAction(F1, "parse_header", 0.9, None),)
    assert sorted(item.score for item in result.rejected if item.reason == REASON_DUPLICATE) == [0.6, 0.7]


def test_max_actions():
    candidates = [(F1, "a_name", 0.9), (F2, "b_name", 0.8), (F3, "c_name", 0.7)]
    result = resolve(candidates, {}, max_actions=2)
    assert [a.new_name for a in result.actions] == ["a_name", "b_name"]
    assert reasons(result)[(F3, "c_name")] == REASON_LIMIT
    assert resolve_names(candidates, {}, max_actions=0) == []
    for bad in (-1, 1.5, True, "2"):
        with pytest.raises(ValueError):
            resolve(candidates, {}, max_actions=bad)  # type: ignore[arg-type]


def test_candidate_cap(monkeypatch):
    monkeypatch.setattr(resolver, "MAX_CANDIDATES", 2)
    result = resolve([(F1, "a_name", 0.9), (F2, "b_name", 0.8), (F3, "c_name", 0.7), (F4, "d_name", 0.6)], {})
    assert [a.new_name for a in result.actions] == ["a_name", "b_name"]
    limit = [item for item in result.rejected if item.reason == REASON_LIMIT]
    assert len(limit) == 1 and limit[0].address is None and limit[0].name.startswith("2 more")


@pytest.mark.parametrize("threshold", [-0.1, 1.1, float("nan"), float("inf")])
def test_threshold_must_be_in_range(threshold):
    with pytest.raises(ValueError):
        resolve([], {}, threshold=threshold)


@pytest.mark.parametrize("threshold", ["0.5", None, True])
def test_threshold_must_be_a_number(threshold):
    with pytest.raises(TypeError):
        resolve([], {}, threshold=threshold)  # type: ignore[arg-type]


def test_junk_existing_names_reserved_and_locked_are_ignored():
    existing = {F1: 5, "x": "main", F2: "main"}
    result = resolve([(F1, "parse_header", 0.9)], existing, reserved_names="parse_header", locked="abc")  # type: ignore[arg-type]
    assert [a.new_name for a in result.actions] == ["parse_header"]
    assert resolve_names([(F1, "parse_header", 0.9)], None, reserved_names=None, locked=None)  # type: ignore[arg-type]
    assert resolve_names([(F1, "parse_header", 0.9)], [], reserved_names=5, locked=5)  # type: ignore[arg-type]


def test_result_does_not_depend_on_input_order():
    rng = random.Random(42)
    names = ["alpha", "beta", "gamma", "delta", "parse_header", "read_block"]
    candidates = [
        (rng.choice([F1, F2, F3, F4]), rng.choice(names), rng.choice([0.5, 0.6, 0.7, 0.8, 0.9]))
        for _ in range(60)
    ]
    expected = resolve(candidates, {F4: "sub_4000"})
    for _ in range(25):
        shuffled = list(candidates)
        rng.shuffle(shuffled)
        assert resolve(shuffled, {F4: "sub_4000"}) == expected


def test_generators_are_accepted_and_actions_are_sorted():
    candidates = ((address, f"name_{address:x}", 0.9) for address in (F4, F2, F3, F1))
    actions = resolve_names(candidates, {})
    assert [a.address for a in actions] == [F1, F2, F3, F4]


def test_every_reason_is_documented():
    documented = {reason for reason, _meaning in REASONS}
    assert documented == {
        REASON_ALREADY_NAMED,
        REASON_AMBIGUOUS,
        REASON_BELOW_THRESHOLD,
        REASON_CONFLICT,
        REASON_DUPLICATE,
        REASON_INVALID,
        REASON_INVALID_NAME,
        REASON_LIMIT,
        REASON_NAME_TAKEN,
        REASON_SUPERSEDED,
        REASON_COMPETING,
        REASON_SHARED,
        REASON_TIE,
    }


def test_spec_signature():
    actions = resolve_names([(F1, "parse_header", 0.9), (F2, "parse_header", 0.4)], {F3: "main"})
    assert actions == [RenameAction(F1, "parse_header", 0.9, None)]


# --------------------------------------------------------------------------
# Names competing inside one function, names shared by many functions
# --------------------------------------------------------------------------


def test_near_equal_names_leave_a_function_alone():
    result = resolve([(F1, "alpha", 0.80), (F1, "beta", 0.78)], {})
    assert result.actions == ()
    assert {item.reason for item in result.rejected} == {REASON_COMPETING}
    assert [a.new_name for a in resolve_names([(F1, "alpha", 0.80), (F1, "beta", 0.78)], {}, margin=None)] == ["alpha"]
    assert [a.new_name for a in resolve_names([(F1, "alpha", 0.80), (F1, "beta", 0.70)], {})] == ["alpha"]


def test_margin_zero_only_blocks_exact_ties():
    assert resolve_names([(F1, "alpha", 0.8), (F1, "beta", 0.8)], {}, margin=0.0) == []
    assert [a.new_name for a in resolve_names([(F1, "alpha", 0.8), (F1, "beta", 0.79)], {}, margin=0.0)] == ["alpha"]


def test_enum_name_tables_are_not_used():
    # A function returning one of many enum names: every name fits equally well.
    table = [(F1, f"Kind::Value{index}", 0.7) for index in range(12)]
    result = resolve(table, {})
    assert result.actions == () and len(result.rejected) == 12


def test_competitors_that_cannot_be_won_do_not_count():
    # F2 has the better claim on "beta", so it does not compete with F1's "alpha".
    candidates = [(F1, "alpha", 0.80), (F1, "beta", 0.78), (F2, "beta", 0.79)]
    assert [(a.address, a.new_name) for a in resolve_names(candidates, {})] == [(F1, "alpha"), (F2, "beta")]
    # Taken and below-threshold names do not compete either.
    candidates = [(F1, "alpha", 0.80), (F1, "printf", 0.79), (F1, "gamma", 0.45)]
    assert [a.new_name for a in resolve_names(candidates, {}, reserved_names={"printf"})] == ["alpha"]


def test_names_claimed_by_many_functions_are_tags():
    candidates = [(F1, "OutlineResolver", 0.9), (F2, "OutlineResolver", 0.8), (F3, "OutlineResolver", 0.7)]
    result = resolve(candidates, {})
    assert result.actions == ()
    assert {item.reason for item in result.rejected} == {REASON_SHARED}
    assert [a.address for a in resolve_names(candidates, {}, max_claimants=None)] == [F1]
    assert [a.address for a in resolve_names(candidates, {}, max_claimants=3)] == [F1]
    # Two claimants are a normal conflict: the highest score wins.
    assert [a.address for a in resolve_names(candidates[:2], {})] == [F1]


def test_tag_detection_counts_named_functions_but_not_weak_claims():
    candidates = [(F1, "tag_name", 0.9), (F2, "tag_name", 0.8), (F3, "tag_name", 0.9)]
    assert resolve_names(candidates, {F3: "main"}) == []
    weak = [(F1, "tag_name", 0.9), (F2, "tag_name", 0.8), (F3, "tag_name", 0.3)]
    assert [a.address for a in resolve_names(weak, {})] == [F1]


@pytest.mark.parametrize("margin,error", [(-0.1, ValueError), (1.5, ValueError), (float("nan"), ValueError), ("x", TypeError), (True, TypeError)])
def test_margin_is_validated(margin, error):
    with pytest.raises(error):
        resolve([], {}, margin=margin)  # type: ignore[arg-type]


@pytest.mark.parametrize("value", [0, -1, True, 1.5, "2"])
def test_max_claimants_is_validated(value):
    with pytest.raises(ValueError):
        resolve([], {}, max_claimants=value)  # type: ignore[arg-type]
