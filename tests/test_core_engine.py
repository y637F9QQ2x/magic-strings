from __future__ import annotations

import random

import pytest

from magic_strings.core import engine
from magic_strings.core.classifiers import Classification, Kind
from magic_strings.core.engine import build_name, classify_for_naming, plan_names
from magic_strings.core.models import (
    Candidate,
    Evidence,
    FunctionRecord,
    NamingOptions,
    NamingPlan,
    StringRecord,
)
from magic_strings.core.resolver import RenameAction
from magic_strings.core.scorer import MAX_EVIDENCE_STRINGS, ScoreWeights, score_candidate

F1, F2, F3, F4, F5 = 0x1000, 0x2000, 0x3000, 0x4000, 0x5000


def placeholder(address: int) -> FunctionRecord:
    return FunctionRecord(address, f"sub_{address:x}")


def renames(plan: NamingPlan) -> dict[int, str]:
    return {action.address: action.new_name for action in plan.actions}


# --------------------------------------------------------------------------
# build_name / classify_for_naming
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "kind,extracted,keep,expected",
    [
        (Kind.LOG_PREFIX, "parse_header", True, "parse_header"),
        (Kind.QUALIFIED_NAME, "Net::Socket::connect", True, "Net::Socket::connect"),
        (Kind.QUALIFIED_NAME, "Net::Socket::connect", False, "Net_Socket_connect"),
        (Kind.FILE_PATH, "http_parser", True, "http_parser"),
        (Kind.IDENTIFIER, "1st_pass", True, "fn_1st_pass"),
        (Kind.IDENTIFIER, "___", True, ""),
        (Kind.IDENTIFIER, "!!!", True, ""),
    ],
)
def test_build_name(kind, extracted, keep, expected):
    assert build_name(Classification(kind, extracted, 0.5), keep_scope=keep) == expected


def test_classify_for_naming():
    found = classify_for_naming("parse_header: bad magic")
    assert found is not None and found[1] == "parse_header" and found[0].kind is Kind.LOG_PREFIX
    assert classify_for_naming("parse_header: bad", NamingOptions(kinds=frozenset({Kind.IDENTIFIER}))) is None
    assert classify_for_naming("parse_header: bad", NamingOptions(kinds=frozenset())) is None
    assert classify_for_naming("hello world") is None
    assert classify_for_naming(None) is None
    assert classify_for_naming("parse_header", complete=False) is None
    flat = classify_for_naming("Net::Socket::connect", NamingOptions(keep_scope=False))
    assert flat is not None and flat[1] == "Net_Socket_connect"


# --------------------------------------------------------------------------
# plan_names
# --------------------------------------------------------------------------


def test_end_to_end_plan():
    strings = [
        StringRecord(0x9000, "parse_header: bad magic", (F1,)),
        StringRecord(0x9100, "read_block", (F2,), (F2,)),
        StringRecord(0x9200, "shared_helper: oops", (F3, F4)),
        StringRecord(0x9300, "main: usage", (F5,)),
        StringRecord(0x9400, "unrelated text without a name", (F1,)),
    ]
    functions = [placeholder(F1), placeholder(F2), placeholder(F3), placeholder(F4), FunctionRecord(F5, "main")]
    plan = plan_names(strings, functions)
    assert renames(plan) == {F1: "parse_header", F2: "read_block"}
    assert plan.action_for(F1) == RenameAction(F1, "parse_header", 0.85, "sub_1000")
    assert plan.action_for(F2).score == 0.72  # IDENTIFIER (0.45) passed to a log function (x1.6)
    assert plan.action_for(F3) is None
    assert plan.strings_total == 5 and plan.strings_scanned == 5 and plan.strings_used == 4
    assert not plan.truncated and not plan.cancelled
    counts = plan.rejection_counts()
    assert counts == {"below-threshold": 3}  # "main" is a single word: 0.85 * 0.55
    candidate = plan.candidate(F1, "parse_header")
    assert candidate is not None and candidate.evidence[0].kind is Kind.LOG_PREFIX
    assert plan.candidate(F1, "nope") is None
    assert [c.name for c in plan.candidates_for(F3)] == ["shared_helper"]
    assert plan.rejections_for(F5)[0].reason == "below-threshold"


def test_multiple_strings_reinforce_a_name():
    strings = [
        StringRecord(0x9000, "parse_header: bad magic", (F1, F2)),
        StringRecord(0x9100, "parse_header: short read", (F1,)),
        StringRecord(0x9200, "/src/parse_header.c", (F1, F2)),
    ]
    plan = plan_names(strings, [placeholder(F1), placeholder(F2)])
    candidate = plan.candidate(F1, "parse_header")
    assert candidate is not None and len(candidate.evidence) == 3
    assert renames(plan) == {F1: "parse_header"}
    rival = plan.candidate(F2, "parse_header")
    assert rival is not None and rival.score < candidate.score
    conflict = [item for item in plan.rejections_for(F2) if item.name == "parse_header"]
    assert conflict[0].reason == "conflict" and conflict[0].winner == F1


def test_user_named_functions_are_locked():
    strings = [StringRecord(0x9000, "parse_header: bad magic", (F1,))]
    plan = plan_names(strings, [FunctionRecord(F1, "sub_1000", auto=False)])
    assert plan.actions == ()
    assert plan.rejected[0].reason == "already-named"


def test_reserved_names_block_candidates():
    strings = [StringRecord(0x9000, "parse_header: bad magic", (F1,))]
    plan = plan_names(strings, [placeholder(F1)], reserved_names={"parse_header"})
    assert plan.actions == () and plan.rejected[0].reason == "name-taken"


def test_functions_without_records_count_as_unnamed():
    plan = plan_names([StringRecord(0x9000, "parse_header: bad magic", (F1,))])
    assert plan.actions == (RenameAction(F1, "parse_header", 0.85, None),)


def test_limits():
    strings = [StringRecord(0x9000 + i, f"func_{i}: oops", (F1 + i,)) for i in range(5)]
    plan = plan_names(strings, options=NamingOptions(max_strings=3))
    assert plan.truncated and plan.strings_total == 5 and plan.strings_scanned == 3
    assert len(plan.actions) == 3
    crowded = StringRecord(0x9000, "parse_header: bad magic", (F1, F2, F3))
    plan = plan_names([crowded], options=NamingOptions(max_refs_per_string=2))
    assert plan.candidates == () and plan.strings_used == 0


def test_pair_cap(monkeypatch):
    monkeypatch.setattr(engine, "MAX_PAIRS", 2)
    strings = [StringRecord(0x9000, "parse_header: bad magic", (F1, F2, F3))]
    plan = plan_names(strings)
    assert plan.truncated and len(plan.candidates) == 2


def test_resolver_candidate_cap_is_surfaced(monkeypatch):
    from magic_strings.core import resolver
    from magic_strings.core.report import render_plan_report

    assert engine.MAX_CANDIDATES == resolver.MAX_CANDIDATES
    # The engine may collect more pairs than the resolver examines.
    assert engine.MAX_PAIRS > resolver.MAX_CANDIDATES
    monkeypatch.setattr(engine, "MAX_CANDIDATES", 3)
    monkeypatch.setattr(resolver, "MAX_CANDIDATES", 3)
    strings = [StringRecord(0x9000 + i * 16, f"func_{i}: oops", (F1 + i * 0x100,)) for i in range(5)]
    plan = plan_names(strings, [placeholder(F1 + i * 0x100) for i in range(5)])
    assert len(plan.candidates) == 5
    assert plan.candidates_not_considered == 2
    assert plan.truncated
    # The highest-address functions were the ones not examined.
    assert {action.address for action in plan.actions} == {F1, F1 + 0x100, F1 + 0x200}
    _, text = render_plan_report(plan)
    assert "At least 2 candidate(s) were not considered" in text
    assert "Limits were reached" in text
    assert "Candidates: at least 5" in text


def test_no_candidate_overflow_under_the_cap():
    plan = plan_names([StringRecord(0x9000, "parse_header: bad magic", (F1,))], [placeholder(F1)])
    assert plan.candidates_not_considered == 0 and not plan.truncated


def test_evidence_per_candidate_is_capped_without_changing_the_score():
    strings = [StringRecord(0x10000 + index * 16, "parse_header", (F1,)) for index in range(5000)]
    plan = plan_names(strings, [placeholder(F1)])
    candidate = plan.candidate(F1, "parse_header")
    assert candidate is not None and len(candidate.evidence) == MAX_EVIDENCE_STRINGS == 4096
    assert [item.string_address for item in candidate.evidence] == [0x10000 + index * 16 for index in range(4096)]
    everything = {record.address: record.ref_functions for record in strings}
    confidence = candidate.evidence[0].confidence
    expected = score_candidate(
        "parse_header",
        F1,
        everything,
        confidence={address: confidence for address in everything},
        kinds={address: candidate.evidence[0].kind for address in everything},
    )
    assert candidate.score == expected
    assert not plan.truncated  # the dropped items could not change anything


def test_total_evidence_budget(monkeypatch):
    monkeypatch.setattr(engine, "MAX_EVIDENCE", 5)
    strings = [StringRecord(0x9000 + index * 16, f"func_{index}: oops", (F1 + index, F2)) for index in range(6)]
    plan = plan_names(strings)
    assert plan.truncated
    assert 0 < sum(len(candidate.evidence) for candidate in plan.candidates) <= 5


def test_plans_under_the_limits_do_not_depend_on_them(monkeypatch):
    rng = random.Random(42)
    texts = ["parse_header: bad", "read_block", "{}: failed", "[{}] oops", "/src/{}.c", "Net::Socket::send", "init"]
    words = ["alpha_beta", "gamma_delta", "parse_header", "read_block"]
    for _ in range(40):
        strings = []
        for index in range(rng.randint(1, 60)):
            refs = tuple(rng.sample([F1, F2, F3, F4, F5], rng.randint(1, 3)))
            logs = tuple(f for f in refs if rng.random() < 0.3)
            strings.append(StringRecord(0x9000 + index * 16, rng.choice(texts).format(rng.choice(words)), refs, logs))
        functions = [placeholder(F1), placeholder(F2), placeholder(F3), FunctionRecord(F4, "main"), placeholder(F5)]
        limited = plan_names(strings, functions)
        monkeypatch.setattr(engine, "MAX_EVIDENCE", 1 << 40)
        monkeypatch.setattr(engine, "MAX_EVIDENCE_STRINGS", 1 << 40)
        unlimited = plan_names(strings, functions)
        monkeypatch.undo()
        assert limited == unlimited


def test_cancellation_while_scoring_and_before_resolving():
    strings = [StringRecord(0x9000, "parse_header: bad magic", (F1,))]
    calls = []

    def cancel_on(call):
        def should_cancel():
            calls.append(1)
            return len(calls) == call

        return should_cancel

    # One poll for the strings, one for the single scored pair, one before the resolver.
    for call in (2, 3):
        calls.clear()
        plan = plan_names(strings, [placeholder(F1)], should_cancel=cancel_on(call))
        assert plan.cancelled and plan.actions == () and plan.candidates == () and len(calls) == call
        assert plan.strings_scanned == 1 and plan.strings_used == 1
    calls.clear()
    assert renames(plan_names(strings, [placeholder(F1)], should_cancel=cancel_on(4))) == {F1: "parse_header"}
    assert len(calls) == 3


def test_duplicate_string_addresses_keep_the_first_record():
    strings = [
        StringRecord(0x9000, "parse_header: bad magic", (F1,)),
        StringRecord(0x9000, "other_name: bad magic", (F1,)),
    ]
    plan = plan_names(strings)
    assert renames(plan) == {F1: "parse_header"} and plan.strings_total == 1


def test_non_records_are_ignored():
    plan = plan_names(["parse_header: bad", None, StringRecord(0x9000, "parse_header: bad", (F1,))], [None, "f"])  # type: ignore[list-item]
    assert renames(plan) == {F1: "parse_header"}


def test_cancellation_and_progress(monkeypatch):
    monkeypatch.setattr(engine, "CANCEL_CHECK_INTERVAL", 1)
    monkeypatch.setattr(engine, "PROGRESS_INTERVAL", 1)
    strings = [StringRecord(0x9000 + i, f"func_{i}: oops", (F1 + i,)) for i in range(4)]
    calls = []
    checks = iter([False, False, True])
    plan = plan_names(strings, should_cancel=lambda: next(checks), progress=lambda done, total: calls.append((done, total)))
    assert plan.cancelled and plan.actions == () and plan.strings_scanned == 2
    assert calls == [(0, 4), (1, 4)]
    calls.clear()
    plan = plan_names(strings, should_cancel=lambda: False, progress=lambda done, total: calls.append((done, total)))
    assert not plan.cancelled and calls[-1] == (4, 4)


def test_kinds_and_weights_options():
    strings = [StringRecord(0x9000, "parse_header", (F1,), (F1,)), StringRecord(0x9100, "read_block: short read", (F2,))]
    only_messages = NamingOptions(kinds=frozenset({Kind.LOG_PREFIX}))
    assert renames(plan_names(strings, options=only_messages)) == {F2: "read_block"}
    no_bonus = NamingOptions(weights=ScoreWeights(name_log_factor=1.0))
    assert renames(plan_names(strings, options=no_bonus)) == {F2: "read_block"}
    low = NamingOptions(threshold=0.4)
    assert renames(plan_names([StringRecord(0x9000, "parse_header", (F1,))], options=low)) == {F1: "parse_header"}


def test_plan_is_deterministic_regardless_of_input_order():
    rng = random.Random(42)
    names = ["parse_header", "read_block", "write_block", "Net::Socket::send", "init"]
    templates = ["{}: failed", "{}(): bad", "{}", "assertion failed: {}", "[{}] oops"]
    strings = []
    for index in range(80):
        refs = tuple(rng.sample([F1, F2, F3, F4, F5], rng.randint(1, 3)))
        logs = tuple(f for f in refs if rng.random() < 0.3)
        text = rng.choice(templates).format(rng.choice(names))
        strings.append(StringRecord(0x9000 + index * 16, text, refs, logs))
    functions = [placeholder(F1), placeholder(F2), placeholder(F3), FunctionRecord(F4, "main"), placeholder(F5)]
    expected = plan_names(strings, functions)
    for _ in range(10):
        rng.shuffle(strings)
        rng.shuffle(functions)
        assert plan_names(strings, functions) == expected


# --------------------------------------------------------------------------
# Models
# --------------------------------------------------------------------------


def test_string_record_normalizes_and_validates():
    record = StringRecord(0x9000, "x", [F2, F1, F2], [F1, F3])
    assert record.ref_functions == (F1, F2)
    assert record.log_call_functions == (F1,)
    for bad in (-1, True, 1 << 64, "0x10"):
        with pytest.raises(ValueError):
            StringRecord(bad, "x")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        StringRecord(0x9000, b"x")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        StringRecord(0x9000, "x", (F1, -5))
    with pytest.raises(TypeError):
        StringRecord(0x9000, "x", "abc")  # type: ignore[arg-type]


def test_function_record_validation():
    assert FunctionRecord(F1, "x", auto=0).auto is False
    with pytest.raises(ValueError):
        FunctionRecord(-1, "x")
    with pytest.raises(TypeError):
        FunctionRecord(F1, None)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "kwargs,error",
    [
        ({"threshold": 1.5}, ValueError),
        ({"threshold": float("nan")}, ValueError),
        ({"threshold": "0.5"}, TypeError),
        ({"threshold": True}, TypeError),
        ({"kinds": "ASSERT"}, TypeError),
        ({"kinds": ["ASSERT"]}, TypeError),
        ({"extra_log_functions": "printf"}, TypeError),
        ({"extra_log_functions": [5]}, TypeError),
        ({"max_strings": 0}, ValueError),
        ({"max_strings": 1.5}, TypeError),
        ({"max_string_length": 8}, ValueError),
        ({"max_refs_per_string": 0}, ValueError),
        ({"weights": None}, TypeError),
    ],
)
def test_naming_options_validation(kwargs, error):
    with pytest.raises(error):
        NamingOptions(**kwargs)


def test_naming_options_normalize():
    options = NamingOptions(threshold=1, kinds=[Kind.ASSERT], extra_log_functions=["a"], keep_scope=0)  # type: ignore[arg-type]
    assert options.threshold == 1.0 and isinstance(options.threshold, float)
    assert options.kinds == frozenset({Kind.ASSERT})
    assert options.extra_log_functions == ("a",)
    assert options.keep_scope is False


def test_candidate_best_evidence():
    weak = Evidence(0x9000, "a", Kind.FILE_PATH, 0.3, False, 1)
    strong_shared = Evidence(0x9100, "b", Kind.LOG_PREFIX, 0.9, False, 3)
    strong = Evidence(0x9200, "c", Kind.LOG_PREFIX, 0.8, False, 1)
    assert Candidate(F1, "x", 0.9, (weak, strong_shared, strong)).best_evidence is strong
    assert Candidate(F1, "x", 0.9, ()).best_evidence is None


def test_classifications_without_a_usable_name_are_dropped(monkeypatch):
    monkeypatch.setattr(engine, "build_name", lambda classification, **kwargs: "")
    assert classify_for_naming("parse_header: bad magic") is None


@pytest.mark.parametrize(
    "kwargs,error",
    [
        ({"margin": -0.1}, ValueError),
        ({"margin": 2}, ValueError),
        ({"margin": "0.1"}, TypeError),
        ({"margin": True}, TypeError),
        ({"max_claimants": 0}, ValueError),
        ({"max_claimants": 2.5}, TypeError),
    ],
)
def test_resolution_options_are_validated(kwargs, error):
    with pytest.raises(error):
        NamingOptions(**kwargs)


def test_module_tags_and_switch_tables_are_not_used():
    tags = [StringRecord(0x9000 + i, f"OutlineResolver: step {i} failed", (F1 + i * 0x100,)) for i in range(3)]
    tags.append(StringRecord(0x9010, "OutlineResolver: retry failed", (F1,)))  # F1 has the strongest claim
    plan = plan_names(tags)
    assert plan.actions == () and {item.reason for item in plan.rejected} == {"shared-name"}
    assert [a.address for a in plan_names(tags, options=NamingOptions(max_claimants=3)).actions] == [F1]
    table = [StringRecord(0x9100 + i, f"Opcode::Value{i}: unexpected", (F2,)) for i in range(6)]
    plan = plan_names(table)
    assert plan.actions == () and {item.reason for item in plan.rejected} == {"competing-names"}
    assert len(plan_names(table, options=NamingOptions(margin=0.0)).actions) == 0
