from __future__ import annotations

import math
import random

import pytest

from magic_strings.core import scorer
from magic_strings.core.classifiers import Kind
from magic_strings.core.scorer import DEFAULT_WEIGHTS, ScoreWeights, score_candidate, uniqueness

F1, F2, F3, F4 = 0x1000, 0x2000, 0x3000, 0x4000
S1, S2, S3 = 0x9000, 0x9100, 0x9200


def test_unique_reference_scores_higher_than_shared():
    unique = score_candidate("parse_header", F1, {S1: [F1]}, confidence=0.8)
    two = score_candidate("parse_header", F1, {S1: [F1, F2]}, confidence=0.8)
    four = score_candidate("parse_header", F1, {S1: [F1, F2, F3, F4]}, confidence=0.8)
    assert unique == 0.8
    assert two == 0.4
    assert four == 0.2
    assert unique > two > four


def test_spec_signature_works_with_three_positional_arguments():
    assert score_candidate("parse_header", F1, {S1: [F1]}) == 1.0
    assert score_candidate("parse_header", F1, {S1: [F1, F2]}) == 0.5


def test_valid_identifier_scores_higher():
    valid = score_candidate("parse_header", F1, {S1: [F1]}, confidence=0.8)
    invalid = score_candidate("parse header", F1, {S1: [F1]}, confidence=0.8)
    digits = score_candidate("1parse", F1, {S1: [F1]}, confidence=0.8)
    assert invalid == digits == 0.4 and valid > invalid


def test_qualified_names_count_as_valid():
    assert score_candidate("Net::Socket::connect", F1, {S1: [F1]}, confidence=0.8) == 0.8


def test_log_function_parameter_scores_higher():
    kinds = {S1: Kind.IDENTIFIER}
    plain = score_candidate("parse_header", F1, {S1: [F1]}, confidence=0.45, kinds=kinds)
    logged = score_candidate("parse_header", F1, {S1: [F1]}, confidence=0.45, kinds=kinds, log_param_strings=[S1])
    assert plain == 0.45
    assert logged == 0.72
    assert logged > plain


@pytest.mark.parametrize(
    "kind,expected",
    [
        (Kind.IDENTIFIER, 0.8),
        (Kind.QUALIFIED_NAME, 0.8),
        (Kind.LOG_PREFIX, 0.575),
        (Kind.ASSERT, 0.575),
        (Kind.FILE_PATH, 0.5),
        (None, 0.8),
    ],
)
def test_log_bonus_depends_on_the_kind(kind, expected):
    kinds = {S1: kind} if kind is not None else None
    score = score_candidate("parse_header", F1, {S1: [F1]}, confidence=0.5, kinds=kinds, log_param_strings={S1})
    assert score == expected


def test_log_bonus_is_clamped():
    assert score_candidate("parse_header", F1, {S1: [F1]}, confidence=0.9, log_param_strings=[S1]) == 1.0


def test_independent_evidence_combines():
    single = score_candidate("parse_header", F1, {S1: [F1]}, confidence=0.5)
    double = score_candidate("parse_header", F1, {S1: [F1], S2: [F1]}, confidence=0.5)
    triple = score_candidate("parse_header", F1, {S1: [F1], S2: [F1], S3: [F1]}, confidence=0.5)
    assert single == 0.5 and double == 0.75 and triple == 0.875


def test_strings_not_referenced_by_the_function_are_ignored():
    assert score_candidate("parse_header", F1, {S1: [F2]}, confidence=0.9) == 0.0
    mixed = score_candidate("parse_header", F1, {S1: [F1], S2: [F2]}, confidence=0.6)
    assert mixed == 0.6
    assert score_candidate("parse_header", F1, {}, confidence=0.9) == 0.0


def test_per_string_confidence():
    confidence = {S1: 0.5, S2: 0.2}
    assert score_candidate("parse_header", F1, {S1: [F1], S2: [F1]}, confidence=confidence) == 0.6
    # A string without a confidence contributes nothing.
    assert score_candidate("parse_header", F1, {S3: [F1]}, confidence=confidence) == 0.0


def test_library_names_are_penalised():
    assert score_candidate("socket", F1, {S1: [F1]}, confidence=0.8) == 0.4
    assert score_candidate("_socket", F1, {S1: [F1]}, confidence=0.8) == 0.4
    assert score_candidate("CreateFileW", F1, {S1: [F1]}, confidence=0.8) == 0.4
    assert score_candidate("socket_open", F1, {S1: [F1]}, confidence=0.8) == 0.8


def test_duplicate_and_junk_references_are_ignored():
    assert score_candidate("parse_header", F1, {S1: [F1, F1, F1]}, confidence=0.8) == 0.8
    junk = [F1, "x", -1, True, 1 << 64, None, 1.5]
    assert score_candidate("parse_header", F1, {S1: junk}, confidence=0.8) == 0.8
    assert score_candidate("parse_header", F1, {S1: (f for f in (F1, F2))}, confidence=0.8) == 0.4


@pytest.mark.parametrize(
    "name,func,refs",
    [
        (None, F1, {S1: [F1]}),
        ("", F1, {S1: [F1]}),
        (5, F1, {S1: [F1]}),
        ("parse_header", -1, {S1: [-1]}),
        ("parse_header", True, {S1: [True]}),
        ("parse_header", 1.5, {S1: [1.5]}),
        ("parse_header", 1 << 64, {S1: [1 << 64]}),
        ("parse_header", F1, None),
        ("parse_header", F1, [(S1, [F1])]),
        ("parse_header", F1, "abc"),
        ("parse_header", F1, {S1: "abc"}),
        ("parse_header", F1, {S1: None}),
        ("parse_header", F1, {S1: 5}),
        ("parse_header", F1, {"x": [F1], -5: [F1], True: [F1]}),
    ],
)
def test_malformed_input_scores_zero(name, func, refs):
    assert score_candidate(name, func, refs) == 0.0  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "confidence,expected",
    [(float("nan"), 0.0), (float("inf"), 0.0), (-3, 0.0), (10**400, 1.0), ("0.5", 0.0), (True, 0.0), (0.25, 0.25)],
)
def test_bad_confidence_values(confidence, expected):
    assert score_candidate("parse_header", F1, {S1: [F1]}, confidence=confidence) == expected


def test_junk_options_fall_back_safely():
    refs = {S1: [F1]}
    assert score_candidate("parse_header", F1, refs, confidence=0.5, kinds="nope", log_param_strings="abc") == 0.5  # type: ignore[arg-type]
    assert score_candidate("parse_header", F1, refs, confidence=0.5, log_param_strings=None) == 0.5  # type: ignore[arg-type]
    assert score_candidate("parse_header", F1, refs, confidence=0.5, log_param_strings=5) == 0.5  # type: ignore[arg-type]
    assert score_candidate("parse_header", F1, refs, confidence=0.5, weights="w") == 0.5  # type: ignore[arg-type]
    assert score_candidate("parse_header", F1, refs, confidence=0.5, kinds={S1: "ASSERT"}, log_param_strings=[S1]) == 0.8  # type: ignore[dict-item]


def test_order_of_evidence_does_not_matter():
    refs_a = {S1: [F1], S2: [F1, F2], S3: [F1, F3, F4]}
    refs_b = {S3: [F4, F3, F1], S1: [F1], S2: [F2, F1]}
    confidence = {S1: 0.3, S2: 0.7, S3: 0.9}
    assert score_candidate("x_y", F1, refs_a, confidence=confidence) == score_candidate(
        "x_y", F1, refs_b, confidence=confidence
    )


def test_weights_change_the_score():
    flat = ScoreWeights(shared_exponent=0.0)
    steep = ScoreWeights(shared_exponent=2.0)
    refs = {S1: [F1, F2]}
    assert score_candidate("parse_header", F1, refs, confidence=0.8, weights=flat) == 0.8
    assert score_candidate("parse_header", F1, refs, confidence=0.8, weights=steep) == 0.2
    lenient = ScoreWeights(invalid_name_factor=1.0, library_name_factor=1.0)
    assert score_candidate("parse header", F1, {S1: [F1]}, confidence=0.8, weights=lenient) == 0.8
    assert score_candidate("socket", F1, {S1: [F1]}, confidence=0.8, weights=lenient) == 0.8


@pytest.mark.parametrize("field", ["shared_exponent", "invalid_name_factor", "name_log_factor", "path_log_factor"])
@pytest.mark.parametrize("value", [-0.1, 8.5, float("nan"), float("inf"), True, "1", None, 10**400])
def test_weights_are_validated(field, value):
    with pytest.raises(ValueError):
        ScoreWeights(**{field: value})


def test_default_weights():
    assert DEFAULT_WEIGHTS == ScoreWeights()
    assert DEFAULT_WEIGHTS.log_factor(Kind.IDENTIFIER) == 1.6
    assert DEFAULT_WEIGHTS.log_factor(Kind.LOG_PREFIX) == 1.15
    assert DEFAULT_WEIGHTS.log_factor(Kind.FILE_PATH) == 1.0
    assert DEFAULT_WEIGHTS.log_factor(None) == 1.6
    assert isinstance(ScoreWeights(shared_exponent=1).shared_exponent, float)


def test_uniqueness():
    assert uniqueness(1) == 1.0
    assert uniqueness(2) == 0.5
    assert uniqueness(2, 0.5) == pytest.approx(1 / math.sqrt(2))
    assert uniqueness(0) == uniqueness(-1) == uniqueness(True) == uniqueness("1") == 0.0  # type: ignore[arg-type]


def test_evidence_and_reference_caps(monkeypatch):
    monkeypatch.setattr(scorer, "MAX_EVIDENCE_STRINGS", 2)
    refs = {S1: [F1], S2: [F1], S3: [F1]}
    assert score_candidate("parse_header", F1, refs, confidence=0.5) == 0.75
    monkeypatch.setattr(scorer, "MAX_REFS_COUNTED", 2)
    assert score_candidate("parse_header", F1, {S1: [F2, F3, F1]}, confidence=0.5) == 0.0


def test_monotonic_properties():
    rng = random.Random(42)
    for _ in range(300):
        count = rng.randint(1, 4)
        refs = {}
        confidence = {}
        for index in range(count):
            others = rng.sample([F2, F3, F4], rng.randint(0, 3))
            refs[S1 + index] = [F1] + others
            confidence[S1 + index] = rng.random()
        base = score_candidate("parse_header", F1, refs, confidence=confidence)
        assert 0.0 <= base <= 1.0
        logged = score_candidate("parse_header", F1, refs, confidence=confidence, log_param_strings=list(refs))
        assert logged >= base
        extra = dict(refs)
        extra[0x8000] = [F1]
        more = score_candidate("parse_header", F1, extra, confidence={**confidence, 0x8000: 0.5})
        assert more >= base
        shared = {key: value + [0x7000 + key] for key, value in refs.items()}
        assert score_candidate("parse_header", F1, shared, confidence=confidence) <= base
