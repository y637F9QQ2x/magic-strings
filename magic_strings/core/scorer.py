"""Scoring of a candidate (function, name) pair from its string evidence.

Every evidence string ``s`` that the function references contributes a
support value::

    p(s) = confidence(s) * uniqueness(s) * log_factor(s)        (clamped to [0, 1])

``uniqueness(s)`` is ``1 / n ** shared_exponent`` for a string referenced by
``n`` distinct functions, so a string referenced by exactly one function
counts fully. ``log_factor(s)`` rewards strings the function passes directly
as an argument to a logging function (most of all as the function-name
argument of such a call) and penalises assertion expressions; a string that
only fills a non-name ``%s`` of a format string (``"config_file"`` in
``sprintf(buf, "%s/%s", dir, "config_file")``) gets no name bonus, at most
the message bonus when it is itself a message; strings the
function reaches only through a data structure (``std::source_location``,
dynamic-debug descriptors) count ``data_ref_factor`` times. The supports are combined as
independent evidence (noisy-OR)::

    score = 1 - prod(1 - p(s))

and the result is multiplied by ``invalid_name_factor`` when the name is not a
valid C identifier (or C++ qualified name) and by ``library_name_factor`` when
it is a well-known C library or Windows API function, which log messages
usually mention as a *callee*.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping
from dataclasses import dataclass
from itertools import islice
from typing import Optional, Union

from .checks import is_address as _is_address
from .checks import is_finite_number as _finite
from .classifiers import Kind
from .libnames import is_common_library_function
from .sanitizer import is_valid_function_name

__all__ = [
    "DEFAULT_WEIGHTS",
    "MAX_EVIDENCE_STRINGS",
    "MAX_FACTOR",
    "MAX_REFS_COUNTED",
    "ScoreWeights",
    "score_candidate",
    "uniqueness",
]

#: Evidence strings considered per candidate (lowest addresses first).
MAX_EVIDENCE_STRINGS = 4096
#: Referencing functions counted per string.
MAX_REFS_COUNTED = 65536
#: Largest value of any :class:`ScoreWeights` factor.
MAX_FACTOR = 8.0

_MESSAGE_KINDS = frozenset({Kind.LOG_PREFIX, Kind.ASSERT})


@dataclass(frozen=True)
class ScoreWeights:
    """Tunable factors of :func:`score_candidate` (see the module docstring)."""

    shared_exponent: float = 1.0
    invalid_name_factor: float = 0.5
    library_name_factor: float = 0.5
    name_log_factor: float = 1.6
    message_log_factor: float = 1.15
    path_log_factor: float = 1.0
    expression_arg_factor: float = 0.1
    data_ref_factor: float = 0.85

    def __post_init__(self) -> None:
        for field_name in (
            "shared_exponent",
            "invalid_name_factor",
            "library_name_factor",
            "name_log_factor",
            "message_log_factor",
            "path_log_factor",
            "expression_arg_factor",
            "data_ref_factor",
        ):
            value = getattr(self, field_name)
            if not _finite(value):
                raise ValueError(f"{field_name} must be a finite number")
            if not 0 <= value <= MAX_FACTOR:
                raise ValueError(f"{field_name} must be between 0 and {MAX_FACTOR:g}")
            object.__setattr__(self, field_name, float(value))

    def log_factor(self, kind: Optional[Kind]) -> float:
        """Factor for a string of ``kind`` passed to a log function.

        The full ``name_log_factor`` applies when the string *is* the name
        (``IDENTIFIER``, ``QUALIFIED_NAME``, or an unknown kind); messages
        that merely contain the name get ``message_log_factor`` and paths
        ``path_log_factor``.
        """
        if kind in _MESSAGE_KINDS:
            return self.message_log_factor
        if kind is Kind.FILE_PATH:
            return self.path_log_factor
        return self.name_log_factor

    def value_arg_factor(self, kind: Optional[Kind]) -> float:
        """Factor for a string that fills a conversion of a format string outside its name slots.

        Such an argument is data printed by the call (``"user_table"`` in
        ``"SELECT * FROM %s"``), not the caller's name, so names get no bonus
        (1.0); a message still gets ``message_log_factor`` (never more) and a
        path ``path_log_factor``.
        """
        if kind in _MESSAGE_KINDS:
            return min(self.message_log_factor, self.log_factor(kind))
        if kind is Kind.FILE_PATH:
            return self.path_log_factor
        return 1.0

    def name_arg_factor(self, kind: Optional[Kind]) -> float:
        """Factor for a string passed as the function-name argument of a call.

        A name (``IDENTIFIER``, ``QUALIFIED_NAME``) in that position is
        ``__func__`` itself and gets the full ``name_log_factor`` whatever its
        kind; anything else gets the plain :meth:`log_factor`.
        """
        if kind in (Kind.IDENTIFIER, Kind.QUALIFIED_NAME, None):
            return self.name_log_factor
        return self.log_factor(kind)


DEFAULT_WEIGHTS = ScoreWeights()


def uniqueness(referencing_functions: int, exponent: float = 1.0) -> float:
    """``1 / n ** exponent`` for ``n >= 1`` referencing functions, else 0."""
    if isinstance(referencing_functions, bool) or not isinstance(referencing_functions, int):
        return 0.0
    if referencing_functions < 1:
        return 0.0
    return 1.0 / (referencing_functions**exponent)


def _distinct_functions(refs: object) -> set[int]:
    if isinstance(refs, (str, bytes, bytearray)) or refs is None:
        return set()
    try:
        items = list(islice(iter(refs), MAX_REFS_COUNTED))  # type: ignore[call-overload]
    except TypeError:
        return set()
    return {item for item in items if _is_address(item)}


def _confidence_for(confidence: Union[float, Mapping[int, float]], address: int) -> float:
    if isinstance(confidence, Mapping):
        value = confidence.get(address, 0.0)
    else:
        value = confidence
    if not _finite(value):
        return 0.0
    if value <= 0:  # type: ignore[operator]
        return 0.0
    if value >= 1:  # type: ignore[operator]
        return 1.0
    return float(value)  # type: ignore[arg-type]


def _kind_for(kinds: Optional[Mapping[int, Kind]], address: int) -> Optional[Kind]:
    if not isinstance(kinds, Mapping):
        return None
    kind = kinds.get(address)
    return kind if isinstance(kind, Kind) else None


def _address_set(values: object) -> set[int]:
    if isinstance(values, (str, bytes, bytearray)) or values is None:
        return set()
    try:
        items = list(islice(iter(values), MAX_REFS_COUNTED))  # type: ignore[call-overload]
    except TypeError:
        return set()
    return {item for item in items if _is_address(item)}


def score_candidate(
    name: str,
    func_addr: int,
    string_refs: Mapping[int, Collection[int]],
    *,
    confidence: Union[float, Mapping[int, float]] = 1.0,
    kinds: Optional[Mapping[int, Kind]] = None,
    log_param_strings: Collection[int] = (),
    name_arg_strings: Collection[int] = (),
    expression_arg_strings: Collection[int] = (),
    data_ref_strings: Collection[int] = (),
    weights: ScoreWeights = DEFAULT_WEIGHTS,
    value_arg_strings: Collection[int] = (),
) -> float:
    """Score in ``[0, 1]`` for naming the function at ``func_addr`` ``name``.

    ``string_refs`` maps the address of each string that produced ``name``
    (the evidence) to the addresses of the functions that reference it;
    strings that ``func_addr`` does not reference are ignored. ``confidence``
    is the classifier confidence, either one value for all strings or a
    mapping per string address (missing strings count as 0). ``kinds`` gives
    the classification kind per string and selects the log bonus;
    ``log_param_strings`` lists the evidence strings that ``func_addr``
    passes directly as an argument to a logging function,
    ``name_arg_strings`` those it passes as the function-name argument
    (``__func__``) of such a call (:meth:`ScoreWeights.name_arg_factor`),
    ``expression_arg_strings`` those it passes as the expression of an
    assertion (``expression_arg_factor``, a penalty), ``value_arg_strings``
    those it passes as a value for a non-name conversion of a format string
    (:meth:`ScoreWeights.value_arg_factor`), and
    ``data_ref_strings`` those it reaches only through a data structure
    (``data_ref_factor``).

    Malformed input never raises: unusable values are ignored and the score
    is 0.0 when no evidence supports the pair. Scores are rounded to six
    decimal places so equal evidence always gives equal scores.
    """
    if not isinstance(name, str) or not name or not _is_address(func_addr):
        return 0.0
    if not isinstance(string_refs, Mapping):
        return 0.0
    if not isinstance(weights, ScoreWeights):
        weights = DEFAULT_WEIGHTS
    logged = _address_set(log_param_strings)
    named = _address_set(name_arg_strings)
    expressions = _address_set(expression_arg_strings)
    indirect = _address_set(data_ref_strings)
    values = _address_set(value_arg_strings)
    addresses = sorted(key for key in string_refs if _is_address(key))[:MAX_EVIDENCE_STRINGS]
    miss = 1.0
    supported = False
    for address in addresses:
        functions = _distinct_functions(string_refs[address])
        if func_addr not in functions:
            continue
        supported = True
        support = _confidence_for(confidence, address) * uniqueness(len(functions), weights.shared_exponent)
        if address in named:
            support *= weights.name_arg_factor(_kind_for(kinds, address))
        elif address in expressions:
            support *= weights.expression_arg_factor
        elif address in logged:
            support *= weights.log_factor(_kind_for(kinds, address))
        elif address in values:
            support *= weights.value_arg_factor(_kind_for(kinds, address))
        if address in indirect:
            support *= weights.data_ref_factor
        miss *= 1.0 - min(1.0, max(0.0, support))
    if not supported:
        return 0.0
    score = 1.0 - miss
    if not is_valid_function_name(name):
        score *= weights.invalid_name_factor
    if is_common_library_function(name):
        score *= weights.library_name_factor
    return round(min(1.0, max(0.0, score)), 6)
