"""Plain data models exchanged between the Binary Ninja adapter and the core."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from functools import cached_property
from typing import Optional

from .checks import is_address as _is_address
from .checks import is_unit_interval
from .classifiers import Kind
from .resolver import DEFAULT_MARGIN, DEFAULT_MAX_CLAIMANTS, DEFAULT_THRESHOLD, Rejection, RenameAction
from .sanitizer import DEFAULT_NAME_LENGTH, MAX_NAME_LENGTH, MIN_NAME_LIMIT
from .scorer import DEFAULT_WEIGHTS, ScoreWeights

__all__ = [
    "DEFAULT_MAX_REFS_PER_STRING",
    "DEFAULT_MAX_STRINGS",
    "DEFAULT_MAX_STRING_LENGTH",
    "MAX_EXCERPT_CHARS",
    "Candidate",
    "Evidence",
    "FunctionRecord",
    "LoggerInfo",
    "NamingOptions",
    "NamingPlan",
    "StringDiagnostic",
    "StringRecord",
]

DEFAULT_MAX_STRINGS = 200_000
DEFAULT_MAX_STRING_LENGTH = 1024
DEFAULT_MAX_REFS_PER_STRING = 64
#: Characters of a string kept in :class:`Evidence` for reports.
MAX_EXCERPT_CHARS = 200

MAX_STRINGS_LIMIT = 10_000_000
MAX_STRING_LENGTH_LIMIT = 65536
MAX_REFS_PER_STRING_LIMIT = 4096
MAX_CLAIMANTS_LIMIT = 1_000_000


def _addresses(values: Iterable[int], what: str) -> tuple[int, ...]:
    if isinstance(values, (str, bytes)):
        raise TypeError(f"{what} must be a collection of addresses")
    result = set()
    for value in values:
        if not _is_address(value):
            raise ValueError(f"{what} contains an invalid address: {value!r:.40}")
        result.add(value)
    return tuple(sorted(result))


@dataclass(frozen=True)
class StringRecord:
    """A string in the binary and the functions that reference it.

    ``ref_functions`` are the start addresses of the functions that reference
    the string (by code, or through a data structure); ``log_call_functions``
    those that pass it directly as an argument to a logging function,
    ``name_arg_functions`` those that pass it as the function-name argument
    (``__func__``) of a logging or assertion call, and
    ``expression_arg_functions`` those that pass it as the expression of an
    assertion. ``data_ref_functions`` reach the string only through a data
    structure; ``source_location`` is true when that structure was
    recognised as a ``std::source_location`` record (so the string is
    certainly the function name). ``format_value_functions`` pass it to a
    logging function only as a value for a format string, outside its
    function-name slots. ``complete`` is false when ``text`` may be
    cut short. Every address tuple is stored sorted, without duplicates and
    restricted to ``ref_functions``.
    """

    address: int
    text: str
    ref_functions: tuple[int, ...] = ()
    log_call_functions: tuple[int, ...] = ()
    complete: bool = True
    name_arg_functions: tuple[int, ...] = ()
    expression_arg_functions: tuple[int, ...] = ()
    data_ref_functions: tuple[int, ...] = ()
    source_location: bool = False
    format_value_functions: tuple[int, ...] = ()

    def __post_init__(self) -> None:
        if not _is_address(self.address):
            raise ValueError("address must be an integer in [0, 2**64)")
        if not isinstance(self.text, str):
            raise TypeError("text must be a str")
        refs = _addresses(self.ref_functions, "ref_functions")
        known = set(refs)
        object.__setattr__(self, "ref_functions", refs)
        for name in (
            "log_call_functions",
            "name_arg_functions",
            "expression_arg_functions",
            "data_ref_functions",
            "format_value_functions",
        ):
            values = _addresses(getattr(self, name), name)
            object.__setattr__(self, name, tuple(a for a in values if a in known))
        object.__setattr__(self, "complete", bool(self.complete))
        object.__setattr__(self, "source_location", bool(self.source_location))


@dataclass(frozen=True)
class FunctionRecord:
    """A function's start address, current name and whether that name is automatic."""

    address: int
    name: str
    auto: bool = True

    def __post_init__(self) -> None:
        if not _is_address(self.address):
            raise ValueError("address must be an integer in [0, 2**64)")
        if not isinstance(self.name, str):
            raise TypeError("name must be a str")
        object.__setattr__(self, "auto", bool(self.auto))


@dataclass(frozen=True)
class Evidence:
    """One string supporting one candidate name.

    ``role`` is how the function passes the string to a logging or assertion
    call (a :mod:`.callsites` role, ``""`` for none); ``log_call`` is true
    for any role. ``via_data`` is true when the function reaches the string
    only through a data structure. ``text`` is the whole string (``excerpt``
    is cut for reports) and ``full_name`` the name before it was shortened to
    the length limit (``""`` when it was not shortened).
    """

    string_address: int
    excerpt: str
    kind: Kind
    confidence: float
    log_call: bool
    shared_by: int
    role: str = ""
    via_data: bool = False
    text: str = ""
    full_name: str = ""


@dataclass(frozen=True)
class Candidate:
    """A scored proposal to call the function at ``address`` ``name``."""

    address: int
    name: str
    score: float
    evidence: tuple[Evidence, ...]

    @property
    def best_evidence(self) -> Optional[Evidence]:
        if not self.evidence:
            return None
        return max(self.evidence, key=lambda item: (item.confidence / max(item.shared_by, 1), -item.string_address))


def _check_int(value: object, what: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{what} must be an integer")
    if not low <= value <= high:
        raise ValueError(f"{what} must be between {low} and {high}")
    return value


@dataclass(frozen=True)
class NamingOptions:
    """Everything that controls one naming run (validated on construction)."""

    threshold: float = DEFAULT_THRESHOLD
    kinds: frozenset[Kind] = frozenset(Kind)
    keep_scope: bool = True
    detect_log_calls: bool = True
    extra_log_functions: tuple[str, ...] = ()
    add_comments: bool = True
    max_strings: int = DEFAULT_MAX_STRINGS
    max_string_length: int = DEFAULT_MAX_STRING_LENGTH
    max_refs_per_string: int = DEFAULT_MAX_REFS_PER_STRING
    margin: float = DEFAULT_MARGIN
    max_claimants: int = DEFAULT_MAX_CLAIMANTS
    weights: ScoreWeights = field(default=DEFAULT_WEIGHTS)
    max_name_length: int = DEFAULT_NAME_LENGTH
    infer_log_functions: bool = True
    follow_data_refs: bool = True
    add_tags: bool = True

    def __post_init__(self) -> None:
        threshold = self.threshold
        if isinstance(threshold, bool) or not isinstance(threshold, (int, float)):
            raise TypeError("threshold must be a number")
        if not is_unit_interval(threshold):
            raise ValueError("threshold must be a finite number in [0, 1]")
        object.__setattr__(self, "threshold", float(threshold))
        if isinstance(self.kinds, (str, bytes)):
            raise TypeError("kinds must be a collection of Kind values")
        kinds = frozenset(self.kinds)
        if not all(isinstance(kind, Kind) for kind in kinds):
            raise TypeError("kinds must contain only Kind values")
        object.__setattr__(self, "kinds", kinds)
        if isinstance(self.extra_log_functions, (str, bytes)):
            raise TypeError("extra_log_functions must be a collection of names")
        extra = tuple(self.extra_log_functions)
        if not all(isinstance(item, str) for item in extra):
            raise TypeError("extra_log_functions must contain only strings")
        object.__setattr__(self, "extra_log_functions", extra)
        for name in ("keep_scope", "detect_log_calls", "add_comments", "infer_log_functions", "follow_data_refs", "add_tags"):
            object.__setattr__(self, name, bool(getattr(self, name)))
        _check_int(self.max_name_length, "max_name_length", MIN_NAME_LIMIT, MAX_NAME_LENGTH)
        _check_int(self.max_strings, "max_strings", 1, MAX_STRINGS_LIMIT)
        _check_int(self.max_string_length, "max_string_length", 16, MAX_STRING_LENGTH_LIMIT)
        _check_int(self.max_refs_per_string, "max_refs_per_string", 1, MAX_REFS_PER_STRING_LIMIT)
        _check_int(self.max_claimants, "max_claimants", 1, MAX_CLAIMANTS_LIMIT)
        margin = self.margin
        if isinstance(margin, bool) or not isinstance(margin, (int, float)):
            raise TypeError("margin must be a number")
        if not is_unit_interval(margin):
            raise ValueError("margin must be a finite number in [0, 1]")
        object.__setattr__(self, "margin", float(margin))
        if not isinstance(self.weights, ScoreWeights):
            raise TypeError("weights must be a ScoreWeights")


@dataclass(frozen=True)
class StringDiagnostic:
    """One string referenced by a function and what became of it (for the Explain report)."""

    address: int
    text: str
    status: str
    used: bool = False
    via_data: bool = False


@dataclass(frozen=True)
class LoggerInfo:
    """A logging function found without its name (see :class:`.callsites.InferredLogger`)."""

    address: int
    name: str
    callers: int
    description: str


@dataclass(frozen=True)
class NamingPlan:
    """Outcome of :func:`.engine.plan_names`: renames plus everything needed to explain them.

    ``inferred_loggers`` lists the logging functions recognised from how
    they are called (filled in by the adapter); ``function_names`` holds the
    current name of every function that has a candidate. ``renamed`` lists
    the ``(address, new_name)`` renames applied from this plan since it was
    computed (see :meth:`after_renames`). ``candidates_not_considered`` counts
    the candidates beyond :data:`.resolver.MAX_CANDIDATES` that the resolver
    did not examine (``truncated`` is set when it is not zero).

    The lookups (:meth:`candidate`, :meth:`action_for`, :meth:`name_of`,
    :meth:`candidates_for`, :meth:`rejections_for`, :meth:`renamed_name`)
    use indexes built on first use, so a report or an apply over a large plan
    stays linear. They are not fields: equality, hashing and ``replace()``
    (which builds a new plan with fresh indexes) are unaffected.
    """

    actions: tuple[RenameAction, ...] = ()
    candidates: tuple[Candidate, ...] = ()
    rejected: tuple[Rejection, ...] = ()
    strings_total: int = 0
    strings_scanned: int = 0
    strings_used: int = 0
    truncated: bool = False
    cancelled: bool = False
    inferred_loggers: tuple[LoggerInfo, ...] = ()
    function_names: tuple[tuple[int, str], ...] = ()
    renamed: tuple[tuple[int, str], ...] = ()
    candidates_not_considered: int = 0

    def after_renames(self, applied: Iterable[RenameAction]) -> NamingPlan:
        """This plan once the ``applied`` actions (some of its own) took effect.

        The applied actions are dropped, their functions carry the new name in
        ``function_names`` and the names are recorded in ``renamed`` (taken).
        The remaining actions stay valid without planning again: each name
        goes to one function only, and every rename is checked against the
        binary again before it is applied. Actions that are not part of this
        plan are ignored; the plan is returned unchanged when none is left.
        """
        planned = set(self.actions)
        done: dict[int, str] = {}
        for action in applied:
            if isinstance(action, RenameAction) and action in planned:
                done[action.address] = action.new_name
        if not done:
            return self
        names = dict(self.function_names)
        names.update(done)
        return replace(
            self,
            actions=tuple(action for action in self.actions if action.address not in done),
            function_names=tuple(sorted(names.items())),
            renamed=self.renamed + tuple(sorted(done.items())),
        )

    # Indexes (first match wins, as in a scan in order). cached_property stores them in the
    # instance __dict__, which a frozen dataclass without slots allows.

    @cached_property
    def _candidate_index(self) -> dict[tuple[int, str], Candidate]:
        index: dict[tuple[int, str], Candidate] = {}
        for candidate in self.candidates:
            index.setdefault((candidate.address, candidate.name), candidate)
        return index

    @cached_property
    def _action_index(self) -> dict[int, RenameAction]:
        index: dict[int, RenameAction] = {}
        for action in self.actions:
            index.setdefault(action.address, action)
        return index

    @cached_property
    def _name_index(self) -> dict[int, str]:
        index: dict[int, str] = {}
        for start, name in self.function_names:
            index.setdefault(start, name)
        for action in self.actions:
            if action.old_name is not None:
                index.setdefault(action.address, action.old_name)
        return index

    @cached_property
    def _candidates_by_address(self) -> dict[int, tuple[Candidate, ...]]:
        grouped: dict[int, list[Candidate]] = {}
        for candidate in self.candidates:
            grouped.setdefault(candidate.address, []).append(candidate)
        return {
            address: tuple(sorted(found, key=lambda candidate: (-candidate.score, candidate.name)))
            for address, found in grouped.items()
        }

    @cached_property
    def _rejections_by_address(self) -> dict[Optional[int], tuple[Rejection, ...]]:
        grouped: dict[Optional[int], list[Rejection]] = {}
        for item in self.rejected:
            grouped.setdefault(item.address, []).append(item)
        return {address: tuple(found) for address, found in grouped.items()}

    @cached_property
    def _renamed_index(self) -> dict[int, str]:
        return dict(self.renamed)  # the last rename of a function wins

    def name_of(self, address: Optional[int]) -> str:
        """Current name of the function at ``address`` (``""`` when unknown)."""
        if address is None:
            return ""
        try:
            return self._name_index.get(address, "")
        except TypeError:  # unhashable: matches nothing
            return ""

    def action_for(self, address: int) -> Optional[RenameAction]:
        try:
            return self._action_index.get(address)
        except TypeError:
            return None

    def candidates_for(self, address: int) -> tuple[Candidate, ...]:
        """The candidates for the function at ``address``, highest score first (then by name)."""
        try:
            return self._candidates_by_address.get(address, ())
        except TypeError:
            return ()

    def candidate(self, address: int, name: str) -> Optional[Candidate]:
        try:
            return self._candidate_index.get((address, name))
        except TypeError:
            return None

    def rejections_for(self, address: int) -> tuple[Rejection, ...]:
        try:
            return self._rejections_by_address.get(address, ())
        except TypeError:
            return ()

    def renamed_name(self, address: Optional[int]) -> Optional[str]:
        """The name the function at ``address`` was renamed to from this plan (None when it was not)."""
        try:
            return self._renamed_index.get(address)  # type: ignore[arg-type]
        except TypeError:
            return None

    def rejection_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for item in self.rejected:
            counts[item.reason] = counts.get(item.reason, 0) + 1
        return counts
