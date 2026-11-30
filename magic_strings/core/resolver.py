"""Turn scored (function, name) candidates into a conflict-free set of renames.

Rules, applied in this order:

1. Candidates that are malformed, whose name is not a valid function name or
   looks like an auto-generated placeholder, or whose score is below the
   threshold are dropped.
2. A name claimed (above the threshold) by more than ``max_claimants``
   different functions is treated as a module or class tag
   (``"OutlineResolver: ..."`` in many functions) and is not assigned.
3. Functions that already have a real name (not a placeholder such as
   ``sub_401000``) or that are explicitly locked are never renamed.
4. Duplicate (function, name) pairs keep their highest score.
5. Names that already exist (other function names, reserved symbol names)
   are never assigned again.
6. The remaining candidates are taken greedily by descending score: each
   function gets at most one name and each name goes to at most one
   function (the highest score wins). When several functions claim the
   same name with the same score, the claimants that have another name they
   could still win, scoring within ``margin`` of this one (or as well when
   the margin rule is off), step aside. If exactly one claimant is left it
   gets the name and the others (``tie``) go on to their alternatives, so a
   function that inlined another one's logging keeps its own name while the
   inlined function gets the shared one. If several are left but exactly one
   of them never had another name (the others lost theirs, typically by
   stepping aside in an earlier tie), that one gets the name; otherwise the
   name is ambiguous and nobody gets it. When a function has another name it could win whose
   score is within ``margin`` of the best one (typical of functions that
   return one of many enum names), the function is left alone. A function
   whose best name is lost to another function may still get its next best
   name.

The result does not depend on the order of the input.
"""

from __future__ import annotations

from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass
from itertools import islice
from typing import Optional

from .checks import is_address as _is_address
from .checks import is_unit_interval as _is_score
from .sanitizer import is_placeholder_name, is_valid_function_name

__all__ = [
    "DEFAULT_MARGIN",
    "DEFAULT_MAX_CLAIMANTS",
    "DEFAULT_THRESHOLD",
    "MAX_CANDIDATES",
    "REASONS",
    "REASON_ALREADY_NAMED",
    "REASON_AMBIGUOUS",
    "REASON_BELOW_THRESHOLD",
    "REASON_COMPETING",
    "REASON_CONFLICT",
    "REASON_DUPLICATE",
    "REASON_INVALID",
    "REASON_INVALID_NAME",
    "REASON_LIMIT",
    "REASON_NAME_TAKEN",
    "REASON_SHARED",
    "REASON_SUPERSEDED",
    "REASON_TIE",
    "Rejection",
    "RenameAction",
    "Resolution",
    "resolve",
    "resolve_names",
]

DEFAULT_THRESHOLD = 0.5
#: A function whose second best name scores within this of its best name is left alone.
DEFAULT_MARGIN = 0.05
#: Names claimed by more functions than this are treated as module or class tags.
DEFAULT_MAX_CLAIMANTS = 2
#: Candidates examined per call; any beyond this are rejected with REASON_LIMIT.
MAX_CANDIDATES = 1_000_000

REASON_INVALID = "invalid"
REASON_INVALID_NAME = "invalid-name"
REASON_BELOW_THRESHOLD = "below-threshold"
REASON_ALREADY_NAMED = "already-named"
REASON_DUPLICATE = "duplicate"
REASON_NAME_TAKEN = "name-taken"
REASON_SHARED = "shared-name"
REASON_CONFLICT = "conflict"
REASON_AMBIGUOUS = "ambiguous"
REASON_COMPETING = "competing-names"
REASON_SUPERSEDED = "superseded"
REASON_TIE = "tie"
REASON_LIMIT = "limit"

#: Every rejection reason with a short explanation, in report order.
REASONS: tuple[tuple[str, str], ...] = (
    (REASON_CONFLICT, "another function has a higher score for this name"),
    (REASON_TIE, "another function has the same score for this name and no other name to fall back on"),
    (REASON_AMBIGUOUS, "several functions have the same score for this name"),
    (REASON_COMPETING, "another name fits this function about as well"),
    (REASON_SHARED, "too many functions claim this name (probably a module or class tag)"),
    (REASON_SUPERSEDED, "the function got a name with a higher score"),
    (REASON_NAME_TAKEN, "the name already exists in the binary"),
    (REASON_ALREADY_NAMED, "the function already has a name"),
    (REASON_BELOW_THRESHOLD, "the score is below the threshold"),
    (REASON_DUPLICATE, "the same candidate appeared again with a lower or equal score"),
    (REASON_INVALID_NAME, "not a valid function name"),
    (REASON_INVALID, "malformed candidate"),
    (REASON_LIMIT, "too many candidates or renames"),
)


@dataclass(frozen=True)
class RenameAction:
    """Rename the function at ``address`` from ``old_name`` (if known) to ``new_name``."""

    address: int
    new_name: str
    score: float
    old_name: Optional[str] = None


@dataclass(frozen=True)
class Rejection:
    """A candidate that was not turned into a :class:`RenameAction`.

    ``address`` is None for malformed candidates; ``winner`` is the address
    that won the name for ``conflict`` and ``tie`` rejections.
    """

    address: Optional[int]
    name: str
    score: float
    reason: str
    winner: Optional[int] = None


@dataclass(frozen=True)
class Resolution:
    actions: tuple[RenameAction, ...]
    rejected: tuple[Rejection, ...]


def _check_threshold(threshold: object) -> float:
    if isinstance(threshold, bool) or not isinstance(threshold, (int, float)):
        raise TypeError("threshold must be a number")
    if not _is_score(threshold):
        raise ValueError("threshold must be a finite number in [0, 1]")
    return float(threshold)


def _parse(item: object) -> Optional[tuple[int, str, float]]:
    if not isinstance(item, (tuple, list)) or len(item) != 3:
        return None
    address, name, score = item
    if not _is_address(address) or not isinstance(name, str) or not _is_score(score):
        return None
    return address, name, float(score)


def _clean_names(existing_names: object) -> dict[int, str]:
    if not isinstance(existing_names, Mapping):
        return {}
    return {
        address: name
        for address, name in existing_names.items()
        if _is_address(address) and isinstance(name, str)
    }


def _string_set(values: object) -> set[str]:
    if values is None or isinstance(values, (str, bytes, bytearray)):
        return set()
    try:
        return {value for value in values if isinstance(value, str)}  # type: ignore[union-attr]
    except TypeError:
        return set()


def _address_set(values: object) -> set[int]:
    if values is None or isinstance(values, (str, bytes, bytearray)):
        return set()
    try:
        return {value for value in values if _is_address(value)}  # type: ignore[union-attr]
    except TypeError:
        return set()


def _describe(item: object) -> tuple[Optional[int], str, float]:
    if isinstance(item, (tuple, list)) and len(item) == 3:
        address, name, score = item
        return (
            address if _is_address(address) else None,
            name if isinstance(name, str) else repr(name)[:80],
            float(score) if _is_score(score) else 0.0,
        )
    return None, repr(item)[:80], 0.0


def _check_margin(margin: object) -> Optional[float]:
    if margin is None:
        return None
    if isinstance(margin, bool) or not isinstance(margin, (int, float)):
        raise TypeError("margin must be a number or None")
    if not _is_score(margin):
        raise ValueError("margin must be a finite number in [0, 1]")
    return float(margin)


def _check_count(value: object, what: str, minimum: int) -> Optional[int]:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ValueError(f"{what} must be an integer >= {minimum} or None")
    return value


def resolve(
    candidates: Iterable[tuple[int, str, float]],
    existing_names: Optional[Mapping[int, str]] = None,
    *,
    threshold: float = DEFAULT_THRESHOLD,
    reserved_names: Collection[str] = (),
    locked: Collection[int] = (),
    max_actions: Optional[int] = None,
    margin: Optional[float] = DEFAULT_MARGIN,
    max_claimants: Optional[int] = DEFAULT_MAX_CLAIMANTS,
) -> Resolution:
    """Resolve ``(address, name, score)`` candidates (see the module docstring).

    ``existing_names`` maps function addresses to their current names;
    functions missing from it count as unnamed. ``reserved_names`` are other
    names already present in the binary (symbols, imports). ``locked``
    addresses are never renamed. ``max_actions`` caps the number of renames.
    ``margin=None`` disables the competing-names rule and
    ``max_claimants=None`` the shared-name rule.
    """
    limit = _check_threshold(threshold)
    max_actions = _check_count(max_actions, "max_actions", 0)
    window = _check_margin(margin)
    claimant_limit = _check_count(max_claimants, "max_claimants", 1)
    names = _clean_names(existing_names)
    frozen = _address_set(locked)
    taken = _string_set(reserved_names) | set(names.values())
    rejected: list[Rejection] = []

    best: dict[tuple[int, str], float] = {}
    claimants: dict[str, set[int]] = {}
    iterator = iter(candidates)
    for item in islice(iterator, MAX_CANDIDATES):
        parsed = _parse(item)
        if parsed is None:
            address, name, score = _describe(item)
            rejected.append(Rejection(address, name, score, REASON_INVALID))
            continue
        address, name, score = parsed
        if not is_valid_function_name(name) or is_placeholder_name(name):
            rejected.append(Rejection(address, name, score, REASON_INVALID_NAME))
            continue
        if score < limit:
            rejected.append(Rejection(address, name, score, REASON_BELOW_THRESHOLD))
            continue
        # Named functions count as claimants too: their strings show that the name is shared.
        claimants.setdefault(name, set()).add(address)
        current = names.get(address)
        if address in frozen or (current is not None and not is_placeholder_name(current)):
            rejected.append(Rejection(address, name, score, REASON_ALREADY_NAMED))
            continue
        key = (address, name)
        previous = best.get(key)
        if previous is not None:
            rejected.append(Rejection(address, name, min(previous, score), REASON_DUPLICATE))
            if score <= previous:
                continue
        best[key] = score
    overflow = sum(1 for _ in islice(iterator, MAX_CANDIDATES))
    if overflow:
        rejected.append(Rejection(None, f"{overflow} more candidate(s)", 0.0, REASON_LIMIT))

    shared = {
        name for name, addresses in claimants.items() if claimant_limit is not None and len(addresses) > claimant_limit
    }
    claims: dict[tuple[str, float], set[int]] = {}
    top_score: dict[str, float] = {}
    by_address: dict[int, list[tuple[str, float]]] = {}
    for (address, name), score in best.items():
        claims.setdefault((name, score), set()).add(address)
        top_score[name] = max(score, top_score.get(name, 0.0))
        by_address.setdefault(address, []).append((name, score))

    order = sorted(best.items(), key=lambda entry: (-entry[1], entry[0][0], entry[0][1]))
    assigned: dict[int, str] = {}
    owners: dict[str, int] = {}
    ambiguous: set[str] = set()
    # Tied names given to the one claimant without an alternative (assigned when its turn comes).
    preferred: dict[str, int] = {}
    undecided: set[int] = set()
    actions: list[RenameAction] = []

    def alternatives(address: int, name: str, score: float) -> list[str]:
        """The other names ``address`` could still win that score within the margin of ``score``."""
        floor = score - (window if window is not None else 0.0)
        return [
            other
            for other, other_score in by_address[address]
            if other != name
            and other_score >= floor
            and other_score >= top_score[other]
            and other not in taken
            and other not in shared
            and other not in owners
            and other not in ambiguous
            and preferred.get(other, address) == address
        ]

    def ever_had_alternative(address: int, name: str, score: float) -> bool:
        """True when ``address`` had another name within the margin before any name was handed out."""
        floor = score - (window if window is not None else 0.0)
        return any(
            other != name
            and other_score >= floor
            and other_score >= top_score[other]
            and other not in taken
            and other not in shared
            for other, other_score in by_address[address]
        )

    def break_tie(name: str, score: float) -> Optional[int]:
        """The claimant without an alternative among several with the same ``score``, or None (ambiguous).

        When several have none left, the one that never had another name it
        could win wins over those whose alternative they can no longer win
        (typically given to the sole claimant of an earlier tie they stepped
        aside in): it is the function the name belongs to, the others inlined
        its logging. The test uses only the scores, never the order of the
        assignments, so the result still does not depend on addresses.
        """
        pending = sorted(other for other in claims[(name, score)] if other not in assigned and other not in undecided)
        without = [other for other in pending if not alternatives(other, name, score)]
        if len(without) > 1:
            only = [other for other in without if not ever_had_alternative(other, name, score)]
            if len(only) == 1:
                return only[0]
        return without[0] if len(without) == 1 else None

    for (address, name), score in order:
        if address in assigned:
            rejected.append(Rejection(address, name, score, REASON_SUPERSEDED))
            continue
        if address in undecided:
            rejected.append(Rejection(address, name, score, REASON_COMPETING))
            continue
        if name in taken:
            rejected.append(Rejection(address, name, score, REASON_NAME_TAKEN))
            continue
        if name in shared:
            rejected.append(Rejection(address, name, score, REASON_SHARED))
            continue
        if name in owners:
            owner = owners[name]
            tied = preferred.get(name) == owner and best[(owner, name)] == score
            rejected.append(Rejection(address, name, score, REASON_TIE if tied else REASON_CONFLICT, owner))
            continue
        if name in ambiguous:
            rejected.append(Rejection(address, name, score, REASON_AMBIGUOUS))
            continue
        rivals = [other for other in claims[(name, score)] if other != address and other not in assigned]
        if name not in preferred and any(other not in undecided for other in rivals):
            chosen = break_tie(name, score)
            if chosen is None:
                ambiguous.add(name)
                rejected.append(Rejection(address, name, score, REASON_AMBIGUOUS))
                continue
            preferred[name] = chosen
        if preferred.get(name, address) != address:
            rejected.append(Rejection(address, name, score, REASON_TIE, preferred[name]))
            continue
        # Another name this function could still win, scoring nearly as well?
        if window is not None and alternatives(address, name, score):
            undecided.add(address)
            rejected.append(Rejection(address, name, score, REASON_COMPETING))
            continue
        if max_actions is not None and len(actions) >= max_actions:
            rejected.append(Rejection(address, name, score, REASON_LIMIT))
            continue
        assigned[address] = name
        owners[name] = address
        actions.append(RenameAction(address, name, score, names.get(address)))

    actions.sort(key=lambda action: action.address)
    rejected.sort(
        key=lambda item: (item.address is None, item.address or 0, item.name, item.reason, -item.score)
    )
    return Resolution(tuple(actions), tuple(rejected))


def resolve_names(
    candidates: Iterable[tuple[int, str, float]],
    existing_names: Optional[Mapping[int, str]],
    *,
    threshold: float = DEFAULT_THRESHOLD,
    reserved_names: Collection[str] = (),
    locked: Collection[int] = (),
    max_actions: Optional[int] = None,
    margin: Optional[float] = DEFAULT_MARGIN,
    max_claimants: Optional[int] = DEFAULT_MAX_CLAIMANTS,
) -> list[RenameAction]:
    """The renames chosen by :func:`resolve`, sorted by address."""
    return list(
        resolve(
            candidates,
            existing_names,
            threshold=threshold,
            reserved_names=reserved_names,
            locked=locked,
            max_actions=max_actions,
            margin=margin,
            max_claimants=max_claimants,
        ).actions
    )
