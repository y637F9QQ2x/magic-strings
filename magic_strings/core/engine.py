"""The naming pipeline: classify strings, score candidates, resolve conflicts.

This module only works on the plain records of :mod:`.models`; the Binary
Ninja adapter fills those in from a view and applies the resulting plan.
"""

from __future__ import annotations

from collections.abc import Callable, Collection, Iterable
from typing import Optional

from .callsites import ROLE_EXPRESSION, ROLE_LOG, ROLE_NAME, ROLE_VALUE
from .classifiers import Classification, classify_all, classify_string, rejection_reason
from .models import (
    MAX_EXCERPT_CHARS,
    Candidate,
    Evidence,
    FunctionRecord,
    NamingOptions,
    NamingPlan,
    StringRecord,
)
from .resolver import MAX_CANDIDATES, resolve
from .sanitizer import (
    MAX_NAME_LENGTH,
    has_letter,
    is_objc_method_name,
    is_valid_function_name,
    sanitize_name,
    sanitize_qualified_name,
)
from .scorer import MAX_EVIDENCE_STRINGS, score_candidate

__all__ = [
    "CANCEL_CHECK_INTERVAL",
    "MAX_EVIDENCE",
    "MAX_PAIRS",
    "build_name",
    "classify_all_for_naming",
    "classify_for_naming",
    "diagnose_string",
    "plan_names",
]

#: Most (function, name) pairs collected in one run; further pairs are dropped.
MAX_PAIRS = 2_000_000
#: Most evidence items kept in one run (over all pairs); further items are dropped. Each pair keeps
#: at most :data:`.scorer.MAX_EVIDENCE_STRINGS` items, the only ones its score is computed from.
MAX_EVIDENCE = 4_000_000
#: ``should_cancel`` is polled every this many strings (and scored pairs).
CANCEL_CHECK_INTERVAL = 256
PROGRESS_INTERVAL = 1024

_DEFAULT_OPTIONS = NamingOptions()


def build_name(classification: Classification, *, keep_scope: bool = True, max_length: int = MAX_NAME_LENGTH) -> str:
    """The function name for a classification, or ``""`` when none is usable.

    Plain names go through :func:`.sanitizer.sanitize_name`, ``::``-qualified
    names through :func:`.sanitizer.sanitize_qualified_name` (which drops
    outer scopes to fit ``max_length``); Objective-C method names are kept
    as they are when they fit. Names without a letter are rejected.
    """
    raw = classification.extracted_name
    if is_objc_method_name(raw):
        return raw if len(raw) <= max_length else ""
    if "::" in raw:
        name = sanitize_qualified_name(raw, keep_scope=keep_scope, max_length=max_length)
    else:
        name = sanitize_name(raw, max_length=max_length)
    if not name or not has_letter(name) or not is_valid_function_name(name):
        return ""
    return name


def _named(classification: Classification, opts: NamingOptions) -> Optional[tuple[Classification, str, str]]:
    name = build_name(classification, keep_scope=opts.keep_scope, max_length=opts.max_name_length)
    if not name:
        return None
    full = ""
    if opts.max_name_length < MAX_NAME_LENGTH:
        unlimited = build_name(classification, keep_scope=opts.keep_scope)
        if unlimited and unlimited != name:
            full = unlimited
    return classification, name, full


def classify_for_naming(
    text: object, options: Optional[NamingOptions] = None, *, complete: bool = True
) -> Optional[tuple[Classification, str]]:
    """Classify ``text`` with the enabled kinds and build its function name."""
    opts = options if options is not None else _DEFAULT_OPTIONS
    if not isinstance(text, str) or not opts.kinds:
        return None
    result = classify_string(text, complete=complete, kinds=opts.kinds)
    if result is None:
        return None
    named = _named(result, opts)
    if named is None:
        return None
    return named[0], named[1]


def classify_all_for_naming(
    text: object, options: Optional[NamingOptions] = None, *, complete: bool = True
) -> tuple[tuple[Classification, str, str], ...]:
    """Every ``(classification, name, full_name)`` that ``text`` offers (most confident first).

    ``full_name`` is the name before it was shortened to
    ``options.max_name_length`` (``""`` when it was not shortened). Two
    classifications that give the same name keep the more confident one.
    """
    opts = options if options is not None else _DEFAULT_OPTIONS
    if not isinstance(text, str) or not opts.kinds:
        return ()
    found: list[tuple[Classification, str, str]] = []
    seen: set[str] = set()
    for classification in classify_all(text, complete=complete, kinds=opts.kinds):
        named = _named(classification, opts)
        if named is None or named[1] in seen:
            continue
        seen.add(named[1])
        found.append(named)
    return tuple(found)


def diagnose_string(text: object, options: Optional[NamingOptions] = None, *, complete: bool = True) -> str:
    """Why ``text`` does or does not give a name under ``options`` (one line, for the Explain report)."""
    opts = options if options is not None else _DEFAULT_OPTIONS
    if not isinstance(text, str):
        return "not a string"
    found = classify_all_for_naming(text, opts, complete=complete)
    if found:
        classification, name, full = found[0]
        line = f"{classification.kind.value}: {name} (confidence {classification.confidence:.2f})"
        if full:
            line += f", shortened from {full}"
        if len(found) > 1:
            line += "; also " + ", ".join(item[1] for item in found[1:4])
        return line
    anywhere = classify_string(text, complete=complete)
    if anywhere is not None and anywhere.kind not in opts.kinds:
        return f"{anywhere.kind.value} strings are disabled in the settings (String kinds)"
    if anywhere is not None:
        return f"the name {anywhere.extracted_name[:80]} cannot be used as a function name"
    return rejection_reason(text, complete=complete)


def plan_names(
    strings: Iterable[StringRecord],
    functions: Iterable[FunctionRecord] = (),
    options: Optional[NamingOptions] = None,
    *,
    reserved_names: Collection[str] = (),
    should_cancel: Optional[Callable[[], bool]] = None,
    progress: Optional[Callable[[int, int], None]] = None,
) -> NamingPlan:
    """Compute the renames for a set of strings.

    ``strings`` are processed in address order (duplicates by address keep
    the first record) and at most ``options.max_strings`` of them are used.
    ``functions`` supplies the current names of the referencing functions;
    a function whose record has ``auto=False`` (a user-defined name) is never
    renamed, and neither is one whose name is not a placeholder.
    ``reserved_names`` are names that already exist in the binary.
    ``progress(done, total)`` is called periodically; ``should_cancel()``
    returning true stops the run and yields a plan with ``cancelled=True``
    and no actions.
    """
    opts = options if options is not None else _DEFAULT_OPTIONS
    unique: dict[int, StringRecord] = {}
    for record in strings:
        if isinstance(record, StringRecord) and record.address not in unique:
            unique[record.address] = record
    ordered = [unique[address] for address in sorted(unique)]
    total = len(ordered)
    truncated = total > opts.max_strings
    ordered = ordered[: opts.max_strings]
    known: dict[int, FunctionRecord] = {}
    for function in functions:
        if isinstance(function, FunctionRecord):
            known[function.address] = function

    evidence: dict[tuple[int, str], list[Evidence]] = {}
    evidence_total = 0
    scanned = used = 0

    def cancelled() -> NamingPlan:
        return NamingPlan(
            strings_total=total, strings_scanned=scanned, strings_used=used, truncated=truncated, cancelled=True
        )

    for index, record in enumerate(ordered):
        if should_cancel is not None and index % CANCEL_CHECK_INTERVAL == 0 and should_cancel():
            return cancelled()
        if progress is not None and index % PROGRESS_INTERVAL == 0:
            progress(index, len(ordered))
        scanned += 1
        refs = record.ref_functions
        if not refs or len(refs) > opts.max_refs_per_string:
            continue
        found = classify_all_for_naming(record.text, opts, complete=record.complete)
        if not found:
            continue
        used += 1
        logged = set(record.log_call_functions)
        named_args = set(record.name_arg_functions)
        expressions = set(record.expression_arg_functions)
        values = set(record.format_value_functions)
        indirect = set(record.data_ref_functions)
        excerpt = record.text[:MAX_EXCERPT_CHARS]
        for classification, name, full in found:
            for function in refs:
                key = (function, name)
                items = evidence.get(key)
                if items is None:
                    if len(evidence) >= MAX_PAIRS or evidence_total >= MAX_EVIDENCE:
                        truncated = True
                        continue
                    items = evidence[key] = []
                elif len(items) >= MAX_EVIDENCE_STRINGS:
                    # Items arrive by ascending string address and the scorer reads only the
                    # lowest MAX_EVIDENCE_STRINGS of them: the score does not change.
                    continue
                if evidence_total >= MAX_EVIDENCE:
                    truncated = True
                    continue
                if function in named_args:
                    role = ROLE_NAME
                elif function in expressions:
                    role = ROLE_EXPRESSION
                elif function in logged:
                    role = ROLE_LOG
                elif function in values:
                    role = ROLE_VALUE
                else:
                    role = ""
                items.append(
                    Evidence(
                        record.address,
                        excerpt,
                        classification.kind,
                        classification.confidence,
                        bool(role),
                        len(refs),
                        role,
                        function in indirect,
                        record.text,
                        full,
                    )
                )
                evidence_total += 1
    if progress is not None:
        progress(len(ordered), len(ordered))

    candidates: list[Candidate] = []
    for position, (function, name) in enumerate(sorted(evidence)):
        if should_cancel is not None and position % CANCEL_CHECK_INTERVAL == 0 and should_cancel():
            return cancelled()
        items = evidence[(function, name)]
        score = score_candidate(
            name,
            function,
            {item.string_address: unique[item.string_address].ref_functions for item in items},
            confidence={item.string_address: item.confidence for item in items},
            kinds={item.string_address: item.kind for item in items},
            log_param_strings=[item.string_address for item in items if item.role == ROLE_LOG],
            name_arg_strings=[item.string_address for item in items if item.role == ROLE_NAME],
            expression_arg_strings=[item.string_address for item in items if item.role == ROLE_EXPRESSION],
            data_ref_strings=[
                item.string_address
                for item in items
                if item.via_data and not unique[item.string_address].source_location
            ],
            weights=opts.weights,
            value_arg_strings=[item.string_address for item in items if item.role == ROLE_VALUE],
        )
        candidates.append(Candidate(function, name, score, tuple(items)))

    if should_cancel is not None and should_cancel():
        return cancelled()
    candidate_addresses = {candidate.address for candidate in candidates}
    # The resolver examines only the first MAX_CANDIDATES candidates (the highest-address
    # functions come last); the rest are counted so the report can say so.
    not_considered = max(0, len(candidates) - MAX_CANDIDATES)
    if not_considered:
        truncated = True
    resolution = resolve(
        [(candidate.address, candidate.name, candidate.score) for candidate in candidates],
        {address: record.name for address, record in known.items()},
        threshold=opts.threshold,
        reserved_names=reserved_names,
        locked=[address for address, record in known.items() if not record.auto],
        margin=opts.margin,
        max_claimants=opts.max_claimants,
    )
    return NamingPlan(
        actions=resolution.actions,
        candidates=tuple(candidates),
        rejected=resolution.rejected,
        strings_total=total,
        strings_scanned=scanned,
        strings_used=used,
        truncated=truncated,
        cancelled=False,
        function_names=tuple(
            sorted((address, record.name) for address, record in known.items() if address in candidate_addresses)
        ),
        candidates_not_considered=not_considered,
    )
