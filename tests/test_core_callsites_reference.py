"""The memoized call-site analysis gives the same answers as the straightforward version it replaced.

The reference below is the earlier implementation of ``_Texts``, ``_func_slot``,
``_infer`` and ``analyze_calls``, kept verbatim except for its names.
"""

from __future__ import annotations

import random
from collections.abc import Iterable, Mapping
from types import MappingProxyType
from typing import Optional

from magic_strings.core import callsites
from magic_strings.core.callsites import (
    MAX_SITES,
    MIN_FORMAT_SITES,
    MIN_NAME_SLOT_CALLERS,
    ROLE_EXPRESSION,
    ROLE_FILE,
    ROLE_LOG,
    ROLE_NAME,
    ROLE_VALUE,
    ApiSpec,
    CallAnalysis,
    CallSite,
    InferredLogger,
    analyze_calls,
    api_spec,
    format_name_slots,
    is_function_text,
)
from magic_strings.core.classifiers import has_printf_conversion
from magic_strings.core.logfuncs import DEFAULT_LOG_MATCHER, MATCH_WEAK_WORD, MATCH_WORD, LogFunctionMatcher

_ROLE_RANK = callsites._ROLE_RANK
_callee_key = callsites._callee_key
_is_unnamed = callsites._is_unnamed


class RefTexts:
    def __init__(self, texts: Mapping[int, str]) -> None:
        self._texts = texts
        self._function: dict[int, bool] = {}
        self._format: dict[int, bool] = {}

    def text(self, value: Optional[int]) -> Optional[str]:
        if value is None:
            return None
        text = self._texts.get(value)
        return text if isinstance(text, str) else None

    def is_function(self, value: Optional[int]) -> bool:
        if value is None:
            return False
        cached = self._function.get(value)
        if cached is None:
            cached = self._function[value] = is_function_text(self.text(value))
        return cached

    def is_format(self, value: Optional[int]) -> bool:
        if value is None:
            return False
        cached = self._format.get(value)
        if cached is None:
            text = self.text(value)
            cached = self._format[value] = text is not None and has_printf_conversion(text)
        return cached

    def is_message(self, value: Optional[int]) -> bool:
        text = self.text(value)
        return text is not None and (self.is_format(value) or any(ch.isspace() for ch in text.strip()))


def ref_func_slot(
    sites: list[CallSite],
    texts: RefTexts,
    *,
    skip: Optional[int] = None,
    limits: Optional[Mapping[int, Optional[int]]] = None,
    need_messages: bool = False,
    strict: bool = False,
) -> Optional[int]:
    if len({site.caller for site in sites}) < MIN_NAME_SLOT_CALLERS:
        return None
    width = max((len(site.args) for site in sites), default=0)
    best: Optional[int] = None
    best_callers = 0
    tied = False
    for index in range(width):
        if index == skip:
            continue
        per_caller: dict[int, set[int]] = {}
        for site in sites:
            limit = None if limits is None else limits.get(id(site))
            if limit is not None and index >= limit:
                continue
            if index < len(site.args) and texts.is_function(site.args[index]):
                per_caller.setdefault(site.caller, set()).add(site.args[index])  # type: ignore[arg-type]
        count = len(per_caller)
        if count < MIN_NAME_SLOT_CALLERS:
            continue
        if need_messages:
            with_message = sum(
                1
                for site in sites
                if any(texts.is_message(value) for position, value in enumerate(site.args) if position != index)
            )
            if with_message * 2 < len(sites):
                continue
        consistent = sum(1 for values in per_caller.values() if len(values) == 1)
        distinct = {texts.text(value) for values in per_caller.values() for value in values}
        if consistent * 10 < count * 9 or len(distinct) * 10 < count * 9:
            continue
        if count > best_callers:
            best, best_callers, tied = index, count, False
        elif count == best_callers:
            tied = True
    return None if strict and tied else best


def ref_infer(callee: int, sites: list[CallSite], texts: RefTexts, names: tuple[str, ...]) -> Optional[InferredLogger]:
    width = max((len(site.args) for site in sites), default=0)
    callers = {site.caller for site in sites}
    format_arg: Optional[int] = None
    best_formats = 0
    for index in range(width):
        hits = [site for site in sites if index < len(site.args) and texts.is_format(site.args[index])]
        if len(hits) >= MIN_FORMAT_SITES and len({site.caller for site in hits}) >= 2 and len(hits) > best_formats:
            format_arg, best_formats = index, len(hits)
    name_arg = ref_func_slot(sites, texts, skip=format_arg, need_messages=format_arg is None)
    if format_arg is None and name_arg is None:
        return None
    name = next((item for item in names if item), "") or f"sub_{callee:x}"
    return InferredLogger(callee, name, len(callers), len(sites), name_arg, format_arg)


def ref_format_index(
    site: CallSite, texts: RefTexts, spec: Optional[ApiSpec], logger: Optional[InferredLogger]
) -> Optional[int]:
    if logger is not None and logger.format_arg is not None:
        index = logger.format_arg
        if index < len(site.args) and texts.is_format(site.args[index]):
            return index
    reserved = () if spec is None else spec.name_args + spec.expression_args + spec.file_args
    for index, value in enumerate(site.args):
        if index not in reserved and texts.is_format(value):
            return index
    return None


def ref_analyze_calls(
    sites: Iterable[CallSite],
    texts: Mapping[int, str],
    matcher: LogFunctionMatcher = DEFAULT_LOG_MATCHER,
    *,
    infer: bool = True,
    max_sites: int = MAX_SITES,
) -> CallAnalysis:
    texts_view = RefTexts(texts if isinstance(texts, Mapping) else {})
    groups: dict[object, list[CallSite]] = {}
    examined = 0
    truncated = False
    for site in sites:
        if not isinstance(site, CallSite):
            continue
        if examined >= max_sites:
            truncated = True
            break
        examined += 1
        key = _callee_key(site)
        if key is not None:
            groups.setdefault(key, []).append(site)
        else:
            groups.setdefault(("unknown", site.address), []).append(site)

    roles: dict[tuple[int, int], str] = {}

    def assign(caller: int, value: Optional[int], role: str) -> None:
        if value is None or texts_view.text(value) is None:
            return
        key = (caller, value)
        current = roles.get(key)
        if current is None or _ROLE_RANK[role] > _ROLE_RANK[current]:
            roles[key] = role

    inferred: list[InferredLogger] = []
    log_functions: list[int] = []
    for key, group in groups.items():
        names: tuple[str, ...] = ()
        for site in group:
            if site.callee_names:
                names = site.callee_names
                break
        spec = next((found for found in (api_spec(name) for name in names) if found is not None), None)
        kinds = [matcher.match_kind(name) for name in names]
        is_log = spec is not None or any(kind not in (None, MATCH_WORD, MATCH_WEAK_WORD) for kind in kinds)
        if not is_log and MATCH_WORD in kinds:
            is_log = any(texts_view.text(value) is not None for site in group for value in site.args)
        if not is_log and MATCH_WEAK_WORD in kinds:
            is_log = any(texts_view.is_message(value) for site in group for value in site.args)
        logger: Optional[InferredLogger] = None
        if not is_log and infer and isinstance(key, int) and _is_unnamed(names):
            logger = ref_infer(key, group, texts_view, names)
            if logger is not None:
                inferred.append(logger)
                is_log = True
        if is_log and isinstance(key, int):
            log_functions.append(key)
        formats = {id(site): ref_format_index(site, texts_view, spec, logger) for site in group} if is_log else {}
        if logger is not None:
            func_slot = logger.name_arg
        elif is_log and spec is None:
            func_slot = ref_func_slot(group, texts_view, limits=formats, strict=True)
        else:
            func_slot = None
        for site in group:
            slot_names: set[int] = set()
            for index, value in enumerate(site.args):
                if not texts_view.is_format(value):
                    continue
                for slot in format_name_slots(texts_view.text(value)):
                    target = index + 1 + slot
                    if target < len(site.args) and texts_view.is_function(site.args[target]):
                        assign(site.caller, site.args[target], ROLE_NAME)
                        slot_names.add(target)
            if not is_log:
                continue
            fmt = formats[id(site)]
            before = len(site.args) if fmt is None else fmt
            named = set(slot_names)
            if spec is not None:
                named.update(i for i in spec.name_args if i < len(site.args) and texts_view.is_function(site.args[i]))
            if (
                func_slot is not None
                and func_slot < len(site.args)
                and (logger is not None or func_slot < before)
                and texts_view.is_function(site.args[func_slot])
            ):
                named.add(func_slot)
            for index, value in enumerate(site.args):
                if spec is not None and index in spec.expression_args:
                    assign(site.caller, value, ROLE_EXPRESSION)
                elif spec is not None and index in spec.name_args:
                    assign(site.caller, value, ROLE_NAME if texts_view.is_function(value) else ROLE_LOG)
                elif spec is not None and index in spec.file_args:
                    assign(site.caller, value, ROLE_FILE)
                elif index == func_slot and (logger is not None or index < before) and texts_view.is_function(value):
                    assign(site.caller, value, ROLE_NAME)
                elif fmt is not None and index > fmt:
                    assign(site.caller, value, ROLE_VALUE)
                elif (
                    index < before
                    and texts_view.is_function(value)
                    and (func_slot is not None or (fmt is not None and named))
                ):
                    assign(site.caller, value, ROLE_VALUE)
                else:
                    assign(site.caller, value, ROLE_LOG)
    inferred.sort(key=lambda item: item.address)
    return CallAnalysis(
        MappingProxyType(roles),
        tuple(inferred),
        tuple(sorted(set(log_functions))),
        examined,
        truncated,
    )


# --------------------------------------------------------------------------
# Seeded comparison
# --------------------------------------------------------------------------

IDENTIFIERS = [
    "parse_header", "read_block", "write_block", "open_device", "close_device", "flush_cache", "init_table",
    "free_buffer", "net", "config_file",
]  # fmt: skip
MESSAGES = ["bad magic", "short read of %u bytes", "%s: timeout", "[%s] oops", "disk full", "--> %s", "%d"]
CALLERS = [0x1000, 0x2000, 0x3000, 0x4000, 0x5000, 0x6000, 0x7000]
NAMES = [(), ("sub_9000",), ("log_error",), ("debug_out",), ("printf",), ("__assert_fail",), ("emit",)]
IDENT_AT = {text: 0x100 + index * 0x10 for index, text in enumerate(IDENTIFIERS)}
MESSAGE_AT = {text: 0x400 + index * 0x10 for index, text in enumerate(MESSAGES)}
TEXTS = {**{address: text for text, address in IDENT_AT.items()}, **{address: text for text, address in MESSAGE_AT.items()}}


def logger_group(rng: random.Random, callee: int, names: tuple[str, ...]) -> list[CallSite]:
    """Calls of one function whose callers mostly pass their own identifier at one argument."""
    slot = rng.randrange(3)
    others = list(TEXTS) + [None, None, 3]
    sites = []
    for caller in rng.sample(CALLERS, rng.randint(2, len(CALLERS))):
        own = IDENT_AT[IDENTIFIERS[(caller >> 12) % len(IDENTIFIERS)]]
        if rng.random() < 0.1:
            own = rng.choice(list(IDENT_AT.values()))
        for _ in range(rng.randint(1, 3)):
            args = [rng.choice(others) if rng.random() < 0.5 else rng.choice(list(MESSAGE_AT.values())) for _ in range(rng.randint(slot + 1, 5))]
            if rng.random() < 0.9:
                args[slot] = own
            sites.append(CallSite(caller, rng.randrange(1 << 20), callee, names, tuple(args)))
    return sites


def random_sites(rng: random.Random) -> list[CallSite]:
    pointers = list(TEXTS) + [None, None, 3, 0x7777]
    callees = [None, 0x9100, 0x9200, 0x9300]
    names = {callee: rng.choice(NAMES) for callee in callees}
    sites = logger_group(rng, 0x9000, rng.choice([(), ("sub_9000",), ("log_error",), ("printf",)]))
    for _ in range(rng.randint(0, 40)):
        callee = rng.choice(callees)
        args = tuple(rng.choice(pointers) for _ in range(rng.randint(0, 5)))
        sites.append(CallSite(rng.choice(CALLERS), rng.randrange(1 << 20), callee, names[callee], args))
    rng.shuffle(sites)
    return sites


def test_analyze_calls_matches_the_reference():
    rng = random.Random(42)
    inferred = 0
    for _ in range(1500):
        sites = random_sites(rng)
        infer = rng.random() < 0.8
        got = analyze_calls(sites, TEXTS, infer=infer)
        assert got == ref_analyze_calls(sites, TEXTS, infer=infer)
        inferred += any(logger.name_arg is not None for logger in got.inferred)
    assert inferred  # inferred loggers with a __func__ slot were compared, not only empty answers


def test_func_slot_with_messages_matches_the_reference():
    rng = random.Random(7)
    found = 0
    for _ in range(1500):
        sites = logger_group(rng, 0x9000, ())
        for skip in (None, 0, 1):
            for strict in (False, True):
                got = callsites._func_slot(sites, callsites._Texts(TEXTS), skip=skip, need_messages=True, strict=strict)
                want = ref_func_slot(sites, RefTexts(TEXTS), skip=skip, need_messages=True, strict=strict)
                assert got == want
                found += got is not None
    assert found  # slots that were found were compared too, not only empty answers
