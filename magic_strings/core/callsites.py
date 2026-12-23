"""Call-site analysis: which strings a function passes to logging and assertion functions, and in which role.

The Binary Ninja adapter turns every call in the functions that reference a
name-carrying string into a :class:`CallSite` (the callee and the constant
value of each argument) and supplies the text of the strings those constants
point to. :func:`analyze_calls` then decides, per (function, string), the
role the string plays:

``name-arg`` (:data:`ROLE_NAME`)
    the function-name argument of a call: the ``func`` parameter of a known
    assertion or logging API (``__assert_fail(expr, file, line, func)``), the
    ``__func__`` slot of an inferred logger, or an identifier that fills a
    leading ``"%s:"``/``"%s()"``/``"[%s]"`` of a format string passed to the
    same call, whatever the callee is called;
``expression-arg`` (:data:`ROLE_EXPRESSION`)
    the stringified expression of an assertion (``"is_ready"``);
``file-arg`` (:data:`ROLE_FILE`)
    the ``__FILE__`` argument of a known API;
``log`` (:data:`ROLE_LOG`)
    any other argument of a logging function, except
``format-value`` (:data:`ROLE_VALUE`)
    a data argument of a logging call, which gets no name bonus: an argument
    after the format string of the call that is not one of its name slots
    (:func:`format_name_slots`) nor the function-name argument of the API or
    inferred logger (``"config_file"`` in
    ``sprintf(buf, "%s/%s", dir, "config_file")``), or an identifier before
    the format (or in a call without one) when the caller's name is known to
    be elsewhere: a call passes ``__func__`` once, so beside a filled name
    slot of the same call (``log("net", "%s: timeout", "connect_peer")``) or
    away from the ``__func__`` slot that the callee's callers show
    (``log_msg("connect_peer", "net")`` from many callers, each passing its
    own name first and the same few tags second) an identifier is a tag or
    key, not the caller's name. Without such evidence an identifier passed to
    a logging function keeps the name bonus, since ``log_error("config_file")``
    and ``log_error(__func__)`` look the same.

Logging functions are recognised by name (:mod:`.logfuncs`, the
:data:`KNOWN_APIS` table) and, in stripped binaries where the project's
logger is just ``sub_401000``, inferred from how it is called: a function
that receives format strings at a fixed argument from several callers, or a
different identifier-shaped string at a fixed argument from each caller (the
``__func__`` slot) together with messages, is treated as a logger
(:class:`InferredLogger`); the same ``__func__``-slot test locates the name
argument of named loggers that take it before the format. A helper that only receives a different
identifier from each caller (``register_option(cfg, "max_size")``) is not.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from itertools import islice
from types import MappingProxyType
from typing import Optional

from .checks import is_address
from .classifiers import Kind, classify_string, has_printf_conversion, is_name_like
from .logfuncs import DEFAULT_LOG_MATCHER, MATCH_WEAK_WORD, MATCH_WORD, LogFunctionMatcher
from .sanitizer import is_placeholder_name

__all__ = [
    "KNOWN_APIS",
    "MAX_CALL_ARGS",
    "MAX_SITES",
    "MIN_FORMAT_SITES",
    "MIN_NAME_SLOT_CALLERS",
    "ROLE_EXPRESSION",
    "ROLE_FILE",
    "ROLE_LOG",
    "ROLE_NAME",
    "ROLE_VALUE",
    "ROLES",
    "ApiSpec",
    "CallAnalysis",
    "CallSite",
    "InferredLogger",
    "analyze_calls",
    "api_spec",
    "format_name_slots",
    "is_function_text",
    "role_meaning",
]

ROLE_NAME = "name-arg"
ROLE_EXPRESSION = "expression-arg"
ROLE_LOG = "log"
ROLE_FILE = "file-arg"
ROLE_VALUE = "format-value"
#: Every role with a short explanation, strongest first (the strongest role wins per function and string).
ROLES: tuple[tuple[str, str], ...] = (
    (ROLE_NAME, "passed as the function-name argument of a logging or assertion call"),
    (ROLE_EXPRESSION, "passed as the expression argument of an assertion (not a function name)"),
    (ROLE_LOG, "passed to a logging or assertion function"),
    (ROLE_FILE, "passed as the source-file argument of a logging or assertion call"),
    (
        ROLE_VALUE,
        "passed as data to a logging call (a format value, or an identifier beside the call's"
        " function-name argument), not in a function-name slot (no name bonus)",
    ),
)
_ROLE_RANK = MappingProxyType({role: len(ROLES) - index for index, (role, _text) in enumerate(ROLES)})
_ROLE_TEXT = MappingProxyType(dict(ROLES))

#: Arguments examined per call.
MAX_CALL_ARGS = 64
#: Call sites examined per analysis; further sites are ignored.
MAX_SITES = 2_000_000
MAX_NAMES_PER_SITE = 8
MAX_NAME_CHARS = 512
#: Calls passing a format string at one argument needed to infer a printf-like logger.
MIN_FORMAT_SITES = 3
#: Callers passing their own identifier at one argument needed to infer a ``__func__`` slot.
MIN_NAME_SLOT_CALLERS = 3
#: Characters of a format string searched for name slots.
FORMAT_SCAN_CHARS = 512
NAME_SLOT_WINDOW = 80
MAX_CONVERSIONS = 64
#: ``should_cancel`` is polled every this many call sites (and before each callee).
CANCEL_SITES = 4096


@dataclass(frozen=True)
class CallSite:
    """One call in ``caller`` at ``address``.

    ``callee`` is the resolved target address (None when unknown) and
    ``callee_names`` its symbol names. ``args`` holds the constant value of
    each argument in order (None for arguments that are not constant).
    """

    caller: int
    address: int
    callee: Optional[int] = None
    callee_names: tuple[str, ...] = ()
    args: tuple[Optional[int], ...] = ()

    def __post_init__(self) -> None:
        if not is_address(self.caller) or not is_address(self.address):
            raise ValueError("caller and address must be integers in [0, 2**64)")
        if self.callee is not None and not is_address(self.callee):
            raise ValueError("callee must be None or an address")
        if isinstance(self.callee_names, (str, bytes)):
            raise TypeError("callee_names must be a collection of names")
        names = tuple(name[:MAX_NAME_CHARS] for name in islice(self.callee_names, MAX_NAMES_PER_SITE))
        if not all(isinstance(name, str) for name in names):
            raise TypeError("callee_names must contain only strings")
        object.__setattr__(self, "callee_names", names)
        if isinstance(self.args, (str, bytes)):
            raise TypeError("args must be a sequence of values")
        args = tuple(islice(self.args, MAX_CALL_ARGS))
        if not all(value is None or is_address(value) for value in args):
            raise ValueError("args must be None or integers in [0, 2**64)")
        object.__setattr__(self, "args", args)


@dataclass(frozen=True)
class ApiSpec:
    """Argument positions (0-based) of a known assertion or logging API."""

    name_args: tuple[int, ...] = ()
    expression_args: tuple[int, ...] = ()
    file_args: tuple[int, ...] = ()


_GLIB_EXPR = ApiSpec(name_args=(3,), expression_args=(4,), file_args=(1,))
_LIBSTDCXX = ApiSpec(name_args=(2,), expression_args=(3,), file_args=(0,))
_MSVC_ASSERT = ApiSpec(expression_args=(0,), file_args=(1,))
_MSVC_INVALID_PARAMETER = ApiSpec(name_args=(1,), expression_args=(0,), file_args=(2,))

#: Known APIs by symbol name (import and thunk decorations removed, Mach-O's extra underscore optional).
KNOWN_APIS: Mapping[str, ApiSpec] = MappingProxyType(
    {
        # glibc / musl: __assert_fail(expr, file, line, func)
        "__assert_fail": ApiSpec(name_args=(3,), expression_args=(0,), file_args=(1,)),
        "__assert_perror_fail": ApiSpec(name_args=(3,), file_args=(1,)),
        # Apple libc: __assert_rtn(func, file, line, expr)
        "__assert_rtn": ApiSpec(name_args=(0,), expression_args=(3,), file_args=(1,)),
        # bionic: __assert2(file, line, func, expr); newlib: __assert_func(file, line, func, expr)
        "__assert2": ApiSpec(name_args=(2,), expression_args=(3,), file_args=(0,)),
        "__assert_func": ApiSpec(name_args=(2,), expression_args=(3,), file_args=(0,)),
        # FreeBSD: __assert(func, file, line, expr); newlib: __assert(file, line, expr)
        "__assert": ApiSpec(name_args=(0,), expression_args=(2, 3), file_args=(1,)),
        # MSVC / mingw: _assert(expr, file, line), _wassert(expr, file, line)
        "_assert": _MSVC_ASSERT,
        "_wassert": _MSVC_ASSERT,
        "RtlAssert": _MSVC_ASSERT,
        "__android_log_assert": ApiSpec(expression_args=(0,)),
        # GLib
        "g_assertion_message": ApiSpec(name_args=(3,), file_args=(1,)),
        "g_assertion_message_expr": _GLIB_EXPR,
        "g_assertion_message_cmpnum": _GLIB_EXPR,
        "g_assertion_message_cmpint": _GLIB_EXPR,
        "g_assertion_message_cmpstr": _GLIB_EXPR,
        "g_assertion_message_cmpstrv": _GLIB_EXPR,
        "g_assertion_message_error": _GLIB_EXPR,
        "g_warn_message": _GLIB_EXPR,
        "g_return_if_fail_warning": ApiSpec(name_args=(1,), expression_args=(2,)),
        # Qt: qt_assert(expr, file, line), qt_assert_x(where, what, file, line),
        # QMessageLogger(this, file, line, function)
        "qt_assert": ApiSpec(expression_args=(0,), file_args=(1,)),
        "qt_assert_x": ApiSpec(name_args=(0,), file_args=(2,)),
        "QMessageLogger::QMessageLogger": ApiSpec(name_args=(3,), file_args=(1,)),
        # libstdc++: __glibcxx_assert_fail(file, line, function, condition)
        "std::__glibcxx_assert_fail": _LIBSTDCXX,
        "__glibcxx_assert_fail": _LIBSTDCXX,
        "std::__replacement_assert": _LIBSTDCXX,
        "__replacement_assert": _LIBSTDCXX,
        # PostgreSQL: errfinish(filename, lineno, funcname), elog_start(filename, lineno, funcname)
        "errfinish": ApiSpec(name_args=(2,), file_args=(0,)),
        "elog_start": ApiSpec(name_args=(2,), file_args=(0,)),
        # MSVC CRT: _CrtDbgReport(type, file, line, module, format, ...)
        "_CrtDbgReport": ApiSpec(file_args=(1,)),
        "_CrtDbgReportW": ApiSpec(file_args=(1,)),
        # MSVC UCRT (debug): _invalid_parameter(expression, function, file, line, reserved),
        # _invoke_watson with the same layout (the _VALIDATE_* macros pass __FUNCTIONW__)
        "_invalid_parameter": _MSVC_INVALID_PARAMETER,
        "_invoke_watson": _MSVC_INVALID_PARAMETER,
    }
)
_IMPORT_PREFIXES = ("__imp_", "_imp_", "imp_", "j_", ".")


def _strip_decorations(name: str) -> str:
    text = name.strip()[:MAX_NAME_CHARS]
    at = text.find("@", 1)
    if at > 0:
        text = text[:at]
    for _ in range(4):
        for prefix in _IMPORT_PREFIXES:
            if text.startswith(prefix) and len(text) > len(prefix):
                text = text[len(prefix) :]
                break
        else:
            break
    return text


def api_spec(name: object) -> Optional[ApiSpec]:
    """The :class:`ApiSpec` of a known assertion or logging API called ``name``, or None."""
    if not isinstance(name, str) or not name.strip():
        return None
    text = _strip_decorations(name)
    for candidate in (text, text[1:] if text.startswith("_") else ""):
        if candidate:
            spec = KNOWN_APIS.get(candidate)
            if spec is not None:
                return spec
    return None


_CONVERSION_RE = re.compile(
    r"%(?:(?P<pos>[1-9][0-9]{0,2})\$)?[-+ #0']{0,8}(?P<width>\*(?:[1-9][0-9]{0,2}\$)?|[0-9]{1,4})?"
    r"(?:\.(?P<prec>\*(?:[1-9][0-9]{0,2}\$)?|[0-9]{1,4}))?(?:hh|h|ll|l|j|z|t|L|q|I64|I32|I|w)?"
    r"(?P<conv>[diouxXeEfFgGaAcCsSpn@%])"
)
# After the conversion: "%s:", "%s()", "%s]", "%s>", "%s - ", and MSVC's "%s(%d): " / "%hs(%u) : "
# (__FUNCTION__ or __FILE__ followed by __LINE__). The colon is required: "%s(%d) failed" is a
# message about an object and its number, not a name slot.
_SLOT_AFTER_RE = re.compile(r"(?:\(\))?[ \t]*(?::(?!:)|\]|>)|\(\)|[ \t]+-{1,2}[ \t]|\(%(?:d|u|i|ld|lu)\)[ \t]*:(?!:)")
# Before the conversion: "--> %s", "Entering %s", "in function %s".
_SLOT_BEFORE_RE = re.compile(
    r"(?:-{1,3}>|<-{1,3}|={1,3}>|<={1,3}|(?i:enter(?:ing|ed)?|leav(?:e|ing)|exit(?:ing|ed)?|in[ \t]+function))"
    r"[ \t:]*\Z"
)


def format_name_slots(fmt: object) -> tuple[int, ...]:
    """Argument offsets (0 = first argument after the format) of the ``%s`` that hold a function name.

    A ``%s`` within the first characters of the format that is followed by
    ``:``, ``()``, ``]``, ``>``, `` - `` or a line number in parentheses and
    then ``:`` (``"%s: bad magic"``, ``"[%s] ..."``,
    ``"%hs(%d): hr=0x%08x"``), or preceded by an entry/exit marker (``"--> %s"``,
    ``"Entering %s"``), is a name slot. ``*`` widths and positional
    arguments (``%2$s``) are taken into account.
    """
    if not isinstance(fmt, str):
        return ()
    text = fmt[:FORMAT_SCAN_CHARS]
    slots: list[int] = []
    offset = 0
    for match in islice(_CONVERSION_RE.finditer(text), MAX_CONVERSIONS):
        if match.group("conv") == "%":
            continue
        for star in (match.group("width"), match.group("prec")):
            if star == "*":
                offset += 1
        position = match.group("pos")
        index = int(position) - 1 if position else offset
        if not position:
            offset += 1
        if match.group("conv") not in "sS" or match.start() > NAME_SLOT_WINDOW:
            continue
        after = _SLOT_AFTER_RE.match(text, match.end())
        before = _SLOT_BEFORE_RE.search(text[: match.start()])
        if after is not None or before is not None:
            slots.append(index)
    return tuple(dict.fromkeys(slots))


def is_function_text(text: object) -> bool:
    """True when ``text`` is a whole function name or signature (``__func__``, ``__PRETTY_FUNCTION__``)."""
    if not isinstance(text, str):
        return False
    if is_name_like(text):
        return True
    found = classify_string(text, kinds=(Kind.QUALIFIED_NAME,))
    return found is not None


def role_meaning(role: str) -> str:
    """Human-readable explanation of a role."""
    return _ROLE_TEXT.get(role, role)


@dataclass(frozen=True)
class InferredLogger:
    """A function without a usable name that is called like a logger."""

    address: int
    name: str
    callers: int
    sites: int
    name_arg: Optional[int] = None
    format_arg: Optional[int] = None

    @property
    def description(self) -> str:
        parts = []
        if self.name_arg is not None:
            parts.append(f"function name in argument {self.name_arg + 1}")
        if self.format_arg is not None:
            parts.append(f"format string in argument {self.format_arg + 1}")
        return ", ".join(parts)


@dataclass(frozen=True)
class CallAnalysis:
    """Result of :func:`analyze_calls` (``cancelled``: stopped by ``should_cancel``, no roles)."""

    roles: Mapping[tuple[int, int], str]
    inferred: tuple[InferredLogger, ...] = ()
    log_functions: tuple[int, ...] = ()
    sites_examined: int = 0
    truncated: bool = False
    cancelled: bool = False

    def role(self, function: int, string: int) -> Optional[str]:
        return self.roles.get((function, string))


EMPTY_ANALYSIS = CallAnalysis(MappingProxyType({}))


class _Texts:
    """Cached predicates over the texts of argument pointers."""

    def __init__(self, texts: Mapping[int, str]) -> None:
        self._texts = texts
        self._function: dict[int, bool] = {}
        self._format: dict[int, bool] = {}
        self._message: dict[Optional[int], bool] = {}
        self._slots: dict[int, tuple[int, ...]] = {}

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
        cached = self._message.get(value)
        if cached is None:
            text = self.text(value)
            cached = text is not None and (self.is_format(value) or any(ch.isspace() for ch in text.strip()))
            self._message[value] = cached
        return cached

    def slots(self, value: int) -> tuple[int, ...]:
        """:func:`format_name_slots` of the text at ``value``."""
        cached = self._slots.get(value)
        if cached is None:
            cached = self._slots[value] = format_name_slots(self.text(value))
        return cached


def _callee_key(site: CallSite) -> Optional[object]:
    if site.callee is not None:
        return site.callee
    if site.callee_names:
        return site.callee_names[0]
    return None


def _func_slot(
    sites: list[CallSite],
    texts: _Texts,
    *,
    skip: Optional[int] = None,
    limits: Optional[Mapping[int, Optional[int]]] = None,
    need_messages: bool = False,
    strict: bool = False,
) -> Optional[int]:
    """The argument where the callers of one callee pass their ``__func__``, or None.

    An argument is the ``__func__`` slot when at least
    :data:`MIN_NAME_SLOT_CALLERS` callers pass an identifier there, nearly
    always one constant per caller and a different one in each caller.
    ``skip`` is an argument never considered; ``limits`` maps ``id(site)``
    to the position of that call's format string, before which only the
    arguments are considered (None: every argument). With ``need_messages``
    most calls must also pass a message elsewhere (``log(__func__, "bad magic")``).
    With ``strict`` two arguments that fit equally well give None instead of the first.
    """
    if len({site.caller for site in sites}) < MIN_NAME_SLOT_CALLERS:
        return None
    width = max((len(site.args) for site in sites), default=0)
    best: Optional[int] = None
    best_callers = 0
    tied = False
    # need_messages: per site, whether it passes messages at two or more arguments, else the
    # position of its only message; computed once instead of once per argument.
    messages: Optional[tuple[int, int, Counter[int]]] = None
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
            # Without a format argument, __func__ must come with messages: log(__func__, "bad magic").
            if messages is None:
                several = single = 0
                single_at: Counter[int] = Counter()
                for site in sites:
                    positions = [position for position, value in enumerate(site.args) if texts.is_message(value)]
                    if len(positions) > 1:
                        several += 1
                    elif positions:
                        single += 1
                        single_at[positions[0]] += 1
                messages = (several, single, single_at)
            several, single, single_at = messages
            # A site has a message away from this argument unless its only message is here.
            with_message = several + single - single_at[index]
            if with_message * 2 < len(sites):
                continue
        # __func__ is one constant per caller, and a different one in each caller.
        consistent = sum(1 for values in per_caller.values() if len(values) == 1)
        distinct = {texts.text(value) for values in per_caller.values() for value in values}
        if consistent * 10 < count * 9 or len(distinct) * 10 < count * 9:
            continue
        if count > best_callers:
            best, best_callers, tied = index, count, False
        elif count == best_callers:
            tied = True
    return None if strict and tied else best


def _infer(
    callee: int, sites: list[CallSite], texts: _Texts, names: tuple[str, ...]
) -> Optional[InferredLogger]:
    width = max((len(site.args) for site in sites), default=0)
    callers = {site.caller for site in sites}
    format_arg: Optional[int] = None
    best_formats = 0
    for index in range(width):
        hits = [site for site in sites if index < len(site.args) and texts.is_format(site.args[index])]
        if len(hits) >= MIN_FORMAT_SITES and len({site.caller for site in hits}) >= 2 and len(hits) > best_formats:
            format_arg, best_formats = index, len(hits)
    name_arg = _func_slot(sites, texts, skip=format_arg, need_messages=format_arg is None)
    if format_arg is None and name_arg is None:
        return None
    name = next((item for item in names if item), "") or f"sub_{callee:x}"
    return InferredLogger(callee, name, len(callers), len(sites), name_arg, format_arg)


def _format_index(
    site: CallSite, texts: _Texts, spec: Optional[ApiSpec], logger: Optional[InferredLogger]
) -> Optional[int]:
    """Position of the format string of ``site``: the inferred logger's, else the first one passed."""
    if logger is not None and logger.format_arg is not None:
        index = logger.format_arg
        if index < len(site.args) and texts.is_format(site.args[index]):
            return index
    reserved = () if spec is None else spec.name_args + spec.expression_args + spec.file_args
    for index, value in enumerate(site.args):
        if index not in reserved and texts.is_format(value):
            return index
    return None


def _is_unnamed(names: tuple[str, ...]) -> bool:
    return all(not name or is_placeholder_name(name) for name in names)


def analyze_calls(
    sites: Iterable[CallSite],
    texts: Mapping[int, str],
    matcher: LogFunctionMatcher = DEFAULT_LOG_MATCHER,
    *,
    infer: bool = True,
    max_sites: int = MAX_SITES,
    should_cancel: Optional[Callable[[], bool]] = None,
) -> CallAnalysis:
    """Decide the role of every string argument (see the module docstring).

    ``texts`` maps argument values (pointers) to the text of the string they
    point to; values missing from it are not strings. ``infer`` enables the
    inference of unnamed loggers. Malformed sites are skipped.
    ``should_cancel()`` is polled before each callee and every
    :data:`CANCEL_SITES` call sites; when it returns true the result has
    ``cancelled=True`` and no roles.
    """
    cancelled = CallAnalysis(MappingProxyType({}), cancelled=True)
    texts_view = _Texts(texts if isinstance(texts, Mapping) else {})
    groups: dict[object, list[CallSite]] = {}
    examined = 0
    truncated = False
    for site in sites:
        if not isinstance(site, CallSite):
            continue
        if examined >= max_sites:
            truncated = True
            break
        if should_cancel is not None and examined % CANCEL_SITES == 0 and should_cancel():
            return cancelled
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
        if should_cancel is not None and should_cancel():
            return cancelled
        names: tuple[str, ...] = ()
        for site in group:
            if site.callee_names:
                names = site.callee_names
                break
        spec = next((found for found in (api_spec(name) for name in names) if found is not None), None)
        kinds = [matcher.match_kind(name) for name in names]
        is_log = spec is not None or any(kind not in (None, MATCH_WORD, MATCH_WEAK_WORD) for kind in kinds)
        if not is_log and MATCH_WORD in kinds:
            # "log_error(__func__)": a logging word, confirmed by any string it receives.
            is_log = any(texts_view.text(value) is not None for site in group for value in site.args)
        if not is_log and MATCH_WEAK_WORD in kinds:
            # "debug_dump_state(state)" is not a logger; "debug_out(fmt, ...)" receives messages.
            is_log = any(texts_view.is_message(value) for site in group for value in site.args)
        logger: Optional[InferredLogger] = None
        if not is_log and infer and isinstance(key, int) and _is_unnamed(names):
            logger = _infer(key, group, texts_view, names)
            if logger is not None:
                inferred.append(logger)
                is_log = True
        if is_log and isinstance(key, int):
            log_functions.append(key)
        formats = {id(site): _format_index(site, texts_view, spec, logger) for site in group} if is_log else {}
        # Where the callers pass __func__ before the format (or in calls without one): the inferred
        # logger's name argument, else what the calls of a named logger show (see _func_slot).
        if logger is not None:
            func_slot = logger.name_arg
        elif is_log and spec is None:
            func_slot = _func_slot(group, texts_view, limits=formats, strict=True)
        else:
            func_slot = None
        for position, site in enumerate(group):
            if should_cancel is not None and position and position % CANCEL_SITES == 0 and should_cancel():
                return cancelled
            slot_names: set[int] = set()
            for index, value in enumerate(site.args):
                if value is None or not texts_view.is_format(value):
                    continue
                # "%s: bad magic" with __func__ as the matching argument names the caller.
                for slot in texts_view.slots(value):
                    target = index + 1 + slot
                    if target < len(site.args) and texts_view.is_function(site.args[target]):
                        assign(site.caller, site.args[target], ROLE_NAME)
                        slot_names.add(target)
            if not is_log:
                continue
            # Arguments after the format fill its conversions: only the name slots (above) name the caller.
            fmt = formats[id(site)]
            before = len(site.args) if fmt is None else fmt
            # The argument of this call that names the caller, if one does: a call passes __func__ once.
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
                    # Another identifier beside the caller's name (a tag, a key): data, not __func__.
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
