"""Recognise logging, tracing and assertion functions by name.

A string passed directly as an argument to such a function (for example
``__func__`` handed to ``log_error``) is strong evidence for a name. Names are
compared after removing import and thunk decorations (``__imp_``, ``j_``,
``@plt``, ``@@GLIBC_2.2.5``, ``_chk``) and leading underscores.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from itertools import islice
from typing import Optional

__all__ = [
    "BUILTIN_LOG_FUNCTIONS",
    "BUILTIN_LOG_PREFIXES",
    "BUILTIN_LOG_WORDS",
    "WEAK_LOG_WORDS",
    "DEFAULT_LOG_MATCHER",
    "MATCH_BUILTIN",
    "MATCH_USER",
    "MATCH_WEAK_WORD",
    "MATCH_WORD",
    "MAX_EXTRA_PATTERNS",
    "MAX_PATTERN_CHARS",
    "MAX_SYMBOL_CHARS",
    "LogFunctionMatcher",
    "build_log_matcher",
    "glob_match",
    "name_words",
    "normalize_symbol_name",
]

MAX_SYMBOL_CHARS = 512
MAX_EXTRA_PATTERNS = 256
MAX_PATTERN_CHARS = 128

#: :meth:`LogFunctionMatcher.match_kind` results.
MATCH_USER = "user"
MATCH_BUILTIN = "builtin"
MATCH_WORD = "word"
MATCH_WEAK_WORD = "weak-word"

#: Normalized (see :func:`normalize_symbol_name`), lower-case names.
BUILTIN_LOG_FUNCTIONS: frozenset[str] = frozenset(
    """
    printf fprintf vprintf vfprintf dprintf vdprintf sprintf snprintf vsprintf vsnprintf asprintf vasprintf
    puts fputs wprintf fwprintf vwprintf vfwprintf swprintf vswprintf syslog vsyslog err errx warn warnx verr
    verrx vwarn vwarnx error error_at_line printk vprintk dev_err dev_warn dev_info dev_notice dev_dbg
    dev_printk dev_emerg dev_crit dev_alert nslog nslogv os_log_impl os_log_error_impl os_log_fault_impl
    os_log_debug_impl android_log_print android_log_write android_log_vprint android_log_buf_print
    android_log_assert outputdebugstringa outputdebugstringw dbgprint dbgprintex vdbgprintex
    vdbgprintexwithprefix g_log g_logv g_log_structured g_log_structured_standard g_log_default_handler
    g_print g_printerr g_return_if_fail_warning g_assertion_message g_assertion_message_expr
    g_assertion_message_cmpnum g_assertion_message_cmpstr g_assertion_message_error g_warn_message
    assert_fail assert_rtn assert assert2 assert_func wassert assert_perror_fail av_log av_vlog
    ngx_log_error_core ngx_log_debug_core ap_log_error ap_log_rerror ap_log_perror ap_log_cerror
    netdev_err netdev_warn netdev_info netdev_notice netdev_dbg netdev_crit netdev_alert netdev_emerg
    netdev_printk netif_err netif_warn netif_info netif_dbg warn_printk dynamic_pr_debug dynamic_dev_dbg
    dynamic_netdev_dbg dynamic_ibdev_dbg lual_error lua_error qcritical qinfo qwarning qdebug qfatal
    qt_assert qt_assert_x qt_message_output errfinish errstart errstart_cold elog_start elog_finish
    crtdbgreport crtdbgreportw rtlassert glibcxx_assert_fail replacement_assert libcpp_verbose_abort
    android_log_vprint cflog nslogv syslog_r vsyslog_r
    """.split()
)
#: Name prefixes of logging helpers (Windows WPP trace functions).
BUILTIN_LOG_PREFIXES: tuple[str, ...] = ("wpp_sf_",)
#: A name containing one of these words (split at ``_`` and case changes) is a log function.
BUILTIN_LOG_WORDS: frozenset[str] = frozenset(
    """
    log logf logv logger logging syslog printf printk print trace tracef debug dbg dbgprint warn warning fatal
    panic assert assertion report
    """.split()
)
#: Words that also name non-logging helpers (``print_usage``, ``debug_dump_state``,
#: ``trace_id_alloc``, ``report_bug``): a name whose only logging words are these
#: is a :data:`MATCH_WEAK_WORD` match.
WEAK_LOG_WORDS: frozenset[str] = frozenset({"print", "trace", "debug", "dbg", "report"})

_DECORATION_PREFIXES = ("__imp__", "__imp_", "_imp__", "_imp_", "imp_", "j_", ".")
_WORD_RE = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|[0-9]+")


def normalize_symbol_name(name: object) -> str:
    """Strip import/thunk decorations: ``__imp__printf@4`` -> ``printf``."""
    if not isinstance(name, str):
        return ""
    text = name.strip()[:MAX_SYMBOL_CHARS]
    at = text.find("@", 1)
    if at > 0:
        text = text[:at]
    for _ in range(4):
        before = text
        for prefix in _DECORATION_PREFIXES:
            if text.startswith(prefix) and len(text) > len(prefix):
                text = text[len(prefix) :]
        if text.strip("_"):
            text = text.lstrip("_")
        if text == before:
            break
    if text.endswith("_chk") and len(text) > len("_chk"):
        text = text[: -len("_chk")]
    return text


def name_words(name: str) -> list[str]:
    """Lower-case words of an identifier, split at ``_`` and case changes."""
    return [word.lower() for segment in name.split("_") for word in _WORD_RE.findall(segment)]


def glob_match(pattern: str, text: str) -> bool:
    """Case-sensitive ``*``/``?`` wildcard match in O(len(pattern) * len(text)).

    Unlike a regular expression built from the pattern this cannot backtrack
    exponentially.
    """
    p = t = 0
    star = -1
    mark = 0
    while t < len(text):
        if p < len(pattern) and (pattern[p] == "?" or pattern[p] == text[t]):
            p += 1
            t += 1
        elif p < len(pattern) and pattern[p] == "*":
            star = p
            mark = t
            p += 1
        elif star != -1:
            p = star + 1
            mark += 1
            t = mark
        else:
            return False
    while p < len(pattern) and pattern[p] == "*":
        p += 1
    return p == len(pattern)


@dataclass(frozen=True)
class LogFunctionMatcher:
    """Immutable predicate: is a callee name a logging function?

    ``exact`` and ``patterns`` hold user-supplied names (lower case,
    normalized); ``builtin`` enables the built-in lists.
    """

    exact: frozenset[str] = field(default_factory=frozenset)
    patterns: tuple[str, ...] = ()
    builtin: bool = True

    def match_kind(self, name: object) -> Optional[str]:
        """How ``name`` matches: :data:`MATCH_USER`, :data:`MATCH_BUILTIN`,
        :data:`MATCH_WORD`, :data:`MATCH_WEAK_WORD` or None.

        A :data:`MATCH_WORD` match (``log_error``) only says that the name
        contains a logging word, a :data:`MATCH_WEAK_WORD` match
        (``debug_dump_state``, ``print_usage``) that it contains only words
        such as ``print`` or ``debug``; callers should confirm both by what
        the function receives.
        """
        if not isinstance(name, str) or not name.strip():
            return None
        normalized = normalize_symbol_name(name)
        lowered = normalized.lower()
        raw = name.strip()[:MAX_SYMBOL_CHARS].lower()
        if lowered in self.exact or raw in self.exact:
            return MATCH_USER
        if any(glob_match(pattern, lowered) or glob_match(pattern, raw) for pattern in self.patterns):
            return MATCH_USER
        if not self.builtin:
            return None
        # libstdc++ assertion helpers live in std: "std::__glibcxx_assert_fail".
        unscoped = lowered[5:].lstrip("_") if lowered.startswith("std::") else lowered
        if unscoped in BUILTIN_LOG_FUNCTIONS or lowered.startswith(BUILTIN_LOG_PREFIXES):
            return MATCH_BUILTIN
        words = [word for word in name_words(normalized) if word in BUILTIN_LOG_WORDS]
        if not words:
            return None
        return MATCH_WEAK_WORD if all(word in WEAK_LOG_WORDS for word in words) else MATCH_WORD

    def matches(self, name: object) -> bool:
        return self.match_kind(name) is not None

    __call__ = matches


DEFAULT_LOG_MATCHER = LogFunctionMatcher()


def _collapse_stars(pattern: str) -> str:
    while "**" in pattern:
        pattern = pattern.replace("**", "*")
    return pattern


def build_log_matcher(
    extra: Optional[Iterable[object]] = None, *, builtin: bool = True
) -> tuple[LogFunctionMatcher, list[str]]:
    """Matcher for the built-in names plus ``extra`` names or ``*``/``?`` patterns.

    Invalid entries are skipped and described in the returned warnings.
    """
    warnings: list[str] = []
    exact: set[str] = set()
    patterns: list[str] = []
    entries: list[object] = []
    if extra is not None:
        if isinstance(extra, (str, bytes)):
            warnings.append("extra log functions must be a list of names; ignoring a single string")
        else:
            try:
                entries = list(islice(iter(extra), MAX_EXTRA_PATTERNS + 1))
            except TypeError:
                warnings.append("extra log functions must be a list of names")
    if len(entries) > MAX_EXTRA_PATTERNS:
        warnings.append(f"only the first {MAX_EXTRA_PATTERNS} extra log functions are used")
        entries = entries[:MAX_EXTRA_PATTERNS]
    for entry in entries:
        if not isinstance(entry, str):
            warnings.append(f"ignoring non-string log function entry {entry!r:.40}")
            continue
        text = entry.strip()
        if not text:
            continue
        if len(text) > MAX_PATTERN_CHARS:
            warnings.append(f"ignoring log function pattern longer than {MAX_PATTERN_CHARS} characters")
            continue
        if "*" in text or "?" in text:
            pattern = _collapse_stars(text.lower())
            if pattern not in patterns:
                patterns.append(pattern)
            continue
        exact.add(text.lower())
        normalized = normalize_symbol_name(text).lower()
        if normalized:
            exact.add(normalized)
    return LogFunctionMatcher(frozenset(exact), tuple(patterns), bool(builtin)), warnings
