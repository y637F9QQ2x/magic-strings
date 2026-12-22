from __future__ import annotations

import os
import time

import pytest

from magic_strings.core import logfuncs
from magic_strings.core.logfuncs import (
    DEFAULT_LOG_MATCHER,
    LogFunctionMatcher,
    build_log_matcher,
    glob_match,
    name_words,
    normalize_symbol_name,
)


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("printf", "printf"),
        ("__imp__printf@4", "printf"),
        ("__imp_printf", "printf"),
        ("_imp__MessageBoxA@16", "MessageBoxA"),
        ("printf@plt", "printf"),
        ("fprintf@@GLIBC_2.2.5", "fprintf"),
        ("j_printf", "printf"),
        ("j___printf_chk", "printf"),
        ("__printf_chk", "printf"),
        ("__syslog_chk", "syslog"),
        ("_NSLog", "NSLog"),
        ("__android_log_print", "android_log_print"),
        (".printf", "printf"),
        ("  log_error  ", "log_error"),
        ("___", "___"),
        ("_chk", "chk"),
        ("", ""),
        (None, ""),
        (42, ""),
    ],
)
def test_normalize_symbol_name(raw, expected):
    assert normalize_symbol_name(raw) == expected


@pytest.mark.parametrize(
    "name",
    [
        "printf",
        "fprintf",
        "__fprintf_chk",
        "syslog",
        "_NSLog",
        "OutputDebugStringA",
        "OutputDebugStringW",
        "DbgPrintEx",
        "__assert_fail",
        "__assert_rtn",
        "_wassert",
        "g_log",
        "g_return_if_fail_warning",
        "__android_log_print",
        "_os_log_impl",
        "WPP_SF_s",
        "av_log",
        "log_error",
        "LogError",
        "logger_write",
        "MyTraceEvent",
        "debug_print",
        "report_error",
        "kernel_panic",
        "ap_log_error",
        "printf@plt",
        "j_log_warn",
    ],
)
def test_builtin_log_functions(name):
    assert DEFAULT_LOG_MATCHER(name)
    assert DEFAULT_LOG_MATCHER.matches(name)


@pytest.mark.parametrize(
    "name",
    ["dialog_show", "ShowDialog", "catalog_add", "login", "blog_post", "memcpy", "socket", "strlen", "", "   ", None, 7],
)
def test_not_log_functions(name):
    assert not DEFAULT_LOG_MATCHER(name)


def test_name_words():
    assert name_words("LogErrorMessage") == ["log", "error", "message"]
    assert name_words("XMLHttpRequest") == ["xml", "http", "request"]
    assert name_words("log_v2_write") == ["log", "v", "2", "write"]
    assert name_words("") == []


def test_extra_names_and_patterns():
    matcher, warnings = build_log_matcher(["MyLogger", "emit_*", "Diag?"], builtin=False)
    assert warnings == []
    assert matcher("MyLogger") and matcher("mylogger") and matcher("j_MyLogger")
    assert matcher("emit_warning") and matcher("EMIT_x")
    assert matcher("diag1") and not matcher("diag12")
    assert not matcher("printf")  # built-ins disabled
    combined, _ = build_log_matcher(["emit_*"])
    assert combined("printf") and combined("emit_now")


def test_extra_entries_are_validated():
    entries = ["ok_name", 5, None, "", "x" * (logfuncs.MAX_PATTERN_CHARS + 1), "**a**"]
    matcher, warnings = build_log_matcher(entries)
    assert len(warnings) == 3
    assert matcher("ok_name") and matcher("bba")
    assert matcher.patterns == ("*a*",)
    _, warnings = build_log_matcher("printf")  # type: ignore[arg-type]
    assert warnings and "list" in warnings[0]
    _, warnings = build_log_matcher(5)  # type: ignore[arg-type]
    assert warnings
    many, warnings = build_log_matcher([f"name_{i}" for i in range(logfuncs.MAX_EXTRA_PATTERNS + 10)])
    assert len(many.exact) <= logfuncs.MAX_EXTRA_PATTERNS * 2 and warnings
    empty, warnings = build_log_matcher(None)
    assert empty == DEFAULT_LOG_MATCHER and warnings == []


def test_matcher_is_immutable_and_hashable():
    matcher = LogFunctionMatcher(frozenset({"a"}), ("b*",), True)
    with pytest.raises(AttributeError):
        matcher.builtin = False  # type: ignore[misc]
    assert hash(matcher) == hash(LogFunctionMatcher(frozenset({"a"}), ("b*",), True))


@pytest.mark.parametrize(
    "pattern,text,expected",
    [
        ("*", "", True),
        ("*", "anything", True),
        ("", "", True),
        ("", "a", False),
        ("a*", "abc", True),
        ("*c", "abc", True),
        ("a?c", "abc", True),
        ("a?c", "ac", False),
        ("a*b*c", "aXXbYYc", True),
        ("a*b*c", "aXXbYY", False),
        ("*a*a*a*b", "a" * 50, False),
        ("log_*_impl", "log_error_impl", True),
        ("?", "", False),
    ],
)
def test_glob_match(pattern, text, expected):
    assert glob_match(pattern, text) is expected


def test_glob_match_is_not_exponential():
    start = time.perf_counter()
    assert not glob_match("*a" * 60 + "b", "a" * 500)
    elapsed = time.perf_counter() - start
    if os.environ.get("MAGIC_STRINGS_PERF"):
        assert elapsed < 30.0  # generous: catches exponential backtracking, not runner load
