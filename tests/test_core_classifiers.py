from __future__ import annotations

import pytest

from magic_strings.core import classifiers
from magic_strings.core.classifiers import (
    KIND_PRIORITY,
    MAX_INPUT_CHARS,
    Classification,
    Kind,
    classify_string,
    name_quality,
    name_shape,
    parse_kind,
)


def kind_and_name(text: str, **kwargs):
    result = classify_string(text, **kwargs)
    return None if result is None else (result.kind, result.extracted_name)


# --------------------------------------------------------------------------
# ASSERT
# --------------------------------------------------------------------------

ASSERT_POSITIVE = [
    # The spec example; Rust-style "assertion failed: <name>" with a bare identifier.
    ("assertion failed: parse_header", "parse_header"),
    ("Assertion failed: parse_header()", "parse_header"),
    ("ASSERTION FAILED: parse_header: len > 0", "parse_header"),
    ("assert failed: parse_header", "parse_header"),
    ("assertion failure! parse_header", "parse_header"),
    ("Assertion failed in parse_header", "parse_header"),
    ("Assertion failed in function parse_header at line 42", "parse_header"),
    ("ASSERT(len > 0) failed in parse_header: oops", "parse_header"),
    ("assertion 'ptr != NULL' failed in Net::Socket::send", "Net::Socket::send"),
    ("assertion violated in parse_header()", "parse_header"),
    # FreeBSD/macOS libc __assert() message: Assertion failed: (<expr>), function <func>, file <file>, line <n>.
    ("Assertion failed: (n > 0), function parse_header, file src/parse.c, line 9.", "parse_header"),
    # glibc __assert_fail() message: <program>: <file>:<line>: <func>: Assertion `<expr>' failed.
    ("prog: src/parse.c:12: parse_header: Assertion `n > 0' failed.", "parse_header"),
    ("parse_header: Assertion `n > 0' failed.", "parse_header"),
    # GLib g_return_if_fail_warning() message: <func>: assertion '<expr>' failed
    ("parse_header: assertion 'buf != NULL' failed", "parse_header"),
    ("parse_header(): assertion failed", "parse_header"),
    ("parse_header: assertion failure in block 3", "parse_header"),
]


@pytest.mark.parametrize("text,name", ASSERT_POSITIVE)
def test_assert_positive(text, name):
    assert kind_and_name(text) == (Kind.ASSERT, name)


ASSERT_NEGATIVE = [
    "assertion failed",
    "assertion failed: ",
    "assertion failed: x > 0",  # Rust assert!(x > 0): an expression, not a name
    "assertion failed: self.len() > 0",
    "Assertion failed: x, file foo.c, line 12",  # MSVC _assert(): the expression comes first
    "assertion failed: 123",
    "assertion failed: int",
    "assertion failed: Error",
    "assertion failed in parser.c",
    "assert",
    "assertions are enabled",
]


@pytest.mark.parametrize("text", ASSERT_NEGATIVE)
def test_assert_negative(text):
    result = classify_string(text)
    assert result is None or result.kind is not Kind.ASSERT


def test_assert_confidence_reflects_the_form():
    bare = classify_string("assertion failed: parse_header")
    parens = classify_string("assertion failed: parse_header()")
    tail = classify_string("assertion failed: parse_header: n > 0")
    bsd = classify_string("Assertion failed: (n), function parse_header, file a.c, line 1.")
    assert bare is not None and parens is not None and tail is not None and bsd is not None
    assert bare.confidence < tail.confidence < parens.confidence < bsd.confidence


def test_assert_glibc_scan_checks_several_occurrences():
    text = "assertion helper: x: parse_header: Assertion `ok' failed."
    assert kind_and_name(text) == (Kind.ASSERT, "parse_header")
    assert classify_string("Assertion `x' failed") is None  # no name before it
    assert kind_and_name("a::b: Assertion `x' failed") == (Kind.ASSERT, "a::b")


# --------------------------------------------------------------------------
# LOG_PREFIX
# --------------------------------------------------------------------------

LOG_POSITIVE = [
    ("parse_header: bad magic", "parse_header"),
    ("parse_header : bad magic", "parse_header"),
    ("parse_header(): bad magic", "parse_header"),
    ("parse_header():", "parse_header"),
    ("parse_header() called twice", "parse_header"),
    ("parse_header (): bad magic", "parse_header"),
    ("read_block(%u): short read", "read_block"),
    ("parse_header()", "parse_header"),
    ("[parse_header] bad magic", "parse_header"),
    ("[parse_header]: bad magic", "parse_header"),
    ("Net::Socket::connect: refused", "Net::Socket::connect"),
    ("ERROR: parse_header: bad magic", "parse_header"),
    ("[WARN] parse_header: bad magic", "parse_header"),
    ("<3>parse_header: bad magic", "parse_header"),
    ("\x013parse_header: bad magic", "parse_header"),
    ("parse_header: %s\n", "parse_header"),
    ("parse_header() - done", "parse_header"),
    ("parse_header() is deprecated", "parse_header"),
]


@pytest.mark.parametrize("text,name", LOG_POSITIVE)
def test_log_prefix_positive(text, name):
    assert kind_and_name(text) == (Kind.LOG_PREFIX, name)


LOG_NEGATIVE = [
    "Usage: prog [options]",
    "Error: something broke",
    "Warning: low disk",
    "Note: see manual",
    "error: unknown option",
    "Content-Type: text/html",
    "Host: example.com",
    "http://example.com/path",
    "file:///etc/passwd",
    "key:value",
    "parse_header:bad magic",
    "%s: invalid option",
    "C: drive",
    "if (x) return",
    "while(1) loop",
    "sizeof(int) mismatch",
    "parse_header()bad",
    "foo()::bar",
    "sub_401000: oops",
    "PATH: not set",
    "[INFO] started",
    "std::bad_alloc: what",
]


@pytest.mark.parametrize("text", LOG_NEGATIVE)
def test_log_prefix_negative(text):
    result = classify_string(text)
    assert result is None or result.confidence < 0.5


def test_callee_failure_messages_score_low():
    self_report = classify_string("parse_header(): bad magic")
    callee_report = classify_string("parse_header() failed")
    returned = classify_string("parse_header() returned %d")
    neutral = classify_string("parse_header() called twice")
    with_args = classify_string("open(%s) failed")
    assert self_report and callee_report and returned and neutral and with_args
    assert callee_report.confidence < neutral.confidence < self_report.confidence
    assert returned.confidence == callee_report.confidence
    assert with_args.confidence < callee_report.confidence


def test_level_prefix_lowers_confidence_slightly():
    plain = classify_string("parse_header: bad magic")
    tagged = classify_string("ERROR: parse_header: bad magic")
    assert plain and tagged and tagged.confidence < plain.confidence
    assert tagged.confidence == pytest.approx(plain.confidence * 0.95, abs=1e-4)


# --------------------------------------------------------------------------
# QUALIFIED_NAME
# --------------------------------------------------------------------------

QUALIFIED_POSITIVE = [
    # MSVC __FUNCTION__
    ("Net::Socket::connect", "Net::Socket::connect"),
    ("CParser::Run", "CParser::Run"),
    # GCC/Clang __PRETTY_FUNCTION__
    ("virtual bool Net::Socket::connect(int)", "Net::Socket::connect"),
    ("static int Registry::count()", "Registry::count"),
    ("void Foo<T>::bar() [with T = int]", "Foo::bar"),
    ("std::string Config::get_value(const std::string&) const", "Config::get_value"),
    ("int parse_header(const char *)", "parse_header"),
    ("void parse_header(void)", "parse_header"),
    ("size_t buffer_length(struct buffer*, unsigned int)", "buffer_length"),
    ("(anonymous namespace)::Helper::run", "Helper::run"),
    ("{anonymous}::Helper::run()", "Helper::run"),
    # MSVC __FUNCSIG__
    ("public: virtual void __thiscall Foo::Bar::baz(void)", "Foo::Bar::baz"),
    ("int __cdecl parse_header(const char *)", "parse_header"),
    ("`anonymous namespace'::Foo::bar", "Foo::bar"),
    ("Foo::bar()", "Foo::bar"),
    ("Foo::bar() const &", "Foo::bar"),
    ("void ns::Widget<std::map<int, char>>::paint(int (*)(int))", "ns::Widget::paint"),
]


@pytest.mark.parametrize("text,name", QUALIFIED_POSITIVE)
def test_qualified_positive(text, name):
    assert kind_and_name(text) == (Kind.QUALIFIED_NAME, name)


QUALIFIED_NEGATIVE = [
    "Error in Foo::bar",
    "Run program(s)",
    "Expected value(s)",
    "a::b::c::d::e::f::g::h::i",
    "Foo::",
    "::Foo",
    "Foo<<T>::bar",
    "Foo<T>>::bar",
    "Foo::bar(\"x\")",
    "Foo::bar(int",
    "void (*Foo::get_handler())(int)",
    "Foo::int",
    "x" * 600 + "::y",
]


@pytest.mark.parametrize("text", QUALIFIED_NEGATIVE)
def test_qualified_negative(text):
    result = classify_string(text)
    assert result is None or result.kind is not Kind.QUALIFIED_NAME


def test_library_namespaces_score_low():
    std = classify_string("std::bad_alloc")
    own = classify_string("net::bad_alloc")
    assert std and own and std.confidence == pytest.approx(own.confidence / 2)


def test_signatures_beat_bare_names():
    bare = classify_string("Net::Socket::connect")
    signature = classify_string("bool Net::Socket::connect(int)")
    assert bare and signature and signature.confidence > bare.confidence


# --------------------------------------------------------------------------
# FILE_PATH
# --------------------------------------------------------------------------

PATH_POSITIVE = [
    ("/src/net/parser.c", "parser"),
    ("C:\\src\\http-parser.cpp", "http_parser"),
    ("../lib/foo.tab.c", "foo_tab"),
    ("parser.c", "parser"),
    ("D:\\a\\_work\\1\\s\\src\\x_y.cc", "x_y"),
    ("/build/glibc-2.31/libio/fileops.c", "fileops"),
    ("src/Widget.mm", "Widget"),
    ("C:/Program Files/dev/src/main_loop.rs", "main_loop"),
]


@pytest.mark.parametrize("text,name", PATH_POSITIVE)
def test_path_positive(text, name):
    assert kind_and_name(text) == (Kind.FILE_PATH, name)


PATH_NEGATIVE = [
    "/etc/passwd",
    "C:\\Windows\\System32\\kernel32.dll",
    "parser.c:123",
    "http://example.com/a.c",
    "%s/%s.c",
    "a.c",
    "/src/error.c",
    "src/my file.c",
    "*.c",
    "/src/ parser.c",
    "/src/123.c",
    "src/" * 70 + "x_y.c",
    "src\n/parser.c",
]


@pytest.mark.parametrize("text", PATH_NEGATIVE)
def test_path_negative(text):
    result = classify_string(text)
    assert result is None or result.kind is not Kind.FILE_PATH


def test_paths_are_weak_evidence():
    with_dir = classify_string("/src/net/http_parser.c")
    bare = classify_string("http_parser.c")
    assert with_dir and bare
    assert bare.confidence < with_dir.confidence <= 0.3


# --------------------------------------------------------------------------
# IDENTIFIER
# --------------------------------------------------------------------------

IDENTIFIER_POSITIVE = ["parse_header", "parseHeader", "ParseHeader", "sha256_init", "XMLParser", "init_v2", "__do_global"]


@pytest.mark.parametrize("text", IDENTIFIER_POSITIVE)
def test_identifier_positive(text):
    assert kind_and_name(text) == (Kind.IDENTIFIER, text)


IDENTIFIER_NEGATIVE = [
    "int",
    "Error",
    "ab",
    "x" * 300,
    "deadbeefcafebabe",
    "sub_401000",
    "hello world",
    "_1",
    "true",
    "usage",
]


@pytest.mark.parametrize("text", IDENTIFIER_NEGATIVE)
def test_identifier_negative(text):
    result = classify_string(text)
    assert result is None or result.kind is not Kind.IDENTIFIER


@pytest.mark.parametrize("text", ["PATH", "GET", "LD_PRELOAD", "CONFIG_DEBUG"])
def test_upper_case_identifiers_are_negligible(text):
    # Macros, environment variables and protocol verbs are almost never function names.
    result = classify_string(text)
    assert result is None or (result.kind is Kind.IDENTIFIER and result.confidence < 0.1)


def test_identifiers_are_weaker_than_messages():
    identifier = classify_string("parse_header")
    message = classify_string("parse_header: bad magic")
    assert identifier and message and identifier.confidence < 0.5 < message.confidence


def test_random_looking_identifiers_score_very_low():
    result = classify_string("aGVsbG8")
    assert result is not None and result.confidence < 0.1


# --------------------------------------------------------------------------
# Shared behaviour
# --------------------------------------------------------------------------


def test_priority_breaks_ties():
    assert KIND_PRIORITY[0] is Kind.ASSERT
    result = classify_string("parse_header: assertion failed")
    assert result is not None and result.kind is Kind.ASSERT


def test_kinds_filter():
    text = "parse_header: assertion failed"
    only_log = classify_string(text, kinds={Kind.LOG_PREFIX})
    assert only_log is not None and only_log.kind is Kind.LOG_PREFIX
    assert classify_string(text, kinds=set()) is None
    assert classify_string("parse_header", kinds=[Kind.ASSERT]) is None


def test_incomplete_strings_skip_whole_string_classifiers():
    assert classify_string("parse_header", complete=False) is None
    assert classify_string("/src/parser.c", complete=False) is None
    assert classify_string("Net::Socket::connect", complete=False) is None
    assert classify_string("assertion failed: parse_header", complete=False) is None
    assert kind_and_name("assertion failed: parse_header: x", complete=False) == (Kind.ASSERT, "parse_header")
    assert kind_and_name("parse_header: bad", complete=False) == (Kind.LOG_PREFIX, "parse_header")


def test_long_strings_are_cut_and_treated_as_incomplete():
    long_message = "parse_header: " + "x" * (MAX_INPUT_CHARS * 2)
    assert kind_and_name(long_message) == (Kind.LOG_PREFIX, "parse_header")
    assert classify_string("a" * (MAX_INPUT_CHARS + 10)) is None


def test_whitespace_is_ignored():
    assert kind_and_name("  \tparse_header: bad magic\r\n") == (Kind.LOG_PREFIX, "parse_header")
    assert classify_string("   ") is None
    assert classify_string("ab") is None


def test_results_are_deterministic_and_bounded():
    for text, _name in ASSERT_POSITIVE + LOG_POSITIVE + QUALIFIED_POSITIVE + PATH_POSITIVE:
        first = classify_string(text)
        assert first == classify_string(text)
        assert first is not None and 0.0 < first.confidence <= 1.0


def test_classify_rejects_non_strings():
    for value in (None, b"parse_header", 3, ["x"]):
        with pytest.raises(TypeError):
            classify_string(value)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "name,expected",
    [
        ("parse_header", 1.0),
        ("parseHeader", 0.9),
        ("XMLParser", 0.9),
        ("sha256", 0.75),
        ("init", 0.55),
        ("Parse", 0.4),
        ("PARSE_HEADER", 0.15),
        ("aGVsbG8", 0.1),
        ("ab", 0.0),
        ("int", 0.0),
        ("Error", 0.0),
        ("__error__", 0.0),
        ("sub_401000", 0.0),
        ("deadbeefcafe", 0.0),
        ("_1", 0.0),
        ("x1", 0.0),
        ("a-b-c", 0.0),
        ("a" * 257, 0.0),
        (None, 0.0),
    ],
)
def test_name_shape(name, expected):
    assert name_shape(name) == expected


def test_name_quality_for_qualified_names():
    assert name_quality("parse_header") == 1.0
    assert name_quality("Net::connect") == pytest.approx(0.5 + 0.5 * 0.55)
    assert name_quality("Net::Error") == 0.5
    assert name_quality("std::thing_one") == pytest.approx(0.5)
    assert name_quality("a::int") == 0.0
    assert name_quality("a::b::c::d::e::f::g::h::i") == 0.0
    assert name_quality("a::") == 0.0


def test_parse_kind():
    assert parse_kind("assert") is Kind.ASSERT
    assert parse_kind(" log-prefix ") is Kind.LOG_PREFIX
    assert parse_kind("Qualified Name") is Kind.QUALIFIED_NAME
    assert parse_kind(Kind.FILE_PATH) is Kind.FILE_PATH
    for bad in ("nope", "", None, 3):
        with pytest.raises(ValueError):
            parse_kind(bad)


def test_classification_validation():
    assert Classification(Kind.IDENTIFIER, "x", 1).confidence == 1.0
    with pytest.raises(TypeError):
        Classification("IDENTIFIER", "x", 0.5)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        Classification(Kind.IDENTIFIER, "", 0.5)
    with pytest.raises(TypeError):
        Classification(Kind.IDENTIFIER, "x", True)
    for bad in (-0.1, 1.5, float("nan"), float("inf"), 10**400):
        with pytest.raises(ValueError):
            Classification(Kind.IDENTIFIER, "x", bad)


def test_stopwords_are_lower_case_words():
    assert all(word == word.lower() and word.isidentifier() for word in classifiers.STOPWORDS)
    assert "error" in classifiers.STOPWORDS and "main" not in classifiers.STOPWORDS


@pytest.mark.parametrize(
    "text",
    [
        "Foo" + "<" * 17 + "T" + ">" * 17 + "::bar()",  # template nesting beyond the limit
        "Foo::bar" + "(" * 17 + ")" * 17,  # parenthesis nesting beyond the limit
        "Foo::bar() notconst",  # "const" is part of another word, not a qualifier
        "int parse_header(int,,int)",  # empty parameter
        "int parse_header(foo)",  # parameter that does not name a type
    ],
)
def test_signature_edge_cases_are_not_qualified_names(text):
    result = classify_string(text)
    assert result is None or result.kind is not Kind.QUALIFIED_NAME


def test_signature_type_tokens():
    assert kind_and_name("BOOL parse_header(DWORD, LPVOID)") == (Kind.QUALIFIED_NAME, "parse_header")
    assert kind_and_name("int parse_header(const QString &)") == (Kind.QUALIFIED_NAME, "parse_header")
    strict = classify_string("int parse_header(int)")
    # Capitalised user types in free functions are accepted, but trusted less than C types.
    plain = classify_string("int parse_header(QString)")
    assert plain is not None and plain.kind is Kind.QUALIFIED_NAME and plain.extracted_name == "parse_header"
    free = classify_string("QString parse_header(int)")
    assert free is not None and free.kind is Kind.QUALIFIED_NAME and free.extracted_name == "parse_header"
    assert strict is not None and plain.confidence < strict.confidence and free.confidence < strict.confidence
    assert kind_and_name("QString Net::name(int)") == (Kind.QUALIFIED_NAME, "Net::name")
    assert kind_and_name("char *parse_header(void)") == (Kind.QUALIFIED_NAME, "parse_header")
    assert kind_and_name("int parse_header(char buf[], ...)") == (Kind.QUALIFIED_NAME, "parse_header")


def test_glibc_form_with_parentheses():
    assert kind_and_name("parse_header(): Assertion `x' failed.") == (Kind.ASSERT, "parse_header")


def test_names_need_two_letters():
    assert name_shape("a12") == 0.0
    assert name_shape("_a_1") == 0.0
    assert name_shape("ab1") == 0.75


# --------------------------------------------------------------------------
# Patterns found in real binaries
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "HeaderSize: %lu",  # structure dumps print one field per line
        "    total_length: 0x%0*llx",
        "Parameter1: %p",
        "line_range: %u",
        "opcode_base: %u, %d",
        "args: (",
        "BaseOffsets: [",
        "_abc_negative_cache: z",
        "[parse_state] %d",
    ],
)
def test_value_dumps_are_not_log_prefixes(text):
    assert classify_string(text) is None


@pytest.mark.parametrize("text", ["parse_header: %s", "parse_header: {}", "parse_header: %d items", "parse_header: ok"])
def test_messages_with_text_or_string_conversions_are_kept(text):
    assert kind_and_name(text) == (Kind.LOG_PREFIX, "parse_header")


def test_indented_messages_score_lower():
    plain = classify_string("parse_header: bad magic")
    indented = classify_string("    parse_header: bad magic")
    assert plain and indented and indented.confidence == pytest.approx(plain.confidence * 0.6, abs=1e-4)


@pytest.mark.parametrize(
    "text",
    [
        "IOBase (and its subclasses) support the iterator protocol",
        "MemorySSA (see the docs) for details",
        "Tag_FP_arch (deprecated)",
        "riscv_vls_cc(128)",
        "channel_close(cid, *, send=None, recv=None, force=False)",
        "GetSystemTimePreciseAsFileTime()",
    ],
)
def test_prose_and_bare_signatures_are_weak(text):
    result = classify_string(text)
    assert result is None or result.confidence < 0.5


def test_exception_labels_are_skipped():
    assert kind_and_name("TypeError: print_exception(): Exception expected") == (Kind.LOG_PREFIX, "print_exception")
    assert classify_string("ValueError: invalid literal for int()") is None
    assert classify_string("RuntimeError: boom happened") is None


@pytest.mark.parametrize("text", ["X86ISD::Wrapper", "EarlyDataState::Rejected", "darwin::Assembler", "gcc::Linker"])
def test_enum_like_qualified_names_fall_below_the_threshold(text):
    result = classify_string(text)
    assert result is not None and result.kind is Kind.QUALIFIED_NAME and result.confidence < 0.5


def test_free_function_signatures_need_c_types():
    assert classify_string("Form fused FP ops (e.g. FMAs)") is None or classify_string(
        "Form fused FP ops (e.g. FMAs)"
    ).kind is not Kind.QUALIFIED_NAME
    assert kind_and_name("struct buffer *buffer_new(size_t)") == (Kind.QUALIFIED_NAME, "buffer_new")
    assert kind_and_name("static inline unsigned int hash_bytes(const void *, size_t)") == (
        Kind.QUALIFIED_NAME,
        "hash_bytes",
    )
    free = classify_string("Error In parse_header(int)")
    assert free is None or free.kind is not Kind.QUALIFIED_NAME
