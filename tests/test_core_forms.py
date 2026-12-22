"""The string forms added for C++ special members, more log prefixes, Objective-C and Swift."""

from __future__ import annotations

import os
import time

import pytest

from magic_strings.core import classifiers
from magic_strings.core.classifiers import (
    CHAIN_DECAY,
    Kind,
    classify_all,
    classify_string,
    has_printf_conversion,
    is_name_like,
    name_quality,
    rejection_reason,
)


def kind_and_name(text: str, **kwargs):
    result = classify_string(text, **kwargs)
    return None if result is None else (result.kind, result.extracted_name)


# --------------------------------------------------------------------------
# QUALIFIED_NAME: templates, destructors, operators, lambdas
# --------------------------------------------------------------------------

CXX_POSITIVE = [
    # Clang's template clause has no "with"
    ("void Foo<int>::bar() [T = int]", "Foo::bar"),
    ("void Foo<int, char>::bar() [T = int, U = char]", "Foo::bar"),
    ("void Foo<int>::bar() [Ts = <int, char>]", "Foo::bar"),
    ("void Foo<T>::bar() [with T = int; U = char]", "Foo::bar"),
    # destructors
    ("Foo::~Foo", "Foo::~Foo"),
    ("virtual Foo::~Foo()", "Foo::~Foo"),
    ("ns::Widget::~Widget()", "ns::Widget::~Widget"),
    ("public: virtual __thiscall Foo::~Foo(void)", "Foo::~Foo"),
    # operators
    ("bool Foo::operator==(const Foo &) const", "Foo::operator_eq"),
    ("Foo::operator==", "Foo::operator_eq"),
    ("Foo &Foo::operator=(Foo &&)", "Foo::operator_assign"),
    ("int Foo::operator()(int) const", "Foo::operator_call"),
    ("Foo::operator ()", "Foo::operator_call"),
    ("int &Vec::operator[](size_t)", "Vec::operator_index"),
    ("bool Foo::operator<(const Foo &) const", "Foo::operator_lt"),
    ("Foo Foo::operator<<(int)", "Foo::operator_shl"),
    ("Foo::operator bool() const", "Foo::operator_bool"),
    ("Foo::operator const char*() const", "Foo::operator_const_char_ptr"),
    ("void* Pool::operator new(size_t)", "Pool::operator_new"),
    ("void Pool::operator delete[](void *)", "Pool::operator_delete_array"),
    ("void* operator new(size_t)", "operator_new"),
    # lambdas
    ("Foo::bar::<lambda_1>::operator ()", "Foo::bar::lambda_1"),
    ("auto __cdecl Foo::bar::<lambda_2>::operator ()(void) const", "Foo::bar::lambda_2"),
    ("auto Foo::bar()::(anonymous class)::operator()() const", "Foo::bar::lambda"),
    ("auto Foo::bar(int)::(lambda at src/a.cpp:12:5)::operator()() const", "Foo::bar::lambda_12"),
    ("Foo::bar()::<lambda(int)>", "Foo::bar::lambda"),
    ("Foo::<lambda()>", "Foo::lambda"),
    ("Foo::bar()::{lambda(int)#2}::operator()(int) const", "Foo::bar::lambda_2"),
    # anonymous namespaces, every spelling
    ("`anonymous-namespace'::Foo::bar", "Foo::bar"),
    ("void (anonymous namespace)::Helper::run()", "Helper::run"),
]


@pytest.mark.parametrize("text,name", CXX_POSITIVE)
def test_cxx_special_members(text, name):
    assert kind_and_name(text) == (Kind.QUALIFIED_NAME, name)


CXX_NEGATIVE = [
    "Unknown operator in expression",
    "operator",
    "Foo::operator",
    "Foo::~",
    "~Foo()",
    "Foo::~Foo::bar",
    "foo()::bar",
    "Foo::bar(int)::baz",
    "void Foo<int>::bar() [x]",
    "void Foo::bar() [with T = int",
    "Foo::bar()::<lambda(int (*)(int))>",
    "Foo::operator operator",
]


@pytest.mark.parametrize("text", CXX_NEGATIVE)
def test_cxx_negative(text):
    result = classify_string(text)
    assert result is None or result.kind is not Kind.QUALIFIED_NAME or result.confidence < 0.5


CONVERSION_DECLARATORS = [
    ("Foo::operator int&&() const", "Foo::operator_int_rref"),
    ("Foo::operator int*&()", "Foo::operator_int_ptr_ref"),
    ("Foo::operator int&&&()", "Foo::operator_int_rref_ref"),
    ("Foo::operator const Bar&() const", "Foo::operator_const_Bar_ref"),
]


@pytest.mark.parametrize("text,name", CONVERSION_DECLARATORS)
def test_conversion_operator_declarators(text, name):
    # The declarator loop reads one "&" per step; "&&" must still become "rref".
    assert kind_and_name(text) == (Kind.QUALIFIED_NAME, name)
    assert [item.extracted_name for item in classify_all(text)][:1] == [name]


# A run of "&" that no "(" follows: the former "&{1,2}" declarator loop split a run of
# n "&" in Fibonacci(n) ways and tried every split (about 40 s at n = 40, effectively
# forever at n = 490). The n = 40 input goes first so a regression fails after a
# bounded wait instead of hanging the suite. Every input fits MAX_SIGNATURE_CHARS, so
# it reaches the C++ classifier.
OPERATOR_BACKTRACK_INPUTS = [
    "Foo::operator int" + "&" * 40 + " x(",
    "Foo::operator int" + "&" * 490 + " x(",
    "Foo::operator int" + "&" * 495,
    "Foo::operator int" + "& " * 240 + "x(",
    "Foo::operator int" + " &" * 240 + " x(",
    "Foo::operator x" + "const" * 95 + " y(",
    "Foo::operator int" + "*&&const" * 60 + " y(",
]
#: CPU seconds per input (process time, so parallel load does not count); the fixed
#: pattern needs about a millisecond.
OPERATOR_CPU_BOUND = 5.0


def test_conversion_operator_runs_do_not_backtrack():
    for text in OPERATOR_BACKTRACK_INPUTS:
        assert len(text) <= classifiers.MAX_SIGNATURE_CHARS
        for complete in (True, False):
            start = time.process_time()
            result = classify_string(text, complete=complete)
            elapsed = time.process_time() - start
            if os.environ.get("MAGIC_STRINGS_PERF"):
                assert elapsed < OPERATOR_CPU_BOUND, text[:40]
            assert result is None or result.kind is not Kind.QUALIFIED_NAME, text[:40]
            start = time.process_time()
            found = classify_all(text, complete=complete)
            elapsed = time.process_time() - start
            if os.environ.get("MAGIC_STRINGS_PERF"):
                assert elapsed < OPERATOR_CPU_BOUND, text[:40]
            assert all(item.kind is not Kind.QUALIFIED_NAME for item in found), text[:40]


def test_lambdas_score_lower_than_named_members():
    member = classify_string("auto Foo::bar::lambda_3() const")
    lambda_ = classify_string("auto Foo::bar()::(lambda at a.cpp:3:4)::operator()() const")
    assert member and lambda_ and lambda_.extracted_name == member.extracted_name
    assert lambda_.confidence == pytest.approx(member.confidence * 0.9, abs=1e-4)


def test_name_quality_of_destructors_and_objc():
    assert name_quality("Widget::~Widget") == pytest.approx(0.5 + 0.5 * 0.4)
    assert name_quality("a::~int") == 0.0
    assert name_quality("-[Foo bar:]") == 1.0
    assert name_quality("-[Foo bar") == 0.0
    assert name_quality(3) == 0.0


# --------------------------------------------------------------------------
# QUALIFIED_NAME: free functions with user types, Objective-C, Swift
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text,name",
    [
        ("void check(Header)", "check"),
        ("Header parse_header(int)", "parse_header"),
        ("static Header parse_header(Buffer, int)", "parse_header"),
        ("const Header parse_header(Header h)", "parse_header"),
    ],
)
def test_free_functions_with_user_types(text, name):
    result = classify_string(text)
    assert result is not None and (result.kind, result.extracted_name) == (Kind.QUALIFIED_NAME, name)
    strict = classify_string(text.replace("Header", "int").replace("Buffer", "int"))
    assert strict is not None and result.confidence < strict.confidence


@pytest.mark.parametrize(
    "text",
    ["Error In parse_header(int)", "Usage parse_header(Header)", "Header Footer parse(int)", "int parse(Error)"],
)
def test_user_types_are_not_message_words(text):
    result = classify_string(text)
    assert result is None or result.kind is not Kind.QUALIFIED_NAME


@pytest.mark.parametrize(
    "text,name,confidence",
    [
        ("-[Foo bar:]", "-[Foo bar:]", 0.9),
        ("+[Foo baz]", "+[Foo baz]", 0.9),
        ("-[Foo(Private) bar:baz:]", "-[Foo(Private) bar:baz:]", 0.9),
        ("-[Foo   bar]", "-[Foo bar]", 0.9),
        ("__30-[Foo bar:]_block_invoke", "-[Foo bar:]_block_invoke", 0.85),
        ("__30-[Foo bar:]_block_invoke_2", "-[Foo bar:]_block_invoke_2", 0.85),
    ],
)
def test_objective_c(text, name, confidence):
    result = classify_string(text)
    assert result is not None and result.kind is Kind.QUALIFIED_NAME
    assert result.extracted_name == name and result.confidence == confidence


@pytest.mark.parametrize("text", ["-[Foo]", "-[Foo bar", "__30-[Foo bar:]", "[Foo bar]", "-[1Foo bar]", "- [Foo bar]"])
def test_objective_c_negative(text):
    result = classify_string(text)
    assert result is None or not result.extracted_name.startswith(("-", "+"))


@pytest.mark.parametrize(
    "text,name", [("parseHeader(data:)", "parseHeader"), ("init(_:)", "init"), ("send(to:with:)", "send")]
)
def test_swift_function_names(text, name):
    result = classify_string(text)
    assert result is not None and (result.kind, result.extracted_name) == (Kind.QUALIFIED_NAME, name)


def test_swift_names_beat_bare_calls():
    swift = classify_string("parseHeader(data:)")
    bare = classify_string("parseHeader()")
    assert swift and bare and swift.confidence > 0.5 > bare.confidence


# --------------------------------------------------------------------------
# LOG_PREFIX: new forms
# --------------------------------------------------------------------------

LOG_FORMS = [
    ("MyDrv!DispatchCreate: Irp %p", "DispatchCreate"),
    ("MyDrv!DispatchCreate - Irp %p", "DispatchCreate"),
    ("mydrv.sys!DispatchCreate() failed", "DispatchCreate"),
    ("--> DriverEntry", "DriverEntry"),
    ("<-- DriverEntry", "DriverEntry"),
    ("==> parse_header()", "parse_header"),
    (">>> parse_header: start", "parse_header"),
    ("Entering parse_header", "parse_header"),
    ("Leaving parse_header", "parse_header"),
    ("Exiting function parse_header, status %d", "parse_header"),
    ("parse_header enter", "parse_header"),
    ("parse_header exit (%d)", "parse_header"),
    ("parse_header - bad magic", "parse_header"),
    ("parse_header() -- bad magic", "parse_header"),
    ("Error in parse_header: bad magic", "parse_header"),
    ("failed in function parse_header", "parse_header"),
    ("in parse_header(): bad magic", "parse_header"),
    ("bad magic in function parse_header", "parse_header"),
    ("bad magic in parse_header()", "parse_header"),
    ("mydrv: parse_header: bad magic", "parse_header"),
    ("%s: parse_header: bad magic", "parse_header"),
    ("ERR: parse_header: bad magic", "parse_header"),
    ("E: parse_header: bad magic", "parse_header"),
    ("parse_header:%d: bad magic", "parse_header"),
    ("[mydrv] parse_header: bad magic", "parse_header"),
    ("Foo<int>::bar: bad magic", "Foo::bar"),
    ("Foo<std::map<int, int>>::bar(): bad", "Foo::bar"),
    ("`anonymous-namespace'::Foo::bar: bad", "Foo::bar"),
    ("(anonymous namespace)::Foo::bar: bad", "Foo::bar"),
    ("Foo::~Foo: leaked %d objects", "Foo::~Foo"),
    ("ERROR: Foo<int>::bar: bad magic", "Foo::bar"),
]


@pytest.mark.parametrize("text,name", LOG_FORMS)
def test_new_log_prefix_forms(text, name):
    assert kind_and_name(text) == (Kind.LOG_PREFIX, name)


LOG_FORMS_NEGATIVE = [
    "Enter the password",
    "in progress",
    "in the middle of nowhere",
    "Content-Type: text/html",
    "x - 1",
    "a!b",
    "--> ",
    "parse_header -",
    "parse_header - %d",
    "Foo<int: bad",
    "Foo<int>>::bar: bad",
    "key: value: 12",
    "usage: prog: x",
    "error in file",
]


@pytest.mark.parametrize("text", LOG_FORMS_NEGATIVE)
def test_new_log_forms_negative(text):
    result = classify_string(text)
    assert result is None or result.confidence < 0.5


def test_prefix_chain_offers_every_segment():
    found = classify_all("mydrv: parse_header: bad magic")
    assert [item.extracted_name for item in found] == ["parse_header", "mydrv"]
    first, second = found
    assert first.confidence == pytest.approx(0.85 * CHAIN_DECAY * 1.0)
    assert second.confidence == pytest.approx(0.85 * 0.55)
    chain = classify_all("Net::Socket: connect_to: refused")
    assert {c.extracted_name for c in chain} == {"Net::Socket", "connect_to"}
    # Only chain segments and the name after a bracketed tag are offered as alternatives.
    tagged = classify_all("[mydrv] parse_header: bad magic")
    assert [c.extracted_name for c in tagged] == ["parse_header"]
    caller = classify_all("parse_header: called in function main_loop")
    assert [c.extracted_name for c in caller] == ["parse_header"]
    assert [c.extracted_name for c in classify_all("parse_header: bad magic")] == ["parse_header"]


def test_prefix_chain_limits():
    deep = ": ".join(f"seg_{index}" for index in range(10)) + ": tail"
    names = [item.extracted_name for item in classify_all(deep)]
    assert names and len(names) <= classifiers.MAX_CHAIN_SEGMENTS
    assert classify_all("mydrv: parse_header: %u") == () or all(
        item.extracted_name != "parse_header" for item in classify_all("mydrv: parse_header: %u")
    )


def test_classify_all_matches_classify_string():
    for text in [entry[0] for entry in LOG_FORMS + CXX_POSITIVE] + ["parse_header", "/src/a/parser.c", "nothing here"]:
        found = classify_all(text)
        best = classify_string(text)
        assert (found[0] if found else None) == best
        assert len({item.extracted_name for item in found}) == len(found)
        assert [item.confidence for item in found] == sorted((item.confidence for item in found), reverse=True)
    assert classify_all("ab") == ()
    assert classify_all("mydrv: parse_header: bad", kinds={Kind.IDENTIFIER}) == ()
    with pytest.raises(TypeError):
        classify_all(b"x")  # type: ignore[arg-type]


def test_indented_chains_are_scaled():
    plain = classify_all("mydrv: parse_header: bad magic")
    indented = classify_all("    mydrv: parse_header: bad magic")
    assert indented[0].confidence == pytest.approx(plain[0].confidence * 0.6, abs=1e-4)


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text,expected",
    [("%s", True), ("x %d y", True), ("100%%", False), ("%", False), ("no conversions", False), ("%-08.3lx", True)],
)
def test_has_printf_conversion(text, expected):
    assert has_printf_conversion(text) is expected


@pytest.mark.parametrize(
    "text,expected",
    [
        ("parse_header", True),
        ("Net::connect", True),
        ("-[Foo bar:]", True),
        ("-[Foo", False),
        ("Error", False),
        ("parse header", False),
        ("a::int", False),
        ("x" * 600, False),
        ("", False),
        (None, False),
    ],
)
def test_is_name_like(text, expected):
    assert is_name_like(text) is expected


@pytest.mark.parametrize(
    "text,complete,fragment",
    [
        ("ab", True, "too short"),
        ("see http://example.com/a.c", True, "a URL"),
        ("parse_header", False, "cut off"),
        ("int", True, "a C keyword"),
        ("sub_401000", True, "placeholder"),
        ("error", True, "common message word"),
        ("x" * 300, True, "longer than 256"),
        ("a1_2", True, "does not look like"),
        ("Error: something broke", True, "a message label (Error:)"),
        ("TypeError: bad value", True, "a message label (TypeError:)"),
        ("HTTPD: %u", True, "upper-case, macro-like"),
        ("PATH: not set", True, "a message label (PATH:)"),
        ("HeaderSize: %lu", True, "structure dump"),
        ("sub_401000: oops", True, "auto-generated placeholder"),
        ("a-b: c d", True, "is not a usable function name"),
        ("assertion failed: x > 0", True, "assertion message"),
        ("bytes read %d of %d", True, "format string"),
        ("hello world", True, "no recognised"),
    ],
)
def test_rejection_reason(text, complete, fragment):
    assert fragment in rejection_reason(text, complete=complete)


def test_rejection_reason_for_names_and_bad_input():
    assert rejection_reason("parse_header: bad magic") == ""
    with pytest.raises(TypeError):
        rejection_reason(None)  # type: ignore[arg-type]
