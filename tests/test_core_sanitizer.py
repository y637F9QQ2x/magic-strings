from __future__ import annotations

import pytest

from magic_strings.core import sanitizer
from magic_strings.core.sanitizer import (
    C_KEYWORDS,
    MAX_NAME_LENGTH,
    has_letter,
    is_placeholder_name,
    is_valid_c_identifier,
    is_valid_function_name,
    sanitize_name,
    sanitize_qualified_name,
    split_scope,
)

# ISO/IEC 9899:2011 (C11), 6.4.1 Keywords: 44 keywords.
C11_KEYWORDS = """
auto break case char const continue default do double else enum extern float for goto if inline int long
register restrict return short signed sizeof static struct switch typedef union unsigned void volatile while
_Alignas _Alignof _Atomic _Bool _Complex _Generic _Imaginary _Noreturn _Static_assert _Thread_local
""".split()
# ISO/IEC 9899:2024 (C23), 6.4.1: keywords added relative to C11.
C23_ADDITIONS = """
alignas alignof bool constexpr false nullptr static_assert thread_local true typeof typeof_unqual _BitInt
_Decimal128 _Decimal32 _Decimal64
""".split()


def test_keyword_table_matches_the_standards():
    assert len(C11_KEYWORDS) == 44
    assert len(C23_ADDITIONS) == 15
    assert C_KEYWORDS == frozenset(C11_KEYWORDS) | frozenset(C23_ADDITIONS)


@pytest.mark.parametrize("name", ["a", "_", "_x1", "parse_header", "A" * 100, "__libc_start_main", "x86_64"])
def test_valid_identifiers(name):
    assert is_valid_c_identifier(name)


@pytest.mark.parametrize(
    "value", ["", "1a", "a-b", "a b", "int", "_Bool", "café", "a\n", "a::b", None, 1, b"abc", ["a"]]
)
def test_invalid_identifiers(value):
    assert not is_valid_c_identifier(value)


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("parse_header", "parse_header"),
        ("parse-header", "parseheader"),
        ("  spaced name ", "spacedname"),
        ("parse_header()", "parse_header"),
        ("Foo::bar", "Foobar"),
        ("1abc", "fn_1abc"),
        ("123", "fn_123"),
        ("9_lives", "fn_9_lives"),
        ("int", "fn_int"),
        ("_Bool", "fn__Bool"),
        ("i.n.t", "fn_int"),
        ("", ""),
        ("!!!", ""),
        ("\x00\x01\x02", ""),
        ("café_init", "cafe_init"),
        ("\uff26\uff55\uff4c\uff4c", "Full"),
        ("ﬁle_open", "file_open"),
        ("\u65e5\u672c\u8a9e", ""),
        ("\u0661\u0662", ""),
        ("²nd", "fn_2nd"),
        ("naïve", "naive"),
        ("___", "___"),
        ("a" * 100, "a" * 100),
        ("a" * 300, "a" * 256),
        ("1" * 300, "fn_" + "1" * 253),
    ],
)
def test_sanitize_name(raw, expected):
    assert sanitize_name(raw) == expected


@pytest.mark.parametrize(
    "raw,limit,expected",
    [
        ("a" * 100, 64, "a" * 64),
        ("1" * 100, 64, "fn_" + "1" * 61),
        ("parse_header", 8, "parse_he"),
        ("int", 8, "fn_int"),
    ],
)
def test_sanitize_name_with_a_limit(raw, limit, expected):
    assert sanitize_name(raw, max_length=limit) == expected


@pytest.mark.parametrize("limit,error", [(7, ValueError), (257, ValueError), (True, TypeError), (64.0, TypeError)])
def test_sanitize_limits_are_validated(limit, error):
    with pytest.raises(error):
        sanitize_name("x", max_length=limit)
    with pytest.raises(error):
        sanitize_qualified_name("a::b", max_length=limit)


def test_sanitize_output_is_always_short_and_valid():
    samples = ["x" * 70000, "1" * 64, "1" * 63, "_" * 80, "a-" * 100, "é" * 100, "int" * 30]
    for sample in samples:
        name = sanitize_name(sample)
        assert len(name) <= MAX_NAME_LENGTH
        assert name == "" or is_valid_c_identifier(name)
        assert sanitize_name(name) == name  # idempotent


def test_sanitize_only_scans_a_bounded_prefix():
    assert sanitize_name("!" * sanitizer.MAX_SCAN_CHARS + "late") == ""
    assert sanitize_name("!" * (sanitizer.MAX_SCAN_CHARS - 4) + "late") == "late"


def test_sanitize_rejects_non_strings():
    with pytest.raises(TypeError):
        sanitize_name(None)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        sanitize_name(b"abc")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        sanitize_qualified_name(42)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "raw,keep,expected",
    [
        ("ns::Class::method", True, "ns::Class::method"),
        ("ns::Class::method", False, "ns_Class_method"),
        ("ns::::method", True, "ns::method"),
        ("::method", True, "method"),
        ("::", True, ""),
        ("std::2d", True, "std::fn_2d"),
        ("Foo::int", True, "Foo::fn_int"),
        ("plain", True, "plain"),
        ("a-b::c d", True, "ab::cd"),
        ("a::b::c::d::e::f::g::h::i::j", True, "c::d::e::f::g::h::i::j"),
    ],
)
def test_sanitize_qualified_name(raw, keep, expected):
    assert sanitize_qualified_name(raw, keep_scope=keep) == expected


def test_qualified_names_drop_outer_scopes_to_fit():
    outer = "Outer" + "x" * 30
    inner = "Inner" + "y" * 30
    name = sanitize_qualified_name(f"{outer}::{inner}::method", max_length=64)
    assert name == f"{inner}::method"
    assert len(name) <= 64
    long_last = "m" * 100
    assert sanitize_qualified_name(f"ns::{long_last}", max_length=64) == "m" * 64
    joined = sanitize_qualified_name(f"{outer}::{inner}::method", keep_scope=False, max_length=64)
    assert len(joined) == 64 and joined.startswith(outer + "_")
    # Without a limit the default cap is MAX_NAME_LENGTH and nothing is dropped here.
    assert sanitize_qualified_name(f"{outer}::{inner}::method") == f"{outer}::{inner}::method"
    huge = "::".join(["s" * 100] * 4)
    assert len(sanitize_qualified_name(huge)) <= MAX_NAME_LENGTH


@pytest.mark.parametrize(
    "raw,keep,expected",
    [
        ("Foo::~Foo", True, "Foo::~Foo"),
        ("Foo::~Foo", False, "Foo_dtor"),
        ("ns::Widget:: ~Widget", True, "ns::Widget::~Widget"),
        ("ns::Widget::~Widget", False, "ns_Widget_dtor"),
        ("::~Foo", True, "Foo"),
    ],
)
def test_destructor_names(raw, keep, expected):
    assert sanitize_qualified_name(raw, keep_scope=keep) == expected
    assert is_valid_function_name(expected)


@pytest.mark.parametrize(
    "raw,keep,expected",
    [
        ("A::B::~@@", True, "A::B"),
        ("A::B::~@@", False, "A_B"),
        ("A::B:: ~ ", True, "A::B"),
        ("A::B::~", False, "A_B"),
        ("B::~@@", True, "B"),
    ],
)
def test_destructor_with_an_empty_name_is_not_a_destructor(raw, keep, expected):
    # The "~" belongs to the dropped component: the class must not become a destructor.
    name = sanitize_qualified_name(raw, keep_scope=keep)
    assert name == expected
    assert "~" not in name and "dtor" not in name


def test_destructors_keep_their_class_when_shortened():
    cls = "C" * 40
    assert sanitize_qualified_name(f"outer::{cls}::~{cls}", max_length=85) == f"{cls}::~{cls}"
    assert sanitize_qualified_name(f"outer::{cls}::~{cls}", max_length=60) == ""


@pytest.mark.parametrize(
    "name", ["sub_401000", "sub_0", "j_sub_401000", "FUN_00401000", "fcn.00401000", "fcn_1000", "sub_DEADBEEF"]
)
def test_placeholders(name):
    assert is_placeholder_name(name)


@pytest.mark.parametrize(
    "name",
    ["sub_", "sub_xyz", "sub_401000_1", "parse_header", "SUB_401000", "subroutine", "j_parse", "", None, 0x401000],
)
def test_not_placeholders(name):
    assert not is_placeholder_name(name)


@pytest.mark.parametrize(
    "name,valid",
    [
        ("parse_header", True),
        ("a" * 64, True),
        ("a" * 256, True),
        ("a" * 257, False),
        ("Foo::~Foo", True),
        ("Foo::~Foo::bar", False),
        ("~Foo", False),
        ("Foo::~", False),
        ("-[Foo bar:]", True),
        ("+[Foo(Cat) bar:baz:]", True),
        ("-[Foo bar:]_block_invoke_2", True),
        ("-[Foo bar:", False),
        ("-[Foo]", False),
        ("-[Foo  bar]", False),
        ("ns::Class::method", True),
        ("a::b::c::d::e::f::g::h", True),
        ("a::b::c::d::e::f::g::h::i", False),
        ("a::int", False),
        ("a:b", False),
        ("a::", False),
        ("::a", False),
        ("", False),
        ("int", False),
        (None, False),
        ("1abc", False),
    ],
)
def test_valid_function_names(name, valid):
    assert is_valid_function_name(name) is valid


def test_split_scope_and_has_letter():
    assert split_scope("a::b") == ["a", "b"]
    assert split_scope("a") == ["a"]
    assert has_letter("_1a") and has_letter("Z")
    assert not has_letter("___") and not has_letter("123") and not has_letter("")
