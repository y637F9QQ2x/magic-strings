"""Function-name utilities: C identifier checks, sanitizing and placeholder detection."""

from __future__ import annotations

import re
import unicodedata

__all__ = [
    "C_KEYWORDS",
    "CXX_KEYWORDS",
    "CXX_SYNTAX_PREFIXES",
    "DEFAULT_NAME_LENGTH",
    "DESTRUCTOR_WORD",
    "DIGIT_PREFIX",
    "MAX_COMPONENTS",
    "MAX_NAME_LENGTH",
    "MAX_SCAN_CHARS",
    "MIN_NAME_LIMIT",
    "SCOPE_SEPARATOR",
    "has_letter",
    "is_objc_method_name",
    "is_placeholder_name",
    "is_valid_c_identifier",
    "is_valid_function_name",
    "sanitize_name",
    "sanitize_qualified_name",
    "split_scope",
]

#: Longest function name this extension accepts or produces (Binary Ninja itself has no limit).
MAX_NAME_LENGTH = 256
#: Default length limit for new names (``NamingOptions.max_name_length``, setting ``maxNameLength``).
DEFAULT_NAME_LENGTH = 128
#: Smallest length limit the sanitizers accept.
MIN_NAME_LIMIT = 8
#: Prepended to names that would start with a digit (or be a C keyword).
DIGIT_PREFIX = "fn_"
#: Last component of a destructor name when C++ scopes are joined with ``_`` (``Foo_dtor``).
DESTRUCTOR_WORD = "dtor"
#: Most ``::`` components kept in a qualified name.
MAX_COMPONENTS = 8
#: Input characters examined by the sanitizers; anything later is ignored.
MAX_SCAN_CHARS = 1 << 16
SCOPE_SEPARATOR = "::"

#: Keywords of ISO/IEC 9899:2011 (C11) section 6.4.1, plus the keywords that
#: ISO/IEC 9899:2024 (C23) section 6.4.1 adds. None is a valid identifier.
C_KEYWORDS: frozenset[str] = frozenset(
    {
        # C11
        "auto", "break", "case", "char", "const", "continue", "default", "do", "double", "else", "enum",
        "extern", "float", "for", "goto", "if", "inline", "int", "long", "register", "restrict", "return",
        "short", "signed", "sizeof", "static", "struct", "switch", "typedef", "union", "unsigned", "void",
        "volatile", "while", "_Alignas", "_Alignof", "_Atomic", "_Bool", "_Complex", "_Generic", "_Imaginary",
        "_Noreturn", "_Static_assert", "_Thread_local",
        # C23 additions
        "alignas", "alignof", "bool", "constexpr", "false", "nullptr", "static_assert", "thread_local", "true",
        "typeof", "typeof_unqual", "_BitInt", "_Decimal128", "_Decimal32", "_Decimal64",
    }
)  # fmt: skip

#: Reserved keywords of ISO/IEC 14882:2024 (C++23) [lex.key] that are not C
#: keywords, plus the alternative tokens of [lex.digraph] (``and``, ``not``,
#: ...). Contextual identifiers (``final``, ``override``, ``import``,
#: ``module``) are not reserved. The classifiers refuse only the subset in
#: :data:`CXX_SYNTAX_PREFIXES`.
CXX_KEYWORDS: frozenset[str] = frozenset(
    {
        "asm", "catch", "char8_t", "char16_t", "char32_t", "class", "co_await", "co_return", "co_yield",
        "concept", "consteval", "constinit", "const_cast", "decltype", "delete", "dynamic_cast", "explicit",
        "export", "friend", "mutable", "namespace", "new", "noexcept", "operator", "private", "protected",
        "public", "reinterpret_cast", "requires", "static_cast", "template", "this", "throw", "try", "typeid",
        "typename", "using", "virtual", "wchar_t",
        # Alternative tokens
        "and", "and_eq", "bitand", "bitor", "compl", "not", "not_eq", "or", "or_eq", "xor", "xor_eq",
    }
)  # fmt: skip

#: The part of :data:`CXX_KEYWORDS` that is C++ syntax and never a compiled
#: function's own name: the access specifiers MSVC's ``__FUNCSIG__`` starts
#: with (``private: ...``), the character types, the ``*_cast`` operators, the
#: coroutine keywords and the alternative tokens. Only these are refused as a
#: bare name or a log prefix. Other C++ keywords stay valid names: ``new``,
#: ``delete``, ``class``, ``export`` or ``concept`` name Rust methods
#: (``Builder::new``), C functions and qualified-name components.
CXX_SYNTAX_PREFIXES: frozenset[str] = frozenset(
    {
        "public", "private", "protected", "wchar_t", "char8_t", "char16_t", "char32_t", "const_cast",
        "dynamic_cast", "reinterpret_cast", "static_cast", "co_await", "co_return", "co_yield",
        # Alternative tokens
        "and", "and_eq", "bitand", "bitor", "compl", "not", "not_eq", "or", "or_eq", "xor", "xor_eq",
    }
)  # fmt: skip

_IDENTIFIER_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_")
_IDENTIFIER_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
# Names Binary Ninja (sub_, j_sub_), Ghidra (FUN_) and radare2 (fcn.) give
# functions they know nothing about.
_PLACEHOLDER_RE = re.compile(r"(?:j_)?sub_[0-9A-Fa-f]{1,16}|FUN_[0-9A-Fa-f]{1,16}|fcn[._][0-9A-Fa-f]{1,16}")
# Objective-C method names as clang spells them in __func__ and as Binary Ninja
# names methods: "-[Foo bar:]", "+[Foo(Cat) baz]", and their block invoke
# functions "-[Foo bar:]_block_invoke_2".
_OBJC_RE = re.compile(
    r"[-+]\[[A-Za-z_][A-Za-z0-9_]*(?:\([A-Za-z_][A-Za-z0-9_]*\))? [A-Za-z_][A-Za-z0-9_]*"
    r"(?::(?:[A-Za-z_][A-Za-z0-9_]*:){0,31})?\](?:_block_invoke(?:_[0-9]{1,6})?)?"
)


def is_valid_c_identifier(s: object) -> bool:
    """True for an ASCII C identifier that is not a C11/C23 keyword."""
    return isinstance(s, str) and _IDENTIFIER_RE.fullmatch(s) is not None and s not in C_KEYWORDS


def split_scope(name: str) -> list[str]:
    """Components of a ``::``-qualified name (a plain name is one component)."""
    return name.split(SCOPE_SEPARATOR)


def is_objc_method_name(s: object) -> bool:
    """True for an Objective-C method name such as ``-[Foo bar:]`` (or its ``_block_invoke`` function)."""
    return isinstance(s, str) and len(s) <= MAX_NAME_LENGTH and _OBJC_RE.fullmatch(s) is not None


def is_valid_function_name(s: object) -> bool:
    """True for a name this extension is willing to give a function.

    That is a valid C identifier; a C++ qualified name made of 2 to
    :data:`MAX_COMPONENTS` valid identifiers joined by ``::``, whose last
    component may be a destructor (``Foo::~Foo``); or an Objective-C method
    name (``-[Foo bar:]``). In every case at most :data:`MAX_NAME_LENGTH`
    characters long.
    """
    if not isinstance(s, str) or not 1 <= len(s) <= MAX_NAME_LENGTH:
        return False
    if is_valid_c_identifier(s):
        return True
    if s[:1] in ("-", "+"):
        return is_objc_method_name(s)
    parts = split_scope(s)
    if not 2 <= len(parts) <= MAX_COMPONENTS:
        return False
    last = parts[-1]
    if last.startswith("~"):
        last = last[1:]
    return is_valid_c_identifier(last) and all(is_valid_c_identifier(part) for part in parts[:-1])


def has_letter(s: str) -> bool:
    """True when ``s`` contains at least one ASCII letter."""
    return any(("a" <= ch <= "z") or ("A" <= ch <= "Z") for ch in s)


def is_placeholder_name(name: object) -> bool:
    """True for auto-generated names such as ``sub_401000`` or ``FUN_00401000``."""
    return isinstance(name, str) and _PLACEHOLDER_RE.fullmatch(name) is not None


def _identifier_part(ch: str) -> str:
    if ch in _IDENTIFIER_CHARS:
        return ch
    if ch < "\x80":
        return ""
    # Compatibility decomposition maps e.g. "e with acute" to "e" + accent and
    # fullwidth or ligature forms to plain letters; the accents are dropped.
    return "".join(part for part in unicodedata.normalize("NFKD", ch) if part in _IDENTIFIER_CHARS)


def _check_limit(max_length: object) -> int:
    if isinstance(max_length, bool) or not isinstance(max_length, int):
        raise TypeError("max_length must be an integer")
    if not MIN_NAME_LIMIT <= max_length <= MAX_NAME_LENGTH:
        raise ValueError(f"max_length must be between {MIN_NAME_LIMIT} and {MAX_NAME_LENGTH}")
    return max_length


def sanitize_name(s: str, *, max_length: int = MAX_NAME_LENGTH) -> str:
    """Turn arbitrary text into a C identifier.

    Characters that cannot appear in an identifier are stripped (letters with
    diacritics are reduced to their ASCII base letter first), the result is
    truncated to ``max_length`` characters (:data:`MIN_NAME_LIMIT` to
    :data:`MAX_NAME_LENGTH`), and ``fn_`` is prepended when it starts with a
    digit or is a C keyword (the prefixed name is again at most
    ``max_length`` characters). Returns ``""`` when nothing usable remains.
    Only the first :data:`MAX_SCAN_CHARS` characters are examined.
    """
    if not isinstance(s, str):
        raise TypeError("sanitize_name() expects a str")
    limit = _check_limit(max_length)
    kept: list[str] = []
    size = 0
    for ch in s[:MAX_SCAN_CHARS]:
        part = _identifier_part(ch)
        if part:
            kept.append(part)
            size += len(part)
            if size >= limit:
                break
    name = "".join(kept)[:limit]
    if not name:
        return ""
    if "0" <= name[0] <= "9" or name in C_KEYWORDS:
        name = (DIGIT_PREFIX + name)[:limit]
    return name


def sanitize_qualified_name(s: str, *, keep_scope: bool = True, max_length: int = MAX_NAME_LENGTH) -> str:
    """Sanitize a ``::``-qualified C++ name component by component.

    Each component goes through :func:`sanitize_name`; empty components are
    dropped and at most the innermost :data:`MAX_COMPONENTS` are kept. A last
    component of the form ``~Name`` is a destructor. With ``keep_scope`` the
    components are joined with ``::`` (a destructor keeps its ``~``) and
    outer components are dropped until the name fits ``max_length``;
    otherwise they are joined with ``_``, a destructor's last component
    becomes :data:`DESTRUCTOR_WORD` (``Foo_dtor``), and the result is
    sanitized again.
    """
    if not isinstance(s, str):
        raise TypeError("sanitize_qualified_name() expects a str")
    limit = _check_limit(max_length)
    parts = split_scope(s[:MAX_SCAN_CHARS])[-MAX_COMPONENTS:]
    destructor = len(parts) > 1 and parts[-1].lstrip().startswith("~")
    if destructor:
        parts[-1] = parts[-1].lstrip()[1:]
    sanitized = [sanitize_name(piece, max_length=limit) for piece in parts]
    if destructor and not sanitized[-1]:
        # The destructor's name is dropped: the new last component is its class, not a destructor.
        destructor = False
    components = [part for part in sanitized if part]
    if not components:
        return ""
    if len(components) == 1:
        return components[0]
    if not keep_scope:
        if destructor:
            components[-1] = DESTRUCTOR_WORD
        return sanitize_name("_".join(components), max_length=limit)
    minimum = 1
    if destructor:
        components[-1] = "~" + components[-1]
        minimum = 2
    while len(components) > minimum and len(SCOPE_SEPARATOR.join(components)) > limit:
        components.pop(0)
    name = SCOPE_SEPARATOR.join(components)
    if len(name) > limit:
        # Only a destructor whose class and name do not fit together gets here.
        return ""
    return name
