"""String classifiers: recognise debug and log strings that carry a function name.

:func:`classify_string` runs five independent classifiers and returns the
most confident result; :func:`classify_all` also returns the other names a
prefix chain such as ``"mydrv: parse_header: bad magic"`` offers:

``ASSERT``
    assertion messages, e.g. ``"assertion failed: parse_header"``,
    ``"Assertion failed: (n > 0), function parse_header, file a.c, line 9."``
    or ``"parse_header: Assertion `n > 0' failed."``
``LOG_PREFIX``
    messages that start with a function name, e.g.
    ``"parse_header: bad magic"``, ``"parse_header(): bad magic"``,
    ``"[parse_header] bad magic"``, ``"MyDrv!DispatchCreate: Irp %p"``,
    ``"--> DriverEntry"``, ``"Entering parse_header"``,
    ``"parse_header - bad magic"``, ``"Error in parse_header: ..."`` or
    ``"mydrv: parse_header: bad magic"``
``QUALIFIED_NAME``
    C++ qualified names and compiler-generated signatures, e.g.
    ``"Net::Socket::connect"`` (MSVC ``__FUNCTION__``),
    ``"virtual bool Net::Socket::connect(int)"`` (GCC ``__PRETTY_FUNCTION__``,
    including destructors, operators, lambdas and Clang's ``[T = int]``
    template clauses), ``"int parse_header(const char *)"``, Objective-C
    ``"-[Foo bar:]"`` and Swift ``"parseHeader(data:)"``
``FILE_PATH``
    source file paths such as ``__FILE__``, e.g. ``"/src/net/parser.c"``;
    the name is the file name without its extension
``IDENTIFIER``
    a bare identifier such as ``__func__``, e.g. ``"parse_header"``

All confidences are heuristic values in ``[0, 1]``. The classifiers use only
anchored, linear-time regular expressions and plain string scans, and look at
no more than :data:`MAX_INPUT_CHARS` characters.
"""

from __future__ import annotations

import enum
import re
from collections.abc import Collection
from dataclasses import dataclass
from types import MappingProxyType
from typing import Callable, Optional

from .checks import is_unit_interval
from .sanitizer import C_KEYWORDS, CXX_KEYWORDS, MAX_COMPONENTS, MAX_NAME_LENGTH, is_objc_method_name, is_placeholder_name

__all__ = [
    "CHAIN_DECAY",
    "KIND_PRIORITY",
    "MAX_INPUT_CHARS",
    "MIN_NAME_LENGTH",
    "STOPWORDS",
    "Classification",
    "Kind",
    "classify_all",
    "classify_string",
    "has_printf_conversion",
    "is_name_like",
    "name_quality",
    "name_shape",
    "parse_kind",
    "rejection_reason",
]


class Kind(enum.Enum):
    """The kind of string a name was extracted from."""

    ASSERT = "ASSERT"
    LOG_PREFIX = "LOG_PREFIX"
    QUALIFIED_NAME = "QUALIFIED_NAME"
    FILE_PATH = "FILE_PATH"
    IDENTIFIER = "IDENTIFIER"


#: Tie-break order when two classifiers report the same confidence.
KIND_PRIORITY: tuple[Kind, ...] = (
    Kind.ASSERT,
    Kind.QUALIFIED_NAME,
    Kind.LOG_PREFIX,
    Kind.IDENTIFIER,
    Kind.FILE_PATH,
)
_PRIORITY_RANK = MappingProxyType({kind: rank for rank, kind in enumerate(KIND_PRIORITY)})


def parse_kind(value: object) -> Kind:
    """The :class:`Kind` named by ``value`` (case-insensitive, ``-`` or ``_``)."""
    if isinstance(value, Kind):
        return value
    if isinstance(value, str):
        key = value.strip().upper().replace("-", "_").replace(" ", "_")
        for kind in Kind:
            if kind.value == key:
                return kind
    raise ValueError(f"unknown string kind {value!r}")


#: Characters of a string the classifiers look at.
MAX_INPUT_CHARS = 4096
#: Shortest name worth proposing.
MIN_NAME_LENGTH = 3
MAX_SIGNATURE_CHARS = 512
MAX_PATH_CHARS = 1024
MAX_PATH_SEGMENTS = 64
MAX_NESTING_DEPTH = 16
#: Confidence factor per step along a prefix chain ("mydrv: parse_header: ...").
CHAIN_DECAY = 0.8
MAX_CHAIN_SEGMENTS = 5

#: Words that start messages ("Error: ...", "Usage: ...") or are protocol
#: field names; never proposed as function names (compared in lower case,
#: without leading and trailing underscores).
STOPWORDS: frozenset[str] = frozenset(
    """
    abort aborted accept addr address age alert allow and assert assertion author authors authorization auto
    bcc bug cause client column connection content cookie copyright count crit critical data date dbg debug
    default deprecated desc description dest destination detail details dir directory disabled done
    duration elapsed email emerg emergency enabled err error errors etag example examples exception expect
    expected expires fail failed fails failure false fatal file filename files fixme flag flags for found
    from ftp got help hint host hostname http https info information input invalid javascript key keys len
    length level license line link location login mail mailto manual message missing mode msg name nil no
    none not note notes notice null off offset okay option options origin output panic pass passwd password
    path please port pragma range reason received referer refresh reply required result results retry
    sender server size source stack state status subject success succeeded summary syntax target tcp test
    testing that the this time timeout timestamp tip todo total trace traceback true try type udp unknown
    unexpected unimplemented unreachable unsupported upgrade uri url usage use user username using value
    values vary verbose version via warn warning warnings with xxx yes
    arithmeticerror assertionerror attributeerror baseexception blockingioerror brokenpipeerror buffererror
    connectionerror deprecationwarning eoferror filenotfounderror floatingpointerror generatorexit importerror
    indentationerror indexerror interruptederror ioerror keyerror keyboardinterrupt lookuperror memoryerror
    modulenotfounderror nameerror notimplementederror oserror overflowerror permissionerror recursionerror
    referenceerror runtimeerror runtimewarning stopiteration syntaxerror systemerror systemexit timeouterror
    typeerror unicodedecodeerror unicodeencodeerror unicodeerror userwarning valueerror zerodivisionerror
    bad_alloc bad_cast bad_function_call bad_typeid domain_error invalid_argument length_error logic_error
    out_of_range overflow_error range_error runtime_error system_error underflow_error
    """.split()
)

_LIBRARY_NAMESPACES = frozenset({"std", "boost", "__gnu_cxx", "__cxxabiv1", "absl"})
#: C type keywords, specifiers and calling conventions accepted in signatures.
_TYPE_WORDS = frozenset(
    """
    void int char short long signed unsigned float double bool _Bool auto const volatile static virtual inline
    extern explicit constexpr struct class enum union typename __cdecl __stdcall __fastcall __thiscall
    __vectorcall __clrcall __pascal __regcall
    """.split()
)
_TAG_KEYWORDS = frozenset({"struct", "class", "enum", "union"})
#: Short level tags skipped in a prefix chain ("E: parse_header: ...", "ERR: ...").
_LEVEL_TAGS = frozenset(
    """
    e w i d v f n t err error errors wrn warn warning inf info dbg debug fatal crit critical note notice trace
    trc verbose vrb alert emerg panic bug fail failed failure
    """.split()
)

_ID = r"[A-Za-z_][A-Za-z0-9_]*"
_QNAME = _ID + r"(?:::" + _ID + r"){0,%d}" % (MAX_COMPONENTS - 1)
# A qualified name as it starts a log message: may end in a destructor ("Foo::~Foo").
_LOG_NAME = _ID + r"(?:::" + _ID + r"){0,%d}(?:::~" % (MAX_COMPONENTS - 2) + _ID + r")?"
_IDENT_RE = re.compile(_ID)
_QNAME_RE = re.compile(_QNAME)
_HEX_RE = re.compile(r"[0-9A-Fa-f]+")
_HUMP_RE = re.compile(r"[a-z0-9][A-Z]|[A-Z]{2}[a-z]")
_WORD_RE = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|[0-9]+")


@dataclass(frozen=True)
class Classification:
    """A string recognised as carrying a function name."""

    kind: Kind
    extracted_name: str
    confidence: float

    def __post_init__(self) -> None:
        if not isinstance(self.kind, Kind):
            raise TypeError("kind must be a Kind")
        if not isinstance(self.extracted_name, str) or not self.extracted_name:
            raise ValueError("extracted_name must be a non-empty str")
        value = self.confidence
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise TypeError("confidence must be a number")
        if not is_unit_interval(value):
            raise ValueError("confidence must be a finite number in [0, 1]")
        object.__setattr__(self, "confidence", float(value))


# --------------------------------------------------------------------------
# Name quality
# --------------------------------------------------------------------------


def _looks_random(core: str) -> bool:
    words = [word for segment in core.split("_") for word in _WORD_RE.findall(segment)]
    if len(core) < 6 or len(words) < 3:
        return False
    return sum(len(word) for word in words) / len(words) < 2.0


def name_shape(name: object) -> float:
    """How much ``name`` looks like a deliberately chosen function name (0 to 1).

    ``snake_case`` names score 1.0, ``camelCase``/``PascalCase`` 0.9, names
    with digits 0.75, single lower-case words 0.55 and single capitalised
    words 0.4, so a single word needs more than one supporting string to be
    used. Upper-case names (macros, constants, environment variables) score
    0.15 and random-looking mixed-case strings 0.1. Keywords, stopwords
    (message labels, protocol fields, exception class names), placeholder
    names, long hex strings and names shorter than :data:`MIN_NAME_LENGTH`
    or longer than :data:`.sanitizer.MAX_NAME_LENGTH` characters score 0.
    """
    if not isinstance(name, str) or not MIN_NAME_LENGTH <= len(name) <= MAX_NAME_LENGTH:
        return 0.0
    if _IDENT_RE.fullmatch(name) is None or name in C_KEYWORDS or name in CXX_KEYWORDS or is_placeholder_name(name):
        return 0.0
    core = name.strip("_")
    if not core or core.lower() in STOPWORDS:
        return 0.0
    if sum(1 for ch in core if ch.isalpha()) < 2:
        return 0.0
    if len(core) >= 8 and _HEX_RE.fullmatch(core):
        return 0.0
    if not any(ch.islower() for ch in core):
        return 0.15
    if "_" not in core and _looks_random(core):
        return 0.1
    if "_" in core:
        return 1.0
    if _HUMP_RE.search(core):
        return 0.9
    if any(ch.isdigit() for ch in core):
        return 0.75
    if core.islower():
        return 0.55
    return 0.4


def name_quality(name: object) -> float:
    """:func:`name_shape` extended to ``::``-qualified and Objective-C names.

    A qualified name scores ``0.5 + 0.5 * name_shape(last component)``
    (the qualification itself is evidence), halved again inside well-known
    library namespaces such as ``std``. A destructor ``Foo::~Foo`` is scored
    by its class name. Objective-C method names score 1.0. Invalid names
    score 0.
    """
    if not isinstance(name, str):
        return 0.0
    if name[:1] in ("-", "+"):
        return 1.0 if is_objc_method_name(name) else 0.0
    if "::" not in name:
        return name_shape(name)
    parts = name.split("::")
    if not 2 <= len(parts) <= MAX_COMPONENTS or len(name) > MAX_SIGNATURE_CHARS:
        return 0.0
    last = parts[-1][1:] if parts[-1].startswith("~") else parts[-1]
    if any(
        _IDENT_RE.fullmatch(part) is None or part in C_KEYWORDS or part in CXX_KEYWORDS for part in parts[:-1] + [last]
    ):
        return 0.0
    quality = 0.5 + 0.5 * name_shape(last)
    if parts[0] in _LIBRARY_NAMESPACES:
        quality *= 0.5
    return quality


def is_name_like(text: object) -> bool:
    """True when ``text`` as a whole is a plausible function name (``__func__``-like).

    Plain identifiers, ``::``-qualified names and Objective-C method names
    with a positive :func:`name_quality` qualify.
    """
    if not isinstance(text, str) or not text or len(text) > MAX_SIGNATURE_CHARS:
        return False
    if text[:1] in ("-", "+"):
        return is_objc_method_name(text)
    if _IDENT_RE.fullmatch(text) is None and _QNAME_RE.fullmatch(text) is None:
        return False
    return name_quality(text) > 0.0


def _make(kind: Kind, name: str, base: float) -> Optional[Classification]:
    confidence = round(base * name_quality(name), 4)
    if confidence <= 0.0:
        return None
    return Classification(kind, name, min(1.0, confidence))


def _rank(item: Classification) -> tuple[float, int]:
    return (item.confidence, -_PRIORITY_RANK[item.kind])


def _best(results: list[Optional[Classification]]) -> Optional[Classification]:
    found = [result for result in results if result is not None]
    if not found:
        return None
    return max(found, key=_rank)


# --------------------------------------------------------------------------
# LOG_PREFIX
# --------------------------------------------------------------------------

# Kernel log level (KERN_SOH + level), syslog priority, or a log level word.
_LEVEL_PREFIX_RE = re.compile(
    r"(?:\x01[0-7cd]|<[0-7]>"
    r"|\[(?i:error|err|warning|warn|info|debug|dbg|fatal|critical|crit|notice|trace|verbose|alert|emerg)\][ \t]*:?"
    r"|(?i:error|warning|warn|info|debug|fatal|critical|notice|trace|verbose)[ \t]*:(?!:))[ \t]*"
)
_LOG_PAREN_RE = re.compile(
    r"(?P<name>" + _LOG_NAME + r") ?\((?P<args>[^()\r\n]{0,80})\)(?P<colon>[ \t]*:(?!:))?(?P<rest>.*)\Z",
    re.DOTALL,
)
_LOG_COLON_RE = re.compile(r"(?P<name>" + _LOG_NAME + r")[ \t]*:(?!:)[ \t]+(?P<msg>\S.*)\Z", re.DOTALL)
_LOG_BRACKET_RE = re.compile(r"\[(?P<name>" + _LOG_NAME + r")\][ \t]*:?[ \t]*(?P<msg>\S.*)\Z", re.DOTALL)
# Windows drivers: "MyDrv!DispatchCreate: Irp %p" (module!function, as WinDbg prints it).
_LOG_BANG_RE = re.compile(
    r"(?P<module>[A-Za-z_][A-Za-z0-9_.-]{0,63})!(?P<name>" + _LOG_NAME + r")(?P<parens>[ \t]*\([^()\r\n]{0,80}\))?"
    r"(?:(?P<sep>[ \t]*:(?!:)|[ \t]+-{1,2}(?=[ \t]))[ \t]*(?P<msg>.*)|[ \t]+(?P<words>\S.*))?\Z",
    re.DOTALL,
)
# Entry/exit tracing: "--> DriverEntry", "<== parse_header()", "Entering parse_header", ...
_TRACE_ARROW_RE = re.compile(
    r"(?:-{1,3}>|<-{1,3}|={1,3}>|<={1,3}|>{2,3}|<{2,3})[ \t]*(?P<name>" + _LOG_NAME + r")"
    r"(?:[ \t]*\([^()\r\n]{0,80}\))?(?P<rest>[ \t:,.;!-].*)?\Z",
    re.DOTALL,
)
_TRACE_WORD_RE = re.compile(
    r"(?i:enter(?:ing|ed)?|leav(?:e|ing)|exit(?:ing|ed)?)(?:[ \t]*:)?[ \t]+"
    r"(?:(?i:function|func|method|routine)[ \t]+)?(?P<name>" + _LOG_NAME + r")"
    r"(?:[ \t]*\([^()\r\n]{0,80}\))?(?P<rest>[ \t:,.;!-].*)?\Z",
    re.DOTALL,
)
_TRACE_SUFFIX_RE = re.compile(
    r"(?P<name>" + _LOG_NAME + r")(?:[ \t]*\(\))?(?:[ \t]*:[ \t]*|[ \t]+)"
    r"(?i:enter(?:ed|ing)?|entry|exit(?:ed|ing)?|leave|leaving|begin|end|start(?:ed)?)(?![A-Za-z0-9_])"
    r"(?P<rest>.*)\Z",
    re.DOTALL,
)
# "parse_header - bad magic"
_LOG_DASH_RE = re.compile(
    r"(?P<name>" + _LOG_NAME + r")(?P<parens>[ \t]*\(\))?[ \t]+-{1,2}[ \t]+(?P<msg>\S.*)\Z", re.DOTALL
)
# "Error in parse_header: ...", "in function parse_header"
_LOG_IN_RE = re.compile(
    r"(?:(?P<lead>(?i:error|errors|failure|failed|fail|exception|problem|warning|crash|panic|bug|abort|aborted"
    r"|unexpected[ \t]+[a-z]+|invalid[ \t]+[a-z]+|bad[ \t]+[a-z]+))[ \t]+)?"
    r"(?i:in)[ \t]+(?:(?P<function>(?i:function|func|method|routine))[ \t]+)?[`'\"]?(?P<name>" + _LOG_NAME + r")[`'\"]?"
    r"(?P<parens>[ \t]*\(\))?(?P<rest>[ \t:,.;!].*)?\Z",
    re.DOTALL,
)
_IN_FUNCTION_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?i:in)[ \t]+(?:(?P<function>(?i:function|func|method))[ \t]+)?[`'\"]?"
    r"(?P<name>" + _LOG_NAME + r")[`'\"]?(?P<parens>[ \t]*\(\))?(?![A-Za-z0-9_:(])"
)
_IN_SEARCH_CHARS = 400
_ARGS_RE = re.compile(r"[A-Za-z0-9_%*&,.\[\] \t:<>=+-]*")
# Two plain words in a row: "IOBase (and its subclasses) ..." is prose, not an argument list.
_PROSE_RE = re.compile(r"\b([a-z]{2,})[ \t]+([a-z]{2,})\b")
# Exception class labels in front of a message: "TypeError: print_exception(): ..."
_LABEL_PREFIX_RE = re.compile(r"[A-Z][A-Za-z0-9]{0,40}(?:Error|Exception|Warning)[ \t]*:(?!:)[ \t]*")
# "malloc() failed", "open(%s) returned %d": the message reports on a callee.
_CALLEE_FAILURE_RE = re.compile(
    r"[ \t,:;-]*(?:(?:has|have|had|was|were|is|call|calls)[ \t]+)?"
    r"(?:failed|fails|fail\b|failure|error|errored|returned|returns|return\b|timed[ \t]+out|unsuccessful"
    r"|denied|refused|aborted|crashed|not[ \t]+(?:found|supported|implemented|available|permitted)|[=!<>]=?)",
    re.IGNORECASE,
)
_PRINTF_RE = re.compile(
    r"%[-+ #0']{0,8}(?:\*|\d{1,4})?(?:\.(?:\*|\d{1,4}))?(?:hh|h|ll|l|j|z|t|L|q|I64|I32|I|w)?([diouxXeEfFgGaAcCsSpn@%])"
)
# One link of a prefix chain: a printf conversion, a bracketed tag, a kernel
# level, a name or a number, followed by a single colon.
_CHAIN_SEGMENT_RE = re.compile(
    r"(?P<seg>%[-+ #0']{0,8}(?:\*|\d{1,4})?(?:\.(?:\*|\d{1,4}))?(?:hh|h|ll|l|j|z|t|L|q|I64|I32|I|w)?[diouxXsSp]"
    r"|\[[^\[\]\r\n]{1,40}\]|<[0-7]>|(?P<name>" + _LOG_NAME + r")(?:[ \t]*\(\))?|[0-9]{1,8})"
    r"[ \t]*:(?!:)[ \t]*"
)
_STRING_CONVERSIONS = frozenset("sS@")
#: Confidence factor for messages that start with indentation (structure dumps).
INDENT_FACTOR = 0.6
_ANONYMOUS_NAMESPACES = (
    "(anonymous namespace)::",
    "{anonymous}::",
    "`anonymous namespace'::",
    "`anonymous-namespace'::",
)


def has_printf_conversion(text: str) -> bool:
    """True when ``text`` contains a printf conversion other than ``%%``."""
    return any(kind != "%" for kind in _PRINTF_RE.findall(text[:MAX_INPUT_CHARS]))


def _strip_level_prefixes(text: str) -> str:
    for _ in range(3):
        match = _LEVEL_PREFIX_RE.match(text) or _LABEL_PREFIX_RE.match(text)
        if match is None or match.end() == 0:
            break
        text = text[match.end() :]
    return text


def _is_value_dump(message: str) -> bool:
    """True for messages that only print values: ``"%u"``, ``"0x%08x"``, ``"["``.

    ``"name: %u"`` is how structures are dumped field by field, so such a
    "prefix" is a field name. Messages with a string conversion (``%s``) or
    ``{}`` placeholders, or with at least two letters of text, are kept.
    """
    head = message[:200]
    if any(kind in _STRING_CONVERSIONS for kind in _PRINTF_RE.findall(head)):
        return False
    rest = _PRINTF_RE.sub(" ", head)
    if "{" in rest and "}" in rest:
        return False
    rest = rest.replace("0x", " ").replace("0X", " ")
    return sum(1 for ch in rest if ch.isalpha()) < 2


def _is_prose(args: str) -> bool:
    for match in _PROSE_RE.finditer(args):
        if match.group(1) not in _TYPE_WORDS or match.group(2) not in _TYPE_WORDS:
            return True
    return False


def _log_paren(text: str, scale: float) -> Optional[Classification]:
    match = _LOG_PAREN_RE.match(text)
    if match is None:
        return None
    name, args, rest = match.group("name"), match.group("args").strip(), match.group("rest")
    if args and (_ARGS_RE.fullmatch(args) is None or _is_prose(args)):
        return None
    if match.group("colon") is not None:
        base = 0.8 if args else 0.9
    elif not rest.strip():
        # A bare "name()" is usually a stringified expression (assert(is_ready())).
        base = 0.25 if args else 0.35
    else:
        if rest[0] not in " \t,.;!-":
            return None
        if _CALLEE_FAILURE_RE.match(rest[:80]) is not None:
            base = 0.4 if args else 0.45
        else:
            base = 0.65 if args else 0.75
    return _make(Kind.LOG_PREFIX, name, base * scale)


def _log_colon(text: str, scale: float) -> Optional[Classification]:
    match = _LOG_COLON_RE.match(text)
    if match is None:
        return None
    message = match.group("msg")
    if message.startswith("//") or _is_value_dump(message):
        return None
    return _make(Kind.LOG_PREFIX, match.group("name"), 0.85 * scale)


def _log_bracket(text: str, scale: float) -> Optional[Classification]:
    match = _LOG_BRACKET_RE.match(text)
    if match is None or _is_value_dump(match.group("msg")):
        return None
    return _make(Kind.LOG_PREFIX, match.group("name"), 0.7 * scale)


def _log_bang(text: str, scale: float) -> Optional[Classification]:
    match = _LOG_BANG_RE.match(text)
    if match is None:
        return None
    if match.group("sep") is not None:
        message = match.group("msg")
        if message and _is_value_dump(message):
            return None
        base = 0.85
    elif match.group("words") is not None:
        base = 0.7
    else:
        base = 0.6
    return _make(Kind.LOG_PREFIX, match.group("name"), base * scale)


def _log_trace(text: str, scale: float) -> Optional[Classification]:
    match = _TRACE_ARROW_RE.match(text) or _TRACE_WORD_RE.match(text)
    if match is not None:
        return _make(Kind.LOG_PREFIX, match.group("name"), 0.75 * scale)
    match = _TRACE_SUFFIX_RE.match(text)
    if match is not None and (not match.group("rest") or match.group("rest")[0] in " \t:,.;!-()"):
        return _make(Kind.LOG_PREFIX, match.group("name"), 0.7 * scale)
    return None


def _log_dash(text: str, scale: float) -> Optional[Classification]:
    match = _LOG_DASH_RE.match(text)
    if match is None or _is_value_dump(match.group("msg")):
        return None
    return _make(Kind.LOG_PREFIX, match.group("name"), (0.75 if match.group("parens") else 0.7) * scale)


def _log_in(text: str, scale: float) -> Optional[Classification]:
    match = _LOG_IN_RE.match(text)
    if match is not None:
        rest = match.group("rest") or ""
        explicit = match.group("function") is not None or match.group("parens") is not None
        if match.group("lead") is not None or explicit or rest.lstrip(" \t").startswith(":"):
            return _make(Kind.LOG_PREFIX, match.group("name"), (0.8 if explicit else 0.75) * scale)
    match = _IN_FUNCTION_RE.search(text[:_IN_SEARCH_CHARS])
    if match is not None and (match.group("function") is not None or match.group("parens") is not None):
        return _make(Kind.LOG_PREFIX, match.group("name"), 0.65 * scale)
    return None


def _log_chain(text: str, scale: float) -> list[Classification]:
    """Every name of a colon-separated prefix chain, with decaying confidence.

    ``"mydrv: parse_header: bad magic"`` yields ``mydrv`` and (0.8 times as
    confident) ``parse_header``; printf conversions, short level tags and
    line numbers in the chain are skipped (``"%s: parse_header:%d: ..."``).
    A module tag shared by many functions is then dropped by the resolver's
    shared-name rule, and the per-function segment remains.
    """
    position = 0
    names: list[str] = []
    skipped_before_name = False
    segments = 0
    for _ in range(MAX_CHAIN_SEGMENTS):
        match = _CHAIN_SEGMENT_RE.match(text, position)
        if match is None:
            break
        segments += 1
        position = match.end()
        segment = match.group("seg")
        name = match.group("name")
        if segment.startswith("[") and segment.endswith("]"):
            name = segment[1:-1].strip() if _QNAME_RE.fullmatch(segment[1:-1].strip()) else None
        if name is not None and name.lower() not in _LEVEL_TAGS:
            names.append(name)
        elif not names:
            skipped_before_name = True
    rest = text[position:].strip()
    if segments < 2 or not names or not rest or rest.startswith("//") or _is_value_dump(rest):
        return []
    factor = 0.95 if skipped_before_name else 1.0
    results = []
    for index, name in enumerate(names):
        found = _make(Kind.LOG_PREFIX, name, 0.85 * scale * factor * CHAIN_DECAY**index)
        if found is not None:
            results.append(found)
    return results


def _log_after_tag(text: str, scale: float) -> list[Optional[Classification]]:
    """``"[mydrv] parse_header: bad magic"``: the name after a bracketed module tag."""
    match = _LOG_BRACKET_RE.match(text)
    if match is None:
        return []
    message = match.group("msg")
    return [_log_colon(message, scale * CHAIN_DECAY), _log_paren(message, scale * CHAIN_DECAY)]


def _log_forms(text: str, scale: float) -> list[Optional[Classification]]:
    return [
        _log_paren(text, scale),
        _log_colon(text, scale),
        _log_bracket(text, scale),
        _log_bang(text, scale),
        _log_trace(text, scale),
        _log_dash(text, scale),
        _log_in(text, scale),
    ]


def _simplify_leading_name(text: str) -> Optional[str]:
    """``text`` with template arguments and anonymous namespaces removed from its leading name.

    ``"Foo<int>::bar: msg"`` becomes ``"Foo::bar: msg"`` (MSVC
    ``__FUNCTION__`` of a template member). Returns None when nothing changed
    or the brackets do not balance.
    """
    changed = False
    for anonymous in _ANONYMOUS_NAMESPACES:
        if text.startswith(anonymous):
            text = text[len(anonymous) :]
            changed = True
    out: list[str] = []
    index = 0
    size = min(len(text), MAX_SIGNATURE_CHARS)
    while index < size:
        ch = text[index]
        if ch.isascii() and (ch.isalnum() or ch in "_:"):
            out.append(ch)
            index += 1
        elif ch == "~" and "".join(out[-2:]) == "::":
            out.append(ch)
            index += 1
        elif ch == "<" and out and (out[-1].isalnum() or out[-1] == "_"):
            depth = 0
            end = index
            while end < size:
                if text[end] == "<":
                    depth += 1
                    if depth > MAX_NESTING_DEPTH:
                        return None
                elif text[end] == ">":
                    depth -= 1
                    if depth == 0:
                        break
                elif text[end] in "\r\n;()":
                    return None
                end += 1
            if depth != 0:
                return None
            index = end + 1
            changed = True
        else:
            break
    if not changed:
        return None
    return "".join(out) + text[index:]


def _classify_log_prefix_all(
    text: str, complete: bool, indented: bool = False
) -> tuple[list[Classification], list[Classification]]:
    """``(results, alternatives)``: every LOG_PREFIX result, and those that name a
    further segment of the message (prefix chains, the name after a bracketed tag)."""
    scale = INDENT_FACTOR if indented else 1.0
    variants = [(text, scale)]
    simplified = _simplify_leading_name(text)
    if simplified:
        variants.append((simplified, scale))
    results: list[Optional[Classification]] = []
    alternatives: list[Optional[Classification]] = []
    for variant, factor in variants:
        results.extend(_log_forms(variant, factor))
        alternatives.extend(_log_chain(variant, factor))
        alternatives.extend(_log_after_tag(variant, factor))
        stripped = _strip_level_prefixes(variant)
        if stripped and stripped != variant:
            # "ERROR: parse_header: bad magic", "<3>parse_header: bad magic"
            results.extend(_log_forms(stripped, 0.95 * factor))
            inner = _simplify_leading_name(stripped)
            if inner:
                results.extend(_log_forms(inner, 0.95 * factor))
    extra = [result for result in alternatives if result is not None]
    return [result for result in results if result is not None] + extra, extra


def _classify_log_prefix(text: str, complete: bool, indented: bool = False) -> Optional[Classification]:
    return _best(list(_classify_log_prefix_all(text, complete, indented)[0]))


# --------------------------------------------------------------------------
# ASSERT
# --------------------------------------------------------------------------

_ASSERT_WORD = r"(?i:assert(?:ion)?)"
_FAILED_WORD = r"(?i:failed|failure)"
_ASSERT_COLON_RE = re.compile(
    _ASSERT_WORD + r"[ \t]+" + _FAILED_WORD + r"[ \t]*[:!-][ \t]*(?P<name>" + _QNAME + r")"
    r"(?P<parens>[ \t]*\(\))?(?P<tail>[ \t]*:(?!:)[ \t]+\S.*)?[ \t]*[.!]?\Z",
    re.DOTALL,
)
_ASSERT_IN_RE = re.compile(
    _ASSERT_WORD + r"(?:[ \t]*\([^()\r\n]{0,200}\)|[ \t]+[`'\"][^`'\"\r\n]{0,200}[`'\"])?"
    r"[ \t]+(?:" + _FAILED_WORD + r"|(?i:violated))[ \t]+(?i:in)[ \t]+(?:(?i:function|func|method)[ \t]+)?"
    r"(?P<name>" + _QNAME + r")(?![A-Za-z0-9_]|\.[A-Za-z0-9]|::)(?:[ \t]*\(\))?(?P<tail>[\s:,.!;].*)?\Z",
    re.DOTALL,
)
_ASSERT_BSD_RE = re.compile(
    r"(?i:assertion[ \t]+failed)\b.{0,400}?,[ \t]*(?i:function)[ \t]+(?P<name>" + _QNAME + r")[ \t]*,[ \t]*(?i:file)\b",
    re.DOTALL,
)
_ASSERT_PREFIX_RE = re.compile(
    r"(?P<name>" + _QNAME + r")(?P<parens>[ \t]*\(\))?[ \t]*:(?!:)[ \t]*" + _ASSERT_WORD + r"[ \t]+" + _FAILED_WORD + r"\b"
)
_SINGLE_COLON_RE = re.compile(r"(?<!:):(?!:)")
_ASSERTION_RE = re.compile(r"(?i:assertion)")
_GLIBC_WINDOW = 256
_GLIBC_OCCURRENCES = 4


def _assert_glibc(text: str) -> Optional[Classification]:
    """``"<name>: Assertion `<expr>' failed."`` (glibc) or ``"<name>: assertion '<expr>' failed"`` (GLib)."""
    for _, match in zip(range(_GLIBC_OCCURRENCES), _ASSERTION_RE.finditer(text)):
        position, end = match.start(), match.end()
        after = text[end : end + 3].lstrip(" \t")
        before = text[max(0, position - _GLIBC_WINDOW) : position].rstrip(" \t")
        if position == 0 or after[:1] not in ("`", "'", '"') or not before.endswith(":") or before.endswith("::"):
            continue
        head = before[:-1].rstrip(" \t")
        if head.endswith("()"):
            head = head[:-2].rstrip(" \t")
        candidate = _SINGLE_COLON_RE.split(head[_identifier_run_start(head) :])[-1]
        if _QNAME_RE.fullmatch(candidate) is not None:
            return _make(Kind.ASSERT, candidate, 0.9)
    return None


def _identifier_run_start(text: str) -> int:
    """Index where the trailing run of identifier characters and colons starts."""
    start = len(text)
    while start > 0:
        ch = text[start - 1]
        if not (ch.isascii() and (ch.isalnum() or ch in "_:")):
            break
        start -= 1
    return start


def _classify_assert(text: str, complete: bool) -> Optional[Classification]:
    if "assert" not in text.lower():
        return None
    results: list[Optional[Classification]] = []
    match = _ASSERT_COLON_RE.match(text)
    if match is not None:
        if match.group("tail") is not None:
            results.append(_make(Kind.ASSERT, match.group("name"), 0.8))
        elif complete:
            base = 0.85 if match.group("parens") else 0.7
            results.append(_make(Kind.ASSERT, match.group("name"), base))
    match = _ASSERT_IN_RE.match(text)
    if match is not None and (complete or match.group("tail") is not None):
        results.append(_make(Kind.ASSERT, match.group("name"), 0.85))
    match = _ASSERT_BSD_RE.match(text)
    if match is not None:
        results.append(_make(Kind.ASSERT, match.group("name"), 0.9))
    match = _ASSERT_PREFIX_RE.match(text)
    if match is not None:
        results.append(_make(Kind.ASSERT, match.group("name"), 0.9 if match.group("parens") else 0.85))
    results.append(_assert_glibc(text))
    return _best(results)


# --------------------------------------------------------------------------
# QUALIFIED_NAME
# --------------------------------------------------------------------------

_QUALIFIERS = ("const", "volatile", "noexcept", "override", "final", "throw()", "&&", "&")
_PARAMS_RE = re.compile(r"[A-Za-z0-9_ \t*&:,.<>\[\]()]*")
_PREFIX_RE = re.compile(r"[A-Za-z0-9_ \t*&:]*")
# Clang's template clause "[T = int]" (GCC writes "[with T = int]").
_CLANG_TEMPLATE_CLAUSE_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:[ \t]*\.\.\.)?[ \t]*=[ \t]")
_LAMBDA_FORMS: tuple[tuple[re.Pattern[str], Callable[[re.Match[str]], str]], ...] = (
    # MSVC: "Foo::bar::<lambda_1>::operator ()"
    (re.compile(r"<lambda_([0-9A-Za-z]{1,40})>"), lambda m: "lambda_" + m.group(1)[:8]),
    # GCC demangler style: "{lambda(int)#2}"
    (re.compile(r"\{lambda\([^(){}]{0,200}\)#([0-9]{1,6})\}"), lambda m: "lambda_" + m.group(1)),
    # GCC __PRETTY_FUNCTION__: "Foo::bar()::<lambda(int)>"
    (re.compile(r"<lambda\([^()<>]{0,200}\)>"), lambda m: "lambda"),
    # Clang: "(lambda at src/a.cpp:12:5)" and older "(anonymous class)"
    (re.compile(r"\(lambda at [^()\r\n]{0,300}?:([0-9]{1,7}):[0-9]{1,7}\)"), lambda m: "lambda_" + m.group(1)),
    (re.compile(r"\(anonymous class\)"), lambda m: "lambda"),
)
# The parameter list of an enclosing function inside a scope: "Foo::bar(int)::".
_LOCAL_SCOPE_RE = re.compile(r"(?<=[A-Za-z0-9_>])[ \t]*\([^()]{0,200}\)(?:[ \t]*const)?(?:[ \t]*&{1,2})?[ \t]*::")
_OPERATOR_KEYWORD_RE = re.compile(r"(?<![A-Za-z0-9_])operator(?![A-Za-z0-9_])[ \t]*")
#: Operator tokens (longest first) and the word used for them in names: ``Foo::operator_eq``.
OPERATOR_WORDS: tuple[tuple[str, str], ...] = (
    ("()", "call"), ("[]", "index"), ("->*", "arrow_star"), ("->", "arrow"), ("<=>", "spaceship"),
    ("<<=", "shl_assign"), (">>=", "shr_assign"), ("<<", "shl"), (">>", "shr"), ("<=", "le"), (">=", "ge"),
    ("==", "eq"), ("!=", "ne"), ("&&", "land"), ("||", "lor"), ("++", "inc"), ("--", "dec"),
    ("+=", "add_assign"), ("-=", "sub_assign"), ("*=", "mul_assign"), ("/=", "div_assign"),
    ("%=", "mod_assign"), ("^=", "xor_assign"), ("&=", "and_assign"), ("|=", "or_assign"), ("+", "add"),
    ("-", "sub"), ("*", "mul"), ("/", "div"), ("%", "mod"), ("^", "xor"), ("&", "and"), ("|", "or"),
    ("~", "compl"), ("!", "not"), ("=", "assign"), ("<", "lt"), (">", "gt"), (",", "comma"),
)  # fmt: skip
_OPERATOR_NEW_RE = re.compile(r"(new|delete)(?:[ \t]*\[\])?(?![A-Za-z0-9_])")
_OPERATOR_LITERAL_RE = re.compile(r'""[ \t]*' + _ID)
# The declarator loop takes ONE "&" per iteration: "&{1,2}" let a run of n "&" split
# into Fibonacci(n) ways, so a failing lookahead backtracked exponentially. "&&" is
# still captured as two "&" and becomes "rref" in _operator_word.
_OPERATOR_CONVERSION_RE = re.compile(
    r"((?:(?:const|volatile)[ \t]+)*" + _ID + r"(?:::" + _ID + r")*(?:<[^()<>]{0,80}>)?(?:[ \t]*(?:\*|&|const))*)"
    r"[ \t]*(?=\()"
)
_DESTRUCTOR_MARK = "__magic_strings_dtor__"
_LAMBDA_CALL = "operator_call"


def _strip_templates(text: str) -> Optional[str]:
    out: list[str] = []
    depth = 0
    for ch in text:
        if ch == "<":
            depth += 1
            if depth > MAX_NESTING_DEPTH:
                return None
        elif ch == ">":
            if depth == 0:
                return None
            depth -= 1
        elif depth == 0:
            out.append(ch)
    return None if depth else "".join(out)


def _strip_template_clause(body: str) -> str:
    """Drop a trailing ``[with T = int]`` (GCC) or ``[T = int]`` (Clang) clause."""
    if not body.endswith("]"):
        return body
    depth = 0
    for index in range(len(body) - 1, -1, -1):
        ch = body[index]
        if ch == "]":
            depth += 1
            if depth > MAX_NESTING_DEPTH:
                return body
        elif ch == "[":
            depth -= 1
            if depth == 0:
                clause = body[index + 1 : -1].lstrip()
                if index > 0 and body[index - 1] in " \t" and (
                    clause.startswith("with ") or _CLANG_TEMPLATE_CLAUSE_RE.match(clause)
                ):
                    return body[:index].rstrip()
                return body
    return body


def _operator_word(rest: str) -> Optional[tuple[str, int]]:
    """``(word, consumed)`` for the operator token at the start of ``rest``."""
    for token, word in OPERATOR_WORDS:
        if rest.startswith(token):
            return word, len(token)
    match = _OPERATOR_NEW_RE.match(rest)
    if match is not None:
        return match.group(1) + ("_array" if "[" in match.group(0) else ""), match.end()
    match = _OPERATOR_LITERAL_RE.match(rest)
    if match is not None:
        return "literal", match.end()
    match = _OPERATOR_CONVERSION_RE.match(rest)
    if match is not None:
        text = _strip_templates(match.group(1)) or match.group(1)
        text = text.replace("&&", " rref ").replace("&", " ref ").replace("*", " ptr ").replace("::", "_")
        return "_".join(text.split()), match.end(1)
    return None


def _rewrite_operators(body: str) -> Optional[str]:
    """``Foo::operator==(...)`` -> ``Foo::operator_eq(...)``; None for an operator that cannot be read."""
    for _ in range(2):
        match = _OPERATOR_KEYWORD_RE.search(body)
        if match is None:
            return body
        found = _operator_word(body[match.end() :])
        if found is None:
            return None
        word, consumed = found
        body = body[: match.start()] + "operator_" + word + body[match.end() + consumed :]
    return None if _OPERATOR_KEYWORD_RE.search(body) else body


def _normalize_cxx(body: str) -> Optional[tuple[str, bool]]:
    """Rewrite lambdas, operators, enclosing-function scopes and destructors into plain names.

    Returns ``(body, is_lambda)`` or None when the signature cannot be read.
    """
    for anonymous in _ANONYMOUS_NAMESPACES:
        body = body.replace(anonymous, "")
    is_lambda = False
    for pattern, replacement in _LAMBDA_FORMS:
        body, count = pattern.subn(replacement, body)
        is_lambda = is_lambda or count > 0
    rewritten = _rewrite_operators(body)
    if rewritten is None:
        return None
    body = rewritten
    # Only a lambda's enclosing function shows its parameter list inside a scope
    # ("Foo::bar(int)::<lambda()>"); anywhere else "f()::x" is not a signature.
    for _ in range(MAX_COMPONENTS if is_lambda else 0):
        body, count = _LOCAL_SCOPE_RE.subn("::", body)
        if not count:
            break
    body = body.replace("::~", "::" + _DESTRUCTOR_MARK)
    return body, is_lambda


def _strip_qualifiers(text: str) -> str:
    for _ in range(len(_QUALIFIERS)):
        for word in _QUALIFIERS:
            if text.endswith(word):
                before = text[: -len(word)]
                if word[0].isalpha() and before and (before[-1].isalnum() or before[-1] == "_"):
                    continue
                text = before.rstrip()
                break
        else:
            break
    return text


def _split_params(text: str) -> Optional[tuple[str, Optional[str]]]:
    """``(head, params)`` of a signature; ``params`` is None without a list."""
    if "(" not in text and ")" not in text:
        return text, None
    body = _strip_qualifiers(text.rstrip())
    if not body.endswith(")"):
        return None
    depth = 0
    for index in range(len(body) - 1, -1, -1):
        ch = body[index]
        if ch == ")":
            depth += 1
            if depth > MAX_NESTING_DEPTH:
                return None
        elif ch == "(":
            depth -= 1
            if depth == 0:
                head = body[:index].rstrip()
                if "(" in head or ")" in head:
                    return None
                return head, body[index + 1 : -1]
    return None


def _is_type_token(token: str, lenient: bool) -> bool:
    if token in _TYPE_WORDS or "::" in token or token.endswith("_t"):
        return True
    letters = [ch for ch in token if ch.isalpha()]
    if len(letters) >= 2 and all(ch.isupper() for ch in letters):
        return True  # BOOL, DWORD, HRESULT, NTSTATUS
    return lenient and token[:1].isupper()  # QString, CString


def _is_user_type(token: str) -> bool:
    """A capitalised identifier that may name a user type (``Header``), not a message word."""
    return (
        _IDENT_RE.fullmatch(token) is not None
        and token[:1].isupper()
        and token.lower() not in STOPWORDS
        and token not in C_KEYWORDS
    )


def _prefix_is_type(prefix: str, qualified: bool, lenient: bool = False) -> bool:
    """Return type and specifiers in front of a signature's name.

    For qualified names the last token must look like a type (capitalised
    class names allowed); for free functions every token must be a C type
    word, an upper-case or ``_t`` type, or follow ``struct``/``enum``/...
    With ``lenient`` the last token of a free function's prefix may also be a
    capitalised user type (``Header parse_header(int)``).
    """
    text = prefix.strip()
    if _PREFIX_RE.fullmatch(text) is None:
        return False
    tokens = text.replace("*", " ").replace("&", " ").split()
    if not tokens:
        return False
    if qualified:
        return text.endswith(("*", "&")) or _is_type_token(tokens[-1], True)
    previous = ""
    for position, token in enumerate(tokens):
        strict = _is_type_token(token, False) or previous in _TAG_KEYWORDS
        if not strict and not (lenient and position == len(tokens) - 1 and _is_user_type(token)):
            return False
        previous = token
    return True


def _params_are_types(params: str, lenient: bool = False) -> bool:
    """True when every parameter of a free-function signature names a C type.

    With ``lenient`` a capitalised user type (``Header``) also counts.
    """
    text = params.strip()
    if not text or text == "void":
        return True
    for piece in text.split(","):
        item = piece.strip()
        if not item:
            return False
        if item == "...":
            continue
        if "." in item:
            return False
        if "*" in item or "&" in item:
            continue
        tokens = item.replace("[", " ").replace("]", " ").split()
        if not any(_is_type_token(token, False) or (lenient and _is_user_type(token)) for token in tokens):
            return False
    return True


def _classify_cxx(text: str, complete: bool) -> Optional[Classification]:
    if len(text) > MAX_SIGNATURE_CHARS or ("::" not in text and "(" not in text):
        return None
    normalized = _normalize_cxx(_strip_template_clause(text))
    if normalized is None:
        return None
    body, is_lambda = normalized
    # String literals, sentences and anything left over from the rewrites are not supported.
    if any(ch in body for ch in "~{}\"'%`=;\r\n\t"):
        return None
    split = _split_params(body)
    if split is None:
        return None
    head, params = split
    if params is not None and _PARAMS_RE.fullmatch(params) is None:
        return None
    stripped = _strip_templates(head)
    if stripped is None:
        return None
    head = stripped.rstrip()
    start = _identifier_run_start(head)
    qualified_name, prefix = head[start:], head[:start]
    parts = qualified_name.split("::")
    if not qualified_name or len(parts) > MAX_COMPONENTS:
        return None
    if any(_IDENT_RE.fullmatch(part) is None for part in parts):
        return None
    if any(part.startswith(_DESTRUCTOR_MARK) for part in parts[:-1]):
        return None
    if prefix and not prefix[-1].isspace() and prefix[-1] not in "*&":
        return None
    if len(parts) > 2 and parts[-1] == _LAMBDA_CALL and parts[-2].startswith("lambda"):
        parts = parts[:-1]  # the call operator of a lambda is the lambda
    if parts[-1].startswith(_DESTRUCTOR_MARK):
        if len(parts) < 2 or not parts[-1][len(_DESTRUCTOR_MARK) :]:
            return None
        parts[-1] = "~" + parts[-1][len(_DESTRUCTOR_MARK) :]
    qualified_name = "::".join(parts)
    qualified = len(parts) > 1
    has_prefix = bool(prefix.strip())
    lenient = False
    if has_prefix and params is None:
        return None
    if has_prefix and not _prefix_is_type(prefix, qualified):
        if qualified or not _prefix_is_type(prefix, False, lenient=True):
            return None
        lenient = True
    if not qualified:
        if params is None or not has_prefix:
            return None
        if not _params_are_types(params):
            if not _params_are_types(params, lenient=True) or _is_prose(params):
                return None
            lenient = True
    if params is None:
        # Bare "A::B::c": MSVC __FUNCTION__, but also enum values and attribute names.
        base = 0.7
    elif qualified:
        base = 0.9
    else:
        base = 0.75 if lenient else 0.85
    if is_lambda:
        base *= 0.9
    return _make(Kind.QUALIFIED_NAME, qualified_name, base)


_OBJC_FUNC_RE = re.compile(
    r"(?P<prefix>__[0-9]{0,6})?(?P<method>[-+]\[(?P<cls>" + _ID + r")(?P<cat>\(" + _ID + r"\))?[ \t]+"
    r"(?P<sel>" + _ID + r"(?::(?:" + _ID + r":){0,31})?)\])(?P<block>_block_invoke(?:_[0-9]{1,6})?)?\Z"
)
_SWIFT_FUNC_RE = re.compile(r"(?P<name>" + _ID + r")\((?P<labels>(?:" + _ID + r":){1,16})\)\Z")


def _classify_objc(text: str, complete: bool) -> Optional[Classification]:
    """Objective-C ``__func__``: ``"-[Foo bar:]"``, ``"__30-[Foo bar:]_block_invoke"``."""
    if not text.startswith(("-[", "+[", "__")):
        return None
    match = _OBJC_FUNC_RE.match(text)
    if match is None or (match.group("prefix") is not None and match.group("block") is None):
        return None
    name = f"{text[match.start('method'):match.start('cls')]}{match.group('cls')}{match.group('cat') or ''} "
    name += match.group("sel") + "]" + (match.group("block") or "")
    if not is_objc_method_name(name):
        return None
    return Classification(Kind.QUALIFIED_NAME, name, 0.85 if match.group("block") else 0.9)


def _classify_swift(text: str, complete: bool) -> Optional[Classification]:
    """Swift ``#function``: ``"parseHeader(data:)"`` (a name with argument labels)."""
    match = _SWIFT_FUNC_RE.match(text)
    if match is None:
        return None
    return _make(Kind.QUALIFIED_NAME, match.group("name"), 0.85)


def _classify_qualified(text: str, complete: bool) -> Optional[Classification]:
    if not complete:
        return None
    return _best([_classify_objc(text, complete), _classify_swift(text, complete), _classify_cxx(text, complete)])


# --------------------------------------------------------------------------
# FILE_PATH
# --------------------------------------------------------------------------

#: Extensions of source files whose path a compiler may embed (``__FILE__``).
SOURCE_EXTENSIONS: frozenset[str] = frozenset(
    """
    c cc cp cpp cxx c++ h hh hp hpp hxx h++ inl ipp tcc tpp m mm rs go swift java kt cs zig d s asm nim vala
    ino f f90 f95
    """.split()
)
_PATH_SPLIT_RE = re.compile(r"[\\/]+")
_NON_IDENTIFIER_RUN_RE = re.compile(r"[^A-Za-z0-9_]+")


def _classify_path(text: str, complete: bool) -> Optional[Classification]:
    if not complete or not 3 <= len(text) <= MAX_PATH_CHARS or "://" in text:
        return None
    if any(ord(ch) < 0x20 or ch in '%*?"<>|' for ch in text):
        return None
    rest = text
    has_directory = False
    if len(rest) >= 2 and rest[1] == ":" and rest[0].isascii() and rest[0].isalpha():
        rest = rest[2:]
        has_directory = True
    if ":" in rest:
        return None
    parts = _PATH_SPLIT_RE.split(rest)
    if len(parts) > MAX_PATH_SEGMENTS:
        return None
    if len(parts) > 1:
        has_directory = True
    filename = parts[-1]
    if not filename or len(filename) > 255 or " " in filename:
        return None
    if any(len(part) > 255 or part != part.strip() for part in parts[:-1]):
        return None
    stem, dot, extension = filename.rpartition(".")
    if not dot or not stem or extension.lower() not in SOURCE_EXTENSIONS:
        return None
    name = _NON_IDENTIFIER_RUN_RE.sub("_", stem).strip("_")
    quality = name_shape(name)
    if quality <= 0.0:
        return None
    base = 0.3 if has_directory else 0.25
    return Classification(Kind.FILE_PATH, name, round(base * (0.5 + 0.5 * quality), 4))


# --------------------------------------------------------------------------
# IDENTIFIER
# --------------------------------------------------------------------------


def _classify_identifier(text: str, complete: bool) -> Optional[Classification]:
    if not complete or _IDENT_RE.fullmatch(text) is None:
        return None
    return _make(Kind.IDENTIFIER, text, 0.45)


# --------------------------------------------------------------------------
# Entry points
# --------------------------------------------------------------------------

_CLASSIFIERS: tuple[tuple[Kind, Callable[[str, bool], Optional[Classification]]], ...] = (
    (Kind.ASSERT, _classify_assert),
    (Kind.QUALIFIED_NAME, _classify_qualified),
    (Kind.LOG_PREFIX, _classify_log_prefix),
    (Kind.IDENTIFIER, _classify_identifier),
    (Kind.FILE_PATH, _classify_path),
)


def _prepare(s: object, complete: bool) -> Optional[tuple[str, bool, bool]]:
    if not isinstance(s, str):
        raise TypeError("classify_string() expects a str")
    whole = bool(complete)
    if len(s) > MAX_INPUT_CHARS:
        s = s[:MAX_INPUT_CHARS]
        whole = False
    text = s.strip()
    if len(text) < MIN_NAME_LENGTH:
        return None
    return text, whole, s[:1] in (" ", "\t")


def classify_all(
    s: str, *, complete: bool = True, kinds: Optional[Collection[Kind]] = None
) -> tuple[Classification, ...]:
    """Every name ``s`` offers, most confident first (one entry per name).

    The first entry is :func:`classify_string`'s result. Further entries come
    from prefix chains (``"mydrv: parse_header: bad magic"`` offers both
    ``parse_header`` and ``mydrv``) and bracketed tags (``"[mydrv]
    parse_header: ..."``); other forms and classifiers contribute only their
    best result. Arguments as for :func:`classify_string`.
    """
    prepared = _prepare(s, complete)
    if prepared is None:
        return ()
    text, whole, indented = prepared
    enabled = None if kinds is None else frozenset(kinds)
    results: list[Optional[Classification]] = []
    chain: list[Classification] = []
    for kind, classify in _CLASSIFIERS:
        if enabled is not None and kind not in enabled:
            continue
        if kind is Kind.LOG_PREFIX:
            found, alternatives = _classify_log_prefix_all(text, whole, indented)
            results.append(_best(list(found)))
            chain.extend(alternatives)
        else:
            results.append(classify(text, whole))
    best = _best(results)
    if best is None:
        return ()
    by_name: dict[str, Classification] = {best.extracted_name: best}
    for item in sorted(chain, key=_rank, reverse=True):
        by_name.setdefault(item.extracted_name, item)
    return tuple(sorted(by_name.values(), key=lambda item: (-item.confidence, _PRIORITY_RANK[item.kind], item.extracted_name)))


def classify_string(
    s: str, *, complete: bool = True, kinds: Optional[Collection[Kind]] = None
) -> Optional[Classification]:
    """Classify one string; None when it carries no plausible function name.

    Leading and trailing whitespace is ignored, except that log messages
    starting with indentation (typical of structure dumps) get
    :data:`INDENT_FACTOR` times the confidence. Pass ``complete=False`` when
    ``s`` may be a prefix of a longer string (for example a string cut at a
    length limit); classifiers that need the whole string are then skipped.
    Strings longer than :data:`MAX_INPUT_CHARS` are treated that way.
    ``kinds`` restricts the classifiers that run (default: all).
    """
    prepared = _prepare(s, complete)
    if prepared is None:
        return None
    text, whole, indented = prepared
    enabled = None if kinds is None else frozenset(kinds)
    results = []
    for kind, classify in _CLASSIFIERS:
        if enabled is not None and kind not in enabled:
            continue
        if kind is Kind.LOG_PREFIX:
            results.append(_classify_log_prefix(text, whole, indented))
        else:
            results.append(classify(text, whole))
    return _best(results)


_LEADING_WORD_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")


def rejection_reason(s: str, *, complete: bool = True) -> str:
    """A short explanation of why :func:`classify_string` finds no name in ``s``.

    Meant for diagnostics (the Explain report); returns ``""`` when ``s``
    does carry a name.
    """
    if not isinstance(s, str):
        raise TypeError("rejection_reason() expects a str")
    if classify_string(s, complete=complete) is not None:
        return ""
    text = s.strip()
    if len(text) < MIN_NAME_LENGTH:
        return "too short to carry a name"
    if "://" in text[:MAX_INPUT_CHARS]:
        return "a URL"
    if _IDENT_RE.fullmatch(text):
        if not complete:
            return "cut off at the length limit, so a bare name cannot be trusted"
        if text in C_KEYWORDS:
            return "a C keyword"
        if text in CXX_KEYWORDS:
            return "a C++ keyword"
        if is_placeholder_name(text):
            return "an auto-generated placeholder name"
        if text.strip("_").lower() in STOPWORDS:
            return "a common message word, not a function name"
        if len(text) > MAX_NAME_LENGTH:
            return f"longer than {MAX_NAME_LENGTH} characters"
        return "does not look like a chosen function name"
    word = _LEADING_WORD_RE.match(text)
    after = text[word.end() :].lstrip(" \t") if word else ""
    if word and after.startswith(":") and not after.startswith("::"):
        token = word.group(0)
        lowered = token.strip("_").lower()
        if lowered in STOPWORDS or token.endswith(("Error", "Exception", "Warning")):
            return f"a message label ({token[:40]}:), not a function name"
        if not any(ch.islower() for ch in token):
            return f"an upper-case, macro-like prefix ({token[:40]}:)"
        message = after[1:].strip()
        if not message or _is_value_dump(message):
            return f"a structure dump that only prints a value ({token[:40]}: ...)"
        if is_placeholder_name(token):
            return "the prefix is an auto-generated placeholder name"
        if token in C_KEYWORDS or token in CXX_KEYWORDS:
            return f"the prefix ({token[:40]}) is a C or C++ keyword, not a function name"
        if "-" in token or len(token) < MIN_NAME_LENGTH:
            return f"the prefix ({token[:40]}) is not a usable function name"
    lowered_text = text.lower()
    if "assert" in lowered_text:
        return "an assertion message that names an expression, not a function"
    if has_printf_conversion(text):
        return "a format string without a recognisable function name"
    return "no recognised debug or log string form"
