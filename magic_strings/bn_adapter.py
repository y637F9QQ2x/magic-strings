"""Binary Ninja adapter: turns a BinaryView into core records and applies naming plans.

Every call into the Binary Ninja API that can fail on odd views (missing
functions, IL that is not available, damaged metadata) is guarded so that one
bad string or function never aborts a whole run.
"""

from __future__ import annotations

import bisect
import itertools
import os
from collections import Counter
from collections.abc import Callable, Collection, Iterable
from dataclasses import dataclass, field, replace
from typing import Any, Optional

import binaryninja as bn

from .core import config
from .core.callsites import (
    EMPTY_ANALYSIS,
    ROLE_EXPRESSION,
    ROLE_FILE,
    ROLE_LOG,
    ROLE_NAME,
    ROLE_VALUE,
    CallAnalysis,
    CallSite,
    analyze_calls,
    is_function_text,
)
from .core.checks import is_address
from .core.classifiers import Kind, classify_string, has_printf_conversion
from .core.engine import classify_for_naming, diagnose_string, plan_names
from .core.errors import ParseError
from .core.journal import (
    JOURNAL_METADATA_KEY,
    LEGACY_JOURNAL_METADATA_KEY,
    Journal,
    JournalEntry,
    NewerJournalError,
    dump_journal,
    parse_journal,
)
from .core.logfuncs import build_log_matcher
from .core.models import (
    FunctionRecord,
    LoggerInfo,
    NamingOptions,
    NamingPlan,
    StringDiagnostic,
    StringRecord,
)
from .core.report import printable
from .core.resolver import RenameAction
from .core.sanitizer import is_placeholder_name, is_valid_function_name
from .core.textdecode import decode_c_string, guess_utf16_encoding, guess_utf32_encoding, max_bytes_for

__all__ = [
    "COMMENT_PREFIX",
    "JOURNAL_BACKUP_KEY",
    "JOURNAL_COUNT_KEY",
    "TAG_TYPE",
    "ApplyResult",
    "RevertResult",
    "ViewData",
    "apply_plan",
    "build_plan",
    "collect",
    "comment_for",
    "current_names",
    "describe_apply",
    "describe_revert",
    "function_record",
    "function_strings",
    "has_journal",
    "load_journal",
    "logging_calls_of",
    "read_settings",
    "read_string",
    "referencing_functions",
    "revert_journal",
    "show_report",
    "string_encoding",
    "symbol_names",
    "view_key",
    "view_name",
]

#: Code references examined per string.
MAX_CODE_REFS_SCANNED = 65536
#: References into the inside of one string that are resolved to their exact target.
MAX_INTERIOR_REFS = 256
#: Call sites examined per function when looking for log calls.
MAX_CALL_SITES = 4096
#: Call sites examined per run.
MAX_TOTAL_CALL_SITES = 2_000_000
#: Arguments examined per call.
MAX_CALL_PARAMS = 64
#: Path-sensitive value queries per function (they are expensive).
MAX_POSSIBLE_VALUE_QUERIES = 256
#: Symbols collected as reserved names.
MAX_SYMBOLS = 4_000_000
#: Data references followed per string, and pointer slots looked back for a descriptor's start.
MAX_DATA_REFS = 16
MAX_DESCRIPTOR_LOOKBACK = 3
MAX_DESCRIPTOR_SIZE = 256
#: Strings (functions, call sites) between two cancellation checks.
CANCEL_INTERVAL = 64
#: Symbols between two cancellation checks.
SYMBOL_CANCEL_INTERVAL = 4096
#: Code references a function's Explain report examines.
MAX_FUNCTION_REFS = 4096
COMMENT_PREFIX = "Magic Strings: "
#: Function tag type added to renamed functions.
TAG_TYPE = "Magic Strings"
TAG_ICON = "\U0001f524"
#: Characters of the source string kept in a function comment.
MAX_COMMENT_TEXT = 3800
#: Number of journal entries (an int), so that command validity checks need not read the journal itself.
JOURNAL_COUNT_KEY = JOURNAL_METADATA_KEY + ".entries"
#: Where Apply keeps a stored journal it cannot read before it writes a new one.
JOURNAL_BACKUP_KEY = JOURNAL_METADATA_KEY + ".unreadable"

CancelCallback = Callable[[], bool]
ProgressCallback = Callable[[int, int], None]
StatusCallback = Callable[[str], None]


def view_name(bv: Any) -> str:
    """Base name of the file behind the view, or ``"binary"``."""
    try:
        filename = bv.file.filename
    except Exception:
        filename = ""
    name = os.path.basename(str(filename or "").replace("\\", "/"))
    return name or "binary"


def view_key(bv: Any) -> object:
    """A key identifying the view's file across Python wrapper objects (its session id)."""
    try:
        session = bv.file.session_id
        if isinstance(session, int):
            return ("session", session)
    except Exception:
        pass
    return ("object", id(bv))


def show_report(bv: Any, title: str, markdown: str, plaintext: str) -> None:
    """Show a Markdown report attached to ``bv`` (so its links navigate), or a plain one."""
    shower = getattr(bv, "show_markdown_report", None)
    if callable(shower):
        try:
            shower(title, markdown, plaintext)
            return
        except Exception:
            pass
    bn.interaction.show_markdown_report(title, markdown, plaintext)


def _big_endian(bv: Any) -> bool:
    try:
        return bool(bv.endianness == bn.Endianness.BigEndian)
    except Exception:
        return False


def _pointer_size(bv: Any) -> int:
    try:
        size = int(bv.address_size)
        if size in (2, 4, 8):
            return size
    except Exception:
        pass
    return 8


def _in_code_section(bv: Any, address: int) -> bool:
    """Whether ``address`` lies in a code section: bytes there are instructions, not strings."""
    try:
        code = bn.SectionSemantics.ReadOnlyCodeSectionSemantics
        return any(section.semantics == code for section in bv.get_sections_at(address))
    except Exception:
        return False


def _read_uint(bv: Any, address: int, size: int, big_endian: bool) -> Optional[int]:
    if not is_address(address):
        return None
    try:
        data = bytes(bv.read(address, size))
    except Exception:
        return None
    if len(data) != size:
        return None
    return int.from_bytes(data, "big" if big_endian else "little")


def string_encoding(string_type: Any, raw: bytes, *, big_endian: bool = False) -> str:
    """Core encoding name for a Binary Ninja ``StringType`` (byte order guessed from ``raw``)."""
    kinds = bn.StringType
    if string_type == kinds.Utf16String:
        return guess_utf16_encoding(raw, big_endian=big_endian)
    if string_type == kinds.Utf32String:
        return guess_utf32_encoding(raw, big_endian=big_endian)
    if string_type == kinds.Utf8String:
        return "utf-8"
    return "latin-1"


def _unit_size(string_type: Any) -> int:
    kinds = bn.StringType
    if string_type == kinds.Utf16String:
        return 2
    if string_type == kinds.Utf32String:
        return 4
    return 1


def read_string(
    bv: Any,
    ref: Any,
    max_chars: int,
    *,
    big_endian: bool = False,
    at: Optional[int] = None,
    exact_bytes: Optional[int] = None,
) -> Optional[tuple[str, bool]]:
    """``(text, complete)`` of a ``StringReference``, or None when it cannot be decoded.

    At most ``max_chars`` characters are decoded; ``complete`` is false when
    the text may be a prefix of the string. ``at`` decodes from an address
    inside the string (a tail-merged string, or a literal inside a Rust or Go
    string blob) and ``exact_bytes`` decodes exactly that many bytes (a
    string slice that is not NUL-terminated).
    """
    try:
        start = int(ref.start)
        length = int(ref.length)
        kind = ref.type
        if not is_address(start) or length <= 0:
            return None
        offset = 0
        if at is not None:
            offset = int(at) - start
            if not 0 <= offset < length or offset % _unit_size(kind):
                return None
        remaining = length - offset
        limit = max_bytes_for("utf-32-le", max_chars)
        size = min(remaining, limit)
        if exact_bytes is not None:
            if not 0 < exact_bytes <= remaining:
                return None
            size = min(exact_bytes, limit)
        raw = bytes(bv.read(start + offset, size))
        if not raw:
            return None
        decoded = decode_c_string(raw, string_encoding(kind, raw, big_endian=big_endian), max_chars=max_chars)
    except Exception:  # ParseError for bad data, anything else from the host API
        return None
    if exact_bytes is not None:
        return decoded.text, decoded.complete and exact_bytes <= len(raw)
    complete = decoded.complete and (decoded.terminated or remaining <= len(raw))
    return decoded.text, complete


def _ref_function_start(ref: Any) -> Optional[int]:
    function = getattr(ref, "function", None)
    if function is None:
        return None
    start = getattr(function, "start", None)
    return start if is_address(start) else None


def _refs_key(ref: Any) -> tuple[Optional[int], Any]:
    return _ref_function_start(ref), getattr(ref, "address", None)


def _code_refs(bv: Any, address: int, length: Optional[int] = None) -> list[Any]:
    # max_items keeps the core from building every reference first; islice bounds the Python side.
    try:
        if length is None:
            source = bv.get_code_refs(address, max_items=MAX_CODE_REFS_SCANNED)
        else:
            source = bv.get_code_refs(address, length, max_items=MAX_CODE_REFS_SCANNED)
        return list(itertools.islice(source, MAX_CODE_REFS_SCANNED))
    except Exception:
        return []


def _functions_of(refs: Iterable[Any], limit: int) -> Optional[tuple[int, ...]]:
    found: set[int] = set()
    for ref in refs:
        start = _ref_function_start(ref)
        if start is not None:
            found.add(start)
            if len(found) > limit:
                return None
    return tuple(sorted(found))


def referencing_functions(bv: Any, address: int, limit: int) -> Optional[tuple[int, ...]]:
    """Start addresses of the functions with code references to ``address``.

    Returns None when more than ``limit`` distinct functions reference it.
    """
    found: set[int] = set()
    try:
        for ref in itertools.islice(bv.get_code_refs(address, max_items=MAX_CODE_REFS_SCANNED), MAX_CODE_REFS_SCANNED):
            start = _ref_function_start(ref)
            if start is not None:
                found.add(start)
                if len(found) > limit:
                    return None
    except Exception:
        pass
    return tuple(sorted(found))


def _reference_targets(
    bv: Any, start: int, length: int, capped: Optional[list[int]] = None
) -> dict[int, list[Any]]:
    """Code references into ``[start, start + length)`` grouped by the exact address they point to.

    References to the start come from ``get_code_refs(start)``; references
    into the inside of the string (linker tail merging, string blobs) are
    resolved to their target with ``get_code_refs_from``. When more than
    :data:`MAX_INTERIOR_REFS` of them exist, ``start`` is added to ``capped``.
    """
    ranged = _code_refs(bv, start, length) if length > 1 else []
    if length > 1 and not ranged:
        return {}  # nothing references any part of the string: one lookup only
    exact = _code_refs(bv, start)
    targets: dict[int, list[Any]] = {}
    if exact:
        targets[start] = exact
    if len(ranged) <= len(exact):
        return targets
    known = {_refs_key(ref) for ref in exact}
    interior = [ref for ref in ranged if _refs_key(ref) not in known]
    if len(interior) > MAX_INTERIOR_REFS and capped is not None:
        capped.append(start)
    for ref in interior[:MAX_INTERIOR_REFS]:
        try:
            found = bv.get_code_refs_from(ref.address, ref.function, ref.arch)
        except Exception:
            continue
        for target in found or ():
            if is_address(target) and start < target < start + length:
                targets.setdefault(target, []).append(ref)
    return targets


def _value_type(name: str) -> Any:
    kinds = getattr(bn, "RegisterValueType", None)
    return getattr(kinds, name, None) if kinds is not None else None


def _constant_value(expression: Any, budget: Optional[list[int]] = None, depth: int = 0) -> Optional[int]:
    """The constant an MLIL expression evaluates to (operand, dataflow value, folded ``ptr + n``)."""
    if expression is None or depth > 2:
        return None
    try:
        value = getattr(expression, "constant", None)
    except Exception:
        value = None
    if isinstance(value, int) and is_address(value):
        return value
    wanted = (_value_type("ConstantPointerValue"), _value_type("ConstantValue"))
    try:
        dataflow = expression.value
        if getattr(dataflow, "type", None) in wanted and is_address(getattr(dataflow, "value", None)):
            return int(dataflow.value)
    except Exception:
        pass
    try:
        operation = expression.operation
    except Exception:
        operation = None
    add = getattr(getattr(bn, "MediumLevelILOperation", None), "MLIL_ADD", None)
    if add is not None and operation == add:
        try:
            left = _constant_value(expression.left, budget, depth + 1)
            right = _constant_value(expression.right, budget, depth + 1)
        except Exception:
            return None
        if left is not None and right is not None and is_address(left + right):
            return left + right
        return None
    if budget is not None and budget[0] <= 0:
        # The query budget is spent and this value stays unknown: mark the budget as exhausted (-1).
        budget[0] = -1
    elif budget is not None:
        budget[0] -= 1
        try:
            possible = expression.possible_values
            kind = getattr(possible, "type", None)
            if kind in wanted and is_address(getattr(possible, "value", None)):
                return int(possible.value)
            if kind == _value_type("InSetOfValues"):
                values = list(itertools.islice(iter(possible.values), 2))
                if len(values) == 1 and is_address(values[0]):
                    return int(values[0])
        except Exception:
            pass
    return None


class _CallInspector:
    """Reads the call sites of functions as :class:`CallSite` records (cached)."""

    def __init__(self, bv: Any) -> None:
        self._bv = bv
        self._names: dict[int, tuple[str, ...]] = {}
        self._sites: dict[int, list[CallSite]] = {}
        #: Functions with more than MAX_CALL_SITES call sites (only the first ones were examined).
        self.capped: list[int] = []
        #: Functions whose MAX_POSSIBLE_VALUE_QUERIES budget ran out with argument values still unknown.
        self.value_capped: list[int] = []
        #: Calls with more than MAX_CALL_PARAMS arguments (only the first ones were examined).
        self.params_capped: list[int] = []

    def callee_names(self, address: int) -> tuple[str, ...]:
        cached = self._names.get(address)
        if cached is not None:
            return cached
        names: list[str] = []
        try:
            function = self._bv.get_function_at(address)
            if function is not None and isinstance(function.name, str):
                names.append(function.name)
        except Exception:
            pass
        try:
            symbol = self._bv.get_symbol_at(address)
            if symbol is not None:
                for value in (symbol.short_name, symbol.name):
                    if isinstance(value, str):
                        names.append(value)
        except Exception:
            pass
        result = tuple(dict.fromkeys(name for name in names if name))
        self._names[address] = result
        return result

    def _site(self, function: Any, start: int, site: Any, budget: list[int]) -> Optional[CallSite]:
        try:
            instruction = site.mlil
        except Exception:
            instruction = None
        address = getattr(site, "address", None)
        if instruction is None or not is_address(address):
            return None
        targets: list[int] = []
        try:
            targets.extend(t for t in self._bv.get_callees(address, function, site.arch) if is_address(t))
        except Exception:
            pass
        destination = getattr(instruction, "dest", None)
        resolved = _constant_value(destination)
        if resolved is not None and resolved not in targets:
            targets.append(resolved)
        callee = targets[0] if targets else None
        names: list[str] = []
        for target in targets[:4]:
            names.extend(self.callee_names(target))
        params = getattr(instruction, "params", None)
        args: list[Optional[int]] = []
        if isinstance(params, (list, tuple)):
            if len(params) > MAX_CALL_PARAMS:
                self.params_capped.append(address)
            for param in params[:MAX_CALL_PARAMS]:
                try:
                    args.append(_constant_value(param, budget))
                except Exception:
                    args.append(None)
        return CallSite(start, address, callee, tuple(dict.fromkeys(names)), tuple(args))

    def sites(self, start: int) -> list[CallSite]:
        """The call sites of the function at ``start``."""
        cached = self._sites.get(start)
        if cached is not None:
            return cached
        found: list[CallSite] = []
        try:
            function = self._bv.get_function_at(start)
            raw = list(itertools.islice(function.call_sites, MAX_CALL_SITES + 1)) if function is not None else []
            if len(raw) > MAX_CALL_SITES:
                raw = raw[:MAX_CALL_SITES]
                self.capped.append(start)
        except Exception:
            function, raw = None, []
        budget = [MAX_POSSIBLE_VALUE_QUERIES]
        for site in raw:
            try:
                record = self._site(function, start, site, budget)
            except Exception:
                continue
            if record is not None:
                found.append(record)
        if budget[0] < 0:
            self.value_capped.append(start)
        self._sites[start] = found
        return found


class _StringIndex:
    """The view's strings sorted by address, for finding the string that contains an address."""

    def __init__(self, refs: list[Any]) -> None:
        self.refs = refs
        self.starts = [int(ref.start) for ref in refs]
        self._texts: dict[int, Optional[str]] = {}

    def rank(self, address: int) -> int:
        return bisect.bisect_left(self.starts, address)

    def containing(self, address: int) -> Optional[Any]:
        if not is_address(address):
            return None
        index = bisect.bisect_right(self.starts, address) - 1
        if index < 0:
            return None
        ref = self.refs[index]
        try:
            if self.starts[index] <= address < self.starts[index] + max(1, int(ref.length)):
                return ref
        except Exception:
            return None
        return None

    def text_at(self, bv: Any, address: int, max_chars: int, big_endian: bool) -> Optional[str]:
        if address in self._texts:
            return self._texts[address]
        ref = self.containing(address)
        text = None
        if ref is not None:
            decoded = read_string(bv, ref, max_chars, big_endian=big_endian, at=address)
            text = decoded[0] if decoded is not None and decoded[0] else None
        self._texts[address] = text
        return text


def function_record(bv: Any, start: int) -> Optional[FunctionRecord]:
    """Current name of the function at ``start`` and whether it is automatic."""
    try:
        function = bv.get_function_at(start)
        if function is None:
            return None
        name = function.name
        symbol = function.symbol
        auto = bool(symbol.auto) if symbol is not None else True
    except Exception:
        return None
    if not isinstance(name, str):
        return None
    return FunctionRecord(start, name, auto)


def symbol_names(
    bv: Any, should_cancel: Optional[CancelCallback] = None, *, warnings: Optional[list[str]] = None
) -> Optional[frozenset[str]]:
    """Short and raw names of every symbol in the view (reserved for the resolver).

    ``should_cancel()`` is polled every :data:`SYMBOL_CANCEL_INTERVAL`
    symbols; None is returned when it answers true (never without it).
    When the view has more than :data:`MAX_SYMBOLS` symbols a note is added
    to ``warnings``.
    """
    names: set[str] = set()
    try:
        symbols = iter(bv.get_symbols())
        for position, symbol in enumerate(itertools.islice(symbols, MAX_SYMBOLS)):
            if should_cancel is not None and position % SYMBOL_CANCEL_INTERVAL == 0 and should_cancel():
                return None
            for attribute in ("short_name", "name"):
                try:
                    value = getattr(symbol, attribute)
                except Exception:
                    continue
                if isinstance(value, str) and value:
                    names.add(value)
        if warnings is not None and any(True for _ in itertools.islice(symbols, 1)):
            warnings.append(
                f"only the first {MAX_SYMBOLS} symbols were collected as reserved names "
                "(every rename is still checked against the binary before it is applied)"
            )
    except Exception:
        pass
    return frozenset(names)


def _by_address(refs: Any) -> list[Any]:
    """String references sorted by start address; references without a usable start are dropped."""
    keyed = []
    for ref in refs:
        try:
            start = ref.start
        except Exception:
            continue
        if is_address(start):
            keyed.append((start, len(keyed), ref))
    keyed.sort(key=lambda item: (item[0], item[1]))
    return [ref for _start, _index, ref in keyed]


def _slice_length(sources: Iterable[Any], target: int, limit: int) -> Optional[int]:
    """The length of a (pointer, length) string slice passed next to ``target`` at a reference."""
    lengths: Counter[int] = Counter()
    for ref in itertools.islice(sources, 16):
        try:
            instruction = ref.mlil
            params = getattr(instruction, "params", None) if instruction is not None else None
        except Exception:
            continue
        if not isinstance(params, (list, tuple)):
            continue
        # Pair each parameter with the one after it; a pointer passed last has no length to pair with.
        window = params[:MAX_CALL_PARAMS]
        for param, following in zip(window, window[1:]):
            if _constant_value(param) == target:
                length = _constant_value(following)
                if length is not None and 0 < length <= limit:
                    lengths[length] += 1
    if not lengths:
        return None
    return lengths.most_common(1)[0][0]


def _source_location_start(bv: Any, slot: int, pointer: int, index: _StringIndex, big_endian: bool) -> Optional[int]:
    """Start of a ``std::source_location::__impl`` whose ``_M_function_name`` field is at ``slot``.

    The layout is ``{const char *file; const char *function; unsigned line; unsigned column;}``.
    """
    file_pointer = _read_uint(bv, slot - pointer, pointer, big_endian)
    line = _read_uint(bv, slot + pointer, 4, big_endian)
    column = _read_uint(bv, slot + pointer + 4, 4, big_endian)
    if file_pointer is None or line is None or column is None:
        return None
    if not 1 <= line <= 10_000_000 or column > 100_000:
        return None
    text = index.text_at(bv, file_pointer, 1024, big_endian)
    if text is None or classify_string(text, kinds=(Kind.FILE_PATH,)) is None:
        return None
    return slot - pointer


def _descriptor_starts(bv: Any, slot: int, pointer: int) -> list[int]:
    """Candidate start addresses of the data structure holding the pointer at ``slot``."""
    variable = None
    try:
        variable = bv.get_data_var_at(slot)
        if variable is None:
            variable = bv.get_previous_data_var_before(slot)
    except Exception:
        variable = None
    if variable is not None:
        try:
            start, size = int(variable.address), len(variable)
            # A variable no larger than a pointer is just the field itself (Binary Ninja
            # defines one per pointer it finds); only a typed structure tells the start.
            if start <= slot < start + size and pointer < size <= MAX_DESCRIPTOR_SIZE:
                return [start]
        except Exception:
            pass
    return [slot - step * pointer for step in range(MAX_DESCRIPTOR_LOOKBACK + 1) if is_address(slot - step * pointer)]


def _data_referencing_functions(
    bv: Any, address: int, limit: int, index: _StringIndex, big_endian: bool
) -> tuple[tuple[int, ...], bool]:
    """Functions that reach the string at ``address`` through a data structure, and whether
    that structure is a recognised ``std::source_location`` record."""
    pointer = _pointer_size(bv)
    found: set[int] = set()
    source_location = False
    try:
        slots = list(itertools.islice(bv.get_data_refs(address, max_items=MAX_DATA_REFS), MAX_DATA_REFS))
    except Exception:
        slots = []
    for slot in slots:
        if not is_address(slot):
            continue
        layout = _source_location_start(bv, slot, pointer, index, big_endian)
        starts = [layout] if layout is not None else _descriptor_starts(bv, slot, pointer)
        for start in starts:
            functions = _functions_of(_code_refs(bv, start), limit)
            if functions is None:
                return (), False
            if not functions:
                # One more level: a table of pointers to the descriptor.
                try:
                    outer = list(itertools.islice(bv.get_data_refs(start, max_items=MAX_DATA_REFS), MAX_DATA_REFS))
                except Exception:
                    outer = []
                collected: set[int] = set()
                for holder in outer:
                    more = _functions_of(_code_refs(bv, holder), limit) if is_address(holder) else ()
                    if more is None:
                        return (), False
                    collected.update(more)
                functions = tuple(sorted(collected))
            if functions:
                found.update(functions)
                source_location = source_location or layout is not None
                break
        if len(found) > limit:
            return (), False
    return tuple(sorted(found)), source_location


@dataclass
class _Pending:
    address: int
    text: str
    complete: bool
    functions: tuple[int, ...]
    data_functions: tuple[int, ...] = ()
    source_location: bool = False


@dataclass
class ViewData:
    """Everything :func:`collect` read from a view."""

    strings: list[StringRecord] = field(default_factory=list)
    functions: list[FunctionRecord] = field(default_factory=list)
    reserved_names: frozenset[str] = frozenset()
    strings_total: int = 0
    strings_scanned: int = 0
    truncated: bool = False
    cancelled: bool = False
    warnings: list[str] = field(default_factory=list)
    analysis: CallAnalysis = EMPTY_ANALYSIS
    inferred_loggers: tuple[LoggerInfo, ...] = ()


def _status(status: Optional[StatusCallback], text: str) -> None:
    if status is not None:
        try:
            status(text)
        except Exception:
            pass


def collect(
    bv: Any,
    options: NamingOptions,
    *,
    should_cancel: Optional[CancelCallback] = None,
    progress: Optional[ProgressCallback] = None,
    status: Optional[StatusCallback] = None,
) -> ViewData:
    """Read the strings that carry a name, the functions that use them and the view's symbol names.

    Each string's code references are fetched over its whole range, so a
    reference into its inside (a tail-merged ``"header"`` inside
    ``"parse_header"``, a literal inside a Rust or Go string blob) becomes a
    record of its own at that address. A name string referenced only from
    data is credited to the functions that reference the enclosing structure
    (``options.follow_data_refs``). Then the call sites of the referencing
    functions are analysed (:func:`.core.callsites.analyze_calls`) to find
    the strings passed to logging and assertion functions.
    """
    matcher, warnings = build_log_matcher(options.extra_log_functions)
    data = ViewData(warnings=list(warnings))
    try:
        refs = _by_address(bv.get_strings())
    except Exception as exc:
        data.warnings.append(f"could not list the strings of the view: {exc}")
        refs = []
    data.strings_total = len(refs)
    data.truncated = len(refs) > options.max_strings
    selected = refs[: options.max_strings]
    index = _StringIndex(refs)
    big_endian = _big_endian(bv)
    limit = options.max_refs_per_string
    pending: list[_Pending] = []
    interior_capped: list[int] = []
    for position, ref in enumerate(selected):
        if position % CANCEL_INTERVAL == 0:
            if should_cancel is not None and should_cancel():
                data.cancelled = True
                data.strings_scanned = position
                return data
            if progress is not None:
                progress(position, len(selected))
            _status(status, f"reading strings ({position}/{len(selected)})")
        decoded = read_string(bv, ref, options.max_string_length, big_endian=big_endian)
        if decoded is None:
            continue
        text, complete = decoded
        start = int(ref.start)
        try:
            length = int(ref.length)
        except Exception:
            continue
        if _in_code_section(bv, start):
            continue
        named = classify_for_naming(text, options, complete=complete) is not None
        targets = _reference_targets(bv, start, length, interior_capped)
        for target, sources in sorted(targets.items()):
            target_text, target_complete, target_named = text, complete, named
            if target != start:
                inner = read_string(bv, ref, options.max_string_length, big_endian=big_endian, at=target)
                if inner is None:
                    continue
                target_text, target_complete = inner
                target_named = classify_for_naming(target_text, options, complete=target_complete) is not None
            if not target_named:
                # The slice length counts code units (characters); the string's length counts bytes.
                unit = _unit_size(getattr(ref, "type", None))
                units_left = (start + length - target) // unit
                size = _slice_length(sources, target, min(options.max_string_length, units_left))
                if size is not None:
                    sliced = read_string(
                        bv, ref, options.max_string_length, big_endian=big_endian, at=target, exact_bytes=size * unit
                    )
                    if sliced is not None and sliced[0] != target_text:
                        target_text, target_complete = sliced
                        target_named = classify_for_naming(target_text, options, complete=target_complete) is not None
            if not target_named:
                continue
            functions = _functions_of(sources, limit)
            if functions:
                pending.append(_Pending(target, target_text, target_complete, functions))
        if named and start not in targets and options.follow_data_refs:
            functions, source_location = _data_referencing_functions(bv, start, limit, index, big_endian)
            if functions:
                pending.append(_Pending(start, text, complete, functions, functions, source_location))
    data.strings_scanned = len(selected)
    if interior_capped:
        data.warnings.append(
            f"only the first {MAX_INTERIOR_REFS} references into the inside of a string were resolved for "
            f"{len(interior_capped)} string(s) (the first at {interior_capped[0]:#x})"
        )
    if progress is not None:
        progress(len(selected), len(selected))

    starts = sorted({function for item in pending for function in item.functions})
    analysis = EMPTY_ANALYSIS
    if options.detect_log_calls and starts:
        inspector = _CallInspector(bv)
        sites: list[CallSite] = []
        for position, start in enumerate(starts):
            if position % CANCEL_INTERVAL == 0:
                if should_cancel is not None and should_cancel():
                    data.cancelled = True
                    return data
                _status(status, f"inspecting call sites ({position}/{len(starts)} functions)")
            sites.extend(inspector.sites(start))
            if len(sites) >= MAX_TOTAL_CALL_SITES:
                data.warnings.append(f"only the first {MAX_TOTAL_CALL_SITES} call sites were examined")
                break
        if inspector.capped:
            data.warnings.append(
                f"only the first {MAX_CALL_SITES} call sites of each function were examined for log calls in "
                f"{len(inspector.capped)} function(s) (the first at {inspector.capped[0]:#x})"
            )
        if inspector.value_capped:
            data.warnings.append(
                f"possible-value analysis stopped after {MAX_POSSIBLE_VALUE_QUERIES} queries per function in at "
                f"least {len(inspector.value_capped)} function(s) (the first at {inspector.value_capped[0]:#x}); "
                "their remaining non-constant call arguments were not resolved"
            )
        if inspector.params_capped:
            data.warnings.append(
                f"only the first {MAX_CALL_PARAMS} arguments were examined in {len(inspector.params_capped)} "
                f"call(s) (the first at {inspector.params_capped[0]:#x})"
            )
        texts = _argument_texts(bv, sites, index, options.max_string_length, big_endian, should_cancel)
        if texts is None:
            data.cancelled = True
            return data
        analysis = analyze_calls(sites, texts, matcher, infer=options.infer_log_functions, should_cancel=should_cancel)
        if analysis.cancelled:
            data.cancelled = True
            return data
    data.analysis = analysis
    data.inferred_loggers = tuple(
        LoggerInfo(item.address, item.name, item.callers, item.description) for item in analysis.inferred
    )
    for item in pending:
        roles = {function: analysis.role(function, item.address) for function in item.functions}
        data.strings.append(
            StringRecord(
                item.address,
                item.text,
                item.functions,
                tuple(f for f, role in roles.items() if role in (ROLE_LOG, ROLE_FILE)),
                item.complete,
                tuple(f for f, role in roles.items() if role == ROLE_NAME),
                tuple(f for f, role in roles.items() if role == ROLE_EXPRESSION),
                item.data_functions,
                item.source_location,
                tuple(f for f, role in roles.items() if role == ROLE_VALUE),
            )
        )
    _status(status, "reading function names")
    records: list[FunctionRecord] = []
    for position, start in enumerate(starts):
        if should_cancel is not None and position % CANCEL_INTERVAL == 0 and should_cancel():
            data.cancelled = True
            return data
        record = function_record(bv, start)
        if record:
            records.append(record)
    data.functions = records
    _status(status, "collecting symbol names")
    reserved = symbol_names(bv, should_cancel=should_cancel, warnings=data.warnings)
    if reserved is None:
        data.cancelled = True
        return data
    data.reserved_names = reserved
    return data


def _argument_texts(
    bv: Any,
    sites: list[CallSite],
    index: _StringIndex,
    max_chars: int,
    big_endian: bool,
    should_cancel: Optional[CancelCallback] = None,
) -> Optional[dict[int, str]]:
    """Text of every call argument that points into a string (None when cancelled).

    A pointer followed by a smaller length argument is a ``(pointer, length)``
    slice (Rust and Go literals are not NUL-terminated and run into the next
    literal) and is cut to that length, except for format strings: a C format
    string followed by its first value (``log(fmt, errno)``) stays whole, and
    so does a whole function name or signature (``__PRETTY_FUNCTION__``
    followed by ``__LINE__``) that the cut would no longer leave one.
    """
    texts: dict[int, str] = {}
    slices: dict[int, int] = {}
    for count, site in enumerate(sites):
        if should_cancel is not None and count % CANCEL_INTERVAL == 0 and should_cancel():
            return None
        for position, value in enumerate(site.args):
            if value is None:
                continue
            if value not in texts:
                text = index.text_at(bv, value, max_chars, big_endian)
                if text is None:
                    continue
                texts[value] = text
            following = site.args[position + 1] if position + 1 < len(site.args) else None
            if following is not None and 0 < following < len(texts[value]) and not has_printf_conversion(texts[value]):
                slices.setdefault(value, following)
    for count, (value, size) in enumerate(slices.items()):
        if should_cancel is not None and count % CANCEL_INTERVAL == 0 and should_cancel():
            return None
        ref = index.containing(value)
        if ref is None:
            continue
        unit = _unit_size(getattr(ref, "type", None))
        sliced = read_string(bv, ref, max_chars, big_endian=big_endian, at=value, exact_bytes=size * unit)
        if sliced is not None and sliced[0]:
            if is_function_text(texts[value]) and not is_function_text(sliced[0]):
                # A C string followed by __LINE__, a flag or an error code, not a Rust or Go slice.
                continue
            texts[value] = sliced[0]
    return texts


def build_plan(
    bv: Any,
    options: NamingOptions,
    *,
    should_cancel: Optional[CancelCallback] = None,
    progress: Optional[ProgressCallback] = None,
    status: Optional[StatusCallback] = None,
) -> tuple[NamingPlan, list[str]]:
    """Collect the view's data and compute the naming plan; returns ``(plan, warnings)``."""
    data = collect(bv, options, should_cancel=should_cancel, progress=progress, status=status)
    if data.cancelled:
        plan = NamingPlan(strings_total=data.strings_total, strings_scanned=data.strings_scanned, cancelled=True)
        return plan, data.warnings
    _status(status, "resolving names")
    plan = plan_names(
        data.strings,
        data.functions,
        options,
        reserved_names=data.reserved_names,
        should_cancel=should_cancel,
    )
    plan = replace(
        plan,
        strings_total=data.strings_total,
        strings_scanned=data.strings_scanned,
        truncated=plan.truncated or data.truncated,
        inferred_loggers=data.inferred_loggers,
    )
    if plan.candidates_not_considered:
        data.warnings.append(
            f"at least {plan.candidates_not_considered} candidate(s) were not considered for renaming "
            "(too many candidates in one run)"
        )
    return plan, data.warnings


# --------------------------------------------------------------------------
# Explaining one function
# --------------------------------------------------------------------------


def _strings_index(bv: Any) -> _StringIndex:
    try:
        return _StringIndex(_by_address(bv.get_strings()))
    except Exception:
        return _StringIndex([])


def function_strings(
    bv: Any, function: Any, options: NamingOptions, plan: NamingPlan, *, warnings: Optional[list[str]] = None
) -> list[StringDiagnostic]:
    """Every string the function references (directly, or through a data structure) and its fate.

    The status says why a string did or did not give a name: its
    classification, a disabled kind, too many referencing functions, or a
    position beyond the Maximum strings setting. When the function has more
    than :data:`MAX_FUNCTION_REFS` code references a note is added to
    ``warnings``.
    """
    try:
        start = int(function.start)
        low = int(getattr(function, "lowest_address", start))
        high = int(getattr(function, "highest_address", start))
        targets = bv.get_code_refs_from(low, function, function.arch, max(1, high - low + 1))
        raw = list(itertools.islice(targets or (), MAX_FUNCTION_REFS + 1))
        if len(raw) > MAX_FUNCTION_REFS:
            raw = raw[:MAX_FUNCTION_REFS]
            if warnings is not None:
                warnings.append(
                    f"only the first {MAX_FUNCTION_REFS} code references of the function were examined; "
                    "the list of strings may be incomplete"
                )
        targets = sorted({t for t in raw if is_address(t)})
    except Exception:
        return []
    index = _strings_index(bv)
    big_endian = _big_endian(bv)
    used = {item.string_address for candidate in plan.candidates_for(start) for item in candidate.evidence}
    found: dict[int, StringDiagnostic] = {}

    def describe(address: int, via_data: bool) -> None:
        if address in found:
            return
        ref = index.containing(address)
        if ref is None or _in_code_section(bv, address):
            return
        decoded = read_string(
            bv, ref, options.max_string_length, big_endian=big_endian, at=None if address == ref.start else address
        )
        if decoded is None:
            return
        text, complete = decoded
        rank = index.rank(int(ref.start))
        if rank >= options.max_strings:
            reason = f"not examined: string {rank + 1} of {len(index.refs)} is beyond Maximum strings ({options.max_strings})"
        else:
            functions = _functions_of(_code_refs(bv, address), options.max_refs_per_string)
            if functions is None and not via_data:
                reason = (
                    f"ignored: referenced by more than {options.max_refs_per_string} functions "
                    "(Maximum functions per string)"
                )
            else:
                reason = diagnose_string(text, options, complete=complete)
        found[address] = StringDiagnostic(address, text, reason, address in used, via_data)

    for target in targets:
        if index.containing(target) is not None:
            describe(target, False)
            continue
        try:
            pointers = list(itertools.islice(bv.get_data_refs_from(target, MAX_DESCRIPTOR_SIZE), 16))
        except Exception:
            pointers = []
        for pointer in pointers:
            if is_address(pointer):
                describe(pointer, True)
    return [found[address] for address in sorted(found)]


def logging_calls_of(bv: Any, function: Any, options: NamingOptions, plan: NamingPlan) -> list[str]:
    """Names of the logging functions ``function`` calls (by name or recognised from their callers)."""
    matcher, _warnings = build_log_matcher(options.extra_log_functions)
    inferred = {logger.address: logger.name for logger in plan.inferred_loggers}
    names: list[str] = []
    try:
        sites = _CallInspector(bv).sites(int(function.start))
    except Exception:
        return []
    for site in sites:
        label = ""
        if site.callee is not None and site.callee in inferred:
            label = f"{inferred[site.callee]} (recognised from its callers)"
        else:
            for name in site.callee_names:
                if matcher.match_kind(name) is not None:
                    label = name
                    break
        if label and label not in names:
            names.append(label)
    return names


# --------------------------------------------------------------------------
# Journal
# --------------------------------------------------------------------------


#: Where a journal is looked for, in order: the current key, then the key of the first release.
_JOURNAL_KEYS = (JOURNAL_METADATA_KEY, LEGACY_JOURNAL_METADATA_KEY)


def _query_journal(bv: Any) -> tuple[Optional[str], object]:
    """``(key, value)`` of the stored journal, or ``(None, None)`` when the view has none.

    The current key wins; a journal the first release stored under
    :data:`LEGACY_JOURNAL_METADATA_KEY` is found when the current key is
    absent. Failures other than a missing key propagate.
    """
    for key in _JOURNAL_KEYS:
        try:
            return key, bv.query_metadata(key)
        except KeyError:
            continue
    return None, None


def _load_journal(bv: Any) -> tuple[Journal, list[str], Optional[str]]:
    """:func:`load_journal` plus the metadata key the journal was found under (None: no journal)."""
    try:
        key, raw = _query_journal(bv)
    except Exception as exc:
        return Journal(), [f"could not read the rename journal: {exc}"], None
    if key is None:
        return Journal(), [], None
    if not isinstance(raw, (str, bytes, bytearray)):
        return Journal(), ["the rename journal has an unexpected type and was ignored"], key
    try:
        return parse_journal(raw), [], key
    except ParseError as exc:
        return Journal(), [f"the rename journal is damaged and was ignored: {exc}"], key


def load_journal(bv: Any) -> tuple[Journal, list[str]]:
    """The rename journal stored in the view (empty when there is none) and warnings.

    A journal stored by the first release (under the old key) is read too;
    the next apply or restore moves it to the current key.
    """
    journal, warnings, _key = _load_journal(bv)
    return journal, warnings


def has_journal(bv: Any) -> bool:
    """True when the view holds a rename journal (never raises).

    The entry count stored next to the journal answers without copying the
    journal itself; views written before the count existed fall back to the
    journal key (and to the key of the first release).
    """
    try:
        count = bv.query_metadata(JOURNAL_COUNT_KEY)
    except Exception:
        count = None
    if isinstance(count, int) and not isinstance(count, bool) and count > 0:
        return True
    try:
        key, _raw = _query_journal(bv)
    except Exception:
        return False
    return key is not None


def _move_legacy_journal(bv: Any, *sources: Optional[str]) -> None:
    """Drop the first release's journal key once its entries were written under the current key."""
    if LEGACY_JOURNAL_METADATA_KEY in sources:
        bv.remove_metadata(LEGACY_JOURNAL_METADATA_KEY)


def _unreadable_journal(bv: Any) -> tuple[object, bool]:
    """The stored journal value when it cannot be read, and whether a newer version wrote it.

    ``(None, False)`` when there is no journal or it is readable.
    """
    try:
        key, raw = _query_journal(bv)
    except Exception:
        return None, False
    if key is None:
        return None, False
    if not isinstance(raw, (str, bytes, bytearray)):
        return raw, False
    try:
        parse_journal(raw)
    except NewerJournalError:
        return raw, True
    except ParseError:
        return raw, False
    return None, False


def _metadata_exists(bv: Any, key: str) -> bool:
    """Whether ``key`` holds metadata; a failing lookup counts as present, so nothing is overwritten."""
    try:
        bv.query_metadata(key)
    except KeyError:
        return False
    except Exception:
        return True
    return True


def _undoable(bv: Any, work: Callable[[], None]) -> None:
    """Run ``work`` as one undo step; changes are rolled back if it raises."""
    transaction = getattr(bv, "undoable_transaction", None)
    if callable(transaction):
        with transaction():
            work()
        return
    begin = getattr(bv, "begin_undo_actions", None)
    ident = begin() if callable(begin) else None
    try:
        work()
    except BaseException:
        revert = getattr(bv, "revert_undo_actions", None)
        if callable(revert):
            try:
                revert() if ident is None else revert(ident)
            except Exception:
                pass
        raise
    commit = getattr(bv, "commit_undo_actions", None)
    if callable(commit):
        commit() if ident is None else commit(ident)


def _is_restored(bv: Any, entry: JournalEntry) -> bool:
    """True when the function is back at the name it had before the rename (for example after Undo)."""
    try:
        function = bv.get_function_at(entry.address)
        if function is None:
            return False
        symbol = function.symbol
        return function.name == entry.old_name and (symbol is None or bool(symbol.auto))
    except Exception:
        return False


# --------------------------------------------------------------------------
# Applying and reverting
# --------------------------------------------------------------------------


@dataclass
class ApplyResult:
    applied: list[RenameAction] = field(default_factory=list)
    skipped: list[tuple[RenameAction, str]] = field(default_factory=list)
    comments_added: int = 0
    tags_added: int = 0
    journal_entries_dropped: int = 0
    error: Optional[str] = None
    warnings: list[str] = field(default_factory=list)


@dataclass
class RevertResult:
    reverted: list[JournalEntry] = field(default_factory=list)
    skipped: list[tuple[JournalEntry, str]] = field(default_factory=list)
    already_restored: list[JournalEntry] = field(default_factory=list)
    error: Optional[str] = None
    warnings: list[str] = field(default_factory=list)


def comment_for(plan: NamingPlan, action: RenameAction) -> str:
    """The function comment recording where ``action``'s name came from (with the whole source string)."""
    candidate = plan.candidate(action.address, action.new_name)
    best = candidate.best_evidence if candidate is not None else None
    if best is None:
        return f"{COMMENT_PREFIX}named {action.new_name} (score {action.score:.2f})"
    text = best.text or best.excerpt
    limit = 60 if not best.text else MAX_COMMENT_TEXT
    return (
        f'{COMMENT_PREFIX}named from {best.kind.value} string at {best.string_address:#x} '
        f'"{printable(text, limit)}" (score {action.score:.2f})'
    )


def _name_in_use(bv: Any, name: str, address: int) -> bool:
    try:
        symbols = bv.get_symbols_by_name(name)
    except Exception:
        return False
    return any(getattr(symbol, "address", None) != address for symbol in symbols or ())


def _ensure_tag_type(bv: Any) -> bool:
    try:
        if bv.get_tag_type(TAG_TYPE) is None:
            bv.create_tag_type(TAG_TYPE, TAG_ICON)
        return True
    except Exception:
        return False


def _undo_rename(bv: Any, function: Any) -> None:
    """Remove the user symbol a rename that did not go through left behind (never raises).

    :func:`_apply_one` only renames a function without a symbol or with an
    automatic one, so a user symbol found afterwards is the one it defined.
    """
    try:
        symbol = function.symbol
        if symbol is not None and not symbol.auto:
            bv.undefine_user_symbol(symbol)
    except Exception:
        pass


def _apply_one(
    bv: Any, plan: NamingPlan, action: RenameAction, add_comments: bool, add_tags: bool, run: int
) -> tuple[Optional[JournalEntry], str, bool]:
    function = bv.get_function_at(action.address)
    if function is None:
        return None, "the function no longer exists", False
    current = function.name
    if action.old_name is not None and current != action.old_name:
        return None, "the function was renamed after the plan was made", False
    symbol = function.symbol
    if symbol is not None and not symbol.auto:
        return None, "the function has a user-defined name", False
    if not is_valid_function_name(action.new_name) or not isinstance(current, str) or not current:
        return None, "invalid name", False
    if not is_placeholder_name(current):
        # Plans only rename placeholder names; this also covers actions planned without the old name.
        return None, "the function already has a name", False
    if _name_in_use(bv, action.new_name, action.address):
        return None, "the name now exists elsewhere in the binary", False
    text = comment_for(plan, action)
    try:
        function.name = action.new_name
        if function.name != action.new_name:
            # A rename that is not journaled could never be restored: take it back.
            _undo_rename(bv, function)
            return None, "the new name did not take effect", False
        comment = ""
        if add_comments:
            try:
                if not function.comment:
                    function.comment = text
                    comment = text
            except Exception:
                comment = ""
        tagged = False
        if add_tags:
            try:
                function.add_tag(TAG_TYPE, text)
                tagged = True
            except Exception:
                tagged = False
        entry = JournalEntry(action.address, current[:1024], action.new_name, action.score, run, comment[:4096])
    except Exception:
        _undo_rename(bv, function)
        raise
    return entry, "", tagged


def apply_plan(bv: Any, plan: NamingPlan, *, add_comments: bool = True, add_tags: bool = False) -> ApplyResult:
    """Rename the functions of ``plan`` in one undoable step and record them in the journal.

    A rename is skipped when the function disappeared, changed its name since
    the plan was made, got a user-defined name, or the name appeared
    elsewhere in the binary. Journal entries whose rename was undone in the
    meantime are dropped. If the step fails as a whole it is rolled back and
    ``error`` is set.

    A stored journal that cannot be read is never silently replaced: it is
    kept under :data:`JOURNAL_BACKUP_KEY` in the same undo step, and nothing
    is renamed when that key is taken already, when the journal cannot be
    queried at all, or when a newer version of the extension wrote it. A
    journal stored by the first release is carried over to the current key.
    """
    result = ApplyResult()
    if plan.cancelled or not plan.actions:
        return result
    journal, warnings, source = _load_journal(bv)
    keep_backup = False
    backup: object = None
    if warnings:
        backup, newer = _unreadable_journal(bv)
        if newer:
            result.error = (
                "the rename journal was written by a newer version of Magic Strings; "
                "update the extension to apply or restore names (nothing was renamed)"
            )
            return result
        result.warnings.extend(warnings)
        if backup is None:
            result.error = "the rename journal could not be read; nothing was renamed, so that it is not overwritten"
            return result
        if _metadata_exists(bv, JOURNAL_BACKUP_KEY):
            result.error = (
                f"the rename journal ({source or JOURNAL_METADATA_KEY}) cannot be read and {JOURNAL_BACKUP_KEY} already "
                "holds an earlier unreadable journal; remove or rename one of them to apply names "
                "(nothing was renamed)"
            )
            return result
        keep_backup = True
    run = journal.next_run
    entries: list[JournalEntry] = []
    # Renames that were undone since they were recorded (Edit > Undo) are forgotten.
    undone = {entry for entry in journal.entries if _is_restored(bv, entry)}

    def work() -> None:
        tags = add_tags and _ensure_tag_type(bv)
        for action in plan.actions:
            try:
                entry, reason, tagged = _apply_one(bv, plan, action, add_comments, tags, run)
            except Exception as exc:
                entry, reason, tagged = None, f"error: {exc}", False
            if entry is None:
                result.skipped.append((action, reason))
                continue
            entries.append(entry)
            result.applied.append(action)
            if entry.comment:
                result.comments_added += 1
            if tagged:
                result.tags_added += 1
        if entries:
            if keep_backup:
                # In the same undo step, so Edit > Undo brings back both keys.
                bv.store_metadata(JOURNAL_BACKUP_KEY, backup)
            # Re-read the journal so entries written meanwhile by another run are kept.
            latest, _, latest_source = _load_journal(bv)
            kept = Journal(tuple(entry for entry in latest.entries if entry not in undone))
            updated, dropped = kept.with_entries(entries)
            result.journal_entries_dropped = dropped
            bv.store_metadata(JOURNAL_METADATA_KEY, dump_journal(updated))
            bv.store_metadata(JOURNAL_COUNT_KEY, len(updated))
            _move_legacy_journal(bv, source, latest_source)

    try:
        _undoable(bv, work)
    except Exception as exc:
        result.error = f"{type(exc).__name__}: {exc}"
        result.skipped.extend((action, "rolled back") for action in result.applied)
        result.applied.clear()
        result.comments_added = 0
        result.tags_added = 0
        return result
    if keep_backup and entries:
        result.warnings.append(f"the unreadable rename journal was kept as {JOURNAL_BACKUP_KEY}")
    return result


def _revert_one(bv: Any, entry: JournalEntry) -> str:
    function = bv.get_function_at(entry.address)
    if function is None:
        return "the function no longer exists"
    if function.name != entry.new_name:
        return "the function was renamed after Magic Strings named it"
    symbol = function.symbol
    if symbol is None or symbol.auto:
        return "the name is not a user-defined symbol"
    bv.undefine_user_symbol(symbol)
    if entry.comment:
        try:
            if function.comment == entry.comment:
                function.comment = ""
        except Exception:
            pass
    try:
        function.remove_user_function_tags_of_type(TAG_TYPE)
    except Exception:
        pass
    return ""


def journal_runs(journal: Journal) -> dict[int, int]:
    """Number of journal entries per apply run, by run number."""
    counts: dict[int, int] = {}
    for entry in journal.entries:
        counts[entry.run] = counts.get(entry.run, 0) + 1
    return counts


def revert_journal(bv: Any, runs: Optional[Collection[int]] = None) -> RevertResult:
    """Undo the renames in the journal whose name is still in place.

    ``runs`` restricts the restore to those apply runs (default: all). The
    handled entries are removed from the journal; the others, and entries
    added by a concurrent run, are kept. Renames that the user changed since
    are left alone (and dropped from the journal); functions already back at
    their original name (for example after Edit > Undo) are reported as
    already restored. A damaged journal is reported and left untouched. A
    journal stored by the first release is carried over to the current key.
    """
    result = RevertResult()
    journal, warnings, source = _load_journal(bv)
    result.warnings.extend(warnings)
    if warnings or not journal.entries:
        return result
    wanted = None if runs is None else set(runs)
    selected = [entry for entry in journal.entries if wanted is None or entry.run in wanted]
    seen: set[int] = set()

    def work() -> None:
        for entry in reversed(selected):
            if entry.address in seen:
                result.skipped.append((entry, "superseded by a later rename"))
                continue
            seen.add(entry.address)
            if _is_restored(bv, entry):
                result.already_restored.append(entry)
                continue
            try:
                reason = _revert_one(bv, entry)
            except Exception as exc:
                reason = f"error: {exc}"
            if reason:
                result.skipped.append((entry, reason))
            else:
                result.reverted.append(entry)
        handled = set(selected)
        latest, _, latest_source = _load_journal(bv)
        remaining = tuple(entry for entry in latest.entries if entry not in handled)
        if remaining:
            bv.store_metadata(JOURNAL_METADATA_KEY, dump_journal(Journal(remaining)))
            bv.store_metadata(JOURNAL_COUNT_KEY, len(remaining))
        else:
            bv.remove_metadata(JOURNAL_METADATA_KEY)
            bv.remove_metadata(JOURNAL_COUNT_KEY)
        _move_legacy_journal(bv, source, latest_source)

    try:
        _undoable(bv, work)
    except Exception as exc:
        result.error = f"{type(exc).__name__}: {exc}"
        result.skipped.extend((entry, "rolled back") for entry in result.reverted)
        result.reverted.clear()
    return result


# --------------------------------------------------------------------------
# Settings
# --------------------------------------------------------------------------


def read_settings(bv: Any = None, settings: Any = None) -> tuple[NamingOptions, list[str]]:
    """Read the extension's settings for ``bv``; returns ``(options, warnings)``.

    A setting that cannot be read falls back to its default with a warning.
    Values saved under the first release's keys apply through each setting's
    ``"aliases"`` property; when only the old key is registered (a copy of the
    first release loaded in the same process), the old key is read instead.
    """
    store = settings if settings is not None else bn.Settings()
    warnings: list[str] = []
    values: dict[str, object] = {}
    contains = getattr(store, "contains", None)
    for key, getter, name in config.SETTING_READERS:
        try:
            # The core answers 0/False/[] for unknown keys instead of failing,
            # so an unregistered setting must not be read.
            if callable(contains) and not contains(key):
                legacy = config.LEGACY_KEYS[key]
                if contains(legacy):
                    values[name] = getattr(store, getter)(legacy, bv)
                    continue
                warnings.append(f"{key}: not registered; using the default")
                values[name] = config.default_value(key)
                continue
            values[name] = getattr(store, getter)(key, bv)
        except Exception as exc:
            warnings.append(f"{key}: could not be read ({type(exc).__name__}); using the default")
            values[name] = config.default_value(key)
    options, problems = config.options_from_values(**values)  # type: ignore[arg-type]
    return options, warnings + problems


def current_names(plan: NamingPlan) -> dict[int, str]:
    return {action.address: action.old_name for action in plan.actions if action.old_name is not None}


def describe_apply(result: ApplyResult) -> list[str]:
    """Summary lines for an :class:`ApplyResult` (for the log)."""
    lines = [f"Renamed {len(result.applied)} function(s)."]
    if result.comments_added:
        lines.append(f"Added {result.comments_added} function comment(s).")
    if result.tags_added:
        lines.append(f"Added {result.tags_added} function tag(s).")
    for action, reason in result.skipped:
        lines.append(f"Skipped {action.address:#x} ({action.new_name}): {reason}")
    if result.journal_entries_dropped:
        lines.append(f"The rename journal was full; {result.journal_entries_dropped} oldest entries were dropped.")
    if result.error:
        lines.append(f"Nothing was changed: {result.error}")
    lines.extend(result.warnings)
    return lines


def describe_revert(result: RevertResult) -> list[str]:
    """Summary lines for a :class:`RevertResult` (for the log)."""
    lines = [f"Restored {len(result.reverted)} function name(s)."]
    if result.already_restored:
        lines.append(f"{len(result.already_restored)} function(s) already had their original name again.")
    for entry, reason in result.skipped:
        lines.append(f"Left {entry.address:#x} ({entry.new_name}) alone: {reason}")
    if result.error:
        lines.append(f"Nothing was changed: {result.error}")
    lines.extend(result.warnings)
    return lines
