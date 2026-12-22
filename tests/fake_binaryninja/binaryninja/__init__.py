"""Offline stand-in for the parts of the Binary Ninja Python API used by Magic Strings (tests only).

Signatures and enum values follow the real bindings (``binaryninja`` API
revision 775c3b5); ``tests/test_api_conformance.py`` checks them against an
installed copy when one is available. Test helpers that do not exist in the
real API are marked as such.

* :class:`PluginCommand` records registrations instead of adding menu items.
* :class:`Settings` is a dict-backed store that validates schemas like the core.
* :class:`BackgroundTaskThread` runs ``run()`` synchronously in ``start()``.
* :class:`BinaryView` (alias :class:`FakeBinaryView`) is bytearray-backed and
  models functions, auto/user symbols, code references, call sites with a
  tiny MLIL, metadata, comments and undo transactions.
"""

from __future__ import annotations

import contextlib
import copy
import enum
import json
import sys
import types
from collections.abc import Iterator
from typing import Any, Callable, Optional

IS_FAKE_BINARYNINJA = True

# --------------------------------------------------------------------------
# Enums (values copied from binaryninja/enums.py)
# --------------------------------------------------------------------------


class StringType(enum.IntEnum):
    AsciiString = 0
    Utf16String = 1
    Utf32String = 2
    Utf8String = 3


class Endianness(enum.IntEnum):
    LittleEndian = 0
    BigEndian = 1


class SectionSemantics(enum.IntEnum):
    DefaultSectionSemantics = 0
    ReadOnlyCodeSectionSemantics = 1
    ReadOnlyDataSectionSemantics = 2
    ReadWriteDataSectionSemantics = 3
    ExternalSectionSemantics = 4


class SymbolType(enum.IntEnum):
    FunctionSymbol = 0
    ImportAddressSymbol = 1
    ImportedFunctionSymbol = 2
    DataSymbol = 3
    ImportedDataSymbol = 4
    ExternalSymbol = 5
    LibraryFunctionSymbol = 6
    SymbolicFunctionSymbol = 7
    LocalLabelSymbol = 8


class SymbolBinding(enum.IntEnum):
    NoBinding = 0
    LocalBinding = 1
    GlobalBinding = 2
    WeakBinding = 3


class HighlightStandardColor(enum.IntEnum):
    NoHighlightColor = 0
    BlueHighlightColor = 1
    GreenHighlightColor = 2
    CyanHighlightColor = 3
    RedHighlightColor = 4
    MagentaHighlightColor = 5
    YellowHighlightColor = 6
    OrangeHighlightColor = 7
    WhiteHighlightColor = 8
    BlackHighlightColor = 9


class MediumLevelILOperation(enum.IntEnum):
    MLIL_NOP = 0
    MLIL_SET_VAR = 1
    MLIL_LOAD = 6
    MLIL_VAR = 10
    MLIL_ADDRESS_OF = 13
    MLIL_CONST = 17
    MLIL_CONST_DATA = 18
    MLIL_CONST_PTR = 19
    MLIL_EXTERN_PTR = 20
    MLIL_IMPORT = 22
    MLIL_ADD = 23
    MLIL_CALL = 56
    MLIL_CALL_UNTYPED = 57
    MLIL_TAILCALL = 83
    MLIL_TAILCALL_UNTYPED = 84


class RegisterValueType(enum.IntEnum):
    UndeterminedValue = 0
    EntryValue = 1
    ConstantValue = 2
    ConstantPointerValue = 3
    ExternalPointerValue = 4
    StackFrameOffset = 5
    ReturnAddressValue = 6
    ImportedAddressValue = 7
    ResultPointerValue = 8
    ParameterPointerValue = 9
    SignedRangeValue = 10
    UnsignedRangeValue = 11
    LookupTableValue = 12
    InSetOfValues = 13
    NotInSetOfValues = 14
    ConstantDataValue = 32768
    ConstantDataZeroExtendValue = 32769
    ConstantDataSignExtendValue = 32770
    ConstantDataAggregateValue = 32771


class MessageBoxButtonSet(enum.IntEnum):
    OKButtonSet = 0
    YesNoButtonSet = 1
    YesNoCancelButtonSet = 2


class MessageBoxIcon(enum.IntEnum):
    InformationIcon = 0
    QuestionIcon = 1
    WarningIcon = 2
    ErrorIcon = 3


class MessageBoxButtonResult(enum.IntEnum):
    NoButton = 0
    YesButton = 1
    OKButton = 2
    CancelButton = 3


class SettingsScope(enum.IntFlag):
    SettingsInvalidScope = 0
    SettingsAutoScope = 1
    SettingsDefaultScope = 2
    SettingsUserScope = 4
    SettingsProjectScope = 8
    SettingsResourceScope = 16


enums = types.ModuleType("binaryninja.enums")
for _enum in (
    StringType,
    Endianness,
    SymbolType,
    SymbolBinding,
    HighlightStandardColor,
    MediumLevelILOperation,
    RegisterValueType,
    MessageBoxButtonSet,
    MessageBoxIcon,
    MessageBoxButtonResult,
    SettingsScope,
):
    setattr(enums, _enum.__name__, _enum)
sys.modules["binaryninja.enums"] = enums

# --------------------------------------------------------------------------
# Logging
# --------------------------------------------------------------------------

LOG: list[tuple[str, str]] = []


def _logger(level: str) -> Callable[..., None]:
    def log(text: Any, logger: str = "") -> None:
        LOG.append((level, str(text)))

    log.__name__ = "log_" + level
    return log


log_debug = _logger("debug")
log_info = _logger("info")
log_warn = _logger("warn")
log_error = _logger("error")
log_alert = _logger("alert")

# --------------------------------------------------------------------------
# PluginCommand
# --------------------------------------------------------------------------


class PluginCommand:
    """Records registrations instead of adding menu items."""

    registered: list[dict[str, Any]] = []

    @classmethod
    def _record(cls, kind: str, name: str, description: str, action: Callable[..., Any], is_valid: Any) -> None:
        if not isinstance(name, str) or not isinstance(description, str) or not callable(action):
            raise TypeError("PluginCommand registration needs (str, str, callable)")
        if is_valid is not None and not callable(is_valid):
            raise TypeError("is_valid must be callable or None")
        cls.registered.append(
            {"kind": kind, "name": name, "description": description, "action": action, "is_valid": is_valid}
        )

    @classmethod
    def register(cls, name: str, description: str, action: Callable[..., Any], is_valid: Any = None) -> None:
        cls._record("default", name, description, action, is_valid)

    @classmethod
    def register_for_address(
        cls, name: str, description: str, action: Callable[..., Any], is_valid: Any = None
    ) -> None:
        cls._record("address", name, description, action, is_valid)

    @classmethod
    def register_for_range(
        cls, name: str, description: str, action: Callable[..., Any], is_valid: Any = None
    ) -> None:
        cls._record("range", name, description, action, is_valid)

    @classmethod
    def register_for_function(
        cls, name: str, description: str, action: Callable[..., Any], is_valid: Any = None
    ) -> None:
        cls._record("function", name, description, action, is_valid)


# --------------------------------------------------------------------------
# Settings
# --------------------------------------------------------------------------

# Mirrors the property schema of the core: "title", "type" and "description"
# are required, "default" must match "type", "minValue"/"maxValue" only apply
# to numbers.
_SETTING_TYPES = {"boolean": bool, "number": (int, float), "string": str, "array": list, "object": dict}


class Settings:
    """Shared, dict-backed settings store with schema validation."""

    groups: dict[str, str] = {}
    schema: dict[str, dict[str, Any]] = {}
    values: dict[str, Any] = {}

    def __init__(self, instance_id: Optional[str] = None, handle: Any = None) -> None:
        self._instance_id = instance_id or "default"

    @property
    def instance_id(self) -> str:
        return self._instance_id

    def register_group(self, group: str, title: str) -> bool:
        if not isinstance(group, str) or not isinstance(title, str) or not group:
            raise TypeError("register_group needs (str, str)")
        Settings.groups[group] = title
        return True

    def register_setting(self, key: str, properties: str) -> bool:
        group, dot, name = key.partition(".")
        if not dot or not name or group not in Settings.groups:
            return False
        try:
            props = json.loads(properties)
        except ValueError:
            return False
        if not isinstance(props, dict):
            return False
        kind = props.get("type")
        if kind not in _SETTING_TYPES or not {"title", "type", "description"} <= set(props):
            return False
        default = props.get("default")
        if default is not None and (
            not isinstance(default, _SETTING_TYPES[kind]) or (kind == "number" and isinstance(default, bool))
        ):
            return False
        if ("minValue" in props or "maxValue" in props) and kind != "number":
            return False
        if kind == "number" and default is not None:
            if default < props.get("minValue", default) or default > props.get("maxValue", default):
                return False
        if kind == "array" and default is not None and not all(isinstance(item, str) for item in default):
            return False
        # "aliases": deprecated keys of a renamed setting (an array of strings).
        aliases = props.get("aliases", [])
        if not isinstance(aliases, list) or not all(isinstance(item, str) and item and item != key for item in aliases):
            return False
        # Binary Ninja's array settings are typed by "elementType"; this extension's arrays hold strings.
        if kind == "array" and props.get("elementType") != "string":
            return False
        if "enum" in props:
            choices = props["enum"]
            if not isinstance(choices, list) or not all(isinstance(item, str) for item in choices):
                return False
            if kind not in ("string", "array"):
                return False
            values = default if isinstance(default, list) else [default]
            if default is not None and not all(item in choices for item in values):
                return False
            descriptions = props.get("enumDescriptions")
            if descriptions is not None and (not isinstance(descriptions, list) or len(descriptions) != len(choices)):
                return False
        if key in Settings.schema:
            return False
        Settings.schema[key] = props
        return True

    def contains(self, key: str) -> bool:
        return key in Settings.schema

    def _get(self, key: str, expected: Any, zero: Any) -> Any:
        if key not in Settings.schema:
            # Like the core: an unknown key reads as the type's zero value.
            return zero
        value = Settings.schema[key].get("default")
        # ``values`` models the stored settings (settings.json), which may still hold a
        # value saved under a deprecated key listed in "aliases"; the key itself wins.
        for stored in [key, *Settings.schema[key].get("aliases", [])]:
            if stored in Settings.values:
                value = Settings.values[stored]
                break
        if not isinstance(value, expected):
            raise TypeError(f"setting {key} has type {type(value).__name__}")
        return value

    def get_bool(self, key: str, resource: Any = None) -> bool:
        return bool(self._get(key, bool, False))

    def get_double(self, key: str, resource: Any = None) -> float:
        return float(self._get(key, (int, float), 0.0))

    def get_integer(self, key: str, resource: Any = None) -> int:
        return int(self._get(key, (int, float), 0))

    def get_string(self, key: str, resource: Any = None) -> str:
        return str(self._get(key, str, ""))

    def get_string_list(self, key: str, resource: Any = None) -> list[str]:
        return list(self._get(key, list, []))

    def _set(self, key: str, value: Any) -> bool:
        if key not in Settings.schema:
            return False
        Settings.values[key] = value
        return True

    def set_bool(self, key: str, value: bool, resource: Any = None, scope: Any = None) -> bool:
        return self._set(key, value)

    def set_double(self, key: str, value: float, resource: Any = None, scope: Any = None) -> bool:
        return self._set(key, value)

    def set_integer(self, key: str, value: int, resource: Any = None, scope: Any = None) -> bool:
        return self._set(key, value)

    def set_string(self, key: str, value: str, resource: Any = None, scope: Any = None) -> bool:
        return self._set(key, value)

    def set_string_list(self, key: str, value: list[str], resource: Any = None, scope: Any = None) -> bool:
        return self._set(key, list(value))

    def reset(self, key: str, resource: Any = None, scope: Any = None) -> bool:
        Settings.values.pop(key, None)
        return True


# --------------------------------------------------------------------------
# Background tasks
# --------------------------------------------------------------------------


class BackgroundTask:
    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False, handle: Any = None) -> None:
        self._progress = initial_progress_text
        self._can_cancel = can_cancel
        self._cancelled = False
        self._finished = False
        self.progress_history: list[str] = [initial_progress_text]

    @property
    def progress(self) -> str:
        return self._progress

    @progress.setter
    def progress(self, value: str) -> None:
        self._progress = value
        self.progress_history.append(value)

    @property
    def can_cancel(self) -> bool:
        return self._can_cancel

    @property
    def finished(self) -> bool:
        return self._finished

    @finished.setter
    def finished(self, value: bool) -> None:
        self._finished = value

    def finish(self) -> None:
        self._finished = True

    @property
    def cancelled(self) -> bool:
        return self._cancelled

    @cancelled.setter
    def cancelled(self, value: bool) -> None:
        self._cancelled = value

    def cancel(self) -> None:
        self._cancelled = True


class BackgroundTaskThread(BackgroundTask):
    """Runs ``run()`` synchronously in ``start()``; ``finish()`` follows like in the real wrapper."""

    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False) -> None:
        BackgroundTask.__init__(self, initial_progress_text, can_cancel)
        self.started = False

    def run(self) -> None:
        pass

    def start(self) -> None:
        self.started = True
        try:
            self.run()
        finally:
            self.finish()

    def join(self, timeout: Optional[float] = None) -> None:
        pass


# --------------------------------------------------------------------------
# Interaction (recorded calls, scripted answers)
# --------------------------------------------------------------------------

REPORTS: list[dict[str, Any]] = []
MESSAGES: list[tuple[str, str]] = []
#: Test helper: (title, text, buttons, icon) of every message box.
MESSAGE_DETAILS: list[tuple[str, str, Any, Any]] = []
#: Test helper: answers returned by the next message boxes (default: Yes for Yes/No boxes, OK otherwise).
MESSAGE_ANSWERS: list[Any] = []
#: Test helper: answers returned by the next get_choice_input calls (index or None).
CHOICE_ANSWERS: list[Optional[int]] = []
CHOICES: list[tuple[str, str, list[str]]] = []
#: Test helper: answers returned by the next get_save_filename_input calls (default: None, cancelled).
SAVE_ANSWERS: list[Any] = []
SAVE_PROMPTS: list[tuple[str, str, str]] = []
#: Test helper: what core_ui_enabled() answers.
UI_ENABLED = [True]


def core_ui_enabled() -> bool:
    return UI_ENABLED[0]


def show_plain_text_report(title: str, contents: str) -> None:
    REPORTS.append({"kind": "text", "title": title, "contents": contents, "plaintext": contents})


def show_markdown_report(title: str, contents: str, plaintext: str = "") -> None:
    REPORTS.append({"kind": "markdown", "title": title, "contents": contents, "plaintext": plaintext})


def show_message_box(
    title: str,
    text: str,
    buttons: MessageBoxButtonSet = MessageBoxButtonSet.OKButtonSet,
    icon: MessageBoxIcon = MessageBoxIcon.InformationIcon,
) -> MessageBoxButtonResult:
    MESSAGES.append((title, text))
    MESSAGE_DETAILS.append((title, text, buttons, icon))
    if MESSAGE_ANSWERS:
        return MESSAGE_ANSWERS.pop(0)
    if buttons in (MessageBoxButtonSet.YesNoButtonSet, MessageBoxButtonSet.YesNoCancelButtonSet):
        return MessageBoxButtonResult.YesButton
    return MessageBoxButtonResult.OKButton


def get_choice_input(prompt: str, title: str, choices: list[str]) -> Optional[int]:
    CHOICES.append((prompt, title, list(choices)))
    if CHOICE_ANSWERS:
        return CHOICE_ANSWERS.pop(0)
    return 0


def get_save_filename_input(prompt: str, ext: str = "", default_name: str = "") -> Optional[str]:
    SAVE_PROMPTS.append((prompt, ext, default_name))
    if SAVE_ANSWERS:
        answer = SAVE_ANSWERS.pop(0)
        if isinstance(answer, BaseException):
            raise answer
        return answer
    return None


interaction = types.ModuleType("binaryninja.interaction")
for _function in (
    show_plain_text_report,
    show_markdown_report,
    show_message_box,
    get_choice_input,
    get_save_filename_input,
):
    setattr(interaction, _function.__name__, _function)
sys.modules["binaryninja.interaction"] = interaction

# --------------------------------------------------------------------------
# Symbols, IL and functions
# --------------------------------------------------------------------------


class FileMetadata:
    _next_session = [1]

    def __init__(self, filename: str = "") -> None:
        self.filename = filename
        self._session_id = FileMetadata._next_session[0]
        FileMetadata._next_session[0] += 1

    @property
    def session_id(self) -> int:
        return self._session_id


class Architecture:
    def __init__(self, name: str = "x86_64") -> None:
        self.name = name

    def __repr__(self) -> str:
        return f"<arch: {self.name}>"


class Symbol:
    """Same constructor and read-only properties as ``binaryninja.types.Symbol``."""

    def __init__(
        self,
        sym_type: Any,
        addr: int,
        short_name: str,
        full_name: Optional[str] = None,
        raw_name: Optional[str] = None,
        binding: Any = None,
        namespace: Any = None,
        ordinal: int = 0,
    ) -> None:
        if isinstance(sym_type, str):
            sym_type = SymbolType[sym_type]
        if full_name is None:
            full_name = short_name
        if raw_name is None:
            raw_name = full_name
        if binding is None:
            binding = SymbolBinding.NoBinding
        self._type = SymbolType(sym_type)
        self._address = addr
        self._short_name = short_name
        self._full_name = full_name
        self._raw_name = raw_name
        self._binding = SymbolBinding(binding)
        self._namespace = namespace
        self._ordinal = ordinal
        self._auto = False

    @property
    def type(self) -> SymbolType:
        return self._type

    @property
    def binding(self) -> SymbolBinding:
        return self._binding

    @property
    def namespace(self) -> Any:
        return self._namespace

    @property
    def name(self) -> str:
        # The real CoreSymbol.name returns the raw name.
        return self._raw_name

    @property
    def short_name(self) -> str:
        return self._short_name

    @property
    def full_name(self) -> str:
        return self._full_name

    @property
    def raw_name(self) -> str:
        return self._raw_name

    @property
    def address(self) -> int:
        return self._address

    @property
    def ordinal(self) -> int:
        return self._ordinal

    @property
    def auto(self) -> bool:
        return self._auto

    def _key(self) -> tuple[Any, ...]:
        return (self._type, self._address, self._raw_name, self._auto)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Symbol):
            return NotImplemented
        return self._key() == other._key()

    def __hash__(self) -> int:
        return hash(self._key())

    def __repr__(self) -> str:
        return f'<{self.type.name}: "{self.full_name}" @ {self.address:#x}>'


CoreSymbol = Symbol


class RegisterValue:
    """``variable.RegisterValue``: a dataflow value with a ``type`` and a ``value``."""

    def __init__(self, value: int = 0, type: RegisterValueType = RegisterValueType.UndeterminedValue, offset: int = 0):
        self.value = value
        self.type = RegisterValueType(type)
        self.offset = offset

    def __repr__(self) -> str:
        return f"<{self.type.name} {self.value:#x}>"


class PossibleValueSet:
    """``variable.PossibleValueSet`` reduced to ``type``, ``value`` and ``values``."""

    def __init__(
        self,
        value: int = 0,
        type: RegisterValueType = RegisterValueType.UndeterminedValue,
        values: Optional[set[int]] = None,
    ) -> None:
        self.value = value
        self.type = RegisterValueType(type)
        self.values = set(values or ())


class MediumLevelILInstruction:
    """A minimal MLIL expression carrying only the operands given to it.

    Reading an operand that was not given raises ``AttributeError`` like an
    operand that the real instruction class does not define. ``value`` and
    ``possible_values`` (dataflow results, present on every real
    expression) default to undetermined.
    """

    def __init__(self, operation: MediumLevelILOperation, address: int = 0, **operands: Any) -> None:
        self.operation = MediumLevelILOperation(operation)
        self.address = address
        self.value = RegisterValue()
        self.possible_values = PossibleValueSet()
        for key, value in operands.items():
            setattr(self, key, value)

    def __repr__(self) -> str:
        return f"<{self.operation.name} @ {self.address:#x}>"


def mlil_const_ptr(value: int, address: int = 0) -> MediumLevelILInstruction:
    """Test helper (not in the real API): a constant pointer expression."""
    return MediumLevelILInstruction(MediumLevelILOperation.MLIL_CONST_PTR, address, constant=value)


def mlil_const(value: int, address: int = 0) -> MediumLevelILInstruction:
    """Test helper: an integer constant expression."""
    return MediumLevelILInstruction(MediumLevelILOperation.MLIL_CONST, address, constant=value)


def mlil_import(value: int, address: int = 0) -> MediumLevelILInstruction:
    """Test helper: an import address (IAT slot) expression."""
    return MediumLevelILInstruction(MediumLevelILOperation.MLIL_IMPORT, address, constant=value)


def mlil_var(
    name: str = "var",
    address: int = 0,
    *,
    value: Optional[int] = None,
    value_type: RegisterValueType = RegisterValueType.ConstantPointerValue,
    possible: Optional[int] = None,
) -> MediumLevelILInstruction:
    """Test helper: a variable read (no ``constant`` operand).

    ``value`` sets the dataflow value (``.value``), ``possible`` a single
    path-sensitive possible value (``.possible_values``).
    """
    instruction = MediumLevelILInstruction(MediumLevelILOperation.MLIL_VAR, address, src=name)
    if value is not None:
        instruction.value = RegisterValue(value, value_type)
    if possible is not None:
        instruction.possible_values = PossibleValueSet(possible, RegisterValueType.ConstantPointerValue)
    return instruction


def mlil_add(left: MediumLevelILInstruction, right: MediumLevelILInstruction, address: int = 0) -> MediumLevelILInstruction:
    """Test helper: ``left + right``."""
    return MediumLevelILInstruction(MediumLevelILOperation.MLIL_ADD, address, left=left, right=right)


def mlil_call(
    dest: MediumLevelILInstruction, params: list[Any], address: int = 0, *, tail: bool = False
) -> MediumLevelILInstruction:
    """Test helper: a call (or tail call) expression."""
    operation = MediumLevelILOperation.MLIL_TAILCALL if tail else MediumLevelILOperation.MLIL_CALL
    return MediumLevelILInstruction(operation, address, dest=dest, params=list(params), output=[])


class LowLevelILInstruction:
    def __init__(self, address: int, mlil: Optional[MediumLevelILInstruction]) -> None:
        self.address = address
        self.mlil = mlil


class ReferenceSource:
    """Same fields and IL properties as ``binaryninja.binaryview.ReferenceSource``."""

    def __init__(self, function: Optional[Function], arch: Optional[Architecture], address: int) -> None:
        self.function = function
        self.arch = arch
        self.address = address

    @property
    def llil(self) -> Optional[LowLevelILInstruction]:
        if self.function is None or self.arch is None:
            return None
        return self.function.get_low_level_il_at(self.address, self.arch)

    @property
    def mlil(self) -> Optional[MediumLevelILInstruction]:
        llil = self.llil
        return llil.mlil if llil is not None else None

    def __repr__(self) -> str:
        if self.arch:
            return f"<ref: {self.arch.name}@{self.address:#x}>"
        return f"<ref: {self.address:#x}>"


_FUNCTION_SYMBOL_TYPES = (
    SymbolType.FunctionSymbol,
    SymbolType.ImportedFunctionSymbol,
    SymbolType.LibraryFunctionSymbol,
    SymbolType.SymbolicFunctionSymbol,
)


class Function:
    """A function of a :class:`BinaryView` (name, symbol, comment, call sites)."""

    def __init__(self, view: BinaryView, start: int, arch: Optional[Architecture] = None) -> None:
        self._view = view
        self._start = start
        self._arch = arch or view.arch
        self._comment = ""
        self._call_il: dict[int, Optional[MediumLevelILInstruction]] = {}
        self._call_targets: dict[int, list[int]] = {}
        self._il_at: dict[int, MediumLevelILInstruction] = {}
        self._tags: list[Tag] = []
        self._highest = start

    @property
    def view(self) -> BinaryView:
        return self._view

    @property
    def start(self) -> int:
        return self._start

    @property
    def arch(self) -> Architecture:
        return self._arch

    @property
    def symbol(self) -> Symbol:
        return self._view._function_symbol(self._start)

    @property
    def name(self) -> str:
        return self.symbol.name

    @name.setter
    def name(self, value: Any) -> None:
        # Same logic as binaryninja.function.Function.name.setter
        if value is None:
            if self.symbol is not None:
                self.view.undefine_user_symbol(self.symbol)
        elif isinstance(value, str):
            symbol = Symbol(SymbolType.FunctionSymbol, self.start, value)
            self.view.define_user_symbol(symbol)
        elif isinstance(value, Symbol):
            self.view.define_user_symbol(value)

    @property
    def comment(self) -> str:
        return self._comment

    @comment.setter
    def comment(self, comment: str) -> None:
        self._comment = comment

    @property
    def lowest_address(self) -> int:
        return self._start

    @property
    def highest_address(self) -> int:
        return self._highest

    def _touch(self, address: int) -> None:
        self._highest = max(self._highest, address)

    def get_function_tags(self, auto: Optional[bool] = None, tag_type: Optional[str] = None) -> list[Tag]:
        return [tag for tag in self._tags if tag_type is None or tag.type.name == tag_type]

    def add_tag(
        self, tag_type: str, data: str, addr: Optional[int] = None, auto: bool = False, arch: Any = None
    ) -> None:
        kind = self._view.get_tag_type(tag_type)
        if kind is None:
            return
        self._tags.append(Tag(kind, data))

    def remove_user_function_tags_of_type(self, tag_type: str) -> None:
        self._tags = [tag for tag in self._tags if tag.type.name != tag_type]

    def set_il_at(self, address: int, instruction: MediumLevelILInstruction) -> None:
        """Test helper: the MLIL of the (non-call) instruction at ``address``."""
        self._il_at[address] = instruction
        self._touch(address)

    @property
    def call_sites(self) -> list[ReferenceSource]:
        return [ReferenceSource(self, self._arch, address) for address in sorted(self._call_il)]

    @property
    def callee_addresses(self) -> list[int]:
        result: list[int] = []
        for ref in self.call_sites:
            result.extend(self.view.get_callees(ref.address, ref.function, ref.arch))
        return result

    def get_low_level_il_at(self, addr: int, arch: Optional[Architecture] = None) -> Optional[LowLevelILInstruction]:
        if addr in self._call_il:
            return LowLevelILInstruction(addr, self._call_il[addr])
        if addr in self._il_at:
            return LowLevelILInstruction(addr, self._il_at[addr])
        return None

    def add_call(
        self,
        address: int,
        callee: Optional[int],
        params: Any = (),
        *,
        dest: Optional[MediumLevelILInstruction] = None,
        tail: bool = False,
        il: bool = True,
    ) -> Optional[MediumLevelILInstruction]:
        """Test helper: add a call site at ``address``.

        ``params`` items may be ints (constant pointers), strings (variables)
        or MLIL expressions. ``il=False`` models a call site without MLIL.
        """
        expressions = []
        for param in params:
            if isinstance(param, MediumLevelILInstruction):
                expressions.append(param)
            elif isinstance(param, int):
                expressions.append(mlil_const_ptr(param, address))
            else:
                expressions.append(mlil_var(str(param), address))
        target = dest if dest is not None else (mlil_const_ptr(callee, address) if callee is not None else mlil_var("fp"))
        instruction = mlil_call(target, expressions, address, tail=tail) if il else None
        self._call_il[address] = instruction
        self._call_targets[address] = [callee] if callee is not None else []
        self._touch(address)
        return instruction

    def __repr__(self) -> str:
        return f"<func: {self._arch.name}@{self._start:#x}>"

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Function):
            return NotImplemented
        return self._view is other._view and self._start == other._start

    def __hash__(self) -> int:
        return hash((id(self._view), self._start))


class TagType:
    def __init__(self, view: BinaryView, name: str, icon: str) -> None:
        self.view = view
        self.name = name
        self.icon = icon

    def __repr__(self) -> str:
        return f"<tag type {self.name}: {self.icon}>"


class Tag:
    def __init__(self, tag_type: TagType, data: str) -> None:
        self.type = tag_type
        self.data = data

    def __repr__(self) -> str:
        return f"<tag {self.type.name}: {self.data}>"


class DataVariable:
    """A typed data variable: only ``address`` and its size (``len``) are modelled."""

    def __init__(self, view: BinaryView, address: int, size: int) -> None:
        self.view = view
        self.address = address
        self._size = size

    def __len__(self) -> int:
        return self._size


# --------------------------------------------------------------------------
# Strings and binary views
# --------------------------------------------------------------------------

_STRING_CODECS = {
    StringType.AsciiString: "ascii",
    StringType.Utf8String: "utf-8",
    StringType.Utf16String: "utf-16",
    StringType.Utf32String: "utf-32",
}


class StringReference:
    def __init__(self, bv: BinaryView, string_type: StringType, start: int, length: int) -> None:
        self._type = string_type
        self._start = start
        self._length = length
        self._view = bv

    def __repr__(self) -> str:
        return f"<{self._type.name}: {self._start:#x}, len {self._length:#x}>"

    def __len__(self) -> int:
        return self._length

    @property
    def value(self) -> str:
        return self._view.read(self._start, self._length).decode(_STRING_CODECS[self._type], errors="replace")

    @property
    def raw(self) -> bytes:
        return self._view.read(self._start, self._length)

    @property
    def type(self) -> StringType:
        return self._type

    @property
    def start(self) -> int:
        return self._start

    @property
    def length(self) -> int:
        return self._length

    @property
    def view(self) -> BinaryView:
        return self._view


class Section:
    """A named address range: only ``name``, ``start``, ``end`` and ``semantics`` are modelled."""

    def __init__(self, name: str, start: int, length: int, semantics: SectionSemantics) -> None:
        self.name = name
        self.start = start
        self.end = start + length
        self.semantics = semantics


_METADATA_TYPES = (str, bytes, int, float, bool, list, dict, type(None))


def _check_metadata(value: Any, depth: int = 0) -> None:
    if depth > 32 or not isinstance(value, _METADATA_TYPES):
        raise TypeError(f"cannot store {type(value).__name__} as metadata")
    if isinstance(value, list):
        for item in value:
            _check_metadata(item, depth + 1)
    elif isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError("metadata dictionary keys must be strings")
            _check_metadata(item, depth + 1)


class BinaryView:
    """A flat, bytearray-backed view starting at ``start``."""

    def __init__(
        self,
        data: bytes = b"",
        *,
        start: int = 0x400000,
        filename: str = "/samples/fake.bin",
        endianness: Endianness = Endianness.LittleEndian,
        arch: str = "x86_64",
    ) -> None:
        self._data = bytearray(data)
        self._start = start
        self.file = FileMetadata(filename)
        self.endianness = endianness
        self.arch = Architecture(arch)
        self._functions: dict[int, Function] = {}
        self._auto_symbols: dict[int, list[Symbol]] = {}
        self._user_symbols: dict[int, list[Symbol]] = {}
        self._strings: list[tuple[StringType, int, int]] = []
        self._code_refs: dict[int, list[tuple[int, int]]] = {}
        self._data_refs: dict[int, list[int]] = {}
        self._data_vars: dict[int, int] = {}
        self._sections: list[Section] = []
        self._tag_types: dict[str, TagType] = {}
        self._metadata: dict[str, Any] = {}
        self._comments: dict[int, str] = {}
        self._undo_stack: list[dict[str, Any]] = []
        self._pending: dict[str, dict[str, Any]] = {}
        self.transactions: list[str] = []
        self.read_calls: list[tuple[int, int]] = []

    # -- bytes -------------------------------------------------------------

    @property
    def start(self) -> int:
        return self._start

    @property
    def end(self) -> int:
        return self._start + len(self._data)

    @property
    def length(self) -> int:
        return len(self._data)

    def __len__(self) -> int:
        return len(self._data)

    def read(self, addr: int, length: int) -> bytes:
        self.read_calls.append((addr, length))
        if length <= 0 or addr < self._start or addr >= self.end:
            return b""
        offset = addr - self._start
        return bytes(self._data[offset : offset + length])

    def write(self, addr: int, data: bytes, except_on_relocation: bool = True) -> int:
        offset = addr - self._start
        if offset < 0:
            return 0
        if offset > len(self._data):
            self._data.extend(bytes(offset - len(self._data)))
        self._data[offset : offset + len(data)] = data
        return len(data)

    def update_analysis_and_wait(self) -> None:
        pass

    @property
    def address_size(self) -> int:
        return 4 if self.arch.name in ("x86", "armv7", "thumb2", "mips32", "ppc") else 8

    def read_pointer(self, address: int, size: Optional[int] = None) -> int:
        width = size or self.address_size
        data = self.read(address, width)
        if len(data) != width:
            raise ValueError(f"could not read pointer at {address:#x}")
        order = "big" if self.endianness == Endianness.BigEndian else "little"
        return int.from_bytes(data, order)

    def write_pointer(self, address: int, value: int, size: Optional[int] = None) -> None:
        """Test helper: store a pointer (or any integer of ``size`` bytes)."""
        width = size or self.address_size
        order = "big" if self.endianness == Endianness.BigEndian else "little"
        self.write(address, value.to_bytes(width, order))

    # -- sections ----------------------------------------------------------

    def add_user_section(
        self, name: str, start: int, length: int, semantics: SectionSemantics = SectionSemantics.DefaultSectionSemantics
    ) -> None:
        self._sections.append(Section(name, start, length, semantics))

    def get_sections_at(self, addr: int) -> list[Section]:
        return [section for section in self._sections if section.start <= addr < section.end]

    def show_markdown_report(self, title: str, contents: str, plaintext: str = "") -> None:
        REPORTS.append({"kind": "markdown", "title": title, "contents": contents, "plaintext": plaintext, "view": self})

    # -- tags --------------------------------------------------------------

    def create_tag_type(self, name: str, icon: str) -> TagType:
        tag_type = TagType(self, name, icon)
        self._tag_types[name] = tag_type
        return tag_type

    def get_tag_type(self, name: str) -> Optional[TagType]:
        return self._tag_types.get(name)

    @property
    def tag_types(self) -> dict[str, TagType]:
        return dict(self._tag_types)

    # -- data variables ----------------------------------------------------

    def define_data_var_of_size(self, address: int, size: int) -> None:
        """Test helper: a data variable of ``size`` bytes at ``address``."""
        self._data_vars[address] = size

    def get_data_var_at(self, addr: int) -> Optional[DataVariable]:
        if addr in self._data_vars:
            return DataVariable(self, addr, self._data_vars[addr])
        return None

    def get_previous_data_var_before(self, addr: int) -> Optional[DataVariable]:
        before = [start for start in self._data_vars if start < addr]
        if not before:
            return None
        start = max(before)
        return DataVariable(self, start, self._data_vars[start])

    # -- strings -----------------------------------------------------------

    def add_raw_string(self, addr: int, raw: bytes, string_type: StringType = StringType.AsciiString) -> StringReference:
        """Test helper: write ``raw`` at ``addr`` and list it as a string of ``len(raw)`` bytes."""
        self.write(addr, raw)
        self._strings = [entry for entry in self._strings if entry[1] != addr]
        self._strings.append((StringType(string_type), addr, len(raw)))
        self._strings.sort(key=lambda entry: entry[1])
        return StringReference(self, StringType(string_type), addr, len(raw))

    def add_string(
        self, addr: int, text: str, string_type: StringType = StringType.AsciiString, *, big_endian: bool = False
    ) -> StringReference:
        """Test helper: encode ``text``, write it NUL-terminated and list it (length without the NUL)."""
        kind = StringType(string_type)
        if kind == StringType.Utf16String:
            codec, unit = ("utf-16-be" if big_endian else "utf-16-le"), 2
        elif kind == StringType.Utf32String:
            codec, unit = ("utf-32-be" if big_endian else "utf-32-le"), 4
        elif kind == StringType.Utf8String:
            codec, unit = "utf-8", 1
        else:
            codec, unit = "latin-1", 1
        raw = text.encode(codec)
        self.write(addr, raw + bytes(unit))
        return self.add_raw_string(addr, raw, kind)

    def get_strings(self, start: Optional[int] = None, length: Optional[int] = None) -> list[StringReference]:
        refs = [StringReference(self, kind, addr, size) for kind, addr, size in self._strings]
        if start is not None:
            stop = start + (length if length is not None else self.end - start)
            refs = [ref for ref in refs if start <= ref.start < stop]
        return refs

    @property
    def strings(self) -> list[StringReference]:
        return self.get_strings()

    # -- functions ---------------------------------------------------------

    @property
    def functions(self) -> list[Function]:
        return [self._functions[address] for address in sorted(self._functions)]

    def add_function(
        self, addr: int, plat: Any = None, auto_discovered: bool = False, func_type: Any = None
    ) -> Optional[Function]:
        if addr not in self._functions:
            self._functions[addr] = Function(self, addr)
        return self._functions[addr]

    def create_function(self, start: int, name: Optional[str] = None, *, auto: bool = True) -> Function:
        """Test helper: add a function, optionally with an auto (default) or user symbol."""
        function = self.add_function(start)
        assert function is not None
        if name is not None:
            symbol = Symbol(SymbolType.FunctionSymbol, start, name)
            if auto:
                self.define_auto_symbol(symbol)
            else:
                self.define_user_symbol(symbol)
        return function

    def remove_function(self, func: Function) -> None:
        self._functions.pop(func.start, None)

    def get_function_at(self, addr: int, plat: Any = None) -> Optional[Function]:
        return self._functions.get(addr)

    def get_functions_at(self, addr: int) -> list[Function]:
        function = self._functions.get(addr)
        return [function] if function is not None else []

    def get_callees(self, addr: int, func: Optional[Function] = None, arch: Any = None) -> list[int]:
        functions = [func] if func is not None else self.functions
        result: list[int] = []
        for function in functions:
            result.extend(function._call_targets.get(addr, []))
        return result

    # -- symbols -----------------------------------------------------------

    def define_auto_symbol(self, sym: Symbol) -> None:
        sym._auto = True
        entries = [item for item in self._auto_symbols.get(sym.address, []) if item.type != sym.type]
        self._auto_symbols[sym.address] = entries + [sym]

    def define_user_symbol(self, sym: Symbol) -> None:
        sym._auto = False
        entries = [item for item in self._user_symbols.get(sym.address, []) if item.type != sym.type]
        self._user_symbols[sym.address] = entries + [sym]

    def undefine_user_symbol(self, sym: Symbol) -> None:
        entries = [item for item in self._user_symbols.get(sym.address, []) if item != sym]
        if entries:
            self._user_symbols[sym.address] = entries
        else:
            self._user_symbols.pop(sym.address, None)

    def undefine_auto_symbol(self, sym: Symbol) -> None:
        entries = [item for item in self._auto_symbols.get(sym.address, []) if item != sym]
        if entries:
            self._auto_symbols[sym.address] = entries
        else:
            self._auto_symbols.pop(sym.address, None)

    def get_symbol_at(self, addr: int, namespace: Any = None) -> Optional[Symbol]:
        for table in (self._user_symbols, self._auto_symbols):
            entries = table.get(addr)
            if entries:
                return entries[-1]
        return None

    def get_symbols(self, start: Optional[int] = None, length: Optional[int] = None, namespace: Any = None) -> list[Symbol]:
        result = []
        for table in (self._user_symbols, self._auto_symbols):
            for entries in table.values():
                result.extend(entries)
        if start is not None:
            stop = start + (length if length is not None else self.end - start)
            result = [symbol for symbol in result if start <= symbol.address < stop]
        return sorted(result, key=lambda symbol: (symbol.address, symbol.raw_name, symbol.auto))

    def get_symbols_by_name(self, name: str, namespace: Any = None, ordered_filter: Any = None) -> list[Symbol]:
        return [symbol for symbol in self.get_symbols() if name in (symbol.name, symbol.short_name, symbol.full_name)]

    def _function_symbol(self, start: int) -> Symbol:
        for table in (self._user_symbols, self._auto_symbols):
            for symbol in reversed(table.get(start, [])):
                if symbol.type in _FUNCTION_SYMBOL_TYPES:
                    return symbol
        default = Symbol(SymbolType.FunctionSymbol, start, f"sub_{start:x}")
        default._auto = True
        return default

    # -- references --------------------------------------------------------

    def add_code_ref(self, function_start: int, from_addr: int, to_addr: int) -> None:
        """Test helper: the function at ``function_start`` references ``to_addr`` at ``from_addr``."""
        if function_start not in self._functions:
            raise KeyError(f"no function at {function_start:#x}")
        self._code_refs.setdefault(to_addr, []).append((function_start, from_addr))
        self._functions[function_start]._touch(from_addr)

    def add_data_ref(self, from_addr: int, to_addr: int) -> None:
        """Test helper: the data at ``from_addr`` points to ``to_addr``."""
        self._data_refs.setdefault(to_addr, []).append(from_addr)

    def get_code_refs_from(
        self, addr: int, func: Optional[Function] = None, arch: Any = None, length: Optional[int] = None
    ) -> list[int]:
        stop = addr + (length if length is not None else 1)
        result = []
        for target, sources in self._code_refs.items():
            for function_start, from_addr in sources:
                if func is not None and function_start != func.start:
                    continue
                if addr <= from_addr < stop:
                    result.append(target)
        return result

    def get_data_refs(self, addr: int, length: Optional[int] = None, max_items: Optional[int] = None) -> Iterator[int]:
        targets = [addr] if length is None else [a for a in self._data_refs if addr <= a < addr + length]
        count = 0
        for target in targets:
            for source in self._data_refs.get(target, []):
                if max_items is not None and count >= max_items:
                    return
                yield source
                count += 1

    def get_data_refs_from(self, addr: int, length: Optional[int] = None) -> Iterator[int]:
        stop = addr + (length if length is not None else 1)
        for target, sources in self._data_refs.items():
            if any(addr <= source < stop for source in sources):
                yield target

    def get_code_refs(
        self, addr: int, length: Optional[int] = None, max_items: Optional[int] = None
    ) -> Iterator[ReferenceSource]:
        targets = [addr] if length is None else [a for a in self._code_refs if addr <= a < addr + length]
        count = 0
        for target in targets:
            for function_start, from_addr in self._code_refs.get(target, []):
                if max_items is not None and count >= max_items:
                    return
                function = self._functions.get(function_start)
                yield ReferenceSource(function, function.arch if function else None, from_addr)
                count += 1

    # -- metadata and comments ---------------------------------------------

    def store_metadata(self, key: str, md: Any, flags: Any = None, isAuto: Optional[bool] = None) -> None:
        if not isinstance(key, str):
            raise TypeError("metadata keys must be strings")
        _check_metadata(md)
        self._metadata[key] = copy.deepcopy(md)

    def query_metadata(self, key: str) -> Any:
        if key not in self._metadata:
            raise KeyError(key)
        return copy.deepcopy(self._metadata[key])

    def get_metadata(self, key: str, default: Any = None) -> Any:
        return copy.deepcopy(self._metadata.get(key, default))

    def remove_metadata(self, key: str) -> None:
        self._metadata.pop(key, None)

    @property
    def metadata(self) -> dict[str, Any]:
        return copy.deepcopy(self._metadata)

    def get_comment_at(self, addr: int) -> str:
        return self._comments.get(addr, "")

    def set_comment_at(self, addr: int, comment: str) -> None:
        if comment:
            self._comments[addr] = comment
        else:
            self._comments.pop(addr, None)

    # -- undo --------------------------------------------------------------

    def _snapshot(self) -> dict[str, Any]:
        return {
            "user_symbols": {address: list(entries) for address, entries in self._user_symbols.items()},
            "comments": dict(self._comments),
            "function_comments": {address: function._comment for address, function in self._functions.items()},
            "function_tags": {address: list(function._tags) for address, function in self._functions.items()},
            "metadata": copy.deepcopy(self._metadata),
        }

    def _restore(self, snapshot: dict[str, Any]) -> None:
        self._user_symbols = {address: list(entries) for address, entries in snapshot["user_symbols"].items()}
        self._comments = dict(snapshot["comments"])
        for address, function in self._functions.items():
            function._comment = snapshot["function_comments"].get(address, "")
            function._tags = list(snapshot["function_tags"].get(address, []))
        self._metadata = copy.deepcopy(snapshot["metadata"])

    @contextlib.contextmanager
    def undoable_transaction(self) -> Iterator[None]:
        snapshot = self._snapshot()
        try:
            yield
        except BaseException:
            self._restore(snapshot)
            self.transactions.append("reverted")
            raise
        self._undo_stack.append(snapshot)
        self.transactions.append("committed")

    def begin_undo_actions(self, anonymous_allowed: bool = True) -> str:
        ident = f"undo-{len(self._pending) + len(self._undo_stack)}"
        self._pending[ident] = self._snapshot()
        return ident

    def commit_undo_actions(self, id: Optional[str] = None) -> None:
        ident = id if id is not None else next(reversed(self._pending), None)
        if ident in self._pending:
            self._undo_stack.append(self._pending.pop(ident))
            self.transactions.append("committed")

    def revert_undo_actions(self, id: Optional[str] = None) -> None:
        ident = id if id is not None else next(reversed(self._pending), None)
        if ident in self._pending:
            self._restore(self._pending.pop(ident))
            self.transactions.append("reverted")

    def forget_undo_actions(self, id: Optional[str] = None) -> None:
        ident = id if id is not None else next(reversed(self._pending), None)
        self._pending.pop(ident, None)

    def undo(self) -> None:
        """Restore the state before the last committed undo step (like Edit > Undo)."""
        if self._undo_stack:
            self._restore(self._undo_stack.pop())


FakeBinaryView = BinaryView

# --------------------------------------------------------------------------
# Test helpers
# --------------------------------------------------------------------------


def reset_fake_state() -> None:
    """Forget registrations, settings, logs and reports."""
    PluginCommand.registered.clear()
    Settings.groups.clear()
    Settings.schema.clear()
    Settings.values.clear()
    LOG.clear()
    REPORTS.clear()
    MESSAGES.clear()
    MESSAGE_DETAILS.clear()
    MESSAGE_ANSWERS.clear()
    CHOICE_ANSWERS.clear()
    CHOICES.clear()
    SAVE_ANSWERS.clear()
    SAVE_PROMPTS.clear()
    UI_ENABLED[0] = True
