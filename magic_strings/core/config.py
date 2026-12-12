"""Settings schema (plain data) and conversion of raw setting values to :class:`NamingOptions`.

The settings live in the group ``magic_strings`` (keys ``magic_strings.<name>``).
The first release used the group ``magicStrings``: every setting declares its
old key in the ``"aliases"`` property, Binary Ninja's own mechanism for renamed
settings, so values saved under the old keys keep applying.
"""

from __future__ import annotations

import json
import math
from collections.abc import Iterable, Mapping
from types import MappingProxyType
from typing import Any

from .checks import is_finite_number as _number
from .classifiers import Kind, parse_kind
from .models import (
    DEFAULT_MAX_REFS_PER_STRING,
    DEFAULT_MAX_STRING_LENGTH,
    DEFAULT_MAX_STRINGS,
    MAX_CLAIMANTS_LIMIT,
    MAX_REFS_PER_STRING_LIMIT,
    MAX_STRING_LENGTH_LIMIT,
    MAX_STRINGS_LIMIT,
    NamingOptions,
)
from .resolver import DEFAULT_MARGIN, DEFAULT_MAX_CLAIMANTS, DEFAULT_THRESHOLD
from .sanitizer import DEFAULT_NAME_LENGTH, MAX_NAME_LENGTH, MIN_NAME_LIMIT
from .scorer import DEFAULT_WEIGHTS, MAX_FACTOR, ScoreWeights

__all__ = [
    "KEY_ADD_COMMENTS",
    "KEY_ADD_TAGS",
    "KEY_DETECT_LOG_CALLS",
    "KEY_EXTRA_LOG_FUNCTIONS",
    "KEY_FOLLOW_DATA_REFS",
    "KEY_INFER_LOG_FUNCTIONS",
    "KEY_KEEP_SCOPE",
    "KEY_KINDS",
    "KEY_MARGIN",
    "KEY_MAX_CLAIMANTS",
    "KEY_MAX_NAME_LENGTH",
    "KEY_MAX_REFS_PER_STRING",
    "KEY_MAX_STRINGS",
    "KEY_MAX_STRING_LENGTH",
    "KEY_MESSAGE_LOG_FACTOR",
    "KEY_NAME_LOG_FACTOR",
    "KEY_THRESHOLD",
    "KIND_DESCRIPTIONS",
    "LEGACY_KEYS",
    "LEGACY_SETTINGS_GROUP",
    "WEIGHT_FIELDS",
    "SETTINGS_GROUP",
    "SETTINGS_GROUP_TITLE",
    "SETTINGS_SCHEMA",
    "SETTING_READERS",
    "legacy_key",
    "options_from_values",
    "setting_properties",
]

SETTINGS_GROUP = "magic_strings"
SETTINGS_GROUP_TITLE = "Magic Strings"
#: The group the first release registered its settings in.
LEGACY_SETTINGS_GROUP = "magicStrings"

KEY_THRESHOLD = SETTINGS_GROUP + ".threshold"
KEY_KINDS = SETTINGS_GROUP + ".kinds"
KEY_KEEP_SCOPE = SETTINGS_GROUP + ".keepScope"
KEY_DETECT_LOG_CALLS = SETTINGS_GROUP + ".detectLogCalls"
KEY_EXTRA_LOG_FUNCTIONS = SETTINGS_GROUP + ".extraLogFunctions"
KEY_ADD_COMMENTS = SETTINGS_GROUP + ".addComments"
KEY_MAX_STRINGS = SETTINGS_GROUP + ".maxStrings"
KEY_MAX_STRING_LENGTH = SETTINGS_GROUP + ".maxStringLength"
KEY_MAX_REFS_PER_STRING = SETTINGS_GROUP + ".maxRefsPerString"
KEY_MAX_NAME_LENGTH = SETTINGS_GROUP + ".maxNameLength"
KEY_MARGIN = SETTINGS_GROUP + ".margin"
KEY_MAX_CLAIMANTS = SETTINGS_GROUP + ".maxClaimants"
KEY_NAME_LOG_FACTOR = SETTINGS_GROUP + ".nameLogFactor"
KEY_MESSAGE_LOG_FACTOR = SETTINGS_GROUP + ".messageLogFactor"
KEY_INFER_LOG_FUNCTIONS = SETTINGS_GROUP + ".inferLogFunctions"
KEY_FOLLOW_DATA_REFS = SETTINGS_GROUP + ".followDataRefs"
KEY_ADD_TAGS = SETTINGS_GROUP + ".addTags"

_ALL_KINDS = tuple(kind.value for kind in Kind)
#: Settings UI text for each string kind (same order as :class:`Kind`).
KIND_DESCRIPTIONS: tuple[str, ...] = (
    "Assertion messages (\"assertion failed: parse_header\", glibc/BSD/GLib formats)",
    "Log messages that start with a function name (\"parse_header: bad magic\")",
    "C++ qualified names and signatures, Objective-C and Swift names (__FUNCTION__, __PRETTY_FUNCTION__)",
    "Source file paths (__FILE__); weak evidence",
    "Bare identifiers (__func__)",
)
#: ``options_from_values`` arguments that become :class:`ScoreWeights` fields.
WEIGHT_FIELDS: tuple[str, ...] = ("name_log_factor", "message_log_factor")


def legacy_key(key: str) -> str:
    """The key the first release used for setting ``key`` (``magic_strings.x`` -> ``magicStrings.x``)."""
    group, dot, name = key.partition(".")
    if group != SETTINGS_GROUP or not dot or not name:
        raise ValueError(f"not a {SETTINGS_GROUP} setting key: {key!r}")
    return LEGACY_SETTINGS_GROUP + "." + name


def _with_aliases(entries: Mapping[str, Mapping[str, Any]]) -> Mapping[str, Mapping[str, Any]]:
    """Read-only schema in which each setting names its old key as an alias."""
    return MappingProxyType(
        {key: MappingProxyType({**properties, "aliases": (legacy_key(key),)}) for key, properties in entries.items()}
    )


SETTINGS_SCHEMA = _with_aliases(
    {
        KEY_THRESHOLD: MappingProxyType(
            {
                "title": "Minimum score",
                "type": "number",
                "default": DEFAULT_THRESHOLD,
                "minValue": 0.0,
                "maxValue": 1.0,
                "description": "Functions are renamed only when the best candidate name scores at least this "
                "much (0.0-1.0). Lower values rename more functions with weaker evidence.",
            }
        ),
        KEY_KINDS: MappingProxyType(
            {
                "title": "String kinds",
                "type": "array",
                "elementType": "string",
                "enum": _ALL_KINDS,
                "enumDescriptions": KIND_DESCRIPTIONS,
                "default": _ALL_KINDS,
                "description": "Kinds of strings used as name sources. Valid entries: " + ", ".join(_ALL_KINDS) + ".",
            }
        ),
        KEY_KEEP_SCOPE: MappingProxyType(
            {
                "title": "Keep C++ scopes",
                "type": "boolean",
                "default": True,
                "description": "Name functions Namespace::Class::method when the string has a qualified name. "
                "When off the parts are joined with underscores.",
            }
        ),
        KEY_DETECT_LOG_CALLS: MappingProxyType(
            {
                "title": "Detect strings passed to log functions",
                "type": "boolean",
                "default": True,
                "description": "Raise the score of strings that a function passes directly to a logging, "
                "tracing or assertion function (uses the medium level IL of the call sites).",
            }
        ),
        KEY_EXTRA_LOG_FUNCTIONS: MappingProxyType(
            {
                "title": "Additional log functions",
                "type": "array",
                "elementType": "string",
                "default": (),
                "description": "Extra names of logging functions, in addition to the built-in list. "
                "Entries may use * and ? wildcards; matching ignores case.",
            }
        ),
        KEY_ADD_COMMENTS: MappingProxyType(
            {
                "title": "Comment renamed functions",
                "type": "boolean",
                "default": True,
                "description": "Add a function comment naming the string a new name came from, including "
                "the full recovered signature (only when the function has no comment yet).",
            }
        ),
        KEY_ADD_TAGS: MappingProxyType(
            {
                "title": "Tag renamed functions",
                "type": "boolean",
                "default": True,
                "description": "Add a \"Magic Strings\" function tag to every renamed function, so the Tags "
                "sidebar lists them; the tags are removed again when the names are restored.",
            }
        ),
        KEY_INFER_LOG_FUNCTIONS: MappingProxyType(
            {
                "title": "Recognise unnamed log functions",
                "type": "boolean",
                "default": True,
                "description": "In stripped binaries, treat an unnamed function as a logger when several callers "
                "pass it format strings, or each caller passes it its own name (__func__) in the same argument.",
            }
        ),
        KEY_FOLLOW_DATA_REFS: MappingProxyType(
            {
                "title": "Follow strings through data",
                "type": "boolean",
                "default": True,
                "description": "Credit a name string that is only referenced from a data structure "
                "(std::source_location, dynamic-debug descriptors) to the functions that reference that structure.",
            }
        ),
        KEY_MAX_STRINGS: MappingProxyType(
            {
                "title": "Maximum strings",
                "type": "number",
                "default": DEFAULT_MAX_STRINGS,
                "minValue": 1,
                "maxValue": MAX_STRINGS_LIMIT,
                "description": "Only the first this many strings of the binary (by address) are examined.",
            }
        ),
        KEY_MAX_STRING_LENGTH: MappingProxyType(
            {
                "title": "Maximum string length",
                "type": "number",
                "default": DEFAULT_MAX_STRING_LENGTH,
                "minValue": 16,
                "maxValue": MAX_STRING_LENGTH_LIMIT,
                "description": "Characters read from each string; longer strings are only matched by their start.",
            }
        ),
        KEY_MAX_REFS_PER_STRING: MappingProxyType(
            {
                "title": "Maximum functions per string",
                "type": "number",
                "default": DEFAULT_MAX_REFS_PER_STRING,
                "minValue": 1,
                "maxValue": MAX_REFS_PER_STRING_LIMIT,
                "description": "Strings referenced by more functions than this are ignored (they name no single "
                "function).",
            }
        ),
        KEY_MAX_NAME_LENGTH: MappingProxyType(
            {
                "title": "Maximum name length",
                "type": "number",
                "default": DEFAULT_NAME_LENGTH,
                "minValue": MIN_NAME_LIMIT,
                "maxValue": MAX_NAME_LENGTH,
                "description": "Longest name given to a function. Longer C++ names lose their outer scopes, other "
                "names are cut; reports show the full name.",
            }
        ),
        KEY_MARGIN: MappingProxyType(
            {
                "title": "Competing-name margin",
                "type": "number",
                "default": DEFAULT_MARGIN,
                "minValue": 0.0,
                "maxValue": 1.0,
                "description": "A function is left alone when its second best name scores within this much of its "
                "best name (typical of functions that print one of many enum names). 0 disables the rule.",
            }
        ),
        KEY_MAX_CLAIMANTS: MappingProxyType(
            {
                "title": "Maximum functions per name",
                "type": "number",
                "default": DEFAULT_MAX_CLAIMANTS,
                "minValue": 1,
                "maxValue": MAX_CLAIMANTS_LIMIT,
                "description": "A name claimed by more functions than this is treated as a module or class tag "
                "(\"ThreadPool: ...\" all over a component) and not used.",
            }
        ),
        KEY_NAME_LOG_FACTOR: MappingProxyType(
            {
                "title": "Log-call bonus for names",
                "type": "number",
                "default": DEFAULT_WEIGHTS.name_log_factor,
                "minValue": 0.0,
                "maxValue": MAX_FACTOR,
                "description": "Score factor for a name string (__func__) that a function passes to a logging or "
                "assertion function. 1 disables the bonus.",
            }
        ),
        KEY_MESSAGE_LOG_FACTOR: MappingProxyType(
            {
                "title": "Log-call bonus for messages",
                "type": "number",
                "default": DEFAULT_WEIGHTS.message_log_factor,
                "minValue": 0.0,
                "maxValue": MAX_FACTOR,
                "description": "Score factor for a message string (\"parse_header: bad magic\") that a function "
                "passes to a logging or assertion function. 1 disables the bonus.",
            }
        ),
    }
)

#: Current key -> the key the first release used for the same setting.
LEGACY_KEYS: Mapping[str, str] = MappingProxyType({key: legacy_key(key) for key in SETTINGS_SCHEMA})

#: ``(setting key, Settings getter, NamingOptions field)`` for every setting.
SETTING_READERS: tuple[tuple[str, str, str], ...] = (
    (KEY_THRESHOLD, "get_double", "threshold"),
    (KEY_KINDS, "get_string_list", "kinds"),
    (KEY_KEEP_SCOPE, "get_bool", "keep_scope"),
    (KEY_DETECT_LOG_CALLS, "get_bool", "detect_log_calls"),
    (KEY_EXTRA_LOG_FUNCTIONS, "get_string_list", "extra_log_functions"),
    (KEY_ADD_COMMENTS, "get_bool", "add_comments"),
    (KEY_MAX_STRINGS, "get_integer", "max_strings"),
    (KEY_MAX_STRING_LENGTH, "get_integer", "max_string_length"),
    (KEY_ADD_TAGS, "get_bool", "add_tags"),
    (KEY_INFER_LOG_FUNCTIONS, "get_bool", "infer_log_functions"),
    (KEY_FOLLOW_DATA_REFS, "get_bool", "follow_data_refs"),
    (KEY_MAX_REFS_PER_STRING, "get_integer", "max_refs_per_string"),
    (KEY_MAX_NAME_LENGTH, "get_integer", "max_name_length"),
    (KEY_MARGIN, "get_double", "margin"),
    (KEY_MAX_CLAIMANTS, "get_integer", "max_claimants"),
    (KEY_NAME_LOG_FACTOR, "get_double", "name_log_factor"),
    (KEY_MESSAGE_LOG_FACTOR, "get_double", "message_log_factor"),
)


def _plain(value: Any) -> Any:
    if isinstance(value, (tuple, list)):
        return [_plain(item) for item in value]
    if isinstance(value, MappingProxyType):
        return {key: _plain(item) for key, item in value.items()}
    return value


def setting_properties(key: str) -> str:
    """JSON properties string for ``Settings.register_setting``."""
    return json.dumps(_plain(SETTINGS_SCHEMA[key]), sort_keys=True)


def default_value(key: str) -> Any:
    """The schema default of ``key`` as a plain Python value."""
    return _plain(SETTINGS_SCHEMA[key]["default"])


def _bounded_int(value: object, key: str, low: int, high: int, default: int, warnings: list[str]) -> int:
    if not _number(value):
        warnings.append(f"{key}: not a number; using {default}")
        return default
    if isinstance(value, float):
        whole = math.floor(value)
        if whole != value:
            warnings.append(f"{key}: not a whole number; rounding down")
    else:
        whole = int(value)  # type: ignore[call-overload]
    if whole < low or whole > high:
        clamped = min(high, max(low, whole))
        warnings.append(f"{key}: value is out of range; using {clamped}")
        return clamped
    return whole


def _bounded_float(value: object, key: str, low: float, high: float, default: float, warnings: list[str]) -> float:
    if not _number(value):
        warnings.append(f"{key}: not a number; using {default}")
        return default
    if value < low or value > high:  # type: ignore[operator]
        clamped = float(low) if value < low else float(high)  # type: ignore[operator]
        warnings.append(f"{key}: value is out of range; using {clamped}")
        return clamped
    return float(value)  # type: ignore[arg-type]


def _unit_interval(value: object) -> float:
    """Clamp a finite number into [0, 1] without converting huge integers to float first."""
    if value < 0:  # type: ignore[operator]
        return 0.0
    if value > 1:  # type: ignore[operator]
        return 1.0
    return float(value)  # type: ignore[arg-type]


def _flag(value: object, key: str, default: bool, warnings: list[str]) -> bool:
    if isinstance(value, bool):
        return value
    warnings.append(f"{key}: not a boolean; using {str(default).lower()}")
    return default


def _string_list(value: object, key: str, warnings: list[str]) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (str, bytes)) or not isinstance(value, Iterable):
        warnings.append(f"{key}: not a list; ignoring it")
        return []
    result = []
    for item in value:
        if isinstance(item, str):
            result.append(item)
        else:
            warnings.append(f"{key}: ignoring non-string entry {item!r:.40}")
    return result


def options_from_values(
    *,
    threshold: object = DEFAULT_THRESHOLD,
    kinds: object = None,
    keep_scope: object = True,
    detect_log_calls: object = True,
    extra_log_functions: object = (),
    add_comments: object = True,
    max_strings: object = DEFAULT_MAX_STRINGS,
    max_string_length: object = DEFAULT_MAX_STRING_LENGTH,
    add_tags: object = True,
    infer_log_functions: object = True,
    follow_data_refs: object = True,
    max_refs_per_string: object = DEFAULT_MAX_REFS_PER_STRING,
    max_name_length: object = DEFAULT_NAME_LENGTH,
    margin: object = DEFAULT_MARGIN,
    max_claimants: object = DEFAULT_MAX_CLAIMANTS,
    name_log_factor: object = DEFAULT_WEIGHTS.name_log_factor,
    message_log_factor: object = DEFAULT_WEIGHTS.message_log_factor,
) -> tuple[NamingOptions, list[str]]:
    """Build :class:`NamingOptions` from raw setting values.

    Bad values never raise: they fall back to their defaults (or are clamped
    into range) and are described in the returned warnings.
    """
    warnings: list[str] = []
    if not _number(threshold):
        warnings.append(f"{KEY_THRESHOLD}: not a number; using {DEFAULT_THRESHOLD}")
        score = DEFAULT_THRESHOLD
    else:
        score = _unit_interval(threshold)
        if score != threshold:
            warnings.append(f"{KEY_THRESHOLD}: clamped to {score}")

    selected: list[Kind] = []
    if kinds is None:
        selected = list(Kind)
    else:
        for entry in _string_list(kinds, KEY_KINDS, warnings):
            try:
                kind = parse_kind(entry)
            except ValueError:
                warnings.append(f"{KEY_KINDS}: ignoring unknown kind {entry[:40]!r}")
                continue
            if kind not in selected:
                selected.append(kind)
        if not selected:
            warnings.append(f"{KEY_KINDS}: no valid kinds; using all kinds")
            selected = list(Kind)

    options = NamingOptions(
        threshold=score,
        kinds=frozenset(selected),
        keep_scope=_flag(keep_scope, KEY_KEEP_SCOPE, True, warnings),
        detect_log_calls=_flag(detect_log_calls, KEY_DETECT_LOG_CALLS, True, warnings),
        extra_log_functions=tuple(_string_list(extra_log_functions, KEY_EXTRA_LOG_FUNCTIONS, warnings)),
        add_comments=_flag(add_comments, KEY_ADD_COMMENTS, True, warnings),
        max_strings=_bounded_int(max_strings, KEY_MAX_STRINGS, 1, MAX_STRINGS_LIMIT, DEFAULT_MAX_STRINGS, warnings),
        max_string_length=_bounded_int(
            max_string_length, KEY_MAX_STRING_LENGTH, 16, MAX_STRING_LENGTH_LIMIT, DEFAULT_MAX_STRING_LENGTH, warnings
        ),
        add_tags=_flag(add_tags, KEY_ADD_TAGS, True, warnings),
        infer_log_functions=_flag(infer_log_functions, KEY_INFER_LOG_FUNCTIONS, True, warnings),
        follow_data_refs=_flag(follow_data_refs, KEY_FOLLOW_DATA_REFS, True, warnings),
        max_refs_per_string=_bounded_int(
            max_refs_per_string,
            KEY_MAX_REFS_PER_STRING,
            1,
            MAX_REFS_PER_STRING_LIMIT,
            DEFAULT_MAX_REFS_PER_STRING,
            warnings,
        ),
        max_name_length=_bounded_int(
            max_name_length, KEY_MAX_NAME_LENGTH, MIN_NAME_LIMIT, MAX_NAME_LENGTH, DEFAULT_NAME_LENGTH, warnings
        ),
        margin=_bounded_float(margin, KEY_MARGIN, 0.0, 1.0, DEFAULT_MARGIN, warnings),
        max_claimants=_bounded_int(
            max_claimants, KEY_MAX_CLAIMANTS, 1, MAX_CLAIMANTS_LIMIT, DEFAULT_MAX_CLAIMANTS, warnings
        ),
        weights=ScoreWeights(
            name_log_factor=_bounded_float(
                name_log_factor, KEY_NAME_LOG_FACTOR, 0.0, MAX_FACTOR, DEFAULT_WEIGHTS.name_log_factor, warnings
            ),
            message_log_factor=_bounded_float(
                message_log_factor,
                KEY_MESSAGE_LOG_FACTOR,
                0.0,
                MAX_FACTOR,
                DEFAULT_WEIGHTS.message_log_factor,
                warnings,
            ),
        ),
    )
    return options, warnings
