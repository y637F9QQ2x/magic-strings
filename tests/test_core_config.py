from __future__ import annotations

import dataclasses
import json

import binaryninja as bn
import pytest

from magic_strings.core import config
from magic_strings.core.classifiers import Kind
from magic_strings.core.models import NamingOptions
from magic_strings.core.scorer import ScoreWeights


def test_schema_entries_are_complete():
    assert set(config.SETTINGS_SCHEMA) == {key for key, _getter, _field in config.SETTING_READERS}
    for key, properties in config.SETTINGS_SCHEMA.items():
        assert key.startswith(config.SETTINGS_GROUP + ".")
        assert {"title", "type", "description", "default"} <= set(properties)
        decoded = json.loads(config.setting_properties(key))
        assert decoded["type"] in ("number", "boolean", "array")
        assert decoded["default"] == config.default_value(key)
        if decoded["type"] == "array":
            assert isinstance(decoded["default"], list)
        if decoded["type"] == "number":
            assert decoded["minValue"] <= decoded["default"] <= decoded["maxValue"]


def test_schema_is_accepted_by_the_settings_validator():
    settings = bn.Settings()
    assert settings.register_group(config.SETTINGS_GROUP, config.SETTINGS_GROUP_TITLE)
    for key in config.SETTINGS_SCHEMA:
        assert settings.register_setting(key, config.setting_properties(key)), key


def test_schema_is_read_only():
    with pytest.raises(TypeError):
        config.SETTINGS_SCHEMA[config.KEY_THRESHOLD] = {}  # type: ignore[index]
    with pytest.raises(TypeError):
        config.SETTINGS_SCHEMA[config.KEY_THRESHOLD]["default"] = 0.9  # type: ignore[index]


def test_readers_name_naming_option_fields():
    fields = {field.name for field in dataclasses.fields(NamingOptions)}
    weights = {field.name for field in dataclasses.fields(ScoreWeights)}
    assert set(config.WEIGHT_FIELDS) <= weights
    for _key, getter, name in config.SETTING_READERS:
        assert name in fields or name in config.WEIGHT_FIELDS
        assert getter in ("get_double", "get_integer", "get_bool", "get_string_list")


def test_defaults_give_default_options():
    values = {name: config.default_value(key) for key, _getter, name in config.SETTING_READERS}
    options, warnings = config.options_from_values(**values)
    assert warnings == []
    assert options == NamingOptions()
    assert config.options_from_values() == (NamingOptions(), [])


@pytest.mark.parametrize(
    "value,expected,warns",
    [
        (0.7, 0.7, False),
        (1, 1.0, False),
        (1.5, 1.0, True),
        (-2, 0.0, True),
        (10**400, 1.0, True),
        (float("nan"), 0.5, True),
        (float("inf"), 0.5, True),
        (True, 0.5, True),
        ("0.9", 0.5, True),
        (None, 0.5, True),
    ],
)
def test_threshold_values(value, expected, warns):
    options, warnings = config.options_from_values(threshold=value)
    assert options.threshold == expected
    assert bool(warnings) is warns


def test_kinds_values():
    options, warnings = config.options_from_values(kinds=["assert", " Log_Prefix ", "ASSERT", "bogus", 5])
    assert options.kinds == frozenset({Kind.ASSERT, Kind.LOG_PREFIX})
    assert len(warnings) == 2
    options, warnings = config.options_from_values(kinds=[])
    assert options.kinds == frozenset(Kind) and warnings
    options, warnings = config.options_from_values(kinds="ASSERT")
    assert options.kinds == frozenset(Kind) and len(warnings) == 2
    options, warnings = config.options_from_values(kinds=None)
    assert options.kinds == frozenset(Kind) and warnings == []


def test_boolean_values():
    options, warnings = config.options_from_values(keep_scope=False, detect_log_calls=False, add_comments=False)
    assert (options.keep_scope, options.detect_log_calls, options.add_comments) == (False, False, False)
    assert warnings == []
    options, warnings = config.options_from_values(keep_scope=1, detect_log_calls="no", add_comments=None)
    assert (options.keep_scope, options.detect_log_calls, options.add_comments) == (True, True, True)
    assert len(warnings) == 3


def test_extra_log_functions_values():
    options, warnings = config.options_from_values(extra_log_functions=["my_log", 3])
    assert options.extra_log_functions == ("my_log",) and len(warnings) == 1
    options, warnings = config.options_from_values(extra_log_functions=None)
    assert options.extra_log_functions == () and warnings == []
    options, warnings = config.options_from_values(extra_log_functions=7)
    assert options.extra_log_functions == () and warnings


@pytest.mark.parametrize(
    "value,expected,warns",
    [
        (5000, 5000, False),
        (0, 1, True),
        (10**30, 10_000_000, True),
        (12.7, 12, True),
        (1e300, 10_000_000, True),
        (float("nan"), 200_000, True),
        ("100", 200_000, True),
        (False, 200_000, True),
    ],
)
def test_max_strings_values(value, expected, warns):
    options, warnings = config.options_from_values(max_strings=value)
    assert options.max_strings == expected
    assert bool(warnings) is warns


def test_max_string_length_values():
    assert config.options_from_values(max_string_length=4)[0].max_string_length == 16
    assert config.options_from_values(max_string_length=100000)[0].max_string_length == 65536
    assert config.options_from_values(max_string_length=512)[0].max_string_length == 512


def test_untyped_or_mistyped_array_settings_are_rejected():
    settings = bn.Settings()
    settings.register_group("probe", "Probe")
    base = {"title": "t", "type": "array", "default": ["A"], "description": "d"}
    assert not settings.register_setting("probe.untyped", json.dumps(base))
    assert not settings.register_setting("probe.numbers", json.dumps({**base, "elementType": "number"}))
    assert settings.register_setting("probe.typed", json.dumps({**base, "elementType": "string"}))
    bad_enum = {**base, "elementType": "string", "enum": ["B"]}
    assert not settings.register_setting("probe.enum", json.dumps(bad_enum))
    mismatched = {**base, "elementType": "string", "enum": ["A"], "enumDescriptions": ["a", "b"]}
    assert not settings.register_setting("probe.descriptions", json.dumps(mismatched))
    assert not settings.register_setting("probe.flag", json.dumps({"title": "t", "type": "boolean", "default": True, "description": "d", "enum": ["x"]}))
    assert not settings.register_setting("probe.badenum", json.dumps({**base, "elementType": "string", "enum": "A"}))


def test_every_setting_registers_without_warnings(monkeypatch):
    from magic_strings import plugin

    monkeypatch.setattr(plugin, "_REGISTERED", False)
    assert plugin.register()
    assert not [message for level, message in bn.LOG if level == "warn"]
    options, warnings = __import__("magic_strings.bn_adapter", fromlist=["read_settings"]).read_settings(None)
    assert warnings == [] and options == NamingOptions()
