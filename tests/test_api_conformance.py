"""The fake API must match the real Binary Ninja Python bindings where the extension uses them.

The real sources are parsed with ``ast`` (never imported, so no license or
native library is needed). The module is skipped when no installation is
found; set ``BN_PYTHON_PATH`` to the ``python`` directory of an installation
to point it at a specific copy.
"""

from __future__ import annotations

import ast
import enum
import inspect
import os
from pathlib import Path
from typing import Optional

import binaryninja as fake
import pytest


def _candidates() -> list[Path]:
    paths = []
    if os.environ.get("BN_PYTHON_PATH"):
        paths.append(Path(os.environ["BN_PYTHON_PATH"]))
    local = os.environ.get("LOCALAPPDATA")
    if local:
        paths.append(Path(local) / "Programs" / "Vector35" / "BinaryNinja" / "python")
    paths += [
        Path("C:/Program Files/Vector35/BinaryNinja/python"),
        Path("/Applications/Binary Ninja.app/Contents/Resources/python"),
        Path.home() / "binaryninja" / "python",
        Path("/opt/binaryninja/python"),
    ]
    return paths


def _find_bindings() -> Optional[Path]:
    for path in _candidates():
        if (path / "binaryninja" / "binaryview.py").is_file():
            return path / "binaryninja"
    return None


BINDINGS = _find_bindings()
pytestmark = pytest.mark.skipif(BINDINGS is None, reason="no Binary Ninja installation found")

_TREES: dict[str, ast.Module] = {}


def tree(name: str) -> ast.Module:
    if name not in _TREES:
        assert BINDINGS is not None
        _TREES[name] = ast.parse((BINDINGS / name).read_text(encoding="utf-8"))
    return _TREES[name]


def cls(module: str, name: str) -> ast.ClassDef:
    for node in tree(module).body:
        if isinstance(node, ast.ClassDef) and node.name == name:
            return node
    raise AssertionError(f"class {name} not found in {module}")


def functions(body: list[ast.stmt], name: str) -> list[ast.FunctionDef]:
    found = [node for node in body if isinstance(node, ast.FunctionDef) and node.name == name]
    assert found, f"function {name} not found"
    return found


def params(node: ast.FunctionDef) -> list[str]:
    names = [arg.arg for arg in node.args.posonlyargs + node.args.args]
    return [name for name in names if name not in ("self", "cls")]


def fake_params(obj: object) -> list[str]:
    return [name for name in inspect.signature(obj).parameters if name not in ("self", "cls")]


def same_prefix(real: list[str], fake_obj: object) -> None:
    fake_names = fake_params(fake_obj)
    assert fake_names[: len(real)] == real, (real, fake_names)


def enum_members(module: str, name: str) -> dict[str, int]:
    members = {}
    for node in cls(module, name).body:
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant):
            members[node.targets[0].id] = node.value.value  # type: ignore[attr-defined]
    return members


@pytest.mark.parametrize(
    "name",
    [
        "StringType",
        "Endianness",
        "SymbolType",
        "SymbolBinding",
        "HighlightStandardColor",
        "MessageBoxButtonSet",
        "MessageBoxIcon",
        "MessageBoxButtonResult",
        "SettingsScope",
        "SectionSemantics",
    ],
)
def test_enum_values_match(name):
    fake_enum: type[enum.Enum] = getattr(fake, name)
    # __members__ also lists zero-valued IntFlag members, which iteration skips on Python 3.11+.
    assert enum_members("enums.py", name) == {key: member.value for key, member in fake_enum.__members__.items()}


def test_mlil_operation_values_match():
    real = enum_members("enums.py", "MediumLevelILOperation")
    for key, member in fake.MediumLevelILOperation.__members__.items():
        assert real[key] == member.value, key


def test_top_level_reexports():
    source = (BINDINGS / "__init__.py").read_text(encoding="utf-8")  # type: ignore[operator]
    for module in ("enums", "binaryview", "function", "types", "plugin", "interaction", "settings"):
        assert f"from .{module} import *" in source, module
    exported = set()
    for node in tree("__init__.py").body:
        if isinstance(node, ast.ImportFrom) and node.module == "log":
            exported |= {alias.name for alias in node.names}
    assert {"log_debug", "log_info", "log_warn", "log_error"} <= exported


@pytest.mark.parametrize("function", ["log_debug", "log_info", "log_warn", "log_error"])
def test_log_signatures(function):
    real = params(functions(tree("log.py").body, function)[0])
    assert real == ["text", "logger"]
    same_prefix(real, getattr(fake, function))


@pytest.mark.parametrize("method", ["register", "register_for_function", "register_for_address"])
def test_plugin_command_signatures(method):
    real = params(functions(cls("plugin.py", "PluginCommand").body, method)[0])
    assert real == ["name", "description", "action", "is_valid"]
    same_prefix(real, getattr(fake.PluginCommand, method))


def test_background_task_thread():
    thread = cls("plugin.py", "BackgroundTaskThread")
    real = params(functions(thread.body, "__init__")[0])
    assert real == ["initial_progress_text", "can_cancel"]
    same_prefix(real, fake.BackgroundTaskThread.__init__)
    for name in ("run", "start", "join"):
        functions(thread.body, name)
    task = cls("plugin.py", "BackgroundTask")
    defined = {node.name for node in task.body if isinstance(node, ast.FunctionDef)}
    assert {"progress", "cancelled", "finish", "cancel"} <= defined
    source = ast.unparse(thread)
    assert "self.task.run()" in source and "self.task.finish()" in source


@pytest.mark.parametrize(
    "method,expected",
    [
        ("register_group", ["group", "title"]),
        ("register_setting", ["key", "properties"]),
        ("contains", ["key"]),
        ("get_bool", ["key", "resource"]),
        ("get_double", ["key", "resource"]),
        ("get_integer", ["key", "resource"]),
        ("get_string_list", ["key", "resource"]),
        ("set_bool", ["key", "value", "resource", "scope"]),
        ("set_double", ["key", "value", "resource", "scope"]),
        ("set_integer", ["key", "value", "resource", "scope"]),
        ("set_string_list", ["key", "value", "resource", "scope"]),
    ],
)
def test_settings_signatures(method, expected):
    real = params(functions(cls("settings.py", "Settings").body, method)[0])
    assert real[: len(expected)] == expected
    same_prefix(expected, getattr(fake.Settings, method))


@pytest.mark.parametrize(
    "function,expected",
    [
        ("show_markdown_report", ["title", "contents", "plaintext"]),
        ("show_plain_text_report", ["title", "contents"]),
        ("show_message_box", ["title", "text", "buttons", "icon"]),
    ],
)
def test_interaction_signatures(function, expected):
    assert params(functions(tree("interaction.py").body, function)[0]) == expected
    same_prefix(expected, getattr(fake.interaction, function))


@pytest.mark.parametrize(
    "method,expected",
    [
        ("get_strings", ["start", "length"]),
        ("read", ["addr", "length"]),
        ("get_code_refs", ["addr", "length", "max_items"]),
        ("get_function_at", ["addr", "plat"]),
        ("get_symbol_at", ["addr", "namespace"]),
        ("get_symbols", ["start", "length", "namespace"]),
        ("get_callees", ["addr", "func", "arch"]),
        ("define_user_symbol", ["sym"]),
        ("undefine_user_symbol", ["sym"]),
        ("store_metadata", ["key", "md"]),
        ("query_metadata", ["key"]),
        ("remove_metadata", ["key"]),
        ("undoable_transaction", []),
        ("begin_undo_actions", ["anonymous_allowed"]),
        ("commit_undo_actions", ["id"]),
        ("revert_undo_actions", ["id"]),
        ("add_function", ["addr", "plat"]),
    ],
)
def test_binary_view_signatures(method, expected):
    view = cls("binaryview.py", "BinaryView")
    real = params(functions(view.body, method)[0])
    assert real[: len(expected)] == expected
    same_prefix(expected, getattr(fake.BinaryView, method))


def test_binary_view_properties_and_metadata_errors():
    view = cls("binaryview.py", "BinaryView")
    defined = {node.name for node in view.body if isinstance(node, ast.FunctionDef)}
    assert {"functions", "file", "endianness", "start", "end"} <= defined
    query = ast.unparse(functions(view.body, "query_metadata")[0])
    assert "raise KeyError(key)" in query
    bv = fake.BinaryView()
    with pytest.raises(KeyError):
        bv.query_metadata("missing")
    bv.remove_metadata("missing")  # like the real API: no error


def test_string_reference():
    reference = cls("binaryview.py", "StringReference")
    defined = {node.name for node in reference.body if isinstance(node, ast.FunctionDef)}
    assert {"start", "length", "type", "value", "raw"} <= defined
    assert params(functions(reference.body, "__init__")[0]) == ["bv", "string_type", "start", "length"]
    same_prefix(["bv", "string_type", "start", "length"], fake.StringReference.__init__)


def test_reference_source():
    source = cls("binaryview.py", "ReferenceSource")
    fields = [node.target.id for node in source.body if isinstance(node, ast.AnnAssign)]  # type: ignore[attr-defined]
    assert fields == ["function", "arch", "address"]
    assert fake_params(fake.ReferenceSource.__init__) == fields
    mlil = ast.unparse(functions(source.body, "mlil")[0])
    assert "llil.mlil" in mlil


def test_function_api():
    function = cls("function.py", "Function")
    defined = {node.name for node in function.body if isinstance(node, ast.FunctionDef)}
    assert {"name", "symbol", "start", "comment", "call_sites", "view", "arch"} <= defined
    setters = [ast.unparse(node) for node in functions(function.body, "name")]
    assert any("types.Symbol(SymbolType.FunctionSymbol, self.start, value)" in text for text in setters)
    assert any("self.view.define_user_symbol(symbol)" in text for text in setters)
    getter = ast.unparse(functions(function.body, "name")[0])
    assert "return self.symbol.name" in getter
    assert len(functions(function.body, "comment")) == 2  # property and setter
    same_prefix(params(functions(function.body, "get_low_level_il_at")[0])[:2], fake.Function.get_low_level_il_at)


def test_symbol_api():
    symbol = cls("types.py", "Symbol")
    real = params(functions(symbol.body, "__init__")[0])
    assert real == ["sym_type", "addr", "short_name", "full_name", "raw_name", "binding", "namespace", "ordinal"]
    same_prefix(real, fake.Symbol.__init__)
    core = cls("types.py", "CoreSymbol")
    defined = {node.name for node in core.body if isinstance(node, ast.FunctionDef)}
    assert {"name", "short_name", "full_name", "raw_name", "auto", "address", "type"} <= defined
    # CoreSymbol.name is the raw name; the fake mirrors that.
    assert "BNGetSymbolRawName" in ast.unparse(functions(core.body, "name")[0])
    assert fake.Symbol(fake.SymbolType.FunctionSymbol, 1, "short", raw_name="raw").name == "raw"


def test_mlil_operands():
    tree_ = tree("mediumlevelil.py")
    classes = {node.name: node for node in tree_.body if isinstance(node, ast.ClassDef)}
    for name in ("MediumLevelILConstPtr", "MediumLevelILImport"):
        assert functions(classes[name].body, "constant")
    for name in ("MediumLevelILCall", "MediumLevelILCallUntyped", "MediumLevelILTailcall"):
        body = classes[name].body
        assert functions(body, "dest") and functions(body, "params")
    base = classes["MediumLevelILInstruction"]
    defined = {node.name for node in base.body if isinstance(node, ast.FunctionDef)}
    assert {"operation", "address"} <= defined


# --------------------------------------------------------------------------
# APIs used for references into strings, data references, tags and dialogs
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "method,expected",
    [
        ("get_code_refs_from", ["addr", "func", "arch", "length"]),
        ("get_data_refs", ["addr", "length", "max_items"]),
        ("get_data_refs_from", ["addr", "length"]),
        ("get_data_var_at", ["addr"]),
        ("get_previous_data_var_before", ["addr"]),
        ("create_tag_type", ["name", "icon"]),
        ("get_tag_type", ["name"]),
        ("show_markdown_report", ["title", "contents", "plaintext"]),
        ("read_pointer", ["address", "size"]),
        ("get_symbols_by_name", ["name", "namespace"]),
        ("get_sections_at", ["addr"]),
        ("add_user_section", ["name", "start", "length", "semantics"]),
    ],
)
def test_more_binary_view_signatures(method, expected):
    view = cls("binaryview.py", "BinaryView")
    real = params(functions(view.body, method)[0])
    assert real[: len(expected)] == expected
    same_prefix(expected, getattr(fake.BinaryView, method))


def test_section_semantics_property():
    section = cls("binaryview.py", "Section")
    assert functions(section.body, "semantics")
    assert fake.Section("x", 0x1000, 0x10, fake.SectionSemantics.ReadOnlyCodeSectionSemantics).semantics == 1


def test_binary_view_address_size_property():
    view = cls("binaryview.py", "BinaryView")
    assert functions(view.body, "address_size")
    assert fake.BinaryView().address_size == 8


@pytest.mark.parametrize(
    "method,expected",
    [
        ("add_tag", ["tag_type", "data", "addr", "auto", "arch"]),
        ("get_function_tags", ["auto", "tag_type"]),
        ("remove_user_function_tags_of_type", ["tag_type"]),
    ],
)
def test_function_tag_signatures(method, expected):
    real = params(functions(cls("function.py", "Function").body, method)[0])
    assert real[: len(expected)] == expected
    same_prefix(expected, getattr(fake.Function, method))


def test_function_address_range_properties():
    defined = {node.name for node in cls("function.py", "Function").body if isinstance(node, ast.FunctionDef)}
    assert {"lowest_address", "highest_address"} <= defined


def test_choice_input_and_ui_flag():
    assert params(functions(tree("interaction.py").body, "get_choice_input")[0]) == ["prompt", "title", "choices"]
    same_prefix(["prompt", "title", "choices"], fake.interaction.get_choice_input)
    assert functions(tree("__init__.py").body, "core_ui_enabled")
    assert fake_params(fake.core_ui_enabled) == []


def test_file_metadata_session_id():
    defined = {node.name for node in cls("filemetadata.py", "FileMetadata").body if isinstance(node, ast.FunctionDef)}
    assert "session_id" in defined
    assert isinstance(fake.FileMetadata().session_id, int)


def test_register_value_types_match():
    assert enum_members("enums.py", "RegisterValueType") == {
        key: member.value for key, member in fake.RegisterValueType.__members__.items()
    }


def test_dataflow_value_properties():
    classes = {node.name: node for node in tree("mediumlevelil.py").body if isinstance(node, ast.ClassDef)}
    base = {node.name for node in classes["MediumLevelILInstruction"].body if isinstance(node, ast.FunctionDef)}
    assert {"value", "possible_values"} <= base
    variable = {node.name for node in cls("variable.py", "PossibleValueSet").body if isinstance(node, ast.FunctionDef)}
    assert {"type", "value", "values"} <= variable
    register = [node.target.id for node in cls("variable.py", "RegisterValue").body if isinstance(node, ast.AnnAssign)]  # type: ignore[attr-defined]
    assert {"value", "type"} <= set(register)
    for name in ("MediumLevelILAdd",):
        assert name in classes


def test_data_variable_length_is_its_type_width():
    variable = cls("binaryview.py", "DataVariable")
    assert "len(self.type)" in ast.unparse(functions(variable.body, "__len__")[0])
    assert len(fake.DataVariable(fake.BinaryView(), 0x1000, 24)) == 24
