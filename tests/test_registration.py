"""Load the extension the way Binary Ninja does: the repository root as a package whose
name is not known in advance (and need not be a valid identifier)."""

from __future__ import annotations

import ast
import importlib
import importlib.util
import sys
import uuid
from pathlib import Path

import binaryninja as bn
import pytest
from ms_testkit import PARSE, sample_view

from magic_strings.core import config

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "magic_strings"
EXPECTED_COMMANDS = {
    "Magic Strings\\Preview function names": "default",
    "Magic Strings\\Export proposed names to a file": "default",
    "Magic Strings\\Apply function names": "default",
    "Magic Strings\\Apply name to this function": "function",
    "Magic Strings\\Explain names for this function": "function",
    "Magic Strings\\Restore names from the last apply": "default",
    "Magic Strings\\Restore all applied names": "default",
}


def load_root(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "__init__.py", submodule_search_locations=[str(ROOT)])
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def unload(name: str) -> None:
    for key in [key for key in sys.modules if key == name or key.startswith(name + ".")]:
        del sys.modules[key]


@pytest.fixture
def random_name():
    created = []

    def make(prefix: str = "bnext_") -> str:
        name = prefix + uuid.uuid4().hex[:12]
        created.append(name)
        return name

    yield make
    for name in created:
        unload(name)


def test_import_registers_commands_and_settings(random_name):
    name = random_name()
    before = set(sys.modules)
    load_root(name)
    registered = {entry["name"]: entry["kind"] for entry in bn.PluginCommand.registered}
    assert registered == EXPECTED_COMMANDS
    assert len(bn.PluginCommand.registered) == len(EXPECTED_COMMANDS)
    assert all(entry["description"] and callable(entry["action"]) for entry in bn.PluginCommand.registered)
    assert bn.Settings.groups == {config.SETTINGS_GROUP: config.SETTINGS_GROUP_TITLE}
    assert set(bn.Settings.schema) == set(config.SETTINGS_SCHEMA)
    plugin = sys.modules[f"{name}.magic_strings.plugin"]
    assert plugin._REGISTERED is True
    new_modules = set(sys.modules) - before
    assert not [m for m in new_modules if m == "magic_strings" or m.startswith("magic_strings.")]
    assert f"{name}.magic_strings.core.classifiers" in sys.modules
    assert f"{name}.magic_strings.bn_adapter" in sys.modules


def test_second_register_call_is_a_no_op(random_name):
    name = random_name()
    load_root(name)
    plugin = sys.modules[f"{name}.magic_strings.plugin"]
    commands = list(bn.PluginCommand.registered)
    schema = dict(bn.Settings.schema)
    assert plugin.register() is False
    assert plugin.register() is False
    assert bn.PluginCommand.registered == commands
    assert bn.Settings.schema == schema


def test_hyphenated_package_name_works(random_name):
    load_root(random_name("magic-strings-"))
    assert len(bn.PluginCommand.registered) == len(EXPECTED_COMMANDS)


def test_registered_actions_run(random_name):
    load_root(random_name())
    actions = {entry["name"]: entry for entry in bn.PluginCommand.registered}
    bv = sample_view()
    actions["Magic Strings\\Preview function names"]["action"](bv)
    assert "parse_header" in bn.REPORTS[-1]["plaintext"]
    actions["Magic Strings\\Apply function names"]["action"](bv)
    assert bv.get_function_at(PARSE).name == "parse_header"
    revert = actions["Magic Strings\\Restore all applied names"]
    assert revert["is_valid"](bv)
    revert["action"](bv)
    assert bv.get_function_at(PARSE).name == "sub_401000"
    actions["Magic Strings\\Explain names for this function"]["action"](bv, bv.get_function_at(PARSE))
    assert "parse_header" in bn.REPORTS[-1]["plaintext"]


def test_missing_binaryninja_is_tolerated(random_name, monkeypatch):
    monkeypatch.setitem(sys.modules, "binaryninja", None)  # "import binaryninja" now raises ImportError
    name = random_name()
    module = load_root(name)
    assert module is sys.modules[name]
    assert bn.PluginCommand.registered == []
    assert f"{name}.magic_strings.plugin" not in sys.modules


def test_import_errors_inside_the_plugin_are_not_hidden(random_name, monkeypatch):
    # Inside Binary Ninja a broken plugin module must show up in the log, not silently drop the commands.
    name = random_name()
    monkeypatch.setitem(sys.modules, f"{name}.magic_strings.core.report", None)
    with pytest.raises(ImportError, match="core.report"):
        load_root(name)
    assert bn.PluginCommand.registered == []


def test_entry_point_imported_as_a_plain_module_is_silent():
    # pytest (--import-mode=importlib) may import the repository's __init__.py as a top-level module
    # without a parent package, so the relative import cannot work there.
    spec = importlib.util.spec_from_file_location("__init__", ROOT / "__init__.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    assert not module.__package__
    spec.loader.exec_module(module)
    assert bn.PluginCommand.registered == []


def test_loading_twice_in_one_process_logs_no_false_rejections(random_name):
    # The Extension Manager copy and a git clone load under different package names.
    load_root(random_name())
    load_root(random_name())
    assert set(bn.Settings.schema) == set(config.SETTINGS_SCHEMA)
    assert not [message for _level, message in bn.LOG if "was rejected" in message]


def test_core_loads_without_binaryninja(random_name, monkeypatch):
    monkeypatch.setitem(sys.modules, "binaryninja", None)
    name = random_name()
    load_root(name)
    classifiers = importlib.import_module(f"{name}.magic_strings.core.classifiers")
    assert classifiers.classify_string("parse_header: bad").extracted_name == "parse_header"
    engine = importlib.import_module(f"{name}.magic_strings.core.engine")
    assert engine.plan_names([]).actions == ()


# --------------------------------------------------------------------------
# Static source rules
# --------------------------------------------------------------------------

SOURCES = sorted(PACKAGE.rglob("*.py")) + [ROOT / "__init__.py"]
CORE_SOURCES = sorted((PACKAGE / "core").glob("*.py"))
FORBIDDEN_CALLS = {"eval", "exec", "compile", "__import__", "breakpoint", "input"}
FORBIDDEN_MODULES = {
    "socket", "subprocess", "urllib", "http", "ftplib", "smtplib", "telnetlib", "requests", "ssl", "asyncio",
    "multiprocessing", "ctypes", "pickle", "marshal", "shelve", "tomllib", "threading", "importlib",
    "webbrowser", "xmlrpc",
}  # fmt: skip
# Called on the os module (a bare attribute-name ban would also catch list.remove).
DANGEROUS_OS = {"system", "popen", "spawnl", "spawnv", "execv", "execve", "execl", "startfile", "fork", "remove",
                "unlink", "spawnle", "spawnlp", "spawnlpe", "spawnve", "spawnvp", "spawnvpe", "execle", "execlp",
                "execlpe", "execvp", "execvpe", "posix_spawn", "posix_spawnp", "forkpty", "kill", "killpg"}  # fmt: skip
#: Every os.spawn* and os.exec* function, including any not listed above.
DANGEROUS_OS_PREFIXES = ("spawn", "exec", "posix_spawn")


def parse(path: Path) -> ast.Module:
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path), feature_version=(3, 10))


def imported_modules(tree: ast.Module) -> list[tuple[int, str]]:
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.extend((0, alias.name) for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            found.append((node.level, node.module or ""))
    return found


@pytest.mark.parametrize("path", SOURCES, ids=lambda p: str(p.relative_to(ROOT)))
def test_sources_parse_as_python_310(path):
    tree = parse(path)
    assert not [n for n in ast.walk(tree) if type(n).__name__ in {"TypeAlias", "TypeVar", "ParamSpec", "TypeVarTuple"}]
    assert not [n for n in ast.walk(tree) if type(n).__name__ in {"TryStar", "Match"}]
    text = path.read_text(encoding="utf-8")
    assert "typing.Self" not in text and "import Self" not in text
    assert "@override" not in text and "import override" not in text and "tomllib" not in text
    if path.name != "__init__.py" or path.parent != ROOT:
        assert text.startswith('"""') or path.name == "__init__.py"
    if path.parent.name == "core" and path.name != "__init__.py":
        assert "from __future__ import annotations" in text


@pytest.mark.parametrize("path", SOURCES, ids=lambda p: str(p.relative_to(ROOT)))
def test_package_imports_are_relative(path):
    for level, module in imported_modules(parse(path)):
        if level == 0:
            assert module.split(".")[0] != "magic_strings", f"{path.name}: absolute self-import {module}"


@pytest.mark.parametrize("path", CORE_SOURCES, ids=lambda p: p.name)
def test_core_is_stdlib_only(path):
    for level, module in imported_modules(parse(path)):
        if level == 0:
            top = module.split(".")[0]
            assert top != "binaryninja", f"{path.name} imports binaryninja"
            assert top in sys.stdlib_module_names, f"{path.name} imports non-stdlib {module}"
        else:
            assert level == 1, f"{path.name}: core modules only import from the core package"


@pytest.mark.parametrize("path", SOURCES, ids=lambda p: str(p.relative_to(ROOT)))
def test_no_dynamic_code_network_or_processes(path):
    tree = parse(path)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in FORBIDDEN_CALLS, f"{path.name} calls {node.func.id}"
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            assert node.func.attr not in {"system", "popen", "spawn", "startfile"}, f"{path.name}: {node.func.attr}"
            if isinstance(node.func.value, ast.Name) and node.func.value.id == "os":
                assert node.func.attr not in DANGEROUS_OS, f"{path.name}:{node.lineno} calls os.{node.func.attr}"
                assert not node.func.attr.startswith(DANGEROUS_OS_PREFIXES), (
                    f"{path.name}:{node.lineno} calls os.{node.func.attr}"
                )
    for level, module in imported_modules(tree):
        if level == 0:
            assert module.split(".")[0] not in FORBIDDEN_MODULES, f"{path.name} imports {module}"


@pytest.mark.parametrize("path", CORE_SOURCES, ids=lambda p: p.name)
def test_core_has_no_mutable_module_state(path):
    """Module-level names in the core are constants: no lists, dicts, sets or ``global``."""
    tree = parse(path)
    for node in tree.body:
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if [getattr(target, "id", None) for target in targets] == ["__all__"]:
                continue
            value = node.value
            assert not isinstance(value, (ast.List, ast.Dict, ast.Set, ast.ListComp, ast.DictComp, ast.SetComp)), (
                f"{path.name}:{node.lineno} defines mutable module state"
            )
            if isinstance(value, ast.Call) and isinstance(value.func, ast.Name):
                assert value.func.id not in {"list", "dict", "set", "defaultdict", "bytearray"}, (
                    f"{path.name}:{node.lineno} defines mutable module state"
                )
    assert not [n for n in ast.walk(tree) if isinstance(n, ast.Global)], f"{path.name} uses global"


def test_only_adapter_and_plugin_import_binaryninja():
    importers = set()
    for path in SOURCES:
        if any(level == 0 and module.split(".")[0] == "binaryninja" for level, module in imported_modules(parse(path))):
            importers.add(path.relative_to(ROOT).as_posix())
    assert importers == {"magic_strings/bn_adapter.py", "magic_strings/plugin.py"}


def test_entry_point_matches_the_required_shape():
    tree = parse(ROOT / "__init__.py")
    assert len(tree.body) == 1 and isinstance(tree.body[0], ast.Try)
    handler = tree.body[0].handlers[0]
    assert isinstance(handler.type, ast.Name) and handler.type.id == "ImportError"
    first, second = tree.body[0].body
    assert isinstance(first, ast.ImportFrom) and first.level == 1 and first.module == "magic_strings.plugin"
    assert first.names[0].name == "register" and first.names[0].asname == "_r"
    assert isinstance(second, ast.Expr) and isinstance(second.value, ast.Call)
    assert isinstance(second.value.func, ast.Name) and second.value.func.id == "_r"
    # Only a missing binaryninja (or a top-level import without a package) is tolerated; other
    # import errors re-raise.
    assert handler.name == "_exc" and len(handler.body) == 1 and isinstance(handler.body[0], ast.If)
    guard = handler.body[0]
    assert "__package__" in ast.unparse(guard.test) and "'binaryninja'" in ast.unparse(guard.test)
    assert len(guard.body) == 1 and isinstance(guard.body[0], ast.Raise) and guard.body[0].exc is None


def test_inner_package_init_is_minimal():
    tree = parse(PACKAGE / "__init__.py")
    assert [type(node).__name__ for node in tree.body] == ["Expr", "Assign"]


def test_process_call_check_catches_every_spawn_and_exec_variant():
    names = ["spawnle", "spawnvpe", "execvp", "execlpe", "posix_spawnp", "forkpty", "kill", "spawnfoo", "exec_new"]
    for name in names:
        tree = ast.parse(f"import os\nos.{name}('x')\n")
        call = next(node for node in ast.walk(tree) if isinstance(node, ast.Call))
        attr = call.func.attr  # type: ignore[attr-defined]
        assert attr in DANGEROUS_OS or attr.startswith(DANGEROUS_OS_PREFIXES), name
    assert not "remove_suffix".startswith(DANGEROUS_OS_PREFIXES) and "path" not in DANGEROUS_OS
