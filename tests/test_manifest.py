from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

import magic_strings
from magic_strings import plugin
from magic_strings.core import config
from magic_strings.core.resolver import REASONS

ROOT = Path(__file__).resolve().parents[1]
REQUIRED = {
    "pluginmetadataversion": int,
    "name": str,
    "type": list,
    "api": list,
    "description": str,
    "longdescription": str,
    "license": dict,
    "platforms": list,
    "installinstructions": dict,
    "dependencies": dict,
    "version": str,
    "author": str,
    "minimumbinaryninjaversion": int,
}
ALLOWED_TYPES = {"core", "ui", "architecture", "binaryview", "helper", "sync"}
PLATFORMS = ["Darwin", "Linux", "Windows"]
FORBIDDEN_NAME_WORDS = ("binary ninja", "binaryninja", "binja", "vector35", "vector 35", "plugin", "extension")
VERSION_RE = re.compile(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)")

MIT_TEXT = """MIT License

Copyright (c) 2026 Kazuma Matsumoto

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""


@pytest.fixture(scope="module")
def manifest() -> dict:
    with open(ROOT / "plugin.json", encoding="utf-8") as handle:
        return json.load(handle)


def test_required_keys_and_types(manifest):
    for key, kind in REQUIRED.items():
        assert key in manifest, key
        assert isinstance(manifest[key], kind) and not isinstance(manifest[key], bool), key


def test_values(manifest):
    assert manifest["pluginmetadataversion"] == 2
    assert manifest["api"] == ["python3"]
    assert manifest["type"] == ["helper"]
    assert manifest["type"] and set(manifest["type"]) <= ALLOWED_TYPES
    assert manifest["platforms"] == PLATFORMS
    assert manifest["name"] == "Magic Strings Namer"
    assert manifest["description"] == "Name functions from debug and log strings"
    assert 0 < len(manifest["description"]) <= 50
    long = manifest["longdescription"]
    assert long.startswith("Names unnamed functions (sub_401000, FUN_00401000, ...) from the debug and log strings")
    for _kind, name, _description, _action, _is_valid in plugin.COMMANDS:
        assert name.split("\\", 1)[1] in long, name  # every command is named in the Extension Manager text
    assert manifest["author"] == "Kazuma Matsumoto"
    assert manifest["dependencies"] == {}
    assert manifest["minimumbinaryninjaversion"] == 10601
    assert set(manifest["installinstructions"]) == set(PLATFORMS)
    assert all(isinstance(text, str) and text for text in manifest["installinstructions"].values())


def test_version(manifest):
    assert VERSION_RE.fullmatch(manifest["version"])
    assert manifest["version"] == "1.0.0" == magic_strings.__version__


def test_name_has_no_forbidden_words(manifest):
    lowered = manifest["name"].lower()
    assert not [word for word in FORBIDDEN_NAME_WORDS if word in lowered]


def test_license(manifest):
    assert (ROOT / "LICENSE").read_text(encoding="utf-8") == MIT_TEXT
    assert manifest["license"]["name"] == "MIT"
    assert manifest["license"]["text"] == MIT_TEXT
    with open(ROOT / "LICENSE", encoding="utf-8", newline="") as handle:
        assert manifest["license"]["text"] == handle.read()


def test_project_files():
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert '[tool.pytest.ini_options]\ntestpaths = ["tests"]\naddopts = "--import-mode=importlib -q"' in pyproject
    gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    for entry in ("__pycache__/", "*.pyc", ".pytest_cache/", "*.bndb", "dist/", "*.egg-info/", ".coverage"):
        assert entry in gitignore


def test_readme_documents_the_commands_and_settings():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    for _kind, name, _description, _action, _is_valid in plugin.COMMANDS:
        assert name.replace("\\", " > ") in readme, name
    documented = re.findall(r"^\| `(Magic Strings > [^`]+)`", readme, flags=re.MULTILINE)
    assert sorted(documented) == sorted(name.replace("\\", " > ") for _k, name, _d, _a, _v in plugin.COMMANDS)
    for key in config.SETTINGS_SCHEMA:
        assert f"`{key}`" in readme, key


def test_readme_documents_every_rejection_reason():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    for reason, meaning in REASONS:
        assert f"| `{reason}` | {meaning} |" in readme, reason


def test_readme_does_not_promise_removed_behaviour():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "Revert applied names" not in readme
    assert "Strings referenced from data only (pointer tables, structures) are ignored" not in readme
