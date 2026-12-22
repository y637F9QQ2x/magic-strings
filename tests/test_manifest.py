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
    # Shown instead of the README (whose relative links would break there): Markdown in the newest layout.
    assert len(long) >= 100 and "\n## Features\n" in long and "\n## Usage\n" in long
    assert "`Plugins > Magic Strings`" in long and f"`{config.SETTINGS_GROUP}.*`" in long
    for credit in ("IDAMagicStrings by Joxean Koret (AGPL-3.0)", "autoutils by 404d", "no code from either is used",
                   "not affiliated with or endorsed by", "logrn by catnip (MIT)", "no code from it is used"):
        assert credit in long, credit
    assert manifest["author"] == "Kazuma Matsumoto"
    assert manifest["dependencies"] == {}
    assert manifest["minimumbinaryninjaversion"] == 10601
    assert set(manifest["installinstructions"]) == set(PLATFORMS)
    assert all(isinstance(text, str) and text for text in manifest["installinstructions"].values())
    for text in manifest["installinstructions"].values():
        assert text == "Install via the Extension Manager (Plugins > Manage Extensions)."


def test_version(manifest):
    assert VERSION_RE.fullmatch(manifest["version"])
    assert manifest["version"] == "1.0.5" == magic_strings.__version__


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
    assert pyproject.splitlines()[0] == (
        "# Magic Strings Namer is a Binary Ninja plugin, not an installable Python distribution."
    )
    assert 'include = ["magic_strings/core/*"]' in pyproject and "fail_under = 90" in pyproject
    gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    for entry in ("__pycache__/", "*.pyc", ".pytest_cache/", "*.bndb", "dist/", "*.egg-info/", ".coverage"):
        assert entry in gitignore
    assert (ROOT / ".gitattributes").read_text(encoding="utf-8") == "* text=auto eol=lf\n"


def test_ci_runs_the_full_matrix_and_release_uses_the_vector35_action():
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "os: [ubuntu-latest, windows-latest]" in ci
    assert "macos" not in ci
    assert 'python-version: ["3.10", "3.11", "3.12", "3.13"]' in ci
    assert "python -m coverage run -m pytest tests/ -v" in ci and "python -m coverage report" in ci
    release = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert "Vector35/plugin_actions@v1" in release


ATTRIBUTION_PHRASES = ("co-authored" + "-by", "generated with " + "clau" + "de", "anthro" + "pic", "clau" + "de" + ".ai")
"""Spelled in pieces so that this file does not match itself."""


def test_no_ai_attribution_anywhere():
    paths = sorted((ROOT / "magic_strings").rglob("*.py")) + sorted((ROOT / "tests").rglob("*.py"))
    paths += [ROOT / name for name in ("__init__.py", "README.md", "plugin.json", "pyproject.toml")]
    for path in paths:
        lowered = path.read_text(encoding="utf-8").lower()
        for phrase in ATTRIBUTION_PHRASES:
            assert phrase not in lowered, f"{path.relative_to(ROOT)} mentions {phrase!r}"


def readme_section(heading: str) -> str:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    start = readme.index(f"\n## {heading}\n")
    end = readme.find("\n## ", start + 1)
    return readme[start : end if end != -1 else len(readme)]


def test_the_readme_credits_the_prior_art():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "## Prior art" in readme
    assert "github.com/joxeankoret/idamagicstrings" in readme and "No code from" in readme
    section = " ".join(readme_section("Prior art").split())
    for credit in (
        "[IDAMagicStrings](https://github.com/joxeankoret/idamagicstrings) by Joxean Koret (AGPL-3.0)",
        "[autoutils](https://github.com/404d/autoutils) by 404d",
        "No code from these projects is used; this implementation follows the public documentation",
        "not affiliated with or endorsed by these projects or their authors",
    ):
        assert credit in section, credit
    # Modest wording: no claims of being first, only, best, better or faster.
    words = set(re.findall(r"[a-z]+", section.lower()))
    assert not words & {"first", "only", "best", "better", "faster", "superior", "unique"}


def test_the_readme_ends_with_the_license_line_and_has_no_byline():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert readme.endswith("\n## License\n\nMIT, see [LICENSE](LICENSE).\n")
    assert "Kazuma Matsumoto" not in readme


#: Personal or machine paths, spelled in pieces so that this file does not match itself.
PERSONAL_PATH_RE = re.compile(r"[A-Za-z]:[\\/]+(?:" + "Users|Tools" + r")\b|/" + "home/|/" + "Users/|" + "App" + "Data")
SKIPPED_DIRS = {".git", "__pycache__", ".pytest_cache", "htmlcov"}


def test_no_personal_paths_in_shipped_files():
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file() or SKIPPED_DIRS & set(path.relative_to(ROOT).parts) or path.name == ".coverage":
            continue
        text = path.read_bytes().decode("utf-8", errors="replace")
        assert not PERSONAL_PATH_RE.search(text), path.relative_to(ROOT)


def test_readme_documents_the_commands_and_settings():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    for _kind, name, _description, _action, _is_valid in plugin.COMMANDS:
        assert name.replace("\\", " > ") in readme, name
    documented = re.findall(r"^\| `(Magic Strings > [^`]+)`", readme, flags=re.MULTILINE)
    assert sorted(documented) == sorted(name.replace("\\", " > ") for _k, name, _d, _a, _v in plugin.COMMANDS)
    for key in config.SETTINGS_SCHEMA:
        assert f"`{key}`" in readme, key
        title = json.loads(config.setting_properties(key))["title"]
        assert f"| `{key}` | {title} |" in readme, (key, title)
    for heading in ("## Installation", "## Development"):
        assert heading in readme
    assert "BN_PYTHON_PATH" in readme


def test_readme_documents_every_rejection_reason():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    for reason, meaning in REASONS:
        assert f"| `{reason}` | {meaning} |" in readme, reason


def test_readme_does_not_promise_removed_behaviour():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "Revert applied names" not in readme
    assert "Strings referenced from data only (pointer tables, structures) are ignored" not in readme
