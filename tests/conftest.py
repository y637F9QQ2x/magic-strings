"""Test bootstrap: the fake Binary Ninja API must win over any installed copy.

This runs before any test module is imported: a real ``binaryninja`` that is
already imported is dropped from ``sys.modules`` and ``tests/fake_binaryninja``
goes to the front of ``sys.path``.
"""

from __future__ import annotations

import sys
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent
FAKE_BN_DIR = TESTS_DIR / "fake_binaryninja"

for _name in [name for name in sys.modules if name == "binaryninja" or name.startswith("binaryninja.")]:
    del sys.modules[_name]
for _path in (str(TESTS_DIR), str(REPO_ROOT), str(FAKE_BN_DIR)):
    while _path in sys.path:
        sys.path.remove(_path)
# Fake API first, then the repository root (the inner package is importable as
# ``magic_strings`` for the core tests), then the tests directory (helpers).
sys.path[0:0] = [str(FAKE_BN_DIR), str(REPO_ROOT), str(TESTS_DIR)]

import binaryninja  # noqa: E402  (must come after the sys.path change)
import pytest  # noqa: E402

if not getattr(binaryninja, "IS_FAKE_BINARYNINJA", False):  # pragma: no cover - environment guard
    raise RuntimeError(f"tests must run against the fake binaryninja, got {binaryninja.__file__}")


@pytest.fixture(autouse=True)
def fake_bn():
    """The fake API module, reset before and after every test."""
    binaryninja.reset_fake_state()
    yield binaryninja
    binaryninja.reset_fake_state()
