"""No elapsed-time assertion runs in the default suite: every clock compare is gated by MAGIC_STRINGS_PERF."""

from __future__ import annotations

import ast
import pathlib

TESTS = pathlib.Path(__file__).resolve().parent
CLOCKS = {"perf_counter", "process_time", "monotonic", "time", "perf_counter_ns", "process_time_ns", "monotonic_ns"}
GATE = "MAGIC_STRINGS_PERF"


def _is_clock_call(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    return (
        isinstance(func, ast.Attribute)
        and func.attr in CLOCKS
        and isinstance(func.value, ast.Name)
        and func.value.id == "time"
    )


def _uses_clock(node: ast.AST, clock_names: set[str]) -> bool:
    return any(
        _is_clock_call(child) or (isinstance(child, ast.Name) and child.id in clock_names) for child in ast.walk(node)
    )


def _clock_names(tree: ast.AST) -> set[str]:
    """Names assigned from a clock reading (``start``, ``elapsed``), followed to a fixed point."""
    names: set[str] = set()
    while True:
        before = len(names)
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and _uses_clock(node.value, names):
                names.update(target.id for target in node.targets if isinstance(target, ast.Name))
            elif isinstance(node, ast.AnnAssign) and node.value is not None and _uses_clock(node.value, names):
                if isinstance(node.target, ast.Name):
                    names.add(node.target.id)
        if len(names) == before:
            return names


def ungated_clock_asserts(source: str) -> list[int]:
    """Line numbers of asserts comparing a clock reading that are not inside an ``if`` on the gate."""
    tree = ast.parse(source)
    clock_names = _clock_names(tree)
    found: list[int] = []

    def visit(node: ast.AST, gated: bool) -> None:
        if isinstance(node, ast.If) and GATE in ast.unparse(node.test):
            for child in node.body:
                visit(child, True)
            for child in node.orelse:
                visit(child, gated)
            return
        if isinstance(node, ast.Assert) and not gated:
            for compare in ast.walk(node.test):
                if isinstance(compare, ast.Compare) and _uses_clock(compare, clock_names):
                    found.append(node.lineno)
                    break
        for child in ast.iter_child_nodes(node):
            visit(child, gated)

    visit(tree, False)
    return found


def test_detector_flags_ungated_and_accepts_gated_compares():
    ungated = (
        "import time\n"
        "start = time.perf_counter()\n"
        "assert time.perf_counter() - start < 30.0\n"
        "elapsed = time.process_time() - start\n"
        "assert elapsed < 5.0\n"
    )
    assert ungated_clock_asserts(ungated) == [3, 5]
    gated = (
        "import os, time\n"
        "start = time.perf_counter()\n"
        "elapsed = time.perf_counter() - start\n"
        f"if os.environ.get({GATE!r}):\n"
        "    assert elapsed < 30.0\n"
        "assert start == start or True\n"
    )
    # The last assert compares a clock name too, but outside the gate: flagged.
    assert ungated_clock_asserts(gated) == [6]
    assert ungated_clock_asserts(gated.replace("assert start == start or True\n", "assert 1 < 2\n")) == []


def test_no_elapsed_time_assertion_runs_by_default():
    offenders = []
    for path in sorted(TESTS.glob("*.py")):
        if path.name == pathlib.Path(__file__).name:
            continue
        for line in ungated_clock_asserts(path.read_text(encoding="utf-8")):
            offenders.append(f"{path.name}:{line}")
    assert offenders == []
