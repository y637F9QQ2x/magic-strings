"""NamingPlan lookups: indexed, but with the answers of a scan in order."""

from __future__ import annotations

import os
import random
import time
from dataclasses import replace
from typing import Optional

from magic_strings.core.classifiers import Kind
from magic_strings.core.models import Candidate, Evidence, NamingPlan
from magic_strings.core.report import render_function_report, render_plan_report
from magic_strings.core.resolver import Rejection, RenameAction

# --------------------------------------------------------------------------
# Reference: the linear scans the indexes replace
# --------------------------------------------------------------------------


def ref_name_of(plan: NamingPlan, address: Optional[int]) -> str:
    if address is None:
        return ""
    for start, name in plan.function_names:
        if start == address:
            return name
    for action in plan.actions:
        if action.address == address and action.old_name is not None:
            return action.old_name
    return ""


def ref_action_for(plan: NamingPlan, address: int) -> Optional[RenameAction]:
    for action in plan.actions:
        if action.address == address:
            return action
    return None


def ref_candidates_for(plan: NamingPlan, address: int) -> tuple[Candidate, ...]:
    found = [candidate for candidate in plan.candidates if candidate.address == address]
    found.sort(key=lambda candidate: (-candidate.score, candidate.name))
    return tuple(found)


def ref_candidate(plan: NamingPlan, address: int, name: str) -> Optional[Candidate]:
    for candidate in plan.candidates:
        if candidate.address == address and candidate.name == name:
            return candidate
    return None


def ref_rejections_for(plan: NamingPlan, address: Optional[int]) -> tuple[Rejection, ...]:
    return tuple(item for item in plan.rejected if item.address == address)


def ref_renamed_name(plan: NamingPlan, address: Optional[int]) -> Optional[str]:
    return dict(plan.renamed).get(address)  # type: ignore[arg-type]


NAMES = ["alpha", "beta", "gamma", "delta", "parse_header"]


def evidence(rng: random.Random) -> tuple[Evidence, ...]:
    return tuple(
        Evidence(0x9000 + rng.randrange(64) * 16, "x", Kind.IDENTIFIER, 0.5, False, 1) for _ in range(rng.randint(0, 2))
    )


def random_plan(rng: random.Random) -> NamingPlan:
    addresses = [0x1000 + index * 0x100 for index in range(12)]
    # Duplicate (address, name) candidates and actions on purpose: the first one must win.
    candidates = tuple(
        Candidate(rng.choice(addresses), rng.choice(NAMES), rng.choice([0.2, 0.5, 0.5, 0.9]), evidence(rng))
        for _ in range(rng.randint(0, 40))
    )
    actions = tuple(
        RenameAction(rng.choice(addresses), rng.choice(NAMES), rng.random(), rng.choice([None, "sub_1", "sub_2"]))
        for _ in range(rng.randint(0, 12))
    )
    rejected = tuple(
        Rejection(rng.choice(addresses + [None]), rng.choice(NAMES), rng.random(), rng.choice(["conflict", "tie"]))
        for _ in range(rng.randint(0, 20))
    )
    function_names = tuple((rng.choice(addresses), rng.choice(["sub_a", "sub_b", "main"])) for _ in range(rng.randint(0, 8)))
    renamed = tuple((rng.choice(addresses), rng.choice(NAMES)) for _ in range(rng.randint(0, 6)))
    return NamingPlan(actions, candidates, rejected, function_names=function_names, renamed=renamed)


def check_against_reference(plan: NamingPlan) -> None:
    probes = [0x1000 + index * 0x100 for index in range(13)] + [None, 0x7777]
    for address in probes:
        assert plan.name_of(address) == ref_name_of(plan, address)
        assert plan.rejections_for(address) == ref_rejections_for(plan, address)  # type: ignore[arg-type]
        assert plan.renamed_name(address) == ref_renamed_name(plan, address)
        if address is None:
            continue
        assert plan.action_for(address) is ref_action_for(plan, address)
        assert plan.candidates_for(address) == ref_candidates_for(plan, address)
        for name in NAMES + ["missing"]:
            assert plan.candidate(address, name) is ref_candidate(plan, address, name)


def test_lookups_match_a_scan_in_order():
    rng = random.Random(42)
    for _ in range(300):
        plan = random_plan(rng)
        check_against_reference(plan)
        check_against_reference(plan)  # the second time from the built indexes


def test_lookups_of_odd_keys_find_nothing():
    plan = random_plan(random.Random(7))
    unhashable = [0x1000]
    assert plan.name_of(unhashable) == "" and plan.action_for(unhashable) is None  # type: ignore[arg-type]
    assert plan.candidates_for(unhashable) == () and plan.candidate(unhashable, "alpha") is None  # type: ignore[arg-type]
    assert plan.rejections_for(unhashable) == () and plan.renamed_name(unhashable) is None  # type: ignore[arg-type]


def test_indexes_are_not_part_of_the_plan_value():
    rng = random.Random(3)
    plan = random_plan(rng)
    twin = replace(plan)
    check_against_reference(plan)  # builds the indexes of one copy only
    assert plan == twin and hash(plan) == hash(twin)
    assert repr(plan) == repr(twin)


def test_replace_and_after_renames_do_not_reuse_a_stale_index():
    first = RenameAction(0x1000, "parse_header", 0.9, "sub_1000")
    second = RenameAction(0x2000, "read_block", 0.8, "sub_2000")
    plan = NamingPlan(
        actions=(first, second),
        candidates=(Candidate(0x1000, "parse_header", 0.9, ()),),
        function_names=((0x1000, "sub_1000"), (0x2000, "sub_2000")),
    )
    assert plan.action_for(0x1000) is first and plan.name_of(0x1000) == "sub_1000"
    assert plan.renamed_name(0x1000) is None and plan.candidate(0x2000, "read_block") is None
    updated = plan.after_renames([first])
    assert updated.action_for(0x1000) is None and updated.action_for(0x2000) is second
    assert updated.name_of(0x1000) == "parse_header" and updated.renamed_name(0x1000) == "parse_header"
    again = updated.after_renames([second])
    assert again.renamed_name(0x2000) == "read_block" and again.action_for(0x2000) is None
    changed = replace(plan, candidates=(Candidate(0x2000, "read_block", 0.8, ()),))
    assert changed.candidate(0x2000, "read_block") is not None and changed.candidate(0x1000, "parse_header") is None
    assert changed.candidates_for(0x1000) == () and plan.candidates_for(0x1000) != ()
    # The original keeps its own answers.
    assert plan.action_for(0x1000) is first and plan.renamed_name(0x1000) is None


def test_large_plans_stay_linear():
    # 20,000 renames and 60,000 candidates: the old scans needed about 1e9 comparisons here.
    actions = tuple(RenameAction(0x100000 + index * 16, f"name_{index}", 0.9, f"sub_{0x100000 + index * 16:x}") for index in range(20_000))
    candidates = tuple(
        Candidate(0x100000 + (index // 3) * 16, f"name_{index // 3}" if index % 3 == 0 else f"other_{index}", 0.6, ())
        for index in range(60_000)
    )
    rejected = tuple(
        Rejection(0x100000 + index * 16, f"other_{index * 3 + 1}", 0.6, "competing-names") for index in range(5_000)
    )
    plan = NamingPlan(actions=actions, candidates=candidates, rejected=rejected)
    start = time.perf_counter()
    found = [plan.candidate(action.address, action.new_name) for action in plan.actions]
    assert all(candidate is not None and candidate.name == action.new_name for candidate, action in zip(found, actions))
    markdown, text = render_plan_report(plan, threshold=0.5)
    render_function_report(plan, actions[-1].address, current_name=actions[-1].old_name or "")
    assert "Renames (20000)" in text and markdown
    elapsed = time.perf_counter() - start
    if os.environ.get("MAGIC_STRINGS_PERF"):
        assert elapsed < 30.0  # generous: catches a quadratic regression, not runner load
