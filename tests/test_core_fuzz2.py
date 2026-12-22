"""Seeded fuzzing of the classifier forms, call-site analysis and diagnostics added later (random.Random(42))."""

from __future__ import annotations

import os
import random
import time

import pytest
from test_core_fuzz import ALPHABET, ITERATIONS, SEED, check_classification, mutate

from magic_strings.core.callsites import ROLES, CallSite, analyze_calls, format_name_slots
from magic_strings.core.classifiers import classify_all, classify_string, rejection_reason
from magic_strings.core.engine import classify_all_for_naming, diagnose_string
from magic_strings.core.models import NamingOptions
from magic_strings.core.sanitizer import is_valid_function_name

FRAGMENTS = [
    "~",
    "::~",
    "operator",
    "==",
    "()",
    "[]",
    "<lambda_1>",
    "<lambda(int)>",
    "(anonymous class)",
    "(lambda at a.cpp:1:2)",
    "{lambda(int)#3}",
    " [T = int]",
    " [with T = int]",
    "-[",
    "+[",
    "Foo",
    " bar:",
    "baz:",
    "]",
    "_block_invoke",
    "__30",
    "(data:)",
    "!",
    "-->",
    "<--",
    "Entering ",
    " - ",
    " in function ",
    "Error in ",
    "%s:",
    "%d:",
    "%*d",
    "%2$s",
    "ERR: ",
    "`anonymous-namespace'::",
    "<int>",
    "Foo<int>::bar",
    "parse_header",
    ": ",
    "virtual ",
    "auto ",
    " const",
    "Header ",
    "mydrv: ",
    "[mydrv] ",
]
SEEDS = [
    "void Foo<int>::bar() [T = int]",
    "bool Foo::operator==(const Foo &) const",
    "auto Foo::bar()::(anonymous class)::operator()() const",
    "Foo::bar::<lambda_1>::operator ()",
    "virtual Foo::~Foo()",
    "-[Foo bar:baz:]",
    "__30-[Foo bar:]_block_invoke_2",
    "parseHeader(data:)",
    "MyDrv!DispatchCreate: Irp %p",
    "--> DriverEntry",
    "Entering parse_header",
    "mydrv: parse_header: bad magic",
    "%s: parse_header:%d: bad",
    "Foo<int>::bar: bad",
    "Header parse_header(Buffer)",
]


def random_text(rng: random.Random, max_len: int = 160) -> str:
    pieces = []
    for _ in range(rng.randint(0, 12)):
        if rng.random() < 0.6:
            pieces.append(rng.choice(FRAGMENTS))
        else:
            pieces.append("".join(rng.choice(ALPHABET) for _ in range(rng.randint(0, 6))))
    return "".join(pieces)[:max_len]


def test_fuzz_classify_all_and_naming():
    rng = random.Random(SEED)
    options = NamingOptions(max_name_length=32)
    for iteration in range(ITERATIONS * 2):
        text = mutate(rng, rng.choice(SEEDS)) if iteration % 2 else random_text(rng)
        found = classify_all(text)
        best = classify_string(text)
        assert (found[0] if found else None) == best
        for item in found:
            check_classification(item)
        assert len({item.extracted_name for item in found}) == len(found)
        for _classification, name, full in classify_all_for_naming(text, options):
            assert is_valid_function_name(name) and len(name) <= 32, (text, name)
            assert full == "" or is_valid_function_name(full)
        reason = rejection_reason(text)
        assert (reason == "") is (best is not None)
        assert isinstance(diagnose_string(text, options), str)


def test_fuzz_format_name_slots():
    rng = random.Random(SEED)
    for _ in range(ITERATIONS):
        text = random_text(rng)
        slots = format_name_slots(text)
        assert len(slots) == len(set(slots)) and all(0 <= slot < 1000 for slot in slots)


def test_fuzz_analyze_calls():
    rng = random.Random(SEED)
    roles = {role for role, _text in ROLES}
    texts = {0x100 + index * 0x10: random_text(rng, 40) for index in range(40)}
    texts.update({0x900: "parse_header", 0x910: "%s: bad magic", 0x920: "is_ready"})
    pointers = list(texts) + [None, 1, 5, 0x5555]
    names = ["printf", "__assert_fail", "sub_9000", "log_error", "debug_dump", "", "g_return_if_fail_warning"]
    for _ in range(ITERATIONS):
        sites = []
        for _ in range(rng.randint(0, 40)):
            callee = rng.choice([None, 0x9000, 0x9100, 0x9200])
            sites.append(
                CallSite(
                    rng.choice([0x1000, 0x2000, 0x3000, 0x4000, 0x5000]),
                    rng.randrange(1 << 20),
                    callee,
                    tuple(rng.sample(names, rng.randint(0, 2))),
                    tuple(rng.choice(pointers) for _ in range(rng.randint(0, 6))),
                )
            )
        analysis = analyze_calls(sites, texts, infer=rng.random() < 0.8)
        assert set(analysis.roles.values()) <= roles
        assert all(string in texts for _function, string in analysis.roles)
        assert analysis.sites_examined == len(sites)
        for logger in analysis.inferred:
            assert logger.callers >= 1 and (logger.name_arg is not None or logger.format_arg is not None)


PATHOLOGICAL = [
    "operator" * 500,
    "::~" * 1000,
    "<lambda_1>::" * 300,
    "(lambda at " * 300,
    "[T = " * 500 + "]" * 500,
    "-[" + "a:" * 2000 + "]",
    "__" + "9" * 4000,
    "-->" * 1300,
    "Entering " * 400,
    "a - " * 1000,
    "in function " * 300,
    "a: " * 1365,
    "%s: " * 1000,
    "x!" * 2000,
    "Foo<" * 500 + "int" + ">" * 500 + "::bar: x",
    "`anonymous-namespace'::" * 150,
    "operator " + " " * 4000 + "x",
]


@pytest.mark.parametrize("index", range(len(PATHOLOGICAL)))
def test_new_forms_are_fast_on_pathological_inputs(index):
    text = PATHOLOGICAL[index]
    start = time.perf_counter()
    for complete in (True, False):
        for item in classify_all(text, complete=complete):
            check_classification(item)
    format_name_slots(text)
    rejection_reason(text)
    elapsed = time.perf_counter() - start
    if os.environ.get("MAGIC_STRINGS_PERF"):
        assert elapsed < 30.0  # generous: catches algorithmic blowups, not runner load
