"""Seeded fuzzing of every core parser and algorithm (deterministic: random.Random(42))."""

from __future__ import annotations

import fnmatch
import json
import os
import random
import re
import string
import time

import pytest

from magic_strings.core import classifiers
from magic_strings.core.bytereader import ByteReader
from magic_strings.core.callsites import is_function_text
from magic_strings.core.classifiers import (
    MAX_INPUT_CHARS,
    MAX_SIGNATURE_CHARS,
    Classification,
    Kind,
    classify_all,
    classify_string,
)
from magic_strings.core.config import options_from_values
from magic_strings.core.engine import plan_names
from magic_strings.core.errors import ParseError
from magic_strings.core.journal import Journal, JournalEntry, dump_journal, parse_journal
from magic_strings.core.logfuncs import DEFAULT_LOG_MATCHER, build_log_matcher, glob_match, normalize_symbol_name
from magic_strings.core.models import FunctionRecord, NamingOptions, StringRecord
from magic_strings.core.report import render_function_report, render_plan_report
from magic_strings.core.resolver import resolve
from magic_strings.core.sanitizer import (
    MAX_NAME_LENGTH,
    is_objc_method_name,
    is_placeholder_name,
    is_valid_c_identifier,
    is_valid_function_name,
    sanitize_name,
    sanitize_qualified_name,
)
from magic_strings.core.scorer import score_candidate
from magic_strings.core.textdecode import ENCODINGS, decode_c_string

SEED = 42
ITERATIONS = 2000

QNAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*")
DTOR_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*::~[A-Za-z_][A-Za-z0-9_]*")
ALPHABET = (
    string.ascii_letters
    + string.digits
    + "_:()[]<>{}*&,.;!?-+=/\\ \t\n'\"`%#@$~^|"
    + "\x00\x01\x1b\x7f\u00e9\u65e5\u202e\ufeff\U0001f600"
)
FRAGMENTS = [
    "assertion failed",
    "Assertion failed",
    "assert",
    "Assertion `",
    "' failed.",
    ": ",
    ":",
    "::",
    "()",
    "(int)",
    "(void)",
    ", function ",
    ", file ",
    " in ",
    " failed in ",
    "[",
    "]",
    "/src/",
    ".c",
    ".cpp",
    "\\",
    "C:\\",
    "operator",
    "~",
    "<T>",
    " [with T = int]",
    "parse_header",
    "read_block",
    "Net::Socket::connect",
    "sub_401000",
    "ERROR: ",
    "<3>",
    "\x013",
    "static ",
    "virtual ",
    "void ",
    "int ",
    "__cdecl ",
    " const",
    "&&",
    "%s",
    "%d",
    "http://",
    "(anonymous namespace)::",
    " failed",
    " returned ",
    "Usage",
    "error",
]
SEED_CORPUS = [
    "assertion failed: parse_header",
    "Assertion failed: (n > 0), function parse_header, file a.c, line 9.",
    "prog: a.c:12: parse_header: Assertion `n > 0' failed.",
    "parse_header: assertion 'x' failed",
    "ASSERT(len > 0) failed in parse_header: oops",
    "parse_header: bad magic",
    "parse_header(): bad magic",
    "read_block(%u): short read",
    "[parse_header] bad magic",
    "ERROR: parse_header: bad",
    "Net::Socket::connect",
    "virtual bool Net::Socket::connect(int)",
    "void Foo<T>::bar() [with T = int]",
    "public: virtual void __thiscall Foo::Bar::baz(void)",
    "int parse_header(const char *)",
    "/src/net/parser.c",
    "C:\\src\\http-parser.cpp",
    "parse_header",
]


def random_text(rng: random.Random, max_len: int = 160) -> str:
    pieces = []
    for _ in range(rng.randint(0, 12)):
        if rng.random() < 0.55:
            pieces.append(rng.choice(FRAGMENTS))
        else:
            pieces.append("".join(rng.choice(ALPHABET) for _ in range(rng.randint(0, 8))))
    return "".join(pieces)[:max_len]


def mutate(rng: random.Random, text: str) -> str:
    chars = list(text)
    for _ in range(rng.randint(1, 4)):
        operation = rng.randrange(5)
        position = rng.randint(0, len(chars))
        if operation == 0:
            chars.insert(position, rng.choice(ALPHABET))
        elif operation == 1 and chars:
            del chars[min(position, len(chars) - 1)]
        elif operation == 2 and chars:
            chars[min(position, len(chars) - 1)] = rng.choice(ALPHABET)
        elif operation == 3:
            chars[position:position] = list(rng.choice(FRAGMENTS))
        elif chars:
            start = rng.randint(0, len(chars) - 1)
            chars[position:position] = chars[start : start + rng.randint(1, 6)]
    return "".join(chars)


def check_classification(result: object) -> None:
    if result is None:
        return
    assert isinstance(result, Classification)
    assert isinstance(result.kind, Kind)
    assert 0.0 < result.confidence <= 1.0
    name = result.extracted_name
    # A qualified name, possibly ending in a destructor, or an Objective-C method name.
    assert QNAME_RE.fullmatch(name) or DTOR_RE.fullmatch(name) or is_objc_method_name(name), result


def test_fuzz_classify_string():
    rng = random.Random(SEED)
    for iteration in range(ITERATIONS * 2):
        if iteration % 2:
            text = mutate(rng, rng.choice(SEED_CORPUS))
        else:
            text = random_text(rng)
        first = classify_string(text)
        check_classification(first)
        assert classify_string(text) == first  # deterministic
        check_classification(classify_string(text, complete=False))
        if first is not None:
            check_classification(classify_string(text, kinds={first.kind}))


PATHOLOGICAL = [
    "a::" * 1365,
    "a" * 4096 + "!",
    "(" * 4096,
    ")" * 4096,
    "<" * 2000 + ">" * 2000,
    ">" * 4000,
    "assertion " * 409,
    "assertion failed: " + "a" * 4000 + " x",
    "assertion failed in " + "a::" * 1300,
    " " * 4000 + "x",
    "[" + "a" * 4090,
    "a(" * 2000,
    "x: " * 1365,
    "Assertion failed: (" + "x" * 3000 + "), function",
    "Assertion failed:" + ", function " * 300,
    "/" * 4096,
    "\\" * 4096,
    "a/" * 2047 + ".c",
    "a::b" * 1000 + "(" + "int," * 200 + ")",
    "\t" * 4096,
    "ERROR:" * 680,
    "[ERROR]" * 580,
    ": Assertion `" * 300,
    "a: assertion '" * 290,
    "void " * 800 + "Foo::bar()",
    "Foo<" * 1000 + ">" * 1000 + "::bar()",
    "(" * 2000 + ")" * 2000,
    "a" * 70 + "::" + "b" * 70,
    "x" * MAX_INPUT_CHARS * 4,
    # Conversion-operator declarator runs that no "(" follows (once exponential backtracking).
    "Foo::operator int" + "&" * 40 + " x(",
    "Foo::operator int" + "&" * 490 + " x(",
    "Foo::operator int" + "&" * 495,
    "Foo::operator int" + "& " * 240 + "x(",
    "Foo::operator int" + " &" * 240 + " x(",
    "Foo::operator x" + "const" * 95 + " y(",
    "Foo::operator int" + "*&&const" * 60 + " y(",
]


@pytest.mark.parametrize("index", range(len(PATHOLOGICAL)))
def test_pathological_inputs_are_fast(index):
    text = PATHOLOGICAL[index]
    start = time.perf_counter()
    for complete in (True, False):
        check_classification(classify_string(text, complete=complete))
    elapsed = time.perf_counter() - start
    if os.environ.get("MAGIC_STRINGS_PERF"):
        assert elapsed < 30.0  # generous: catches algorithmic blowups, not runner load


# Conversion operators with long declarator runs. Random byte mutation almost never
# builds a long "&" run, so these are built from tokens on purpose.
OPERATOR_SCOPES = ["Foo", "ns::Foo", "a::b::Widget", "Foo<int>", "std::vector<T>"]
OPERATOR_TYPES = ["int", "Bar", "const char", "ns::Bar", "std::string", "volatile int", "T"]
OPERATOR_TOKENS = ["&", "&&", " ", "\t", "*", "const"]
OPERATOR_AMPERSANDS = ["&", "&&"]
OPERATOR_TAILS = ["", " x(", "(", ")", " const", "()", "() const"]
#: CPU seconds per input (process time, so parallel load does not count).
OPERATOR_CPU_BOUND = 5.0


def operator_text(rng: random.Random) -> str:
    head = rng.choice(OPERATOR_SCOPES) + "::operator " + rng.choice(OPERATOR_TYPES)
    tail = rng.choice(OPERATOR_TAILS)
    tokens = OPERATOR_TOKENS if rng.random() < 0.5 else OPERATOR_AMPERSANDS
    longest = max(len(token) for token in tokens)
    budget = rng.randint(0, MAX_SIGNATURE_CHARS - len(head) - len(tail) - longest + 1)
    run: list[str] = []
    size = 0
    while size < budget:
        token = rng.choice(tokens)
        run.append(token)
        size += len(token)
    return head + "".join(run) + tail


def test_fuzz_conversion_operator_runs():
    rng = random.Random(SEED)
    # Fewest "&" first: the splits a backtracking loop could try grow with the "&"
    # count, so a regression trips the CPU bound on a short run instead of hanging.
    texts = sorted((operator_text(rng) for _ in range(ITERATIONS)), key=lambda text: (text.count("&"), text))
    longest_run = 0
    for text in texts:
        assert len(text) <= MAX_SIGNATURE_CHARS  # reaches the C++ classifier
        longest_run = max(longest_run, max(len(run) for run in re.split(r"[^&]", text)))
        start = time.process_time()
        first = classify_string(text)
        check_classification(first)
        assert classify_string(text) == first
        check_classification(classify_string(text, complete=False))
        for item in classify_all(text):
            check_classification(item)
        assert is_function_text(text) in (True, False)
        elapsed = time.process_time() - start
        if os.environ.get("MAGIC_STRINGS_PERF"):
            assert elapsed < OPERATOR_CPU_BOUND, text
    assert longest_run >= 400  # the generator really produced the dangerous shape


# The conversion pattern before the backtracking fix ("&{1,2}" inside the loop), kept
# as an oracle. It is exponential in the length of a "&" run, so it only sees short runs.
PREVIOUS_CONVERSION_RE = re.compile(
    r"((?:(?:const|volatile)[ \t]+)*[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*(?:<[^()<>]{0,80}>)?"
    r"(?:[ \t]*(?:\*|&{1,2}|const))*)[ \t]*(?=\()"
)
CONVERSION_PIECES = ["const", "volatile", " ", "\t", "&", "&&", "*", "Foo", "::", "Bar", "<int>", "<", ">", "(", ")", "x", "1"]
CONVERSION_HEADS = ["Foo", "const Foo", "volatile const Bar", "ns::Bar", "Foo<int>", "x", "1x", "const", ""]
CONVERSION_DECLARATORS = ["&", "&&", "*", " ", "\t", "const", "x"]
CONVERSION_ENDS = ["(", " \t(", "()", "", ")", " x(", "&"]
MAX_ORACLE_AMPERSANDS = 14


def oracle_text(rng: random.Random, structured: bool) -> str:
    if not structured:
        return "".join(rng.choice(CONVERSION_PIECES) for _ in range(rng.randint(0, 14)))
    run = "".join(rng.choice(CONVERSION_DECLARATORS) for _ in range(rng.randint(0, 10)))
    return rng.choice(CONVERSION_HEADS) + run + rng.choice(CONVERSION_ENDS)


def test_conversion_pattern_matches_previous_language():
    rng = random.Random(SEED)
    matched = 0
    for iteration in range(ITERATIONS * 2):
        text = oracle_text(rng, structured=iteration % 2 == 0)
        if text.count("&") > MAX_ORACLE_AMPERSANDS:
            continue
        new = classifiers._OPERATOR_CONVERSION_RE.match(text)
        old = PREVIOUS_CONVERSION_RE.match(text)
        assert (new is None) == (old is None), text
        if new is not None and old is not None:
            assert (new.span(), new.span(1), new.group(1)) == (old.span(), old.span(1), old.group(1)), text
            matched += 1
    assert matched >= 300  # the comparison covered real matches, not only misses


def test_fuzz_sanitizers():
    rng = random.Random(SEED)
    for iteration in range(ITERATIONS):
        text = random_text(rng, 200) if iteration % 3 else "".join(rng.choice(ALPHABET) for _ in range(rng.randint(0, 120)))
        name = sanitize_name(text)
        assert len(name) <= MAX_NAME_LENGTH
        assert name == "" or is_valid_c_identifier(name)
        assert sanitize_name(name) == name
        for keep in (True, False):
            qualified = sanitize_qualified_name(text, keep_scope=keep)
            assert qualified == "" or is_valid_function_name(qualified), (text, qualified)
            if not keep:
                assert "::" not in qualified


def random_refs(rng: random.Random) -> object:
    pool = [0x1000, 0x2000, 0x3000, -1, True, 1.5, "x", None, 1 << 64]
    choice = rng.randrange(6)
    if choice == 0:
        return rng.choice([None, "abc", 5, [], [(1, 2)]])
    refs = {}
    for _ in range(rng.randint(0, 5)):
        key = rng.choice([0x9000, 0x9100, 0x9200, -5, "k", True, 0x9300])
        value = rng.choice([[rng.choice(pool) for _ in range(rng.randint(0, 4))], "abc", None, 7, (0x1000,)])
        refs[key] = value
    return refs


def test_fuzz_score_candidate():
    rng = random.Random(SEED)
    for _ in range(ITERATIONS):
        name = rng.choice(["parse_header", "x", "", None, "a b", "Net::x", "socket", 5, "1abc"])
        func = rng.choice([0x1000, 0x2000, -1, True, None, 1 << 64])
        confidence = rng.choice(
            [rng.random(), float("nan"), float("inf"), -1, 10**400, "x", {0x9000: rng.random(), 0x9100: "bad"}]
        )
        kinds = rng.choice([None, {0x9000: Kind.IDENTIFIER, 0x9100: Kind.LOG_PREFIX}, "x", {0x9000: "bad"}])
        logged = rng.choice([(), [0x9000], {0x9100, 0x9200}, "abc", None, 5])
        score = score_candidate(name, func, random_refs(rng), confidence=confidence, kinds=kinds, log_param_strings=logged)  # type: ignore[arg-type]
        assert isinstance(score, float) and 0.0 <= score <= 1.0


def test_fuzz_resolve():
    rng = random.Random(SEED)
    names = ["alpha", "beta", "gamma", "Net::x", "sub_1", "1bad", "", "main", "printf", "delta_x"]
    for iteration in range(ITERATIONS):
        candidates: list[object] = []
        for _ in range(rng.randint(0, 25)):
            if rng.random() < 0.1:
                candidates.append(rng.choice([None, "x", (1, 2), (1, "a", "b"), (-1, "a", 0.5)]))
            else:
                candidates.append(
                    (rng.choice([0x10, 0x20, 0x30, 0x40]), rng.choice(names), rng.choice([0.2, 0.5, 0.6, 0.8, 1.0]))
                )
        existing = {0x40: rng.choice(["main", "sub_40"])}
        threshold = rng.choice([0.0, 0.5, 0.7])
        result = resolve(candidates, existing, threshold=threshold, reserved_names={"printf"})  # type: ignore[arg-type]
        assigned_names = [action.new_name for action in result.actions]
        assigned_addresses = [action.address for action in result.actions]
        assert len(set(assigned_names)) == len(assigned_names)
        assert len(set(assigned_addresses)) == len(assigned_addresses)
        for action in result.actions:
            assert action.score >= threshold
            assert is_valid_function_name(action.new_name) and not is_placeholder_name(action.new_name)
            assert action.new_name != "printf" and action.new_name != existing[0x40]
            if action.address == 0x40:
                assert existing[0x40] == "sub_40"
        if iteration % 10 == 0:
            shuffled = list(candidates)
            rng.shuffle(shuffled)
            assert resolve(shuffled, existing, threshold=threshold, reserved_names={"printf"}).actions == result.actions  # type: ignore[arg-type]


def test_fuzz_decode_c_string():
    rng = random.Random(SEED)
    for iteration in range(ITERATIONS * 2):
        size = rng.randint(0, 64)
        if iteration % 3 == 0:
            raw = bytes(rng.randrange(256) for _ in range(size))
        elif iteration % 3 == 1:
            raw = bytes(rng.choice([0, 0x41, 0xD8, 0xDC, 0xC3, 0xFF, 0xFE, 0x80, 0x10]) for _ in range(size))
        else:
            raw = random_text(rng, 40).encode(rng.choice(["utf-8", "utf-16-le", "utf-16-be", "utf-32-le"]), "surrogatepass")
        encoding = rng.choice(ENCODINGS)
        max_chars = rng.randint(1, 80)
        for strict in (True, False):
            try:
                result = decode_c_string(raw, encoding, max_chars=max_chars, strict=strict)
            except ParseError:
                assert strict
                continue
            assert "\x00" not in result.text
            assert len(result.text) <= max_chars
            if result.terminated:
                assert result.complete or len(result.text) == max_chars


def test_fuzz_byte_reader():
    rng = random.Random(SEED)
    for _ in range(ITERATIONS):
        reader = ByteReader(bytes(rng.randrange(256) for _ in range(rng.randint(0, 32))))
        for _ in range(rng.randint(1, 12)):
            operation = rng.randrange(9)
            argument = rng.choice([0, 1, 2, 3, 4, 7, 8, 40, -1, 2.5, True])
            try:
                if operation == 0:
                    reader.read(argument)  # type: ignore[arg-type]
                elif operation == 1:
                    reader.peek(argument)  # type: ignore[arg-type]
                elif operation == 2:
                    reader.skip(argument)  # type: ignore[arg-type]
                elif operation == 3:
                    reader.seek(argument)  # type: ignore[arg-type]
                elif operation == 4:
                    reader.u16(rng.random() < 0.5)
                elif operation == 5:
                    reader.u32(rng.random() < 0.5)
                elif operation == 6:
                    reader.u64()
                elif operation == 7:
                    reader.u8()
                else:
                    reader.read_units_until_zero(rng.choice([1, 2, 4, 3]), argument)  # type: ignore[arg-type]
            except ParseError:
                pass
            assert 0 <= reader.offset <= reader.size


def random_entry(rng: random.Random, run: int) -> JournalEntry:
    new = rng.choice(["parse_header", "Net::Socket::connect", "a" * 64, "x_" + str(rng.randrange(1000))])
    old = rng.choice(["sub_401000", "\u65e5\u672c", 'quote"back\\slash', "o" * rng.randint(1, 50), "\n\t"])
    comment = rng.choice(["", "Magic Strings: named", "\u202e\x00\x1f", "c" * rng.randint(0, 100)])
    return JournalEntry(rng.randrange(1 << 64), old, new, rng.random(), run, comment)


def test_fuzz_journal_round_trip():
    rng = random.Random(SEED)
    for _ in range(ITERATIONS):
        journal = Journal(tuple(random_entry(rng, rng.randint(1, 5)) for _ in range(rng.randint(0, 6))))
        text = dump_journal(journal)
        assert parse_journal(text) == journal
        assert dump_journal(parse_journal(text)) == text


def test_fuzz_parse_journal():
    rng = random.Random(SEED)
    valid = dump_journal(Journal(tuple(random_entry(rng, 1) for _ in range(3))))
    structured = json.loads(valid)
    for iteration in range(ITERATIONS * 2):
        kind = iteration % 4
        if kind == 0:
            data: object = mutate(rng, valid)
        elif kind == 1:
            data = bytes(rng.randrange(256) for _ in range(rng.randint(0, 80)))
        elif kind == 2:
            document = json.loads(json.dumps(structured))
            entry = rng.choice(document["entries"])
            key = rng.choice(list(entry))
            entry[key] = rng.choice([None, -1, 0, 1.5, "x", "0x" + "f" * 17, [], {}, True, "sub_1", 2**31, "a" * 70])
            if rng.random() < 0.3:
                document[rng.choice(["format", "version", "entries", "extra"])] = rng.choice([1, "x", None, []])
            data = json.dumps(document)
        else:
            data = valid[: rng.randint(0, len(valid))]
        try:
            parsed = parse_journal(data)  # type: ignore[arg-type]
        except ParseError:
            continue
        assert isinstance(parsed, Journal)
        assert parse_journal(dump_journal(parsed)) == parsed


def test_fuzz_plan_and_reports():
    rng = random.Random(SEED)
    functions = [0x1000, 0x2000, 0x3000, 0x4000]
    for iteration in range(ITERATIONS):
        strings = []
        for index in range(rng.randint(0, 6)):
            refs = tuple(rng.sample(functions, rng.randint(0, 3)))
            logs = tuple(f for f in refs if rng.random() < 0.3)
            text = mutate(rng, rng.choice(SEED_CORPUS)) if rng.random() < 0.6 else random_text(rng)
            strings.append(StringRecord(0x9000 + index, text, refs, logs, rng.random() < 0.9))
        records = [FunctionRecord(f, rng.choice([f"sub_{f:x}", "main", "<b>x</b>"]), rng.random() < 0.8) for f in functions]
        options = NamingOptions(threshold=rng.choice([0.0, 0.3, 0.5]), keep_scope=rng.random() < 0.5)
        plan = plan_names(strings, records, options, reserved_names={"printf"})
        names = [action.new_name for action in plan.actions]
        assert len(names) == len(set(names))
        for action in plan.actions:
            assert action.score >= options.threshold and is_valid_function_name(action.new_name)
            record = next(r for r in records if r.address == action.address)
            assert record.auto and is_placeholder_name(record.name)
        if iteration % 4 == 0:
            markdown, text = render_plan_report(plan, view_name="<v>", threshold=options.threshold)
            assert "<" not in markdown and "](" not in markdown and isinstance(text, str)
            address = rng.choice(functions)
            markdown, text = render_function_report(plan, address, current_name="<x>")
            assert "<" not in markdown and isinstance(text, str)


def test_fuzz_glob_match_against_fnmatch():
    rng = random.Random(SEED)
    for _ in range(ITERATIONS):
        pattern = "".join(rng.choice("ab*?") for _ in range(rng.randint(0, 6)))
        text = "".join(rng.choice("ab") for _ in range(rng.randint(0, 8)))
        assert glob_match(pattern, text) == fnmatch.fnmatchcase(text, pattern), (pattern, text)


def test_fuzz_log_matcher():
    rng = random.Random(SEED)
    matcher, _ = build_log_matcher(["my_*", "Exact_Name", "a?c"])
    for _ in range(ITERATIONS):
        name = random_text(rng, 60) if rng.random() < 0.8 else rng.choice([None, 5, b"x", "", "@", "@@"])
        assert isinstance(normalize_symbol_name(name), str)
        assert DEFAULT_LOG_MATCHER(name) in (True, False)
        assert matcher(name) in (True, False)


def test_fuzz_options_from_values():
    rng = random.Random(SEED)
    values = [None, True, False, 0, 1, -5, 0.5, 1e309, float("nan"), "x", [], ["ASSERT", 3], {"a": 1}, 10**400, 2.5]
    keys = ["threshold", "kinds", "keep_scope", "detect_log_calls", "extra_log_functions", "add_comments", "max_strings", "max_string_length"]
    for _ in range(ITERATIONS):
        arguments = {key: rng.choice(values) for key in keys if rng.random() < 0.7}
        options, warnings = options_from_values(**arguments)
        assert isinstance(options, NamingOptions) and all(isinstance(item, str) for item in warnings)
