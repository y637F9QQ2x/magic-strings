# Magic Strings Namer

Names unnamed functions (`sub_401000`, `FUN_00401000`, ...) from the debug and log
strings they reference: assertion messages, log prefixes, C++ qualified names,
compiler-generated function signatures, Objective-C and Swift function names,
`__FILE__` paths and bare `__func__` identifiers. It also works in stripped
binaries, where the program's own logger is just another `sub_` function.

Every proposal comes with a score and the strings behind it. Nothing is renamed
until you confirm the apply command, all renames of a run form a single undo
step, and the extension keeps a journal so it can restore the old names later.

## Typical workflow

1. **Preview** (`Plugins > Magic Strings > Preview function names`). Nothing
   changes. The report lists the proposed renames, the best candidates that
   were not used and why, and the logging functions that were recognised.
   Every address in the report is a link: click it to go to the function.
2. **Apply** (`Plugins > Magic Strings > Apply function names`). If the
   settings and the functions have not changed since the preview, exactly the
   previewed renames are applied; otherwise the plan is computed again. You are
   asked to confirm the number of renames first, and the question says which
   plan it is: the previewed one, or a new one and why the preview was not
   reused (settings changed, functions added or removed, an applied rename
   undone) with the number of renames the preview proposed. The report lists
   what was renamed and, separately, what was skipped and why.
3. **Explain** a function that was not named (right-click it,
   `Magic Strings > Explain names for this function`): every candidate name,
   its score and evidence, and every string the function references with the
   reason it did or did not give a name (disabled kind, too many referencing
   functions, beyond the string limit, a message label, an assertion
   expression, ...). `Magic Strings > Apply name to this function` renames just
   that one function. Renaming keeps the plan: the applied rename is taken out
   of it, so going from function to function (Explain, Apply name, next
   function) plans the whole binary only once. Undoing a rename, adding or
   removing functions or changing a setting makes the next command plan again.
4. **Go back** with Edit > Undo (one step per apply), or later with
   `Restore names from the last apply` / `Restore all applied names`.

The journal of applied renames, the function comments and the tags are stored
in the analysis database: they persist only once you save the `.bndb`.

## Commands

All commands are under **Plugins > Magic Strings** (the function commands also
in the function's context menu). The heavy ones run as cancellable background
tasks with progress in the status bar; a command is unavailable while another
Magic Strings command runs on the same binary.

| Command | What it does |
|---|---|
| `Magic Strings > Preview function names` | Shows the proposed renames, the candidates that were not used and why, and the recognised logging functions. Changes nothing. |
| `Magic Strings > Apply function names` | Asks for confirmation, then renames the functions (one undo step), adds a function comment and a `Magic Strings` tag naming the source string, records the renames in the journal and shows what was renamed and what was skipped. |
| `Magic Strings > Apply name to this function` | Renames only the selected function, if a name qualifies for it; otherwise says why not. |
| `Magic Strings > Explain names for this function` | For the selected function: every candidate name, its score, why it was or was not chosen, each supporting string, the recovered signature, the logging functions it calls, and every string it references with the reason it was used or not. |
| `Magic Strings > Restore names from the last apply` | Asks for confirmation, then restores the names changed by the most recent apply run only. |
| `Magic Strings > Restore all applied names` | Asks for confirmation, then restores the names changed by every apply run in the journal. |

Restoring leaves alone every function you renamed by hand after Magic Strings
named it, and removes the comments and tags it added (a comment only when you
have not edited it). Functions that already have their original name again,
for example after Edit > Undo, are reported as already restored and dropped
from the journal.

When something fails, a message box says so (the log has the details).

## Reports

* **Renames**: address, current name, new name, score and the best evidence.
* **Not renamed**: the best candidates that were not used, highest scores
  first, with the function's current name and the reason spelled out (for a
  conflict or a tie, which function won the name; for competing names, the
  rival name). Candidates for functions that already have a real name are only
  counted, since such functions are never renamed.
* **Logging functions recognised by how they are called**: unnamed functions
  treated as loggers, with the argument that holds the function name or the
  format string.
* **Rejections by reason**: how many candidates each rule removed.

### Reasons

| Reason | Meaning |
|---|---|
| `conflict` | another function has a higher score for this name |
| `tie` | another function has the same score for this name and no other name to fall back on |
| `ambiguous` | several functions have the same score for this name |
| `competing-names` | another name fits this function about as well |
| `shared-name` | too many functions claim this name (probably a module or class tag) |
| `superseded` | the function got a name with a higher score |
| `name-taken` | the name already exists in the binary |
| `already-named` | the function already has a name |
| `below-threshold` | the score is below the threshold |
| `duplicate` | the same candidate appeared again with a lower or equal score |
| `invalid-name` | not a valid function name |
| `invalid` | malformed candidate |
| `limit` | too many candidates or renames |

### Function comment and tag

With the default settings each renamed function gets a comment (only when it
has none yet) and a `Magic Strings` function tag, both with the same text:

```
Magic Strings: named from QUALIFIED_NAME string at 0x403000 "virtual bool Net::Socket::connect(int)" (score 0.82)
```

The whole source string is kept, so a recovered `__PRETTY_FUNCTION__`
signature can be read there. The Tags sidebar lists every renamed function.

## How names are found

Strings found by Binary Ninja's string analysis are used through their code
references over the string's whole range (`get_code_refs(start, length)`), so
a reference into the inside of a string counts too: a `__func__` that the
linker tail-merged into a longer string (`"header"` inside `"parse_header"`),
or a literal inside a Rust or Go string blob, which is decoded with the length
passed next to the pointer. A name string referenced only from data, such as a
`std::source_location` record (recognised by its layout) or a dynamic-debug
descriptor, is credited to the functions that reference that structure.

Each string is classified as one of:

| Kind | Examples | Name |
|---|---|---|
| `ASSERT` | `assertion failed: parse_header`, `Assertion failed in parse_header`, `Assertion failed: (n > 0), function parse_header, file a.c, line 9.` (BSD libc), ``prog: a.c:12: parse_header: Assertion `n > 0' failed.`` (glibc), `parse_header: assertion 'x' failed` (GLib) | `parse_header` |
| `LOG_PREFIX` | `parse_header: bad magic`, `parse_header(): bad magic`, `[parse_header] bad magic`, `ERROR: parse_header: ...`, `<3>parse_header: ...`, `MyDrv!DispatchCreate: Irp %p`, `--> DriverEntry`, `Entering parse_header`, `parse_header - bad magic`, `Error in parse_header: ...`, `mydrv: parse_header: bad magic`, `%s: parse_header:%d: ...`, `Foo<int>::bar: ...` | `parse_header`, `DispatchCreate`, `Foo::bar` |
| `QUALIFIED_NAME` | `Net::Socket::connect` (MSVC `__FUNCTION__`), `virtual bool Net::Socket::connect(int)` (GCC `__PRETTY_FUNCTION__`), `void Foo<int>::bar() [T = int]` (Clang), `public: void __thiscall Foo::Bar::baz(void)` (MSVC `__FUNCSIG__`), `int parse_header(const char *)`, `Header parse_header(Buffer)`, `virtual Foo::~Foo()`, `bool Foo::operator==(const Foo &) const`, `Foo::bar::<lambda_1>::operator ()`, `-[Foo bar:]`, `__30-[Foo bar:]_block_invoke`, `parseHeader(data:)` (Swift) | `Net::Socket::connect`, `Foo::bar`, `parse_header`, `Foo::~Foo`, `Foo::operator_eq`, `Foo::bar::lambda_1`, `-[Foo bar:]`, `-[Foo bar:]_block_invoke`, `parseHeader` |
| `FILE_PATH` | `/src/net/http-parser.c`, `C:\src\parser.cpp` (source file extensions only) | `http_parser`, `parser` |
| `IDENTIFIER` | `parse_header` | `parse_header` |

A prefix chain such as `mydrv: parse_header: bad magic` offers every segment
as a candidate, each later one a little less confident; a module tag used by
many functions is then dropped by the shared-name rule and the per-function
segment remains. Template arguments are dropped, so `getTypeName<A>` and
`getTypeName<B>` both yield `getTypeName`. Destructors keep their `~`
(`Foo::~Foo`, or `Foo_dtor` with scopes joined), operators become words
(`operator_eq`, `operator_call`, `operator_bool`), and a lambda's call operator
is named after the lambda (`lambda_1` from MSVC, `lambda_12` from Clang's line
number, plain `lambda` otherwise).

Strings that cannot carry a function name are rejected: message labels,
protocol fields and exception class names (`Error:`, `Usage:`, `Host:`,
`TypeError:`), URLs, C keywords, placeholder names, upper-case macro-like
names, random-looking identifiers, expressions in assertion messages
(`assertion failed: x > 0`, MSVC's `Assertion failed: x, file ...`) and
structure dumps that only print a value (`HeaderSize: %lu`, `opcode_base: %u`).
Some forms only get a low confidence: `malloc() failed` (usually reports on a
*callee*), a bare `name()` (usually a stringified expression), `name (some
words)` (prose), messages that start with indentation, bare `A::B` names
without a signature (often enum values), and free-function signatures with
user types instead of C types.

Names are made into identifiers: characters outside `[A-Za-z0-9_]` are
stripped (accented letters become their base letter), `fn_` is prepended to
names that start with a digit or are C keywords, and names are cut to the
`maxNameLength` setting (C++ names lose outer scopes first). Reports show the
full name when it was shortened. C++ scopes are kept as `A::B::c` (or joined
with `_`, see settings).

### Logging and assertion calls

The medium level IL of the call sites in every function that references a
name string is examined. A string passed as an argument of a logging
function counts more, and how much depends on its position:

* Known APIs have their arguments by position: the function-name argument of
  `__assert_fail(expr, file, line, func)`, `__assert_rtn(func, file, line, expr)`,
  `__assert2` (bionic), `__assert_func` (newlib), `g_assertion_message_expr`,
  `g_return_if_fail_warning`, `qt_assert_x`, `QMessageLogger`,
  `__glibcxx_assert_fail`, `errfinish` (PostgreSQL) and others gets the full
  name bonus, while the stringified expression is penalised, so
  `__assert_fail("is_ready", "a.c", 9, "parse_header")` names the function
  `parse_header`.
* An identifier that fills a leading `%s:`, `%s()`, `[%s]` or `--> %s` of a
  format string passed to the same call counts as the function name, whatever
  the callee is called (`log(2, "%s: bad magic", "parse_header")`).
* Logging functions are known by name (`printf`, `syslog`, `NSLog`,
  `OutputDebugString*`, `DbgPrint*`, `printk`, `dev_err`, `netdev_err`,
  `g_log`, `luaL_error`, `qCritical`, `__android_log_print`, `av_log`, ...,
  plus `extraLogFunctions`). A name that merely contains a logging word counts
  only when the function actually receives a string (a format string or
  message for words such as `print`, `trace`, `debug` or `report`, so
  `debug_dump_state(state)` is not a logger).
* In stripped binaries an unnamed function is recognised as a logger when at
  least three calls from two callers pass it a format string in the same
  argument, or at least three callers each pass it their own, different
  identifier in the same argument (the `__func__` slot) together with a
  format string or message. The Preview report lists these. A helper that
  only receives a different identifier from each caller
  (`register_option(cfg, "max_size")`) is not treated as a logger; to force
  a function to count as one, add its name (for example `sub_401800`) to
  `extraLogFunctions`.

Argument values are read from constant operands, from Binary Ninja's
dataflow value of a variable, from `pointer + offset` expressions and, for a
limited number of arguments per function, from path-sensitive possible values;
indirect calls are resolved through their target's dataflow value.

### Scoring

For a candidate (function, name), each supporting string contributes
`confidence x 1/n`, where `n` is the number of functions referencing the
string, so a string referenced by exactly one function counts fully. A string
passed as the function-name argument of a logging or assertion call counts
`nameLogFactor` (1.6) times, other strings passed to logging functions count
1.6 times when the string is the name itself (`IDENTIFIER`, `QUALIFIED_NAME`)
and `messageLogFactor` (1.15) times for messages (`LOG_PREFIX`, `ASSERT`);
paths get no bonus and assertion expressions count only 0.1 times. When the
call passes a format string, the arguments after it fill its conversions:
only those in a name slot (`%s:`, `[%s]`, `--> %s`, ...) and the
function-name argument of a known API or inferred logger get the name bonus.
Any other value is data (`"config_file"` in
`sprintf(buf, "%s/%s", dir, "config_file")`, `"user_table"` in
`"SELECT * FROM %s"`) and gets no bonus, a message there at most
`messageLogFactor`. A call passes the function name once, so an identifier
before the format (or in a call without one) also gets no bonus when the
name is known to be elsewhere: in a filled name slot of the same call
(`"net"` in `log_msg("net", "%s: timeout", "connect_peer")`), or away from the
argument where at least three callers of that logging function each pass
their own, different name. Without such evidence an identifier passed to a
logging function keeps the bonus, since `log_error("config_file")` and
`log_error(__func__)` look the same in the binary. A string
reached only through a data structure counts 0.85 times (fully for a
recognised `std::source_location`). Several strings supporting the same name
combine as independent evidence (`1 - product(1 - p)`). Names that are not
valid identifiers or qualified names, and names of well-known C library and
Windows API functions (log messages usually mention those as callees), have
their score halved.

The classifier confidence also depends on how code-like the name is:
`snake_case` names count fully, `camelCase` 0.9, single lower-case words 0.55.
With the default threshold a single word such as `init` therefore needs more
than one supporting string (or a log call) to be used.

### Conflict resolution

* Functions that already have a real name (anything that is not a placeholder
  such as `sub_401000`), or a user-defined name, are never renamed.
* A name that already exists in the binary (any symbol) is never reused; this
  is checked again when the rename is applied.
* Candidates below the threshold are dropped.
* A name claimed above the threshold by more than `maxClaimants` (2)
  functions is treated as a module or class tag (`"ThreadPool: ..."` all over
  a component) and is not used.
* The highest score wins a name; each function gets at most one name, and a
  function that loses its best name can still get its next best one. When
  several functions claim the same name with the same score, those that have
  another name they could win within `margin` step aside (`tie`); if exactly
  one is left it gets the name; if several are left but only one of them
  never had another name (the others stepped aside in an earlier tie), that
  one gets it; otherwise nobody does (`ambiguous`). A function that inlined
  another one's logging thus keeps its own name while the inlined function
  gets the shared one, and a function that inlined the logging of two others
  leaves each of them its name.
* When a function's second best name (one it could still win) scores within
  `margin` (0.05) of its best name, the function is left alone. This keeps
  functions that return one of many enum or opcode names from being named
  after one of them.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `magicStrings.threshold` | 0.5 | Minimum score for a rename. |
| `magicStrings.kinds` | all five | String kinds used as name sources (a checklist). |
| `magicStrings.keepScope` | true | Keep `::` in C++ names; when off, join the parts with `_`. |
| `magicStrings.detectLogCalls` | true | Look at the call sites for strings passed to logging and assertion functions. |
| `magicStrings.extraLogFunctions` | empty | More logging function names; `*` and `?` wildcards allowed, case-insensitive. |
| `magicStrings.inferLogFunctions` | true | Recognise unnamed logging functions by how they are called. |
| `magicStrings.followDataRefs` | true | Credit name strings referenced only from data to the functions that reference the structure. |
| `magicStrings.addComments` | true | Add a function comment naming the source string (only when the function has no comment). |
| `magicStrings.addTags` | true | Add a `Magic Strings` function tag to renamed functions. |
| `magicStrings.maxStrings` | 200000 | Strings examined, in address order. |
| `magicStrings.maxStringLength` | 1024 | Characters read per string; longer strings are only matched by their start. |
| `magicStrings.maxRefsPerString` | 64 | Strings referenced by more functions than this are ignored. |
| `magicStrings.maxNameLength` | 128 | Longest name given to a function (8 to 256). |
| `magicStrings.margin` | 0.05 | Competing-name margin (0 disables the rule). |
| `magicStrings.maxClaimants` | 2 | Functions that may claim one name before it counts as a module tag. |
| `magicStrings.nameLogFactor` | 1.6 | Score factor for name strings passed to logging functions. |
| `magicStrings.messageLogFactor` | 1.15 | Score factor for message strings passed to logging functions. |

Invalid setting values fall back to their defaults (or are clamped) with a
warning in the log.

## Limits and safety

* Strings referenced by more than `maxRefsPerString` functions are ignored.
* Data structures are followed one or two pointer levels deep, at most 16
  data references per string.
* At most 4096 call sites per function and 2,000,000 per run are examined.
* All string content shown in reports is escaped, so a crafted string cannot
  inject Markdown links, images or HTML into the report window; the only links
  are the address links the extension builds itself.
* String decoding, the journal parser and every other core parser are
  bounds-checked and size-capped and raise only their own `ParseError` on bad
  input; the classifiers use anchored, linear-time patterns and look at most at
  the first 4096 characters of a string.
* No network access, no subprocesses, no telemetry.

## Layout

* `magic_strings/core/`: pure Python (standard library only): classifiers,
  call-site analysis, scorer, resolver, sanitizer, string decoding, journal,
  reports, settings schema.
* `magic_strings/bn_adapter.py`: reads strings, references, call sites and
  names from a `BinaryView`; applies and restores renames.
* `magic_strings/plugin.py`: settings registration and commands.

## Testing

```
python -m pytest
```

The tests run against a fake Binary Ninja API (`tests/fake_binaryninja`); no
Binary Ninja installation is needed. `tests/test_api_conformance.py` checks the
fake's signatures and enum values against the real Python bindings when an
installation is found (it is skipped otherwise). The suite includes known-answer
vectors (C11/C23 keyword lists, RFC 3629 and RFC 2781 encoding examples, the
assertion formats of glibc, BSD libc, GLib and MSVC, the argument layouts of the
assertion APIs), seeded fuzzing (`random.Random(42)`, 2000+ iterations per
parser) and journal round trips.

The extension has not been tested against a live Binary Ninja instance by this
test suite; the adapter is exercised only through the fake API.

## License

MIT, Copyright (c) 2026 Kazuma Matsumoto. See [LICENSE](LICENSE).
