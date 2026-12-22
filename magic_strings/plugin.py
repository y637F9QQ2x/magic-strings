"""Binary Ninja integration: settings registration and the Magic Strings commands.

Typical workflow: Preview (nothing changes) -> review the report -> Apply (asks
for confirmation, one undo step) -> Explain for functions that were not
named -> Restore names from the last apply (or Edit > Undo) to go back.
"""

from __future__ import annotations

import time
import traceback
from collections.abc import Callable
from dataclasses import dataclass, replace
from typing import Any, Optional

import binaryninja as bn
from binaryninja import interaction

from . import bn_adapter as adapter
from .core import config
from .core.models import NamingOptions, NamingPlan
from .core.resolver import RenameAction
from .core.sanitizer import is_placeholder_name
from .core.report import (
    rejection_meaning,
    render_apply_report,
    render_function_report,
    render_plan_csv,
    render_plan_json,
    render_plan_report,
    render_revert_report,
)

__all__ = [
    "CMD_APPLY",
    "CMD_APPLY_ONE",
    "CMD_EXPLAIN",
    "CMD_EXPORT",
    "CMD_PREVIEW",
    "CMD_REVERT",
    "CMD_REVERT_LAST",
    "COMMANDS",
    "MagicStringsTask",
    "apply_function_name",
    "apply_names",
    "explain_function",
    "export_plan",
    "preview_names",
    "register",
    "revert_last_names",
    "revert_names",
]

_REGISTERED = False

MENU = "Magic Strings"
CMD_PREVIEW = MENU + "\\Preview function names"
CMD_APPLY = MENU + "\\Apply function names"
CMD_APPLY_ONE = MENU + "\\Apply name to this function"
CMD_EXPLAIN = MENU + "\\Explain names for this function"
CMD_REVERT_LAST = MENU + "\\Restore names from the last apply"
CMD_REVERT = MENU + "\\Restore all applied names"
CMD_EXPORT = MENU + "\\Export proposed names to a file"
TITLE = "Magic Strings"

#: Views with a Magic Strings task running (keyed by :func:`.bn_adapter.view_key`).
_BUSY: set[object] = set()
#: Most recent plan per view, reused by Apply, Explain and "Apply name to this function".
_PLANS: dict[object, _CachedPlan] = {}
MAX_CACHED_PLANS = 8
#: Evidence items kept in all cached plans together (the engine's per-run budget, so one
#: plan always fits); older plans are dropped first. The Python API reports no view closing,
#: so the cache is bounded by size.
MAX_CACHED_EVIDENCE = 4_000_000


@dataclass(frozen=True)
class _CachedPlan:
    options: NamingOptions
    token: object
    plan: NamingPlan
    created: float
    origin: str
    #: Evidence items held by ``plan`` (computed once when it is cached).
    weight: int = 0


def _plan_weight(plan: NamingPlan) -> int:
    return sum(len(candidate.evidence) for candidate in plan.candidates)


def _log(level: str, message: str) -> None:
    getattr(bn, "log_" + level)("[Magic Strings] " + message)


def _ui() -> bool:
    try:
        return bool(bn.core_ui_enabled())
    except Exception:
        return False


def _message(text: str, *, error: bool = False) -> None:
    """A message box in the UI; the log only on the command line."""
    if not _ui():
        return
    icon = bn.MessageBoxIcon.ErrorIcon if error else bn.MessageBoxIcon.InformationIcon
    try:
        interaction.show_message_box(TITLE, text, bn.MessageBoxButtonSet.OKButtonSet, icon)
    except Exception:
        pass


def _confirm(text: str) -> bool:
    """Ask a Yes/No question in the UI; scripts and the command line proceed without asking."""
    if not _ui():
        return True
    try:
        answer = interaction.show_message_box(
            TITLE, text, bn.MessageBoxButtonSet.YesNoButtonSet, bn.MessageBoxIcon.QuestionIcon
        )
    except Exception:
        return False
    return answer == bn.MessageBoxButtonResult.YesButton


class MagicStringsTask(bn.BackgroundTaskThread):
    """Cancellable background task that runs ``work(task)``; failures are logged and shown.

    Binary Ninja's thread wrapper calls ``finish()`` after ``run()`` returns.
    """

    def __init__(self, title: str, work: Callable[[MagicStringsTask], None], key: object = None) -> None:
        super().__init__("Magic Strings: " + title, True)
        self.title = title
        self.result: Any = None
        self.error: Optional[BaseException] = None
        self._work = work
        self._key = key

    def is_cancelled(self) -> bool:
        return bool(self.cancelled)

    def set_progress(self, text: str) -> None:
        self.progress = "Magic Strings: " + text

    def note_cancelled(self, what: str) -> None:
        self.set_progress(f"{self.title} cancelled")
        _log("warn", what)

    def run(self) -> None:
        try:
            self._work(self)
        except Exception as exc:  # report it; never let the worker thread die silently
            self.error = exc
            _log("error", f"{self.title} failed: {exc}\n{traceback.format_exc()}")
            _message(f"{self.title.capitalize()} failed: {exc}\n\nSee the log for details.", error=True)
        finally:
            if self._key is not None:
                _BUSY.discard(self._key)


def _token(bv: Any) -> object:
    """Changes when analysis adds or removes functions (cheap; renames are checked per action)."""
    try:
        return len(bv.functions)
    except Exception:
        return None


def _remember(bv: Any, options: NamingOptions, plan: NamingPlan, origin: str) -> None:
    key = adapter.view_key(bv)
    _PLANS.pop(key, None)
    # Tasks on other views may touch the cache at the same time: evict defensively.
    for _ in range(len(_PLANS) - MAX_CACHED_PLANS + 1):
        try:
            _PLANS.pop(next(iter(_PLANS)), None)
        except (RuntimeError, StopIteration):
            break
    _PLANS[key] = _CachedPlan(options, _token(bv), plan, time.time(), origin, _plan_weight(plan))
    # Then the oldest other plans go while the cached evidence is over budget; the new one stays.
    while True:
        try:
            if sum(entry.weight for entry in list(_PLANS.values())) <= MAX_CACHED_EVIDENCE:
                break
            oldest = next((other for other in list(_PLANS) if other != key), None)
        except RuntimeError:
            break
        if oldest is None:
            break
        _PLANS.pop(oldest, None)


def _forget(bv: Any) -> None:
    _PLANS.pop(adapter.view_key(bv), None)


def _stale_reason(bv: Any, entry: _CachedPlan, options: NamingOptions) -> str:
    """Why ``entry`` cannot be reused (``""`` when it can)."""
    if entry.options != options:
        return "the settings changed"
    token = _token(bv)
    if entry.token != token:
        if isinstance(entry.token, int) and isinstance(token, int):
            return f"the function list changed ({entry.token} -> {token} functions)"
        return "the function list changed"
    for address, name in entry.plan.renamed:
        record = adapter.function_record(bv, address)
        if record is None or record.name != name:
            return f"the rename of the function at {address:#x} to {name} was undone or changed"
    return ""


def _cached(bv: Any, options: NamingOptions) -> Optional[_CachedPlan]:
    entry = _PLANS.get(adapter.view_key(bv))
    if entry is None or _stale_reason(bv, entry, options):
        return None
    return entry


def _when(entry: _CachedPlan) -> str:
    return time.strftime("%H:%M:%S", time.localtime(entry.created))


def _after_apply(bv: Any, plan: NamingPlan, result: adapter.ApplyResult) -> None:
    """Keep the cached ``plan`` up to date after some of its actions were applied.

    The applied renames are dropped from it and their names recorded as
    taken, so the next command (Explain, Apply name to this function) does
    not plan the whole binary again. A failed or partly skipped apply means
    the binary no longer matches the plan, which is then discarded.
    """
    key = adapter.view_key(bv)
    entry = _PLANS.get(key)
    if result.error or result.skipped or entry is None or entry.plan is not plan:
        _forget(bv)
        return
    if result.applied:
        _PLANS[key] = replace(entry, plan=plan.after_renames(result.applied))


def _options(bv: Any) -> NamingOptions:
    options, warnings = adapter.read_settings(bv)
    for warning in warnings:
        _log("warn", warning)
    return options


def _plan(
    bv: Any, task: MagicStringsTask, options: Optional[NamingOptions] = None, *, reuse: bool = False
) -> tuple[NamingOptions, NamingPlan, str]:
    """``(options, plan, source)``: the cached plan when ``reuse`` and nothing changed, else a new one."""
    opts = options if options is not None else _options(bv)
    source = "Computed a new plan."
    if reuse:
        entry = _PLANS.get(adapter.view_key(bv))
        reason = _stale_reason(bv, entry, opts) if entry is not None else ""
        if entry is not None and not reason:
            since = ""
            if entry.plan.renamed:
                since = f", less the {_count(len(entry.plan.renamed), 'function')} renamed from it since"
            return opts, entry.plan, (
                f"Used the plan from the {entry.origin} at {_when(entry)}{since} (settings and function list "
                "unchanged; every rename is checked again before it is applied)."
            )
        if entry is not None:
            source = (
                f"Computed a new plan: the plan from the {entry.origin} at {_when(entry)} "
                f"({_count(len(entry.plan.actions), 'rename')}) was not reused because {reason}."
            )
    plan, more = adapter.build_plan(bv, opts, should_cancel=task.is_cancelled, status=task.set_progress)
    for warning in more:
        _log("warn", warning)
    if not plan.cancelled:
        _remember(bv, opts, plan, task.title)
    return opts, plan, source


def _start(bv: Any, title: str, work: Callable[[MagicStringsTask], None]) -> Optional[MagicStringsTask]:
    key = adapter.view_key(bv)
    if key in _BUSY:
        _log("warn", f"{title}: another Magic Strings command is still running on this binary")
        _message("Another Magic Strings command is still running on this binary. Wait for it to finish.")
        return None
    _BUSY.add(key)
    task = MagicStringsTask(title, work, key)
    try:
        task.start()
    except Exception:
        _BUSY.discard(key)
        raise
    return task


def _count(number: int, word: str, plural: str = "") -> str:
    """``"1 function"``, ``"2 functions"``."""
    return f"{number} {word if number == 1 else (plural or word + 's')}"


def _footer(plan: NamingPlan) -> list[str]:
    if not plan.actions:
        return ["Explain names for this function (right-click a function) shows why a function was not named."]
    return [
        f"To rename {'this function' if len(plan.actions) == 1 else f'these {len(plan.actions)} functions'}, "
        "run Plugins > Magic Strings > Apply function names "
        "(it asks first, and all renames form one undo step)."
    ]


def preview_names(bv: Any) -> Optional[MagicStringsTask]:
    """Command: show the proposed renames without changing anything."""

    def work(task: MagicStringsTask) -> None:
        options, plan, _source = _plan(bv, task)
        task.result = plan
        if plan.cancelled:
            task.note_cancelled("preview cancelled")
            return
        task.set_progress("preparing the report")
        markdown, text = render_plan_report(
            plan,
            title="Magic Strings: proposed names",
            view_name=adapter.view_name(bv),
            threshold=options.threshold,
            links=True,
            footer=_footer(plan),
        )
        adapter.show_report(bv, "Magic Strings - " + adapter.view_name(bv), markdown, text)
        _log("info", f"{len(plan.actions)} rename(s) proposed from {plan.strings_used} string(s)")

    return _start(bv, "preview", work)


#: File types offered by the export dialog; a name without a known extension gets ``.csv``.
EXPORT_FILTER = "CSV files (*.csv);;JSON files (*.json)"
EXPORT_EXTENSIONS = (".csv", ".json")


def _export_path(bv: Any) -> Optional[str]:
    """Ask for the export file name (UI only); None when there is no UI or the dialog was cancelled."""
    if not _ui():
        _log("error", "export: no file name given (call export_plan(bv, path) from a script)")
        return None
    default = (adapter.view_name(bv) or "binary") + ".magic_strings.csv"
    try:
        answer = interaction.get_save_filename_input("Export the Magic Strings plan to", EXPORT_FILTER, default)
    except Exception as exc:
        _log("error", f"export: cannot ask for a file name: {exc}")
        return None
    if isinstance(answer, bytes):
        answer = answer.decode("utf-8", errors="replace")
    if not isinstance(answer, str) or not answer.strip():
        return None
    path = answer.strip()
    if not path.lower().endswith(EXPORT_EXTENSIONS):
        path += ".csv"
    return path


def export_plan(bv: Any, path: Optional[str] = None) -> Optional[MagicStringsTask]:
    """Command: write every row of the plan (not capped like the reports) to a CSV or JSON file.

    ``path`` ending in ``.json`` gives JSON, anything else CSV. Without
    ``path`` the UI asks for a file name. The plan from the last Preview is
    reused when nothing changed, so the file shows exactly what Apply would do.
    """
    target = path if path is not None else _export_path(bv)
    if not target:
        _log("info", "export cancelled; no file was written")
        return None

    def work(task: MagicStringsTask) -> None:
        options, plan, source = _plan(bv, task, reuse=True)
        if plan.cancelled:
            task.result = None
            task.note_cancelled("export cancelled; no file was written")
            return
        task.set_progress("writing the export")
        if target.lower().endswith(".json"):
            text = render_plan_json(plan, view_name=adapter.view_name(bv), threshold=options.threshold)
        else:
            text = render_plan_csv(plan, threshold=options.threshold)
        if task.is_cancelled():
            task.result = None
            task.note_cancelled("export cancelled; no file was written")
            return
        with open(target, "w", encoding="utf-8", newline="") as handle:
            handle.write(text)
        task.result = target
        rows = len(plan.actions) + len(plan.rejected) + len(plan.inferred_loggers)
        line = (
            f"exported {_count(len(plan.actions), 'proposed rename')} and {_count(rows, 'row')} in all to {target}"
        )
        _log("info", line + f" ({source})")
        _message(line[0].upper() + line[1:] + ".")

    return _start(bv, "export", work)


def _apply(
    bv: Any,
    task: MagicStringsTask,
    plan: NamingPlan,
    options: NamingOptions,
    actions: Optional[tuple[RenameAction, ...]] = None,
) -> adapter.ApplyResult:
    """Apply ``actions`` (all of ``plan``'s by default) and update the cached plan."""
    selected = plan if actions is None else replace(plan, actions=actions)
    task.set_progress(f"renaming {_count(len(selected.actions), 'function')}")
    result = adapter.apply_plan(bv, selected, add_comments=options.add_comments, add_tags=options.add_tags)
    _after_apply(bv, plan, result)
    for line in adapter.describe_apply(result):
        _log("error" if result.error and line.startswith("Nothing") else "info", line)
    return result


def apply_names(bv: Any) -> Optional[MagicStringsTask]:
    """Command: rename the functions (after a confirmation; one undo step) and show what was done."""

    def work(task: MagicStringsTask) -> None:
        options, plan, source = _plan(bv, task, reuse=True)
        if plan.cancelled:
            task.result = None
            task.note_cancelled("apply cancelled; nothing was renamed")
            return
        if not plan.actions:
            task.result = adapter.ApplyResult()
            _log("info", "no function qualifies for a new name; nothing was renamed")
            markdown, text = render_plan_report(
                plan,
                title="Magic Strings: nothing to rename",
                view_name=adapter.view_name(bv),
                threshold=options.threshold,
                links=True,
                footer=_footer(plan),
            )
            adapter.show_report(bv, "Magic Strings - " + adapter.view_name(bv), markdown, text)
            return
        question = (
            f"Rename {_count(len(plan.actions), 'function')} in {adapter.view_name(bv)}?\n\n"
            f"{source}\n\n"
            "All renames form one undo step (Edit > Undo). Plugins > Magic Strings > "
            "Restore names from the last apply also puts the old names back later."
        )
        if not _confirm(question):
            task.result = None
            task.note_cancelled("apply cancelled by the user; nothing was renamed")
            return
        result = _apply(bv, task, plan, options)
        task.result = result
        markdown, text = render_apply_report(
            plan,
            result.applied,
            result.skipped,
            error=result.error,
            comments_added=result.comments_added,
            tags_added=result.tags_added,
            journal_entries_dropped=result.journal_entries_dropped,
            warnings=result.warnings,
            view_name=adapter.view_name(bv),
            threshold=options.threshold,
            source=source,
            links=True,
        )
        adapter.show_report(bv, "Magic Strings - " + adapter.view_name(bv), markdown, text)
        if result.error:
            _message(f"Apply failed and nothing was changed: {result.error}", error=True)

    return _start(bv, "apply", work)


def _function_address(function: Any) -> Optional[tuple[int, str]]:
    try:
        return int(function.start), str(function.name)
    except Exception as exc:
        _log("error", f"cannot read the selected function: {exc}")
        return None


def apply_function_name(bv: Any, function: Any) -> Optional[MagicStringsTask]:
    """Command: give one function the name the plan proposes for it."""

    def work(task: MagicStringsTask) -> None:
        selected = _function_address(function)
        if selected is None:
            return
        address, name = selected
        if not is_placeholder_name(name):
            text = (
                f"{name} already has a name. Magic Strings only renames functions with an automatic name "
                "such as sub_401000; Explain names for this function shows what its strings suggest."
            )
            _log("info", text)
            _message(text)
            task.result = adapter.ApplyResult()
            return
        options, plan, _source = _plan(bv, task, reuse=True)
        if plan.cancelled:
            task.note_cancelled("rename cancelled")
            return
        action = plan.action_for(address)
        if action is None:
            candidates = plan.candidates_for(address)
            reason = "no debug or log string it references carries a usable name"
            if candidates:
                rejected = [
                    item
                    for item in plan.rejections_for(address)
                    if item.name == candidates[0].name and item.reason != "duplicate"
                ]
                why = f"{rejected[0].reason} ({rejection_meaning(rejected[0].reason)})" if rejected else "not chosen"
                reason = f"its best candidate {candidates[0].name} ({candidates[0].score:.2f}) was not used: {why}"
            _log("info", f"{name}: not renamed; {reason}")
            _message(f"{name} was not renamed: {reason}.\n\nExplain names for this function shows the details.")
            task.result = adapter.ApplyResult()
            return
        result = _apply(bv, task, plan, options, (action,))
        task.result = result
        if result.applied:
            _log("info", f"renamed {name} to {action.new_name} (score {action.score:.2f})")
        else:
            reason = result.error or (result.skipped[0][1] if result.skipped else "unknown reason")
            _message(f"{name} was not renamed: {reason}.", error=bool(result.error))

    return _start(bv, "rename", work)


def _restore(bv: Any, *, last_only: bool) -> Optional[MagicStringsTask]:
    def work(task: MagicStringsTask) -> None:
        journal, warnings = adapter.load_journal(bv)
        for warning in warnings:
            _log("warn", warning)
        if warnings or not journal.entries:
            task.result = adapter.RevertResult(warnings=list(warnings))
            text = "\n".join(warnings) if warnings else "There are no names to restore."
            _message(text, error=bool(warnings))
            if not _ui():
                _log("info", text)
            return
        runs = adapter.journal_runs(journal)
        last = max(runs)
        if last_only:
            scope = f"Restoring the names changed by the last apply (run {last})."
            question = (
                f"Restore the previous names of {_count(runs[last], 'function')} renamed by the last "
                f"Magic Strings apply (run {last})?"
            )
            if len(runs) > 1:
                earlier = _count(len(runs) - 1, "earlier apply run")
                verb = "stays" if len(runs) == 2 else "stay"
                question += f"\n\n{earlier} {verb} applied; Restore all applied names restores those too."
            selected: Optional[set[int]] = {last}
        else:
            total = sum(runs.values())
            if len(runs) == 1:
                scope = "Restoring the names changed by the only apply run in the journal."
            else:
                scope = f"Restoring the names changed by all {len(runs)} apply runs."
            question = (
                f"Restore the previous names of {_count(total, 'function')} renamed by "
                f"{_count(len(runs), 'Magic Strings apply run')}?"
            )
            selected = None
        question += "\n\nNames you changed by hand since are left alone. This is one undo step."
        if not _confirm(question):
            task.note_cancelled("restore cancelled by the user; nothing was changed")
            return
        task.set_progress("restoring names")
        result = adapter.revert_journal(bv, selected)
        _forget(bv)
        task.result = result
        for line in adapter.describe_revert(result):
            _log("info", line)
        markdown, text = render_revert_report(
            result.reverted,
            result.skipped,
            already_restored=result.already_restored,
            error=result.error,
            warnings=result.warnings,
            view_name=adapter.view_name(bv),
            scope=scope,
            links=True,
        )
        adapter.show_report(bv, "Magic Strings - " + adapter.view_name(bv), markdown, text)
        if result.error:
            _message(f"Restoring the names failed and nothing was changed: {result.error}", error=True)

    return _start(bv, "restore", work)


def revert_last_names(bv: Any) -> Optional[MagicStringsTask]:
    """Command: restore the names changed by the most recent apply run."""
    return _restore(bv, last_only=True)


def revert_names(bv: Any) -> Optional[MagicStringsTask]:
    """Command: restore the names of every function this extension renamed (all apply runs)."""
    return _restore(bv, last_only=False)


def explain_function(bv: Any, function: Any) -> Optional[MagicStringsTask]:
    """Command: show every candidate name of one function, with its evidence and every string it references."""

    def work(task: MagicStringsTask) -> None:
        selected = _function_address(function)
        if selected is None:
            return
        address, name = selected
        options, plan, source = _plan(bv, task, reuse=True)
        task.result = plan
        if plan.cancelled:
            task.note_cancelled("explain cancelled")
            return
        task.set_progress("examining the function's strings")
        limits: list[str] = []
        strings = adapter.function_strings(bv, function, options, plan, warnings=limits)
        notes = [source] if source.startswith("Used") else []
        for warning in limits:
            _log("warn", warning)
            notes.append("Limit reached: " + warning + ".")
        if not options.detect_log_calls:
            notes.append("Log-call detection is off in the settings (Detect strings passed to log functions).")
        else:
            calls = adapter.logging_calls_of(bv, function, options, plan)
            if calls:
                notes.append("Calls these logging functions: " + ", ".join(calls[:12]) + ".")
            else:
                notes.append("Calls no recognised logging function.")
        markdown, text = render_function_report(
            plan,
            address,
            current_name=name,
            view_name=adapter.view_name(bv),
            threshold=options.threshold,
            strings=strings,
            notes=notes,
            links=True,
        )
        adapter.show_report(bv, f"Magic Strings - {address:#x}", markdown, text)

    return _start(bv, "explain", work)


def _idle(bv: Any) -> bool:
    return adapter.view_key(bv) not in _BUSY


def _can_restore(bv: Any) -> bool:
    return _idle(bv) and adapter.has_journal(bv)


def _idle_for_function(bv: Any, function: Any) -> bool:
    return _idle(bv)


#: ``(kind, name, description, action, is_valid)`` for every command, in menu order.
COMMANDS: tuple[tuple[str, str, str, Callable[..., Any], Optional[Callable[..., bool]]], ...] = (
    ("view", CMD_PREVIEW, "Show the function names proposed from debug and log strings (changes nothing)", preview_names, _idle),
    (
        "view",
        CMD_EXPORT,
        "Write every proposed rename, every candidate not used and the recognised logging functions to a CSV or "
        "JSON file (changes nothing)",
        export_plan,
        _idle,
    ),
    (
        "view",
        CMD_APPLY,
        "Rename unnamed functions from debug and log strings, after a confirmation (one undo step)",
        apply_names,
        _idle,
    ),
    (
        "function",
        CMD_APPLY_ONE,
        "Give this function the name Magic Strings proposes for it (one undo step)",
        apply_function_name,
        _idle_for_function,
    ),
    (
        "function",
        CMD_EXPLAIN,
        "Show the candidate names, their evidence and every string this function references",
        explain_function,
        _idle_for_function,
    ),
    (
        "view",
        CMD_REVERT_LAST,
        "Restore the names changed by the most recent Magic Strings apply (asks first)",
        revert_last_names,
        _can_restore,
    ),
    (
        "view",
        CMD_REVERT,
        "Restore the names changed by every Magic Strings apply run (asks first)",
        revert_names,
        _can_restore,
    ),
)


def _register_settings() -> None:
    settings = bn.Settings()
    settings.register_group(config.SETTINGS_GROUP, config.SETTINGS_GROUP_TITLE)
    for key in config.SETTINGS_SCHEMA:
        # A key that is already registered (the extension loaded twice in one process) also answers False.
        if not settings.register_setting(key, config.setting_properties(key)) and not settings.contains(key):
            _log("warn", f"setting {key} was rejected by Binary Ninja; its default will be used")


def register() -> bool:
    """Register the settings and commands once; later calls do nothing and return False."""
    global _REGISTERED
    if _REGISTERED:
        return False
    _REGISTERED = True
    _register_settings()
    for kind, name, description, action, is_valid in COMMANDS:
        if kind == "function":
            bn.PluginCommand.register_for_function(name, description, action, is_valid)
        else:
            bn.PluginCommand.register(name, description, action, is_valid)
    return True
