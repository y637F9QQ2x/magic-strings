"""Markdown and plain-text reports for naming plans, applied renames and restored names.

Strings come from the binary being analysed and are untrusted: every cell is
reduced to printable characters (control, format and separator characters
are shown as escapes) and, for Markdown, HTML-escaped and stripped of
Markdown syntax, so a report can never contain live links, images or HTML.
The only links a report contains are the navigation links this module
builds itself from integer addresses (``binaryninja://?expr=0x401000``,
only when ``links=True``).
"""

from __future__ import annotations

import csv
import io
import json
import unicodedata
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Optional, Union

from .callsites import ROLE_EXPRESSION, ROLE_FILE, ROLE_NAME, ROLE_VALUE
from .checks import is_address
from .classifiers import Kind
from .journal import JournalEntry
from .models import Candidate, Evidence, NamingPlan, StringDiagnostic
from .sanitizer import is_placeholder_name
from .resolver import (
    REASON_ALREADY_NAMED,
    REASON_BELOW_THRESHOLD,
    REASON_COMPETING,
    REASON_CONFLICT,
    REASON_DUPLICATE,
    REASON_INVALID,
    REASON_INVALID_NAME,
    REASON_SUPERSEDED,
    REASON_TIE,
    REASONS,
    Rejection,
    RenameAction,
)

__all__ = [
    "EXPORT_COLUMNS",
    "EXPORT_FORMAT",
    "EXPORT_FORMAT_VERSION",
    "LINK_PREFIX",
    "MAX_EXCERPT_CHARS",
    "MAX_REPORT_ROWS",
    "describe_rejection",
    "link_for",
    "md_escape",
    "plan_export_rows",
    "printable",
    "rejection_meaning",
    "render_apply_report",
    "render_function_report",
    "render_plan_csv",
    "render_plan_json",
    "render_plan_report",
    "render_revert_report",
]

#: Rows shown per table; longer tables end with a "... more" line.
MAX_REPORT_ROWS = 1000
#: Characters of a string shown in a report cell.
MAX_EXCERPT_CHARS = 72
MAX_NAME_CHARS = 96
MAX_SIGNATURE_CHARS = 400
#: Navigation link understood by Binary Ninja's report windows.
LINK_PREFIX = "binaryninja://?expr="
#: Rejections that are counted but not listed row by row in the plan report.
_UNLISTED_REASONS = frozenset({REASON_ALREADY_NAMED, REASON_DUPLICATE, REASON_INVALID, REASON_INVALID_NAME})

_MARKDOWN_SPECIAL = frozenset("\\`*_{}[]()#+-.!|~")
_REASON_TEXT = MappingProxyType(dict(REASONS))


def printable(text: object, limit: int = MAX_EXCERPT_CHARS) -> str:
    """``text`` with non-printable characters escaped, cut to about ``limit`` characters.

    Newlines, tabs and backslashes become ``\\n``, ``\\t``, ``\\\\``; other
    control, format, private-use, unassigned and non-space separator
    characters become ``\\xNN``/``\\uNNNN``/``\\UNNNNNNNN``. Truncated text
    ends with ``...``; escapes are never split.
    """
    if not isinstance(text, str):
        text = str(text)
    pieces: list[str] = []
    size = 0
    for ch in text:
        if ch == "\n":
            piece = "\\n"
        elif ch == "\r":
            piece = "\\r"
        elif ch == "\t":
            piece = "\\t"
        elif ch == "\\":
            piece = "\\\\"
        elif ch != " " and unicodedata.category(ch)[0] in ("C", "Z"):
            code = ord(ch)
            if code < 0x100:
                piece = f"\\x{code:02x}"
            elif code < 0x10000:
                piece = f"\\u{code:04x}"
            else:
                piece = f"\\U{code:08x}"
        else:
            piece = ch
        if size + len(piece) > limit:
            pieces.append("...")
            break
        pieces.append(piece)
        size += len(piece)
    return "".join(pieces)


def md_escape(text: str) -> str:
    """Escape ``text`` (already :func:`printable`) for a Markdown table cell."""
    out: list[str] = []
    for ch in text:
        if ch == "&":
            out.append("&amp;")
        elif ch == "<":
            out.append("&lt;")
        elif ch == ">":
            out.append("&gt;")
        elif ch in _MARKDOWN_SPECIAL:
            out.append("\\" + ch)
        else:
            out.append(ch)
    return "".join(out)


def link_for(address: int) -> str:
    """The navigation link to ``address`` in a Binary Ninja report window."""
    if not is_address(address):
        raise ValueError("address must be an integer in [0, 2**64)")
    return f"{LINK_PREFIX}{address:#x}"


@dataclass(frozen=True)
class _Address:
    """A table cell holding an address: a navigation link in Markdown when links are on."""

    address: Optional[int]
    link: bool

    def __str__(self) -> str:
        return "-" if self.address is None else f"{self.address:#x}"

    def markdown(self) -> str:
        if self.address is None or not self.link:
            return md_escape(str(self))
        return f"[{self.address:#x}]({link_for(self.address)})"


Cell = Union[str, _Address]


def _hex(address: Optional[int]) -> str:
    return "-" if address is None else f"{address:#x}"


def _role_text(item: Evidence) -> str:
    if item.role == ROLE_NAME:
        text = "yes (function-name argument)"
    elif item.role == ROLE_EXPRESSION:
        text = "yes (assertion expression)"
    elif item.role == ROLE_FILE:
        text = "yes (source-file argument)"
    elif item.role == ROLE_VALUE:
        text = "yes (data argument: format value or tag, no name bonus)"
    elif item.log_call or item.role:
        text = "yes"
    else:
        text = "no"
    return text + ("; via data" if item.via_data else "")


def _evidence_text(item: Optional[Evidence]) -> str:
    if item is None:
        return ""
    if item.role == ROLE_NAME:
        flags = " (function-name argument)"
    elif item.role == ROLE_EXPRESSION:
        flags = " (assertion expression)"
    elif item.role == ROLE_VALUE:
        flags = " (data argument)"
    elif item.log_call or item.role:
        flags = " (log call)"
    else:
        flags = ""
    if item.via_data:
        flags += " (via data)"
    shared = f", {item.shared_by} functions" if item.shared_by > 1 else ""
    return f'{item.kind.value} at {item.string_address:#x}{flags}{shared}: "{printable(item.excerpt)}"'


def _new_name(name: str, candidate: Optional[Candidate]) -> str:
    """The new name, with the full name when it was shortened to the length limit."""
    text = printable(name, MAX_NAME_CHARS)
    full = next((item.full_name for item in candidate.evidence if item.full_name), "") if candidate else ""
    if full:
        text += f" (shortened from {printable(full, MAX_NAME_CHARS * 3)})"
    return text


class _Document:
    """Collects headings, paragraphs and tables, renders them as Markdown or text."""

    def __init__(self) -> None:
        self._blocks: list[tuple[str, object]] = []

    def heading(self, text: str, level: int = 2) -> None:
        self._blocks.append(("heading", (level, text)))

    def paragraph(self, text: str) -> None:
        self._blocks.append(("paragraph", text))

    def table(self, headers: Sequence[str], rows: Iterable[Sequence[Cell]], total: Optional[int] = None) -> None:
        materialized = [list(row) for row in rows]
        self._blocks.append(("table", (list(headers), materialized, total)))

    @staticmethod
    def _md_cell(cell: Cell) -> str:
        return cell.markdown() if isinstance(cell, _Address) else md_escape(cell)

    def markdown(self) -> str:
        lines: list[str] = []
        for kind, value in self._blocks:
            if kind == "heading":
                level, text = value  # type: ignore[misc]
                lines += ["#" * level + " " + md_escape(text), ""]
            elif kind == "paragraph":
                lines += [md_escape(value), ""]  # type: ignore[arg-type]
            else:
                headers, rows, total = value  # type: ignore[misc]
                lines.append("| " + " | ".join(md_escape(h) for h in headers) + " |")
                lines.append("|" + "|".join("---" for _ in headers) + "|")
                for row in rows:
                    lines.append("| " + " | ".join(self._md_cell(cell) for cell in row) + " |")
                if total is not None and total > len(rows):
                    lines += ["", md_escape(f"... {total - len(rows)} more not shown")]
                lines.append("")
        return "\n".join(lines).rstrip() + "\n"

    def text(self) -> str:
        lines: list[str] = []
        for kind, value in self._blocks:
            if kind == "heading":
                level, text = value  # type: ignore[misc]
                underline = "=" if level == 1 else "-"
                lines += [text, underline * len(text), ""]
            elif kind == "paragraph":
                lines += [value, ""]  # type: ignore[list-item]
            else:
                headers, rows, total = value  # type: ignore[misc]
                cells = [[str(cell) for cell in row] for row in rows]
                widths = [len(h) for h in headers]
                for row in cells:
                    widths = [max(width, len(cell)) for width, cell in zip(widths, row)]
                lines.append("  ".join(h.ljust(w) for h, w in zip(headers, widths)).rstrip())
                lines.append("  ".join("-" * w for w in widths))
                for row in cells:
                    lines.append("  ".join(cell.ljust(w) for cell, w in zip(row, widths)).rstrip())
                if total is not None and total > len(rows):
                    lines.append(f"... {total - len(rows)} more not shown")
                lines.append("")
        return "\n".join(lines).rstrip() + "\n"


def _summary(plan: NamingPlan, view_name: str, threshold: Optional[float]) -> list[str]:
    parts = []
    if view_name:
        parts.append(f"Binary: {printable(view_name, MAX_NAME_CHARS)}")
    if threshold is not None:
        parts.append(f"Threshold: {threshold:.2f}")
    # Once a limit was reached these counts are lower bounds.
    bound = "at least " if plan.truncated else ""
    parts.append(
        f"Strings: {plan.strings_total} found, {plan.strings_scanned} scanned, {bound}{plan.strings_used} carry a name"
    )
    parts.append(f"Candidates: {bound}{len(plan.candidates)}, renames: {len(plan.actions)}")
    if plan.truncated:
        parts.append("Limits were reached: some strings or candidates were not considered.")
    if plan.candidates_not_considered:
        parts.append(
            f"At least {plan.candidates_not_considered} candidate(s) were not considered for renaming "
            "(too many candidates in one run)."
        )
    if plan.cancelled:
        parts.append("The run was cancelled; nothing was renamed.")
    return parts


def _short_meaning(reason: str) -> str:
    return _REASON_TEXT.get(reason, reason)


def _reason_text(plan: NamingPlan, item: Rejection, threshold: Optional[float]) -> str:
    """``"reason: meaning (detail)"`` for one rejected candidate."""
    detail = ""
    if item.reason in (REASON_CONFLICT, REASON_TIE) and item.winner is not None:
        winner = plan.candidate(item.winner, item.name)
        owner = printable(plan.name_of(item.winner), MAX_NAME_CHARS) or "function"
        detail = f"won by {owner} at {item.winner:#x}"
        if winner is not None:
            detail += f", score {winner.score:.2f}"
    elif item.reason in (REASON_COMPETING, REASON_SUPERSEDED) and item.address is not None:
        action = plan.action_for(item.address)
        renamed = plan.renamed_name(item.address)
        if item.reason == REASON_SUPERSEDED and action is not None:
            detail = f"named {printable(action.new_name, MAX_NAME_CHARS)} instead"
        elif item.reason == REASON_SUPERSEDED and renamed is not None:
            detail = f"renamed {printable(renamed, MAX_NAME_CHARS)} instead"
        else:
            others = [c for c in plan.candidates_for(item.address) if c.name != item.name]
            if others:
                detail = f"{printable(others[0].name, MAX_NAME_CHARS)} {others[0].score:.2f}"
    elif item.reason == REASON_BELOW_THRESHOLD and threshold is not None:
        detail = f"needs {threshold:.2f}"
    text = f"{item.reason}: {_short_meaning(item.reason)}"
    return text + (f" ({detail})" if detail else "")


def render_plan_report(
    plan: NamingPlan,
    *,
    title: str = "Magic Strings",
    view_name: str = "",
    threshold: Optional[float] = None,
    notes: Iterable[str] = (),
    current_names: Optional[Mapping[int, str]] = None,
    max_rows: int = MAX_REPORT_ROWS,
    links: bool = False,
    footer: Iterable[str] = (),
) -> tuple[str, str]:
    """``(markdown, plain_text)`` describing the renames of ``plan``.

    ``notes`` are extra summary lines and ``footer`` lines go at the end
    (for example the next step). With ``links`` every address is a
    navigation link in the Markdown.
    """
    doc = _Document()
    doc.heading(title, 1)
    for line in _summary(plan, view_name, threshold):
        doc.paragraph(line)
    for note in notes:
        doc.paragraph(printable(note, 400))
    names = current_names or {}

    doc.heading(f"Renames ({len(plan.actions)})")
    rows: list[list[Cell]] = []
    for action in plan.actions[:max_rows]:
        candidate = plan.candidate(action.address, action.new_name)
        old = action.old_name if action.old_name is not None else names.get(action.address, "")
        rows.append(
            [
                _Address(action.address, links),
                printable(old, MAX_NAME_CHARS),
                _new_name(action.new_name, candidate),
                f"{action.score:.2f}",
                _evidence_text(candidate.best_evidence if candidate else None),
            ]
        )
    if rows:
        doc.table(["Address", "Current name", "New name", "Score", "Best evidence"], rows, len(plan.actions))
    else:
        doc.paragraph("No function qualifies for a new name.")

    listed = [item for item in plan.rejected if item.address is not None and item.reason not in _UNLISTED_REASONS]
    listed.sort(key=lambda item: (-item.score, item.address or 0, item.name))
    if listed:
        doc.heading("Not renamed (highest scores first)")
        rows = [
            [
                _Address(item.address, links),
                printable(plan.name_of(item.address) or names.get(item.address or 0, ""), MAX_NAME_CHARS),
                printable(item.name, MAX_NAME_CHARS),
                f"{item.score:.2f}",
                _reason_text(plan, item, threshold),
            ]
            for item in listed[:max_rows]
        ]
        doc.table(["Address", "Current name", "Candidate name", "Score", "Reason"], rows, len(listed))
    named = sum(1 for item in plan.rejected if item.reason == REASON_ALREADY_NAMED)
    if named:
        doc.paragraph(
            f"{named} candidate(s) for functions that already have a real or user-defined name are not listed; "
            "such functions are never renamed (Explain shows their candidates)."
        )

    if plan.inferred_loggers:
        doc.heading(f"Logging functions recognised by how they are called ({len(plan.inferred_loggers)})")
        rows = [
            [
                _Address(logger.address, links),
                printable(logger.name, MAX_NAME_CHARS),
                str(logger.callers),
                printable(logger.description, 200),
            ]
            for logger in plan.inferred_loggers[:max_rows]
        ]
        doc.table(["Address", "Name", "Callers", "Recognised by"], rows, len(plan.inferred_loggers))

    counts = plan.rejection_counts()
    if counts:
        doc.heading("Rejections by reason")
        table = [[reason, str(counts[reason]), meaning] for reason, meaning in REASONS if counts.get(reason)]
        doc.table(["Reason", "Count", "Meaning"], table)
    for line in footer:
        doc.paragraph(printable(line, 400))
    return doc.markdown(), doc.text()


def render_apply_report(
    plan: NamingPlan,
    applied: Sequence[RenameAction],
    skipped: Sequence[tuple[RenameAction, str]],
    *,
    error: Optional[str] = None,
    comments_added: int = 0,
    tags_added: int = 0,
    journal_entries_dropped: int = 0,
    warnings: Iterable[str] = (),
    view_name: str = "",
    threshold: Optional[float] = None,
    source: str = "",
    links: bool = False,
    max_rows: int = MAX_REPORT_ROWS,
) -> tuple[str, str]:
    """``(markdown, plain_text)`` describing what an apply step actually did.

    ``applied`` and ``skipped`` come from the apply result, not from the
    plan, so the report lists only renames that took effect. When ``error``
    is set the step was rolled back and no rename table is shown.
    """
    doc = _Document()
    if error:
        doc.heading("Magic Strings: apply failed, nothing changed", 1)
    else:
        doc.heading(f"Magic Strings: renamed {len(applied)} function(s)", 1)
    if view_name:
        doc.paragraph(f"Binary: {printable(view_name, MAX_NAME_CHARS)}")
    if threshold is not None:
        doc.paragraph(f"Threshold: {threshold:.2f}")
    if source:
        doc.paragraph(printable(source, 400))
    planned = len(plan.actions)
    if error:
        doc.paragraph(f"Planned renames: {planned}. The step failed and was rolled back: {printable(error, 400)}")
    else:
        doc.paragraph(f"Planned renames: {planned}, applied: {len(applied)}, skipped: {len(skipped)}")
        extras = []
        if comments_added:
            extras.append(f"{comments_added} function comment(s) added")
        if tags_added:
            extras.append(f"{tags_added} function tag(s) added")
        if extras:
            doc.paragraph(", ".join(extras).capitalize() + ".")
        if journal_entries_dropped:
            doc.paragraph(
                f"The rename journal was full; its {journal_entries_dropped} oldest entries were dropped "
                "and can no longer be restored."
            )
    for warning in warnings:
        doc.paragraph(printable(warning, 400))

    if applied and not error:
        doc.heading(f"Renamed ({len(applied)})")
        rows: list[list[Cell]] = []
        for action in applied[:max_rows]:
            candidate = plan.candidate(action.address, action.new_name)
            rows.append(
                [
                    _Address(action.address, links),
                    printable(action.old_name or "", MAX_NAME_CHARS),
                    _new_name(action.new_name, candidate),
                    f"{action.score:.2f}",
                    _evidence_text(candidate.best_evidence if candidate else None),
                ]
            )
        doc.table(["Address", "Previous name", "New name", "Score", "Best evidence"], rows, len(applied))
    real_skips = [(action, reason) for action, reason in skipped if not error or reason != "rolled back"]
    if real_skips:
        doc.heading(f"Skipped ({len(real_skips)})")
        rows = [
            [_Address(action.address, links), printable(action.new_name, MAX_NAME_CHARS), printable(reason, 200)]
            for action, reason in real_skips[:max_rows]
        ]
        doc.table(["Address", "Planned name", "Reason"], rows, len(real_skips))
    if not error and applied:
        doc.paragraph(
            "All renames form one undo step (Edit > Undo). Later, Plugins > Magic Strings > "
            "Restore names from the last apply puts the previous names back."
        )
    return doc.markdown(), doc.text()


def render_revert_report(
    reverted: Sequence[JournalEntry],
    skipped: Sequence[tuple[JournalEntry, str]],
    *,
    already_restored: Sequence[JournalEntry] = (),
    error: Optional[str] = None,
    warnings: Iterable[str] = (),
    view_name: str = "",
    scope: str = "",
    links: bool = False,
    max_rows: int = MAX_REPORT_ROWS,
) -> tuple[str, str]:
    """``(markdown, plain_text)`` describing a restore (revert) step."""
    doc = _Document()
    if error:
        doc.heading("Magic Strings: restore failed, nothing changed", 1)
    else:
        doc.heading(f"Magic Strings: restored {len(reverted)} name(s)", 1)
    if view_name:
        doc.paragraph(f"Binary: {printable(view_name, MAX_NAME_CHARS)}")
    if scope:
        doc.paragraph(printable(scope, 400))
    if error:
        doc.paragraph(f"The step failed and was rolled back: {printable(error, 400)}")
    for warning in warnings:
        doc.paragraph(printable(warning, 400))
    if already_restored:
        doc.paragraph(
            f"{len(already_restored)} function(s) already had their original name again (for example after "
            "Edit > Undo); their journal entries were removed."
        )
    if reverted and not error:
        doc.heading(f"Restored ({len(reverted)})")
        ordered = sorted(reverted, key=lambda entry: (entry.address, entry.run))
        rows: list[list[Cell]] = [
            [
                _Address(entry.address, links),
                printable(entry.old_name, MAX_NAME_CHARS),
                printable(entry.new_name, MAX_NAME_CHARS),
                str(entry.run),
            ]
            for entry in ordered[:max_rows]
        ]
        doc.table(["Address", "Restored name", "Name given by Magic Strings", "Apply run"], rows, len(reverted))
    real_skips = [(entry, reason) for entry, reason in skipped if not error or reason != "rolled back"]
    if real_skips:
        doc.heading(f"Left alone ({len(real_skips)})")
        ordered_skips = sorted(real_skips, key=lambda item: (item[0].address, item[0].run))
        rows = [
            [_Address(entry.address, links), printable(entry.new_name, MAX_NAME_CHARS), printable(reason, 200)]
            for entry, reason in ordered_skips[:max_rows]
        ]
        doc.table(["Address", "Name given by Magic Strings", "Reason"], rows, len(real_skips))
    if not reverted and not real_skips and not already_restored and not error:
        doc.paragraph("There was nothing to restore.")
    return doc.markdown(), doc.text()


def _status(plan: NamingPlan, candidate: Candidate, current_name: str = "") -> str:
    action = plan.action_for(candidate.address)
    if action is not None and action.new_name == candidate.name:
        return "chosen"
    if current_name and candidate.name == current_name:
        return "current name"
    reasons = [item for item in plan.rejections_for(candidate.address) if item.name == candidate.name]
    reasons = [item for item in reasons if item.reason != REASON_DUPLICATE] or reasons
    if not reasons:
        return "not chosen"
    item = reasons[0]
    text = item.reason
    if item.winner is not None:
        text += f" (won by {item.winner:#x})"
    return text


def _meaning(plan: NamingPlan, candidate: Candidate, threshold: Optional[float]) -> str:
    reasons = [item for item in plan.rejections_for(candidate.address) if item.name == candidate.name]
    reasons = [item for item in reasons if item.reason != REASON_DUPLICATE] or reasons
    if not reasons:
        return ""
    text = _reason_text(plan, reasons[0], threshold)
    return text.split(": ", 1)[1] if ": " in text else text


def render_function_report(
    plan: NamingPlan,
    address: int,
    *,
    current_name: str = "",
    view_name: str = "",
    threshold: Optional[float] = None,
    max_rows: int = MAX_REPORT_ROWS,
    strings: Sequence[StringDiagnostic] = (),
    notes: Iterable[str] = (),
    links: bool = False,
) -> tuple[str, str]:
    """``(markdown, plain_text)`` explaining the candidates of one function.

    ``strings`` lists the strings the function references and what became
    of each (why it did or did not give a name); ``notes`` are extra lines
    such as the state of log-call detection.
    """
    doc = _Document()
    label = printable(current_name, MAX_NAME_CHARS) if current_name else "function"
    doc.heading(f"Magic Strings: {label} at {address:#x}", 1)
    if view_name:
        doc.paragraph(f"Binary: {printable(view_name, MAX_NAME_CHARS)}")
    if threshold is not None:
        doc.paragraph(f"Threshold: {threshold:.2f}")
    action = plan.action_for(address)
    candidates = plan.candidates_for(address)
    named = bool(current_name) and not is_placeholder_name(current_name)
    if action is not None:
        doc.paragraph(f"Would be renamed to {action.new_name} (score {action.score:.2f}).")
    elif named and any(candidate.name == current_name for candidate in candidates):
        doc.paragraph(
            "The function already carries one of the candidate names. Functions with a real or user-defined "
            "name are never renamed."
        )
    elif named:
        doc.paragraph(
            f"The function already has a name ({printable(current_name, MAX_NAME_CHARS)}); functions with a real or "
            "user-defined name are never renamed. The candidates below show what its strings suggest."
        )
    elif candidates:
        doc.paragraph("Would not be renamed; see the reasons below.")
    elif strings:
        doc.paragraph("None of the strings this function references gives a usable name; see why below.")
    else:
        doc.paragraph("No debug or log string referenced by this function carries a usable name.")
    for note in notes:
        doc.paragraph(printable(note, 400))

    if candidates:
        doc.heading("Candidates")
        rows: list[list[Cell]] = []
        for candidate in candidates[:max_rows]:
            status = _status(plan, candidate, current_name)
            why = "" if status in ("chosen", "current name") else _meaning(plan, candidate, threshold)
            rows.append([printable(candidate.name, MAX_NAME_CHARS), f"{candidate.score:.2f}", status, why])
        doc.table(["Name", "Score", "Status", "Why"], rows, len(candidates))
    for candidate in candidates[:max_rows]:
        doc.heading(f"Evidence for {printable(candidate.name, MAX_NAME_CHARS)}")
        rows = [
            [
                _Address(item.string_address, links),
                item.kind.value,
                f"{item.confidence:.2f}",
                str(item.shared_by),
                _role_text(item),
                printable(item.excerpt),
            ]
            for item in candidate.evidence[:max_rows]
        ]
        doc.table(["String", "Kind", "Confidence", "Functions", "Log call", "Text"], rows, len(candidate.evidence))
        for item in candidate.evidence[:max_rows]:
            if item.full_name:
                doc.paragraph(f"Shortened to the name length limit from {printable(item.full_name, MAX_NAME_CHARS * 3)}.")
                break
        best = candidate.best_evidence
        if best is not None and best.kind is Kind.QUALIFIED_NAME and "(" in (best.text or best.excerpt):
            doc.paragraph(f"Recovered signature: {printable(best.text or best.excerpt, MAX_SIGNATURE_CHARS)}")

    if strings:
        doc.heading(f"Strings referenced by this function ({len(strings)})")
        rows = [
            [
                _Address(item.address, links),
                printable(item.text),
                ("used: " if item.used else "") + printable(item.status, 300) + (" (via data)" if item.via_data else ""),
            ]
            for item in strings[:max_rows]
        ]
        doc.table(["String", "Text", "Result"], rows, len(strings))
    return doc.markdown(), doc.text()


def rejection_meaning(reason: str) -> str:
    """Human-readable explanation of a rejection reason."""
    return _REASON_TEXT.get(reason, reason)


def describe_rejection(item: Rejection) -> str:
    text = f"{_hex(item.address)} {printable(item.name, MAX_NAME_CHARS)}: {rejection_meaning(item.reason)}"
    if item.winner is not None:
        text += f" ({item.winner:#x})"
    return text


# --------------------------------------------------------------------------
# Plan export (every row, no MAX_REPORT_ROWS cap)
# --------------------------------------------------------------------------

#: ``format`` field of a JSON export.
EXPORT_FORMAT = "magic-strings-plan"
#: ``version`` field of a JSON export; raised when the meaning of a field changes.
EXPORT_FORMAT_VERSION = 1
#: Columns of a CSV export, and keys of every row of a JSON export, in order.
EXPORT_COLUMNS: tuple[str, ...] = (
    "section",
    "address",
    "current_name",
    "name",
    "score",
    "reason",
    "detail",
    "evidence_address",
    "evidence_kind",
    "evidence_role",
    "evidence_text",
)
#: Characters kept per exported text field (names are at most 256 characters long).
EXPORT_CELL_CHARS = 2048
# A spreadsheet treats a cell that starts with one of these as a formula.
_FORMULA_START = ("=", "+", "-", "@")


def _export_text(text: object) -> str:
    return printable("" if text is None else text, EXPORT_CELL_CHARS)


def _export_evidence(item: Optional[Evidence]) -> dict[str, object]:
    if item is None:
        return {"evidence_address": "", "evidence_kind": "", "evidence_role": "", "evidence_text": ""}
    return {
        "evidence_address": f"{item.string_address:#x}",
        "evidence_kind": item.kind.value,
        "evidence_role": item.role or ("log" if item.log_call else ""),
        "evidence_text": _export_text(item.excerpt),
    }


def plan_export_rows(
    plan: NamingPlan, *, threshold: Optional[float] = None, current_names: Optional[Mapping[int, str]] = None
) -> list[dict[str, object]]:
    """Every row of ``plan`` for an export, with the keys of :data:`EXPORT_COLUMNS`.

    Unlike the reports, nothing is left out: one ``rename`` row per action,
    one ``not-renamed`` row per rejected candidate (highest scores first,
    every reason, including those the plan report only counts) and one
    ``logger`` row per logging function recognised by how it is called.
    Text is escaped as in the reports (:func:`printable`). ``score`` is a
    number (None for logger rows); every other value is a string.
    """
    names = current_names or {}
    rows: list[dict[str, object]] = []
    for action in plan.actions:
        candidate = plan.candidate(action.address, action.new_name)
        old = action.old_name if action.old_name is not None else names.get(action.address, "")
        full = next((item.full_name for item in candidate.evidence if item.full_name), "") if candidate else ""
        row: dict[str, object] = {
            "section": "rename",
            "address": f"{action.address:#x}",
            "current_name": _export_text(old),
            "name": _export_text(action.new_name),
            "score": round(action.score, 4),
            "reason": "",
            "detail": f"shortened from {_export_text(full)}" if full else "",
        }
        row.update(_export_evidence(candidate.best_evidence if candidate else None))
        rows.append(row)
    rejected = sorted(plan.rejected, key=lambda item: (-item.score, item.address is None, item.address or 0, item.name))
    for item in rejected:
        current = ""
        if item.address is not None:
            current = plan.name_of(item.address) or names.get(item.address, "")
        candidate = plan.candidate(item.address, item.name) if item.address is not None else None
        row = {
            "section": "not-renamed",
            "address": _hex(item.address) if item.address is not None else "",
            "current_name": _export_text(current),
            "name": _export_text(item.name),
            "score": round(item.score, 4),
            "reason": item.reason,
            "detail": _export_text(_reason_text(plan, item, threshold)),
        }
        row.update(_export_evidence(candidate.best_evidence if candidate else None))
        rows.append(row)
    for logger in plan.inferred_loggers:
        row = {
            "section": "logger",
            "address": f"{logger.address:#x}",
            "current_name": _export_text(logger.name),
            "name": "",
            "score": None,
            "reason": "",
            "detail": _export_text(f"{logger.callers} caller(s); {logger.description}"),
        }
        row.update(_export_evidence(None))
        rows.append(row)
    return rows


def _csv_cell(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, float):
        return f"{value:.4f}"
    text = str(value)
    if text.startswith(_FORMULA_START):
        return "'" + text
    return text


def render_plan_csv(
    plan: NamingPlan, *, threshold: Optional[float] = None, current_names: Optional[Mapping[int, str]] = None
) -> str:
    """The rows of :func:`plan_export_rows` as CSV text (a header line, then one line per row).

    A text cell that a spreadsheet would read as a formula (starting with
    ``=``, ``+``, ``-`` or ``@``, such as an Objective-C name ``-[Foo bar:]``)
    is prefixed with ``'``.
    """
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(EXPORT_COLUMNS)
    for row in plan_export_rows(plan, threshold=threshold, current_names=current_names):
        writer.writerow([_csv_cell(row[column]) for column in EXPORT_COLUMNS])
    return out.getvalue()


def render_plan_json(
    plan: NamingPlan,
    *,
    view_name: str = "",
    threshold: Optional[float] = None,
    current_names: Optional[Mapping[int, str]] = None,
) -> str:
    """The rows of :func:`plan_export_rows` and a summary as JSON text (ASCII, ends with a newline)."""
    document = {
        "format": EXPORT_FORMAT,
        "version": EXPORT_FORMAT_VERSION,
        "binary": _export_text(view_name),
        "threshold": threshold,
        "summary": {
            "strings_total": plan.strings_total,
            "strings_scanned": plan.strings_scanned,
            "strings_used": plan.strings_used,
            "candidates": len(plan.candidates),
            "renames": len(plan.actions),
            "not_renamed": len(plan.rejected),
            "inferred_loggers": len(plan.inferred_loggers),
            "truncated": plan.truncated,
            "candidates_not_considered": plan.candidates_not_considered,
        },
        "rows": plan_export_rows(plan, threshold=threshold, current_names=current_names),
    }
    return json.dumps(document, indent=2, ensure_ascii=True) + "\n"
