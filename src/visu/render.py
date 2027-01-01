"""Turn a summary into console, plain text or Markdown output.

Every string taken from a report is untrusted: control characters are removed (terminal escape
injection) and Markdown syntax is escaped.
"""

import html
import re
from collections.abc import Sequence
from enum import StrEnum

from tabulate import tabulate

from visu.model import Report
from visu.sca import ScaReport
from visu.summary import Detail, Section, detail_section, notices, severity_section


class Format(StrEnum):
    """Supported output formats."""

    CONSOLE = "console"
    TEXT = "text"
    MARKDOWN = "markdown"


_TABLE_STYLES = {
    Format.CONSOLE: "rounded_outline",
    Format.TEXT: "simple",
    Format.MARKDOWN: "github",
}
_BOLD = "1"
_DIM = "2"
_COLOURS = {"Critical": "95", "High": "91", "Medium": "33", "Low": "92"}
_MARKDOWN_SPECIAL = re.compile(r"([\\`*_\[\]|#~!@])")


def clean(text: str, fmt: Format) -> str:
    """Neutralise a string coming from a report."""
    printable = "".join(char if char.isprintable() else " " for char in text)
    if fmt is Format.MARKDOWN:
        # HTML entities for tags, backslashes for the Markdown syntax.
        return _MARKDOWN_SPECIAL.sub(r"\\\1", html.escape(printable, quote=False))
    return printable


def _paint(text: str, code: str, colour: bool) -> str:
    """Wrap a text in an ANSI style when colour is enabled."""
    return f"\033[{code}m{text}\033[0m" if colour else text


def _table(
    section: Section, fmt: Format, colour: bool, verbose: bool, style: str | None = None
) -> str:
    """Render one section with its title and note. Icons are for the console only."""
    rows: list[list[str]] = []
    for label, count in section.rows:
        shown = clean(label, fmt)
        if label in _COLOURS:
            shown = _paint(shown, _COLOURS[label], colour)
        rows.append([shown, clean(str(count), fmt) if isinstance(count, str) else str(count)])
    if rows and section.total is not None:
        total = str(section.total)
        if section.count_rows:
            total += f" in {len(section.rows)}"
        rows.append([_paint("Total", _BOLD, colour), _paint(total, _BOLD, colour)])

    console = fmt is Format.CONSOLE
    if fmt is Format.MARKDOWN:
        title = f"### {section.title}"
    elif console:
        title = f"{section.icon} {_paint(section.title + ':', _BOLD, colour)}"
    else:
        title = f"{section.title}:"
    body = (
        tabulate(
            rows,
            headers=[section.header, section.value_header],
            tablefmt=style or _TABLE_STYLES[fmt],
            colalign=("left", "right"),
            disable_numparse=True,
        )
        if rows
        else "None"
    )
    blocks = [title, "", body] if fmt is Format.MARKDOWN else [title, body]
    if section.note and (verbose or not section.empty_note):
        note = f"{section.note_icon} {section.note}" if console else section.note
        blocks += ["", _paint(note, _DIM, colour)]
    return "\n".join(blocks)


def render(
    report: Report | ScaReport,
    details: Sequence[Detail],
    fmt: Format,
    colour: bool = False,
    verbose: bool = False,
) -> str:
    """Render the severity summary followed by the requested sections.

    Sections with nothing to show are left out, unless verbose.
    """
    console = fmt is Format.CONSOLE
    colour = colour and console
    header = " ".join(filter(None, [report.scan.tool.name, report.scan.tool.version]))
    if report.scan.started_at:
        header += f", scanned on {report.scan.started_at}"
    blocks = [f"{'🤖 ' if console else ''}Scanner: {clean(header, fmt)}"]
    grid = "rounded_grid" if console else None
    blocks.append(_table(severity_section(report), fmt, colour, verbose, grid))
    sections = (detail_section(report, detail) for detail in details)
    blocks += [
        _table(s, fmt, colour, verbose)
        for s in sections
        if s is not None and (verbose or not s.is_empty)
    ]
    blocks += [f"🚨 {notice}" if console else notice for notice in notices(report)]
    return "\n\n".join(blocks) + "\n"
