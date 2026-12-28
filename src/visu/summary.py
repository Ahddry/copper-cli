"""Count the findings of a report, independently of how they are displayed."""

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, replace
from enum import StrEnum

from visu.model import Finding, Report, Severity
from visu.referential import (
    CWE_TOP25,
    CWE_TOP25_YEAR,
    OWASP_EDITIONS,
    OWASP_LATEST_EDITION,
    OWASP_NAMES,
)


class Detail(StrEnum):
    """Optional sections of a summary, in display order."""

    TECHNOLOGIES = "technologies"
    OWASP = "owasp"
    OWASP_2021 = "owasp_2021"
    OWASP_2017 = "owasp_2017"
    OWASP_ALL = "owasp_all"
    CWE = "cwe"
    FILES = "files"
    CLASSES = "classes"


@dataclass(frozen=True, slots=True)
class Section:
    """One titled table."""

    title: str
    header: str
    rows: tuple[tuple[str, int], ...]
    total: int | None = None
    note: str | None = None
    icon: str = ""
    note_icon: str = ""
    # A note carrying no information, only shown in verbose mode.
    empty_note: bool = False
    # Show the number of rows next to the total.
    count_rows: bool = False

    @property
    def is_empty(self) -> bool:
        """Tell whether the section has nothing worth showing."""
        return not self.rows and (self.note is None or self.empty_note)


def _ranked(title: str, header: str, icon: str, values: Iterable[str]) -> Section:
    """Count values, most frequent first, with a total."""
    counts = Counter(values)
    rows = tuple(sorted(counts.items(), key=lambda row: (-row[1], row[0])))
    return Section(title, header, rows, total=sum(counts.values()), icon=icon, count_rows=True)


def severity_section(report: Report) -> Section:
    """Count active findings per severity."""
    counts = Counter(f.severity for f in report.findings if not f.suppressed)
    rows = tuple(
        (severity.value.capitalize(), counts[severity])
        for severity in Severity
        if severity is not Severity.INFO or counts[severity]
    )
    return Section("Results summary", "Severity", rows, total=sum(counts.values()), icon="📄")


def _owasp(title: str, findings: list[Finding], editions: tuple[str, ...]) -> Section:
    """Count OWASP categories: the first edition in full, the others only where they match."""
    counts = Counter(o.id for f in findings for o in f.owasp if o.id[-4:] in editions)
    listed = OWASP_EDITIONS[editions[0]]
    others = sorted((k for k in counts if k not in listed), key=lambda k: (-int(k[-4:]), k))
    keys = [*listed, *others] if counts else []
    rows = tuple((f"{key} - {OWASP_NAMES.get(key, 'Unknown')}", counts[key]) for key in keys)
    return Section(title, "OWASP", rows, icon="🔟")


def _cwe(findings: list[Finding]) -> Section:
    """Count CWE weaknesses and those belonging to the latest Top 25."""
    names = {w.id: w.name for f in findings for w in f.cwe if w.name}
    labels = (f"{w.id}: {names[w.id]}" if w.id in names else w.id for f in findings for w in f.cwe)
    ranked = _ranked("CWE", "CWE", "📢", labels)
    top = sum(any(w.id in CWE_TOP25 for w in f.cwe) for f in findings)
    return replace(
        ranked,
        total=None,
        note=f"Findings in the CWE Top 25 ({CWE_TOP25_YEAR}): {top}",
        note_icon="🔥",
        empty_note=not top,
    )


def _other_editions(findings: list[Finding]) -> str | None:
    """Point at the categories that the latest-edition table does not show."""
    latest = OWASP_LATEST_EDITION
    older = [e for e in OWASP_EDITIONS if e != latest]
    present = [e for e in older if any(o.id.endswith(e) for f in findings for o in f.owasp)]
    if not present:
        return None
    listed = ", ".join(f"{edition} (--owasp-{edition})" for edition in present)
    note = f"Other OWASP editions reported: {listed}."
    missing = sum(
        bool(f.owasp) and not any(o.id.endswith(latest) for o in f.owasp) for f in findings
    )
    if missing:
        note += f" Findings without a {latest} category: {missing}."
    return note


def detail_section(report: Report, detail: Detail) -> Section:
    """Build one of the optional sections from active findings."""
    findings = [f for f in report.findings if not f.suppressed]
    match detail:
        case Detail.TECHNOLOGIES:
            values = (t for f in findings for t in f.technologies)
            return _ranked("Languages", "Technology", "🔣", values)
        case Detail.FILES:
            values = (f.location.path for f in findings)
            return _ranked("Files with vulnerabilities", "File", "📁", values)
        case Detail.CLASSES:
            values = (c for f in findings for c in f.vulnerability_classes)
            return _ranked("Vulnerability classes", "Vulnerability class", "🎯", values)
        case Detail.CWE:
            return _cwe(findings)
        case Detail.OWASP:
            latest = OWASP_LATEST_EDITION
            section = _owasp(f"OWASP Top 10:{latest}", findings, (latest,))
            return replace(section, note=_other_editions(findings), note_icon="💡")
        case Detail.OWASP_2021:
            return _owasp("OWASP Top 10:2021", findings, ("2021",))
        case Detail.OWASP_2017:
            return _owasp("OWASP Top 10:2017", findings, ("2017",))
        case Detail.OWASP_ALL:
            return _owasp("OWASP Top 10, all editions", findings, tuple(OWASP_EDITIONS))


def notices(report: Report) -> list[str]:
    """Warn about anything that makes the counts incomplete."""
    messages = []
    suppressed = sum(f.suppressed for f in report.findings)
    if suppressed:
        messages.append(f"{suppressed} suppressed findings are not counted.")
    if report.scan.errors:
        messages.append(
            f"{len(report.scan.errors)} scan errors: some files may not be fully analysed."
        )
    return messages
