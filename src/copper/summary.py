"""Count the findings of a report, independently of how they are displayed."""

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, replace
from enum import StrEnum

from copper.model import Finding, Report, Severity
from copper.referential import (
    CWE_TOP25,
    CWE_TOP25_YEAR,
    OWASP_EDITIONS,
    OWASP_LATEST_EDITION,
    OWASP_NAMES,
)
from copper.sca import ScaFinding, ScaReport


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
    DIRECT = "direct"
    PACKAGES = "packages"
    EXPLOITED = "exploited"


@dataclass(frozen=True, slots=True)
class Section:
    """One titled table."""

    title: str
    header: str
    rows: tuple[tuple[str, int | str], ...]
    value_header: str = "Count"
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


def severity_section(report: Report | ScaReport) -> Section:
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


def _cwe(findings: list[Finding] | list[ScaFinding]) -> Section:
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


def _packages(findings: list[ScaFinding]) -> Section:
    """Count vulnerabilities per package version."""
    values = (f"{f.package.name} {f.package.version}".strip() for f in findings)
    ranked = _ranked("Vulnerable packages", "Package", "📦", values)
    fixable = sum(bool(f.fixed_versions) for f in findings)
    note = f"Vulnerabilities with a fixed version: {fixable} of {len(findings)}."
    return replace(ranked, note=note if findings else None, note_icon="🔧")


def _direct(findings: list[ScaFinding]) -> Section:
    """Count the vulnerabilities of the packages the project declares itself."""
    values = (f"{f.package.name} {f.package.version}".strip() for f in findings if f.direct)
    ranked = _ranked("Vulnerable direct dependencies", "Package", "🎯", values)
    unknown = sum(f.direct is None for f in findings)
    indirect = sum(f.direct is False for f in findings)
    notes = []
    if indirect:
        notes.append(f"Vulnerabilities in other packages: {indirect}.")
    if unknown:
        notes.append(
            f"Vulnerabilities where it is unknown: {unknown} (give --source, or use copper sca)."
        )
    return replace(ranked, note=" ".join(notes) or None, note_icon="💡")


def _exploited(findings: list[ScaFinding]) -> Section:
    """List vulnerabilities known to be exploited, the most likely first."""
    listed = sorted((f for f in findings if f.kev), key=lambda f: -(f.epss or 0))
    rows: list[tuple[str, int | str]] = []
    for f in listed:
        label = f"{f.vulnerability_id} in {f.package.name} {f.package.version}"
        if f.fixed_versions:
            label += f", fixed in {', '.join(f.fixed_versions)}"
        rows.append((label, "-" if f.epss is None else f"{f.epss:.0%}"))
    unknown = bool(findings) and all(f.kev is None for f in findings)
    return Section(
        "Known exploited vulnerabilities (CISA KEV)",
        "Vulnerability",
        tuple(rows),
        value_header="EPSS",
        note="This report carries no exploitation data." if unknown else None,
        icon="🔥",
        empty_note=True,
    )


def _sca_section(report: ScaReport, detail: Detail) -> Section | None:
    """Optional sections that make sense for dependencies."""
    findings = [f for f in report.findings if not f.suppressed]
    match detail:
        case Detail.DIRECT:
            return _direct(findings)
        case Detail.PACKAGES:
            return _packages(findings)
        case Detail.EXPLOITED:
            return _exploited(findings)
        case Detail.TECHNOLOGIES:
            values = (f.package.type for f in findings)
            return _ranked("Ecosystems", "Ecosystem", "🔣", values)
        case Detail.CWE:
            return _cwe(findings)
        case _:
            return None


def detail_section(report: Report | ScaReport, detail: Detail) -> Section | None:
    """Build one of the optional sections from active findings, when it applies."""
    if isinstance(report, ScaReport):
        return _sca_section(report, detail)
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
        case _:
            return None


def notices(report: Report | ScaReport) -> list[str]:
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
