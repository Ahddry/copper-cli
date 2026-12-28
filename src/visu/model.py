"""Tool-independent representation of a SAST report, and its native JSON format."""

from dataclasses import asdict, dataclass
from enum import StrEnum

from visu.jsontools import (
    ReportError,
    as_int,
    as_list,
    as_object,
    as_str,
    optional_str,
    str_tuple,
)

SCHEMA_VERSION = "1.0"


class Severity(StrEnum):
    """Severity of a finding, from the most to the least serious."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Level(StrEnum):
    """Qualitative level used for confidence, likelihood and impact."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass(frozen=True, slots=True)
class Location:
    """Position of a finding, with lines and columns starting at 1."""

    path: str
    start_line: int
    start_column: int | None = None
    end_line: int | None = None
    end_column: int | None = None


@dataclass(frozen=True, slots=True)
class Weakness:
    """CWE entry attached to a finding."""

    id: str
    name: str | None = None


@dataclass(frozen=True, slots=True)
class Finding:
    """One vulnerability reported by a scanner."""

    rule_id: str
    severity: Severity
    message: str
    location: Location
    snippet: str | None = None
    # None when the matched code is unavailable: the finding cannot be tracked.
    fingerprint: str | None = None
    cwe: tuple[Weakness, ...] = ()
    owasp: tuple[str, ...] = ()
    # Entries of 'owasp' computed here rather than reported by the scanner.
    owasp_derived: tuple[str, ...] = ()
    confidence: Level | None = None
    likelihood: Level | None = None
    impact: Level | None = None
    references: tuple[str, ...] = ()
    vulnerability_classes: tuple[str, ...] = ()
    technologies: tuple[str, ...] = ()
    # Silenced in the source code or by the scanner configuration.
    suppressed: bool = False


@dataclass(frozen=True, slots=True)
class Tool:
    """Scanner that produced a report."""

    name: str
    version: str | None = None


@dataclass(frozen=True, slots=True)
class Report:
    """A complete scan result, self-contained so it can be opened or submitted alone."""

    tool: Tool
    findings: tuple[Finding, ...]
    scanned_at: str | None = None
    scanned_paths: tuple[str, ...] = ()
    scan_errors: tuple[str, ...] = ()


def report_to_dict(report: Report) -> dict[str, object]:
    """Serialise a report to the native JSON document."""
    return {"schema_version": SCHEMA_VERSION, **asdict(report)}


def _level(value: object) -> Level | None:
    """Parse an optional qualitative level."""
    return Level(value) if isinstance(value, str) and value in set(Level) else None


def _optional_int(value: object, where: str) -> int | None:
    """Parse an integer that may be null."""
    return None if value is None else as_int(value, where)


def _weakness_from_dict(value: object, where: str) -> Weakness:
    """Rebuild one CWE entry."""
    data = as_object(value, where)
    return Weakness(as_str(data.get("id"), f"{where}.id"), optional_str(data.get("name")))


def _finding_from_dict(value: object, where: str) -> Finding:
    """Rebuild one finding from the native format."""
    data = as_object(value, where)
    location = as_object(data.get("location"), f"{where}.location")
    severity = data.get("severity")
    if not isinstance(severity, str) or severity not in set(Severity):
        raise ReportError(f"{where}.severity: unknown value {severity!r}")
    return Finding(
        rule_id=as_str(data.get("rule_id"), f"{where}.rule_id"),
        severity=Severity(severity),
        message=as_str(data.get("message"), f"{where}.message"),
        location=Location(
            path=as_str(location.get("path"), f"{where}.location.path"),
            start_line=as_int(location.get("start_line"), f"{where}.location.start_line"),
            start_column=_optional_int(location.get("start_column"), f"{where}.start_column"),
            end_line=_optional_int(location.get("end_line"), f"{where}.end_line"),
            end_column=_optional_int(location.get("end_column"), f"{where}.end_column"),
        ),
        snippet=optional_str(data.get("snippet")),
        fingerprint=optional_str(data.get("fingerprint")),
        cwe=tuple(
            _weakness_from_dict(item, f"{where}.cwe[]")
            for item in as_list(data.get("cwe", []), f"{where}.cwe")
        ),
        owasp=str_tuple(data.get("owasp")),
        owasp_derived=str_tuple(data.get("owasp_derived")),
        confidence=_level(data.get("confidence")),
        likelihood=_level(data.get("likelihood")),
        impact=_level(data.get("impact")),
        references=str_tuple(data.get("references")),
        vulnerability_classes=str_tuple(data.get("vulnerability_classes")),
        technologies=str_tuple(data.get("technologies")),
        suppressed=data.get("suppressed") is True,
    )


def report_from_dict(value: object) -> Report:
    """Rebuild a report from the native format, rejecting unknown schema versions."""
    data = as_object(value, "report")
    version = data.get("schema_version")
    if version != SCHEMA_VERSION:
        raise ReportError(f"Unsupported schema version: {version!r}")
    tool = as_object(data.get("tool"), "tool")
    findings = as_list(data.get("findings"), "findings")
    return Report(
        tool=Tool(as_str(tool.get("name"), "tool.name"), optional_str(tool.get("version"))),
        findings=tuple(
            _finding_from_dict(item, f"findings[{index}]") for index, item in enumerate(findings)
        ),
        scanned_at=optional_str(data.get("scanned_at")),
        scanned_paths=str_tuple(data.get("scanned_paths")),
        scan_errors=str_tuple(data.get("scan_errors")),
    )
