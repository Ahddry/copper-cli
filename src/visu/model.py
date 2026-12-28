"""Tool-independent representation of a SAST report, and its native JSON format.

The format is documented in docs/datamodel.md.
"""

from dataclasses import asdict, dataclass, field, fields
from enum import StrEnum
from uuid import uuid4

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


class OwaspOrigin(StrEnum):
    """Where an OWASP category comes from."""

    SCANNER = "scanner"
    CWE = "cwe"
    CATEGORY = "category"


class SuppressionKind(StrEnum):
    """How a finding was silenced."""

    IN_SOURCE = "in_source"
    EXTERNAL = "external"


class Verification(StrEnum):
    """How far an auditor checked a finding. Scanners leave it empty."""

    CONFIRMED = "confirmed"
    CONFIRMED_IN_CODE = "confirmed_in_code"
    UNCONFIRMED = "unconfirmed"


@dataclass(frozen=True, slots=True)
class CvssScore:
    """CVSS score or vector, with the version and tool it comes from.

    The score is null when only the vector is known: it is never made up.
    """

    version: str
    score: float | None = None
    vector: str | None = None
    source: str | None = None


@dataclass(frozen=True, slots=True)
class Audit:
    """Description of a manual or assisted audit."""

    title: str | None = None
    scope: str | None = None
    method: tuple[str, ...] = ()
    limitations: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Tool:
    """Scanner that produced a report."""

    name: str
    version: str | None = None


@dataclass(frozen=True, slots=True)
class RuleSet:
    """Set of rules used by a scan, pinned when possible."""

    name: str
    source: str | None = None
    revision: str | None = None
    sha256: str | None = None


@dataclass(frozen=True, slots=True)
class ScanError:
    """Problem met by the scanner: the report may be incomplete."""

    message: str
    level: str | None = None
    type: str | None = None
    path: str | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class Scan:
    """How and when the report was produced."""

    started_at: str | None = None
    duration_seconds: float | None = None
    tool: Tool
    rule_sets: tuple[RuleSet, ...] = ()
    scanned_paths: tuple[str, ...] = ()
    errors: tuple[ScanError, ...] = ()


@dataclass(frozen=True, slots=True)
class Source:
    """Version of the code that was scanned. The repository URL holds no credential."""

    repository: str | None = None
    branch: str | None = None
    commit: str | None = None


@dataclass(frozen=True, slots=True)
class Rule:
    """Detection rule behind a finding."""

    id: str
    name: str | None = None
    rule_set: str | None = None
    url: str | None = None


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
class OwaspCategory:
    """OWASP Top 10 category, such as A05:2025."""

    id: str
    origin: OwaspOrigin = OwaspOrigin.SCANNER


@dataclass(frozen=True, slots=True)
class Recommendation:
    """Fix proposed by a scanner or an auditor."""

    description: str | None = None
    replacement: str | None = None


@dataclass(frozen=True, slots=True)
class Suppression:
    """Why a finding is silenced."""

    kind: SuppressionKind
    justification: str | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class Finding:
    """One vulnerability reported by a scanner."""

    # None when the matched code is unavailable: the finding cannot be tracked.
    fingerprint: str | None = None
    rule: Rule
    title: str
    severity: Severity
    original_severity: str | None = None
    message: str
    location: Location
    snippet: str | None = None
    cwe: tuple[Weakness, ...] = ()
    owasp: tuple[OwaspCategory, ...] = ()
    confidence: Level | None = None
    likelihood: Level | None = None
    impact: Level | None = None
    verification: Verification | None = None
    cvss: tuple[CvssScore, ...] = ()
    vulnerability_classes: tuple[str, ...] = ()
    technologies: tuple[str, ...] = ()
    references: tuple[str, ...] = ()
    recommendation: Recommendation | None = None
    suppression: Suppression | None = None

    @property
    def suppressed(self) -> bool:
        """Tell whether the finding is silenced."""
        return self.suppression is not None


@dataclass(frozen=True, slots=True, kw_only=True)
class Report:
    """A complete scan result, self-contained so it can be opened or submitted alone."""

    report_id: str = field(default_factory=lambda: str(uuid4()))
    scan: Scan
    source: Source | None = None
    audit: Audit | None = None
    findings: tuple[Finding, ...]


def report_to_dict(report: Report) -> dict[str, object]:
    """Serialise a report to the native JSON document."""
    return {"schema_version": SCHEMA_VERSION, **asdict(report)}


def _level(value: object) -> Level | None:
    """Parse an optional qualitative level."""
    return Level(value) if isinstance(value, str) and value in set(Level) else None


def _optional_int(value: object, where: str) -> int | None:
    """Parse an integer that may be null."""
    return None if value is None else as_int(value, where)


def _known(value: object, where: str, model: type) -> dict[str, object]:
    """Parse an object, rejecting unknown keys so that a typo never loses data silently."""
    data = as_object(value, where)
    unknown = sorted(set(data) - {item.name for item in fields(model)})
    if unknown:
        raise ReportError(f"{where}: unknown keys {', '.join(unknown)}")
    return data


def _objects(value: object, where: str, model: type) -> list[dict[str, object]]:
    """Parse an optional list of objects."""
    items = [] if value is None else as_list(value, where)
    return [_known(item, f"{where}[]", model) for item in items]


def _scan_from_dict(value: object) -> Scan:
    """Rebuild the description of the scan."""
    data = _known(value, "scan", Scan)
    tool = _known(data.get("tool"), "scan.tool", Tool)
    duration = data.get("duration_seconds")
    return Scan(
        started_at=optional_str(data.get("started_at")),
        duration_seconds=float(duration) if isinstance(duration, int | float) else None,
        tool=Tool(as_str(tool.get("name"), "scan.tool.name"), optional_str(tool.get("version"))),
        rule_sets=tuple(
            RuleSet(
                as_str(item.get("name"), "scan.rule_sets[].name"),
                optional_str(item.get("source")),
                optional_str(item.get("revision")),
                optional_str(item.get("sha256")),
            )
            for item in _objects(data.get("rule_sets"), "scan.rule_sets", RuleSet)
        ),
        scanned_paths=str_tuple(data.get("scanned_paths")),
        errors=tuple(
            ScanError(
                as_str(item.get("message"), "scan.errors[].message"),
                optional_str(item.get("level")),
                optional_str(item.get("type")),
                optional_str(item.get("path")),
            )
            for item in _objects(data.get("errors"), "scan.errors", ScanError)
        ),
    )


def _source_from_dict(value: object) -> Source | None:
    """Rebuild the optional description of the scanned code."""
    if value is None:
        return None
    data = _known(value, "source", Source)
    return Source(
        optional_str(data.get("repository")),
        optional_str(data.get("branch")),
        optional_str(data.get("commit")),
    )


def _owasp_from_dict(data: dict[str, object], where: str) -> OwaspCategory:
    """Rebuild one OWASP category."""
    origin = data.get("origin")
    if not isinstance(origin, str) or origin not in set(OwaspOrigin):
        raise ReportError(f"{where}.origin: unknown value {origin!r}")
    return OwaspCategory(as_str(data.get("id"), f"{where}.id"), OwaspOrigin(origin))


def _recommendation_from_dict(value: object, where: str) -> Recommendation | None:
    """Rebuild the optional recommendation."""
    if value is None:
        return None
    data = _known(value, where, Recommendation)
    return Recommendation(
        optional_str(data.get("description")), optional_str(data.get("replacement"))
    )


def _suppression_from_dict(value: object, where: str) -> Suppression | None:
    """Rebuild the optional suppression."""
    if value is None:
        return None
    data = _known(value, where, Suppression)
    kind = data.get("kind")
    if not isinstance(kind, str) or kind not in set(SuppressionKind):
        raise ReportError(f"{where}.kind: unknown value {kind!r}")
    return Suppression(SuppressionKind(kind), optional_str(data.get("justification")))


def _audit_from_dict(value: object) -> Audit | None:
    """Rebuild the optional audit description."""
    if value is None:
        return None
    data = _known(value, "audit", Audit)
    return Audit(
        optional_str(data.get("title")),
        optional_str(data.get("scope")),
        str_tuple(data.get("method")),
        str_tuple(data.get("limitations")),
    )


def _verification_from_dict(value: object, where: str) -> Verification | None:
    """Parse the optional verification status."""
    if value is None:
        return None
    if not isinstance(value, str) or value not in set(Verification):
        raise ReportError(f"{where}: unknown value {value!r}")
    return Verification(value)


def _cvss_from_dict(data: dict[str, object], where: str) -> CvssScore:
    """Rebuild one CVSS entry, which needs a score, a vector or both."""
    score = data.get("score")
    if score is not None and (
        not isinstance(score, int | float) or isinstance(score, bool) or not 0 <= score <= 10
    ):
        raise ReportError(f"{where}.score: expected a number from 0 to 10, or null")
    vector = optional_str(data.get("vector"))
    if score is None and vector is None:
        raise ReportError(f"{where}: a score or a vector is required")
    return CvssScore(
        as_str(data.get("version"), f"{where}.version"),
        None if score is None else float(score),
        vector,
        optional_str(data.get("source")),
    )


def _finding_from_dict(value: object, where: str) -> Finding:
    """Rebuild one finding from the native format."""
    data = _known(value, where, Finding)
    rule = _known(data.get("rule"), f"{where}.rule", Rule)
    location = _known(data.get("location"), f"{where}.location", Location)
    severity = data.get("severity")
    if not isinstance(severity, str) or severity not in set(Severity):
        raise ReportError(f"{where}.severity: unknown value {severity!r}")
    return Finding(
        fingerprint=optional_str(data.get("fingerprint")),
        rule=Rule(
            as_str(rule.get("id"), f"{where}.rule.id"),
            optional_str(rule.get("name")),
            optional_str(rule.get("rule_set")),
            optional_str(rule.get("url")),
        ),
        title=as_str(data.get("title"), f"{where}.title"),
        severity=Severity(severity),
        original_severity=optional_str(data.get("original_severity")),
        message=as_str(data.get("message"), f"{where}.message"),
        location=Location(
            path=as_str(location.get("path"), f"{where}.location.path"),
            start_line=as_int(location.get("start_line"), f"{where}.location.start_line"),
            start_column=_optional_int(location.get("start_column"), f"{where}.start_column"),
            end_line=_optional_int(location.get("end_line"), f"{where}.end_line"),
            end_column=_optional_int(location.get("end_column"), f"{where}.end_column"),
        ),
        snippet=optional_str(data.get("snippet")),
        cwe=tuple(
            Weakness(as_str(item.get("id"), f"{where}.cwe[].id"), optional_str(item.get("name")))
            for item in _objects(data.get("cwe"), f"{where}.cwe", Weakness)
        ),
        owasp=tuple(
            _owasp_from_dict(item, f"{where}.owasp[]")
            for item in _objects(data.get("owasp"), f"{where}.owasp", OwaspCategory)
        ),
        confidence=_level(data.get("confidence")),
        likelihood=_level(data.get("likelihood")),
        impact=_level(data.get("impact")),
        verification=_verification_from_dict(data.get("verification"), f"{where}.verification"),
        cvss=tuple(
            _cvss_from_dict(item, f"{where}.cvss[]")
            for item in _objects(data.get("cvss"), f"{where}.cvss", CvssScore)
        ),
        vulnerability_classes=str_tuple(data.get("vulnerability_classes")),
        technologies=str_tuple(data.get("technologies")),
        references=str_tuple(data.get("references")),
        recommendation=_recommendation_from_dict(
            data.get("recommendation"), f"{where}.recommendation"
        ),
        suppression=_suppression_from_dict(data.get("suppression"), f"{where}.suppression"),
    )


def report_from_dict(value: object) -> Report:
    """Rebuild a report from the native format, rejecting unknown schema versions."""
    data = as_object(value, "report")
    version = data.get("schema_version")
    if version != SCHEMA_VERSION:
        raise ReportError(f"Unsupported schema version: {version!r}")
    _known({k: v for k, v in data.items() if k != "schema_version"}, "report", Report)
    return Report(
        report_id=as_str(data.get("report_id"), "report_id"),
        scan=_scan_from_dict(data.get("scan")),
        source=_source_from_dict(data.get("source")),
        audit=_audit_from_dict(data.get("audit")),
        findings=tuple(
            _finding_from_dict(item, f"findings[{index}]")
            for index, item in enumerate(as_list(data.get("findings"), "findings"))
        ),
    )
