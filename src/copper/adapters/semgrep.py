"""Read the JSON report of Semgrep (and compatible engines)."""

from pathlib import Path, PurePosixPath

from copper.adapters.taxonomy import owasp_categories, owasp_ids, weaknesses
from copper.fingerprint import assign_fingerprints, read_snippet
from copper.jsontools import (
    ReportError,
    as_int,
    as_list,
    as_object,
    as_str,
    optional_str,
    str_tuple,
)
from copper.model import (
    Finding,
    Level,
    Location,
    Recommendation,
    Report,
    Rule,
    Scan,
    ScanError,
    Severity,
    Suppression,
    SuppressionKind,
    Tool,
)
from copper.redaction import redact_secrets
from copper.titles import make_title

# Placeholder written by Semgrep OSS instead of the matched code.
_HIDDEN = "requires login"

_SEVERITIES = {
    "CRITICAL": Severity.CRITICAL,
    "ERROR": Severity.HIGH,
    "HIGH": Severity.HIGH,
    "WARNING": Severity.MEDIUM,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
    "INFO": Severity.LOW,
}


def _level(value: object) -> Level | None:
    """Parse the upper-case levels used in rule metadata."""
    name = value.lower() if isinstance(value, str) else None
    return Level(name) if name in set(Level) else None


def _finding(value: object, source_root: Path | None, where: str) -> Finding:
    """Convert one entry of the 'results' list."""
    result = as_object(value, where)
    extra = as_object(result.get("extra"), f"{where}.extra")
    metadata = as_object(extra.get("metadata", {}), f"{where}.extra.metadata")
    start = as_object(result.get("start"), f"{where}.start")
    end = as_object(result.get("end"), f"{where}.end")

    severity = as_str(extra.get("severity"), f"{where}.extra.severity")
    if severity not in _SEVERITIES:
        raise ReportError(f"{where}.extra.severity: unknown value {severity!r}")

    location = Location(
        path=PurePosixPath(as_str(result.get("path"), f"{where}.path")).as_posix(),
        start_line=as_int(start.get("line"), f"{where}.start.line"),
        start_column=as_int(start.get("col"), f"{where}.start.col"),
        end_line=as_int(end.get("line"), f"{where}.end.line"),
        end_column=as_int(end.get("col"), f"{where}.end.col"),
    )
    snippet = optional_str(extra.get("lines"))
    if snippet == _HIDDEN:
        snippet = None
    if snippet is None and source_root is not None:
        snippet = read_snippet(source_root, location)

    cwe = weaknesses(str_tuple(metadata.get("cwe")))
    fix = optional_str(extra.get("fix"))
    ignored = extra.get("is_ignored") is True
    rule_id = as_str(result.get("check_id"), f"{where}.check_id")
    described = optional_str(metadata.get("shortDescription")) or optional_str(
        metadata.get("title")
    )
    return Finding(
        rule=Rule(
            id=rule_id,
            url=optional_str(metadata.get("shortlink")) or optional_str(metadata.get("source")),
        ),
        title=make_title(described, None, rule_id),
        severity=_SEVERITIES[severity],
        original_severity=severity,
        message=as_str(extra.get("message"), f"{where}.extra.message"),
        location=location,
        snippet=snippet,
        cwe=cwe,
        owasp=owasp_categories(owasp_ids(str_tuple(metadata.get("owasp"))), cwe),
        confidence=_level(metadata.get("confidence")),
        likelihood=_level(metadata.get("likelihood")),
        impact=_level(metadata.get("impact")),
        vulnerability_classes=str_tuple(metadata.get("vulnerability_class")),
        technologies=str_tuple(metadata.get("technology")),
        references=str_tuple(metadata.get("references")),
        recommendation=Recommendation(replacement=fix) if fix else None,
        suppression=Suppression(SuppressionKind.IN_SOURCE) if ignored else None,
    )


def _error(value: object) -> ScanError:
    """Convert one entry of the 'errors' list, whose type may carry extra data."""
    error = as_object(value, "errors[]")
    kind = error.get("type")
    if isinstance(kind, list):
        kind = next(iter(str_tuple(kind)), None)
    return ScanError(
        message=optional_str(error.get("message")) or "unknown error",
        level=optional_str(error.get("level")),
        type=optional_str(kind),
        path=optional_str(error.get("path")),
    )


def _engine(document: dict[str, object]) -> str:
    """Tell Opengrep from Semgrep, whose reports are otherwise identical.

    Neither names itself. Only Semgrep writes 'engine_requested'.
    """
    opengrep = "interfile_languages_used" in document and "engine_requested" not in document
    return "opengrep" if opengrep else "semgrep"


def parse_semgrep(data: object, source_root: Path | None = None) -> Report:
    """Convert a Semgrep report. Give the scanned directory to recover hidden code.

    The source files must be the ones that were scanned, otherwise fingerprints are wrong.
    """
    document = as_object(data, "report")
    results = as_list(document.get("results"), "results")
    findings = [
        _finding(item, source_root, f"results[{index}]") for index, item in enumerate(results)
    ]
    paths = as_object(document.get("paths", {}), "paths")
    errors = as_list(document.get("errors", []), "errors")
    scan = Scan(
        started_at=optional_str(document.get("date_time")),
        tool=Tool(_engine(document), optional_str(document.get("version"))),
        scanned_paths=str_tuple(paths.get("scanned")),
        errors=tuple(_error(error) for error in errors),
    )
    return Report(scan=scan, findings=redact_secrets(assign_fingerprints(findings)))
