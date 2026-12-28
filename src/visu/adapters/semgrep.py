"""Read the JSON report of Semgrep (and compatible engines)."""

import re
from pathlib import Path, PurePosixPath

from visu.fingerprint import assign_fingerprints, read_snippet
from visu.jsontools import (
    ReportError,
    as_int,
    as_list,
    as_object,
    as_str,
    optional_str,
    str_tuple,
)
from visu.model import Finding, Level, Location, Report, Severity, Tool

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

_CWE = re.compile(r"CWE-\d+", re.IGNORECASE)
_OWASP = re.compile(r"A0?(\d{1,2})\s*:\s*(\d{4})", re.IGNORECASE)


def _cwe_ids(value: object) -> tuple[str, ...]:
    """Reduce 'CWE-79: description' entries to unique 'CWE-79' identifiers."""
    found = (match.group().upper() for item in str_tuple(value) for match in _CWE.finditer(item))
    return tuple(dict.fromkeys(found))


def _owasp_ids(value: object) -> tuple[str, ...]:
    """Reduce 'A3:2017 - Injection' entries to unique 'A03:2017' identifiers."""
    found = (
        f"A{int(match[1]):02d}:{match[2]}"
        for item in str_tuple(value)
        for match in _OWASP.finditer(item)
    )
    return tuple(dict.fromkeys(found))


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

    return Finding(
        rule_id=as_str(result.get("check_id"), f"{where}.check_id"),
        severity=_SEVERITIES[severity],
        message=as_str(extra.get("message"), f"{where}.extra.message"),
        location=location,
        snippet=snippet,
        cwe=_cwe_ids(metadata.get("cwe")),
        owasp=_owasp_ids(metadata.get("owasp")),
        confidence=_level(metadata.get("confidence")),
        likelihood=_level(metadata.get("likelihood")),
        impact=_level(metadata.get("impact")),
        references=str_tuple(metadata.get("references")),
        vulnerability_classes=str_tuple(metadata.get("vulnerability_class")),
        technologies=str_tuple(metadata.get("technology")),
    )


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
    return Report(
        tool=Tool("semgrep", optional_str(document.get("version"))),
        findings=assign_fingerprints(findings),
        scanned_at=optional_str(document.get("date_time")),
        scanned_paths=str_tuple(paths.get("scanned")),
        scan_errors=tuple(
            optional_str(as_object(error, "errors[]").get("message")) or "unknown error"
            for error in errors
        ),
    )
