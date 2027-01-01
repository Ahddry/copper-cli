"""Convert the native JSON report of Grype."""

from copper.jsontools import as_list, as_object, as_str, optional_str, str_tuple
from copper.model import CvssScore, Scan, Severity, Tool, Weakness
from copper.sca import Package, ScaFinding, ScaReport, canonical_id, sca_fingerprint

# "Unknown" severities are handled like a SARIF result without any severity.
_SEVERITIES = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "negligible": Severity.INFO,
}


def _objects(value: object) -> list[dict[str, object]]:
    """Optional list of objects."""
    return [] if value is None else [as_object(i, "grype") for i in as_list(value, "grype")]


def _number(value: object) -> float | None:
    """A number that may be missing."""
    return float(value) if isinstance(value, int | float) and not isinstance(value, bool) else None


def _cvss(entries: list[dict[str, object]]) -> tuple[CvssScore, ...]:
    """Distinct scores of a vulnerability and of its other names."""
    scores: dict[tuple[str, str | None], CvssScore] = {}
    for entry in entries:
        for item in _objects(entry.get("cvss")):
            version = optional_str(item.get("version"))
            vector = optional_str(item.get("vector"))
            metrics = item.get("metrics")
            score = _number(metrics.get("baseScore")) if isinstance(metrics, dict) else None
            if version and (score is not None or vector):
                source = optional_str(item.get("source"))
                scores.setdefault((version, vector), CvssScore(version, score, vector, source))
    return tuple(scores.values())


def _finding(match: dict[str, object], suppressed: bool) -> ScaFinding:
    """Convert one match."""
    vulnerability = as_object(match.get("vulnerability"), "matches[].vulnerability")
    artifact = as_object(match.get("artifact"), "matches[].artifact")
    related = _objects(match.get("relatedVulnerabilities"))
    identifier, aliases = canonical_id(
        as_str(vulnerability.get("id"), "vulnerability.id"),
        [as_str(item.get("id"), "relatedVulnerabilities[].id") for item in related],
    )
    package = Package(
        as_str(artifact.get("name"), "artifact.name"),
        optional_str(artifact.get("version")) or "",
        optional_str(artifact.get("type")) or "unknown",
        optional_str(artifact.get("purl")),
    )
    severity = optional_str(vulnerability.get("severity"))
    fix = vulnerability.get("fix")
    epss = [_number(item.get("epss")) for item in _objects(vulnerability.get("epss"))]
    weaknesses = dict.fromkeys(
        cwe
        for item in _objects(vulnerability.get("cwes"))
        if (cwe := optional_str(item.get("cwe")))
    )
    description = optional_str(vulnerability.get("description")) or ""
    return ScaFinding(
        fingerprint=sca_fingerprint(package, identifier),
        vulnerability_id=identifier,
        aliases=aliases,
        package=package,
        severity=_SEVERITIES.get((severity or "").lower(), Severity.MEDIUM),
        original_severity=severity,
        title=description.split("\n", 1)[0][:200] or identifier,
        fixed_versions=str_tuple(fix.get("versions")) if isinstance(fix, dict) else (),
        cvss=_cvss([vulnerability, *related]),
        cwe=tuple(Weakness(cwe) for cwe in weaknesses),
        url=optional_str(vulnerability.get("dataSource")),
        epss=max((value for value in epss if value is not None), default=None),
        # Grype only writes the key for listed vulnerabilities.
        kev=bool(vulnerability.get("knownExploited")),
        suppressed=suppressed,
    )


def parse_grype(document: dict[str, object]) -> ScaReport:
    """Convert a Grype report. Matches ignored by its rules or by VEX are kept as suppressed."""
    descriptor = as_object(document.get("descriptor"), "descriptor")
    findings = [_finding(match, False) for match in _objects(document.get("matches"))]
    findings += [_finding(match, True) for match in _objects(document.get("ignoredMatches"))]
    scan = Scan(
        started_at=optional_str(descriptor.get("timestamp")),
        tool=Tool("grype", optional_str(descriptor.get("version"))),
    )
    return ScaReport(scan=scan, findings=tuple(findings))
