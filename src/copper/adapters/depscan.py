"""Convert depscan.findings.json, written by OWASP dep-scan 7."""

from urllib.parse import unquote

from copper.jsontools import as_list, as_object, as_str, optional_str, str_tuple
from copper.model import Scan, Severity, Tool, Weakness
from copper.sca import Package, ScaFinding, ScaReport, canonical_id, sca_fingerprint


def _package(purl: str) -> Package:
    """Read the name and version of a package URL."""
    base = unquote(purl.split("?", 1)[0].split("#", 1)[0])
    kind, _, path = base.removeprefix("pkg:").partition("/")
    name, separator, version = path.rpartition("@")
    if not separator or not name:
        name, version = path, ""
    return Package(name, version, kind, purl)


def _severity(value: str | None) -> Severity:
    """Map the severity, unknown ones being medium."""
    text = (value or "").lower()
    return Severity(text) if text in set(Severity) else Severity.MEDIUM


def _findings(item: dict[str, object]) -> list[ScaFinding]:
    """Convert one entry, once per affected component."""
    identifier, aliases = canonical_id(as_str(item.get("rule"), "findings[].rule"), [])
    fix = item.get("fix")
    exploitability = item.get("exploitability")
    axes = exploitability.get("axes") if isinstance(exploitability, dict) else None
    reach = optional_str(axes.get("reach")) if isinstance(axes, dict) else None
    severity = optional_str(item.get("severity"))
    references = [
        as_object(r, "findings[].references[]") for r in as_list(item.get("references") or [], "r")
    ]
    weaknesses = as_list(item.get("cwes") or [], "findings[].cwes")
    return [
        ScaFinding(
            fingerprint=sca_fingerprint(package, identifier),
            vulnerability_id=identifier,
            aliases=aliases,
            package=package,
            severity=_severity(severity),
            original_severity=severity,
            title=optional_str(item.get("title")) or identifier,
            fixed_versions=str_tuple(fix.get("fixed_versions")) if isinstance(fix, dict) else (),
            cwe=tuple(Weakness(f"CWE-{n}") for n in weaknesses if isinstance(n, int)),
            url=optional_str(references[0].get("url")) if references else None,
            reachability=None if reach == "not_assessed" else reach,
        )
        for package in (_package(p) for p in str_tuple(item.get("components")))
    ]


def parse_depscan(document: dict[str, object]) -> ScaReport:
    """Convert the vulnerabilities of a dep-scan report; other categories are left out."""
    items = [as_object(i, "findings[]") for i in as_list(document.get("findings"), "findings")]
    vulnerabilities = [i for i in items if i.get("category") == "vulnerability"]
    version = None
    for item in vulnerabilities[:1]:
        producer = item.get("producer")
        version = optional_str(producer.get("version")) if isinstance(producer, dict) else None
    findings = tuple(finding for item in vulnerabilities for finding in _findings(item))
    return ScaReport(scan=Scan(tool=Tool("dep-scan", version)), findings=findings)
