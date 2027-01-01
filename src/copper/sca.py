"""Tool-independent representation of a dependency (SCA) report."""

import hashlib
import json
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from urllib.parse import unquote
from uuid import uuid4

from copper.jsontools import ReportError, as_list, as_object, as_str, optional_str, str_tuple
from copper.model import (
    SCHEMA_VERSION,
    CvssScore,
    Scan,
    Severity,
    Source,
    Tool,
    Weakness,
    cvss_from_dict,
    known,
    objects,
    scan_from_dict,
    source_from_dict,
)


@dataclass(frozen=True, slots=True)
class Package:
    """Dependency in which a vulnerability was found."""

    name: str
    version: str
    type: str
    purl: str | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class ScaFinding:
    """One vulnerability of one version of a package."""

    fingerprint: str
    # The CVE when there is one, so that every scanner names it the same way.
    vulnerability_id: str
    aliases: tuple[str, ...] = ()
    package: Package
    severity: Severity
    original_severity: str | None = None
    title: str
    fixed_versions: tuple[str, ...] = ()
    cvss: tuple[CvssScore, ...] = ()
    cwe: tuple[Weakness, ...] = ()
    url: str | None = None
    # Probability of exploitation within 30 days, from 0 to 1.
    epss: float | None = None
    # In the CISA list of exploited vulnerabilities; None when the scanner does not say.
    kev: bool | None = None
    reachability: str | None = None
    # Declared by the project itself; None when no manifest can tell.
    direct: bool | None = None
    # Manifests declaring a direct dependency, relative to the project root.
    manifests: tuple[str, ...] = ()
    suppressed: bool = False


@dataclass(frozen=True, slots=True, kw_only=True)
class ScaReport:
    """Vulnerabilities of the dependencies of a project."""

    report_id: str = field(default_factory=lambda: str(uuid4()))
    # "scan.tool" is the vulnerability scanner.
    scan: Scan
    sbom_tool: Tool | None = None
    source: Source | None = None
    findings: tuple[ScaFinding, ...]


def package_key(package: Package) -> str:
    """Identify a package whatever its version."""
    if package.purl:
        base = unquote(package.purl.split("?", 1)[0].split("#", 1)[0])
        head, separator, _ = base.rpartition("@")
        # In a scoped npm name without version, the only "@" starts the scope.
        if separator and not head.endswith("/"):
            base = head
        return base.lower()
    return f"{package.type}/{package.name}".lower()


def sca_fingerprint(package: Package, vulnerability_id: str) -> str:
    """Identify a finding from one scan to the next, whatever the scanner.

    The version is left out: an upgrade that does not fix the problem keeps the same finding.
    """
    key = json.dumps([package_key(package), vulnerability_id.upper()])
    return f"sca1:{hashlib.sha256(key.encode()).hexdigest()}"


def canonical_id(identifier: str, aliases: Iterable[str]) -> tuple[str, tuple[str, ...]]:
    """Prefer the CVE among the names of a vulnerability, and return the other names."""
    names = {identifier, *aliases}
    cves = sorted(name for name in names if name.upper().startswith("CVE-"))
    chosen = identifier if identifier in cves or not cves else cves[0]
    return chosen, tuple(sorted(names - {chosen}))


def sca_to_dict(report: ScaReport) -> dict[str, object]:
    """Serialise a dependency report to the native JSON document."""
    return {"schema_version": SCHEMA_VERSION, "kind": "sca", **asdict(report)}


def _flag(value: object, where: str) -> bool | None:
    """Parse a boolean that may be null."""
    if value is not None and not isinstance(value, bool):
        raise ReportError(f"{where}: expected true, false or null")
    return value


def _finding_from_dict(value: object, where: str) -> ScaFinding:
    """Rebuild one finding of the native format."""
    data = known(value, where, ScaFinding)
    package = known(data.get("package"), f"{where}.package", Package)
    severity = data.get("severity")
    if not isinstance(severity, str) or severity not in set(Severity):
        raise ReportError(f"{where}.severity: unknown value {severity!r}")
    epss = data.get("epss")
    return ScaFinding(
        fingerprint=as_str(data.get("fingerprint"), f"{where}.fingerprint"),
        vulnerability_id=as_str(data.get("vulnerability_id"), f"{where}.vulnerability_id"),
        aliases=str_tuple(data.get("aliases")),
        package=Package(
            as_str(package.get("name"), f"{where}.package.name"),
            optional_str(package.get("version")) or "",
            as_str(package.get("type"), f"{where}.package.type"),
            optional_str(package.get("purl")),
        ),
        severity=Severity(severity),
        original_severity=optional_str(data.get("original_severity")),
        title=as_str(data.get("title"), f"{where}.title"),
        fixed_versions=str_tuple(data.get("fixed_versions")),
        cvss=tuple(
            cvss_from_dict(item, f"{where}.cvss[]")
            for item in objects(data.get("cvss"), f"{where}.cvss", CvssScore)
        ),
        cwe=tuple(
            Weakness(as_str(item.get("id"), f"{where}.cwe[].id"), optional_str(item.get("name")))
            for item in objects(data.get("cwe"), f"{where}.cwe", Weakness)
        ),
        url=optional_str(data.get("url")),
        epss=float(epss) if isinstance(epss, int | float) else None,
        kev=_flag(data.get("kev"), f"{where}.kev"),
        reachability=optional_str(data.get("reachability")),
        direct=_flag(data.get("direct"), f"{where}.direct"),
        manifests=str_tuple(data.get("manifests")),
        suppressed=data.get("suppressed") is True,
    )


def sca_from_dict(value: object) -> ScaReport:
    """Rebuild a dependency report from the native format."""
    data = as_object(value, "report")
    version = data.get("schema_version")
    if version != SCHEMA_VERSION:
        raise ReportError(f"Unsupported schema version: {version!r}")
    body = {k: v for k, v in data.items() if k not in ("schema_version", "kind")}
    known(body, "report", ScaReport)
    tool = data.get("sbom_tool")
    sbom_tool = None
    if tool is not None:
        entry = known(tool, "sbom_tool", Tool)
        sbom_tool = Tool(
            as_str(entry.get("name"), "sbom_tool.name"), optional_str(entry.get("version"))
        )
    return ScaReport(
        report_id=as_str(data.get("report_id"), "report_id"),
        scan=scan_from_dict(data.get("scan")),
        sbom_tool=sbom_tool,
        source=source_from_dict(data.get("source")),
        findings=tuple(
            _finding_from_dict(item, f"findings[{index}]")
            for index, item in enumerate(as_list(data.get("findings"), "findings"))
        ),
    )
