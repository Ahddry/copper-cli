"""Tool-independent representation of a dependency (SCA) report."""

import hashlib
import json
from collections.abc import Iterable
from dataclasses import dataclass
from urllib.parse import unquote

from visu.model import CvssScore, Scan, Severity, Weakness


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
    suppressed: bool = False


@dataclass(frozen=True, slots=True, kw_only=True)
class ScaReport:
    """Vulnerabilities of the dependencies of a project."""

    scan: Scan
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
