"""Complete a report written by hand or by an agent, so that it can be tracked."""

from dataclasses import dataclass, replace
from pathlib import Path

from copper.adapters.taxonomy import owasp_categories
from copper.fingerprint import assign_fingerprints, read_snippet
from copper.model import Finding, Report
from copper.redaction import REDACTED, redact_secrets
from copper.referential import OWASP_LATEST_EDITION


@dataclass(frozen=True, slots=True)
class Changes:
    """What normalising a report did."""

    fingerprinted: int
    without_fingerprint: int
    categorised: int
    masked: int


def _with_owasp(finding: Finding) -> Finding:
    """Add the latest-edition categories when there is none."""
    if any(o.id.endswith(OWASP_LATEST_EDITION) for o in finding.owasp):
        return finding
    return replace(finding, owasp=owasp_categories(tuple(o.id for o in finding.owasp), finding.cwe))


def _fingerprinted(findings: tuple[Finding, ...], source_root: Path) -> tuple[Finding, ...]:
    """Fingerprint from the sources, which an auditor's quoted evidence may not match.

    A finding whose lines cannot be read keeps what it had.
    """
    codes = [
        read_snippet(source_root, f.location) if f.location.start_line > 0 else None
        for f in findings
    ]
    computed = assign_fingerprints(
        [
            replace(f, snippet=code, fingerprint=None)
            for f, code in zip(findings, codes, strict=True)
        ]
    )
    return tuple(
        replace(
            finding,
            fingerprint=identified.fingerprint or finding.fingerprint,
            snippet=finding.snippet if finding.snippet is not None else code,
        )
        for finding, identified, code in zip(findings, computed, codes, strict=True)
    )


def normalise_report(report: Report, source_root: Path | None) -> tuple[Report, Changes]:
    """Fill fingerprints and OWASP categories, then mask secrets.

    The sources must be in the state that was audited, otherwise fingerprints are wrong.
    """
    categorised = tuple(_with_owasp(f) for f in report.findings)
    identified = _fingerprinted(categorised, source_root) if source_root else categorised
    masked = redact_secrets(identified)
    changes = Changes(
        fingerprinted=sum(f.fingerprint is not None for f in masked),
        without_fingerprint=sum(f.fingerprint is None for f in masked),
        categorised=sum(
            a.owasp != b.owasp for a, b in zip(report.findings, categorised, strict=True)
        ),
        masked=sum(
            a.snippet != REDACTED and b.snippet == REDACTED
            for a, b in zip(report.findings, masked, strict=True)
        ),
    )
    return replace(report, findings=masked), changes
