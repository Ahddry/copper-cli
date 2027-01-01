"""Keep detected secrets out of reports, which may be shared or uploaded."""

import re
from collections.abc import Iterable
from dataclasses import replace

from copper.model import Finding, Recommendation

REDACTED = "[redacted: possible secret]"

# Hard-coded credentials, cryptographic keys and passwords.
_SECRET_CWES = {"CWE-259", "CWE-321", "CWE-798"}
_SECRET_RULE = re.compile(
    r"secret|gitleaks|hard[-_]?coded|private[-_]?key|api[-_]?key|jwt[-_]token", re.IGNORECASE
)


def is_secret(finding: Finding) -> bool:
    """Guess whether the matched code holds a secret. Masking too much is the safe mistake."""
    return (
        any(w.id in _SECRET_CWES for w in finding.cwe)
        or "secrets" in finding.technologies
        or _SECRET_RULE.search(finding.rule.id) is not None
    )


def _redact(finding: Finding) -> Finding:
    """Replace the code of a secret finding, and any replacement quoting it."""
    if not is_secret(finding):
        return finding
    advice = finding.recommendation
    if advice:
        advice = Recommendation(advice.description) if advice.description else None
    return replace(
        finding,
        snippet=REDACTED if finding.snippet is not None else None,
        recommendation=advice,
    )


def redact_secrets(findings: Iterable[Finding]) -> tuple[Finding, ...]:
    """Mask secrets. Call it after fingerprinting, which needs the real code."""
    return tuple(_redact(finding) for finding in findings)
