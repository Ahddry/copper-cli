"""Tests of secret masking."""

from dataclasses import replace

import pytest

from copper.adapters.semgrep import parse_semgrep
from copper.redaction import REDACTED

SECRET = "hunter2-very-secret"  # noqa: S105


def report(check_id: str, cwe: str) -> dict[str, object]:
    """Make a Semgrep report whose matched line holds a password."""
    return {
        "results": [
            {
                "check_id": check_id,
                "path": "a.py",
                "start": {"line": 1, "col": 1},
                "end": {"line": 1, "col": 30},
                "extra": {
                    "severity": "ERROR",
                    "message": "m",
                    "lines": f'password = "{SECRET}"',
                    "fix": f'password = env("{SECRET}")',
                    "metadata": {"cwe": [cwe]},
                },
            }
        ]
    }


@pytest.mark.parametrize(
    ("check_id", "cwe"),
    [("r", "CWE-798"), ("generic.secrets.security.detected-jwt-token", "CWE-1")],
)
def test_secrets_never_reach_the_report(check_id: str, cwe: str) -> None:
    """Neither the code nor the proposed replacement keeps the secret."""
    (finding,) = parse_semgrep(report(check_id, cwe)).findings
    assert finding.snippet == REDACTED
    assert SECRET not in repr(replace(finding))


def test_fingerprint_is_computed_from_the_real_code() -> None:
    """Two secrets masked alike keep different fingerprints."""
    other = report("r", "CWE-798")
    results = other["results"]
    assert isinstance(results, list)
    results[0]["extra"]["lines"] = 'password = "another"'
    (first,) = parse_semgrep(report("r", "CWE-798")).findings
    (second,) = parse_semgrep(other).findings
    assert first.fingerprint != second.fingerprint


def test_other_findings_keep_their_code() -> None:
    """Only secret findings are masked."""
    (finding,) = parse_semgrep(report("python.sqli", "CWE-89")).findings
    assert finding.snippet == f'password = "{SECRET}"'
