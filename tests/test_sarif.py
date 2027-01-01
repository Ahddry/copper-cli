"""Tests of the SARIF adapter."""

from pathlib import Path

import pytest

from copper.adapters.sarif import parse_sarif
from copper.jsontools import ReportError, load_json
from copper.model import Level, Severity, Suppression, SuppressionKind, Weakness

FIXTURES = Path(__file__).parent / "fixtures"


def sarif(rule: dict[str, object], result: dict[str, object]) -> dict[str, object]:
    """Wrap one rule and one result in a minimal document."""
    driver = {"name": "tool", "rules": [rule]}
    return {"version": "2.1.0", "runs": [{"tool": {"driver": driver}, "results": [result]}]}


def test_reads_gosec_severity_and_cwe_from_the_places_it_uses() -> None:
    """The severity comes from the tags and the CWE from the taxonomy."""
    (finding,) = parse_sarif(load_json(FIXTURES / "gosec.sarif")).findings
    assert finding.severity is Severity.MEDIUM
    assert finding.cwe == (Weakness("CWE-79", "XSS"),)
    assert finding.confidence is Level.LOW
    assert finding.fingerprint is not None


def test_reads_tags_score_and_absolute_uris() -> None:
    """CodeQL-like tags, GitHub scores and base directories are understood."""
    rule: dict[str, object] = {
        "id": "r1",
        "properties": {"tags": ["external/cwe/cwe-079"], "security-severity": "9.1"},
    }
    result: dict[str, object] = {
        "ruleId": "r1",
        "message": {"text": "m"},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": "file:///ci/work/my%20app/a.py"},
                    "region": {"startLine": 3},
                }
            }
        ],
    }
    document = sarif(rule, result)
    runs = document["runs"]
    assert isinstance(runs, list)
    runs[0]["originalUriBaseIds"] = {"SRC": {"uri": "file:///ci/work/"}}
    (finding,) = parse_sarif(document).findings
    assert (finding.severity, finding.location.path) == (Severity.CRITICAL, "my app/a.py")
    assert finding.cwe == (Weakness("CWE-79"),)


def test_keeps_results_without_location_and_flags_suppressions() -> None:
    """Such results are counted but cannot be tracked; passing checks are dropped."""
    result: dict[str, object] = {
        "ruleId": "r1",
        "message": {"text": "m"},
        "suppressions": [{"kind": "inSource"}],
    }
    (finding,) = parse_sarif(sarif({"id": "r1"}, result)).findings
    assert (finding.location.start_line, finding.fingerprint) == (0, None)
    assert finding.suppression == Suppression(SuppressionKind.IN_SOURCE)
    assert parse_sarif(sarif({"id": "r1"}, {**result, "kind": "pass"})).findings == ()


@pytest.mark.parametrize("data", [{"runs": []}, {"version": "2.1.0", "runs": [{"results": [{}]}]}])
def test_rejects_unusable_documents(data: object) -> None:
    """Unknown versions and results without a rule are errors."""
    with pytest.raises(ReportError):
        parse_sarif(data)
