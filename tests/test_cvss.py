"""Tests of CVSS entries in native reports."""

from pathlib import Path

import pytest

from copper.jsontools import ReportError, load_json
from copper.model import CvssScore, report_from_dict

EXAMPLE = Path(__file__).parent / "fixtures" / "audit.json"


def document(cvss: dict[str, object]) -> dict[str, object]:
    """Load a minimal audit report holding one CVSS entry."""
    data = load_json(EXAMPLE)
    assert isinstance(data, dict)
    data["findings"][0]["cvss"] = [cvss]
    return data


def test_a_vector_without_score_is_accepted() -> None:
    """An auditor who cannot compute the score leaves it null."""
    (finding,) = report_from_dict(document({"version": "4.0", "vector": "CVSS:4.0/AV:N"})).findings
    assert finding.cvss == (CvssScore("4.0", vector="CVSS:4.0/AV:N"),)


@pytest.mark.parametrize(
    "cvss", [{"version": "4.0"}, {"version": "4.0", "score": 11}, {"version": "4.0", "score": "9"}]
)
def test_rejects_unusable_entries(cvss: dict[str, object]) -> None:
    """Neither an empty entry nor an impossible score is kept."""
    with pytest.raises(ReportError):
        report_from_dict(document(cvss))


@pytest.mark.parametrize("level", ["report", "scan", "finding", "location"])
def test_rejects_unknown_keys(level: str) -> None:
    """A misspelt field is an error, at any depth."""
    data = load_json(EXAMPLE)
    assert isinstance(data, dict)
    finding = data["findings"][0]
    targets = {"report": data, "scan": data["scan"], "finding": finding}
    targets["location"] = finding["location"]
    targets[level]["sevrity"] = "high"
    with pytest.raises(ReportError, match="sevrity"):
        report_from_dict(data)
