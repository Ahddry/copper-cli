"""Tests of the Semgrep adapter and of the native format."""

import json
import shutil
from pathlib import Path

import pytest

from copper.adapters.semgrep import parse_semgrep
from copper.jsontools import ReportError, load_json
from copper.model import (
    OwaspOrigin,
    Report,
    Severity,
    Weakness,
    report_from_dict,
    report_to_dict,
)

FIXTURES = Path(__file__).parent / "fixtures"


def parse_fixture(source_root: Path | None = FIXTURES / "project") -> Report:
    """Parse the sample report against the given sources."""
    return parse_semgrep(load_json(FIXTURES / "semgrep.json"), source_root)


def fingerprints(report: Report) -> list[str | None]:
    """List fingerprints in report order."""
    return [finding.fingerprint for finding in report.findings]


def test_converts_metadata() -> None:
    """Severities and taxonomy identifiers are normalised, A10 included."""
    first, second = parse_fixture().findings
    assert (first.severity, second.severity) == (Severity.HIGH, Severity.MEDIUM)
    assert first.cwe == (Weakness("CWE-94", "Improper Control of Generation of Code"),)
    assert [(o.id, o.origin) for o in first.owasp] == [
        ("A05:2025", OwaspOrigin.CWE),
        ("A03:2021", OwaspOrigin.SCANNER),
        ("A01:2017", OwaspOrigin.SCANNER),
        ("A10:2021", OwaspOrigin.SCANNER),
    ]
    assert first.original_severity == "ERROR"
    assert first.snippet == "    return render(template % request.name)"


def test_identical_code_gets_distinct_fingerprints_in_file_order() -> None:
    """The finding on line 2 is occurrence 0 even though it is listed second."""
    lower, upper = fingerprints(parse_fixture())
    assert lower is not None and upper is not None
    assert upper.endswith(":0")
    assert lower == upper.removesuffix("0") + "1"


def test_fingerprints_survive_shifted_and_reindented_code(tmp_path: Path) -> None:
    """Adding lines above a finding or changing its indentation changes nothing."""
    project = tmp_path / "project"
    shutil.copytree(FIXTURES / "project", project)
    source = project / "app" / "views.py"
    source.write_text("import os\n\n" + source.read_text().replace("    ", "\t"))
    data = json.loads((FIXTURES / "semgrep.json").read_text())
    for result in data["results"]:
        result["start"]["line"] += 2
        result["end"]["line"] += 2

    assert fingerprints(parse_semgrep(data, project)) == fingerprints(parse_fixture())


def test_no_fingerprint_without_sources() -> None:
    """A finding whose code is unknown is left untracked rather than badly identified."""
    assert fingerprints(parse_fixture(source_root=None)) == [None, None]


@pytest.mark.parametrize("path", ["../secret.txt", "{outside}", "link.txt"])
def test_never_reads_outside_the_source_root(tmp_path: Path, path: str) -> None:
    """Relative escapes, absolute paths and symlinks in a report are ignored."""
    secret = tmp_path / "secret.txt"
    secret.write_text("password\n" * 10)
    root = tmp_path / "root"
    root.mkdir()
    (root / "link.txt").symlink_to(secret)
    data = json.loads((FIXTURES / "semgrep.json").read_text())
    for result in data["results"]:
        result["path"] = path.format(outside=secret)

    assert all(finding.snippet is None for finding in parse_semgrep(data, root).findings)


def test_native_format_round_trip() -> None:
    """A serialised report can be opened again without loss."""
    report = parse_fixture()
    assert report_from_dict(json.loads(json.dumps(report_to_dict(report)))) == report


@pytest.mark.parametrize("data", [[], {}, {"results": [{}]}, {"results": "none"}])
def test_rejects_malformed_reports(data: object) -> None:
    """Unexpected shapes fail with a ReportError instead of a KeyError."""
    with pytest.raises(ReportError):
        parse_semgrep(data)
