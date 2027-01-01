"""Tests of the normalize command."""

import json
from pathlib import Path

import pytest

from copper.cli import main
from copper.loader import load_report
from copper.redaction import REDACTED

FIXTURES = Path(__file__).parent / "fixtures"


def audit(tmp_path: Path, **finding: object) -> Path:
    """Write the sample audit report with some fields of its finding replaced."""
    data = json.loads((FIXTURES / "audit.json").read_text())
    data["findings"][0] |= {"location": {"path": "a.py", "start_line": 1}, **finding}
    (tmp_path / "a.py").write_text('key = "abc123"\n')
    path = tmp_path / "audit.json"
    path.write_text(json.dumps(data))
    return path


def test_completes_an_audit_report_in_place(tmp_path: Path) -> None:
    """Fingerprint and category are added, the secret is masked, and running twice is stable."""
    path = audit(tmp_path, cwe=[{"id": "CWE-798"}], snippet='key = "abc123"')
    command = ["normalize", str(path), "--source", str(tmp_path), "-o", str(path)]
    assert main(command) == 0
    (finding,) = load_report(path).findings
    assert finding.fingerprint is not None
    assert [o.id for o in finding.owasp] == ["A07:2025"]
    assert finding.snippet == REDACTED
    first = path.read_text()
    assert main(command) == 0
    assert path.read_text() == first


def test_invented_fingerprint_is_replaced(tmp_path: Path) -> None:
    """Only fingerprints computed from the sources survive when they can be read."""
    path = audit(tmp_path, fingerprint="made-up")
    assert main(["normalize", str(path), "--source", str(tmp_path), "-o", str(path)]) == 0
    assert str(load_report(path).findings[0].fingerprint).startswith("v1:")


def test_matches_the_fingerprint_of_an_import(capsys: pytest.CaptureFixture[str]) -> None:
    """Normalising a scanner report gives the same identifiers as reading it."""
    report, project = FIXTURES / "semgrep.json", FIXTURES / "project"
    assert main(["normalize", str(report), "--source", str(project)]) == 0
    written = json.loads(capsys.readouterr().out)
    expected = [f.fingerprint for f in load_report(report, project).findings]
    assert [f["fingerprint"] for f in written["findings"]] == expected
