"""Tests of dependency reports: both formats, show and gate."""

from pathlib import Path

import pytest

from copper.cli import main
from copper.loader import load_any
from copper.model import Severity
from copper.sca import Package, ScaReport, package_key, sca_fingerprint

FIXTURES = Path(__file__).parent / "fixtures"
GRYPE = FIXTURES / "grype.json"
DEPSCAN = FIXTURES / "depscan.findings.json"


def load(path: Path) -> ScaReport:
    """Load a report known to be about dependencies."""
    report = load_any(path)
    assert isinstance(report, ScaReport)
    return report


def test_grype_report() -> None:
    """The CVE names the finding, and ignored matches are suppressed."""
    first, second, ignored = load(GRYPE).findings
    assert (first.vulnerability_id, first.aliases) == ("CVE-2025-0001", ("GHSA-aaaa-bbbb-cccc",))
    assert (first.kev, first.epss, first.fixed_versions) == (True, 0.99, ("13.5.9",))
    assert [(s.version, s.score) for s in first.cvss] == [("4.0", 9.3)]
    assert [w.id for w in first.cwe] == ["CWE-285"]
    assert (second.severity, second.original_severity, second.kev) == (
        Severity.MEDIUM,
        "Unknown",
        False,
    )
    assert ignored.suppressed


def test_both_scanners_give_the_same_fingerprint() -> None:
    """A finding can be followed whatever the scanner."""
    (depscan,) = load(DEPSCAN).findings
    assert depscan.fingerprint == load(GRYPE).findings[0].fingerprint
    assert (depscan.package.name, depscan.package.version) == ("@types/demo", "13.0.5")
    assert (depscan.kev, depscan.reachability) == (None, None)


def test_fingerprint_ignores_the_version() -> None:
    """An upgrade that does not fix keeps the finding; another package does not."""
    old = Package("a", "1", "npm", "pkg:npm/%40scope/a@1?x=y")
    new = Package("a", "2", "npm", "pkg:npm/@scope/a@2")
    assert package_key(old) == package_key(new) == "pkg:npm/@scope/a"
    assert package_key(Package("a", "", "npm", "pkg:npm/%40scope/a")) == "pkg:npm/@scope/a"
    assert sca_fingerprint(old, "CVE-1") == sca_fingerprint(new, "cve-1")


def test_show(capsys: pytest.CaptureFixture[str]) -> None:
    """Dependency sections are shown, and code sections are not."""
    assert main(["show", "-a", "-V", str(GRYPE), "-F", "text"]) == 0
    out = capsys.readouterr().out
    assert "SCA engine: grype 0.124.0" in out
    assert "@types/demo 13.0.5" in out
    assert "CVE-2025-0001 in @types/demo 13.0.5, fixed in 13.5.9" in out
    assert "99%" in out
    assert "1 suppressed findings are not counted." in out
    assert "OWASP" not in out and "Files with" not in out


def test_show_without_exploitation_data(capsys: pytest.CaptureFixture[str]) -> None:
    """The absence of data is not read as the absence of exploited vulnerabilities."""
    assert main(["show", "-k", "-V", str(DEPSCAN)]) == 0
    assert "carries no exploitation data" in capsys.readouterr().out


def test_gate() -> None:
    """The same limits apply to dependencies."""
    assert main(["gate", str(GRYPE), "--max-high", "0", "--enforce"]) == 1
    assert main(["gate", str(GRYPE), "--max-high", "1", "--enforce"]) == 0


def test_gate_on_exploited_vulnerabilities(capsys: pytest.CaptureFixture[str]) -> None:
    """The limit counts listed vulnerabilities, and refuses reports without the data."""
    assert main(["gate", str(GRYPE), "--max-kev", "0", "--enforce"]) == 1
    assert "max-kev: 1 (limit 0)" in capsys.readouterr().out
    assert main(["gate", str(GRYPE), "--max-kev", "1", "--enforce"]) == 0
    assert main(["gate", str(DEPSCAN), "--max-kev", "0"]) == 2
    assert "exploitation data" in capsys.readouterr().err
    assert main(["gate", str(FIXTURES / "semgrep.json"), "--max-kev", "0"]) == 2
    assert main(["gate", str(GRYPE), "--max-kev", "-1"]) == 2


def test_code_reports_keep_their_format() -> None:
    """A native code report is not mistaken for a dependency one."""
    assert not isinstance(load_any(FIXTURES / "audit.json"), ScaReport)
