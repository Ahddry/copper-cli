"""Tests of the show command."""

from pathlib import Path

import pytest

from copper.cli import main
from copper.model import (
    Finding,
    Location,
    OwaspCategory,
    Report,
    Rule,
    Scan,
    Severity,
    Suppression,
    SuppressionKind,
    Tool,
    Weakness,
)
from copper.render import Format, render
from copper.summary import Detail, Section, detail_section, severity_section

FIXTURES = Path(__file__).parent / "fixtures"


def finding(
    path: str = "a.py",
    suppressed: bool = False,
    severity: Severity = Severity.HIGH,
    cwe: str = "CWE-79",
    owasp: tuple[str, ...] = ("A05:2025", "A10:2021"),
) -> Finding:
    """Make a finding with every counted attribute."""
    return Finding(
        rule=Rule("r"),
        title="t",
        severity=severity,
        message="m",
        location=Location(path, 1),
        cwe=(Weakness(cwe, "XSS" if cwe == "CWE-79" else None),),
        owasp=tuple(OwaspCategory(entry) for entry in owasp),
        suppression=Suppression(SuppressionKind.IN_SOURCE) if suppressed else None,
    )


def section_of(report: Report, detail: Detail) -> Section:
    """A section known to apply to code reports."""
    section = detail_section(report, detail)
    assert section is not None
    return section


def report_of(*findings: Finding) -> Report:
    """Wrap findings in a report."""
    return Report(scan=Scan(tool=Tool("t")), findings=findings)


def test_counts_ignore_suppressed_findings() -> None:
    """Suppressed findings appear in no count."""
    report = report_of(finding(), finding(suppressed=True))
    assert severity_section(report).total == 1
    assert (section_of(report, Detail.CWE).note or "").endswith(": 1")
    rows = dict(section_of(report, Detail.OWASP_ALL).rows)
    assert rows["A05:2025 - Injection"] == 1
    assert rows["A10:2021 - Server-Side Request Forgery (SSRF)"] == 1
    assert len(rows) == 11


@pytest.mark.parametrize("fmt", list(Format))
def test_neutralises_report_content(fmt: Format) -> None:
    """A hostile file name can neither drive the terminal nor inject Markdown."""
    report = report_of(finding("\x1b[2J<img src=x>|a.py"))
    output = render(report, list(Detail), fmt)
    assert "\x1b" not in output
    assert ("<img" in output) is (fmt is not Format.MARKDOWN)


@pytest.mark.parametrize("name", ["semgrep.json", "gosec.sarif"])
def test_command_writes_a_summary(name: str, tmp_path: Path) -> None:
    """Both formats are detected and summarised."""
    output = tmp_path / "summary.txt"
    assert main(["show", "-a", "-F", "text", "--output", str(output), str(FIXTURES / name)]) == 0
    assert "Results summary:" in output.read_text()


def test_command_reports_unusable_input(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """A wrong file gives a message and exit code 2, not a traceback."""
    path = tmp_path / "x.json"
    path.write_text("{}")
    assert main(["show", str(path)]) == 2
    assert "not a Semgrep" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("detail", "edition", "size"),
    [(Detail.OWASP, "2025", 10), (Detail.OWASP_2021, "2021", 10), (Detail.OWASP_2017, "2017", 0)],
)
def test_owasp_sections_show_a_single_edition(detail: Detail, edition: str, size: int) -> None:
    """Each option lists one edition only, or nothing when no finding has it."""
    rows = section_of(report_of(finding()), detail).rows
    assert len(rows) == size
    assert all(f":{edition} - " in label for label, _ in rows)


@pytest.mark.parametrize("order", [("-o", "{out}", "{report}"), ("{report}", "--output", "{out}")])
def test_output_option_position_is_free(order: tuple[str, ...], tmp_path: Path) -> None:
    """The output file can be given before or after the report."""
    out = tmp_path / "summary.txt"
    report = FIXTURES / "gosec.sarif"
    assert main(["show", "-a", *(item.format(out=out, report=report) for item in order)]) == 0
    assert out.read_text().startswith("🤖 Scanner: gosec")


def test_never_overwrites_the_report(tmp_path: Path) -> None:
    """A mistyped command must not destroy the input."""
    report = tmp_path / "r.sarif"
    before = (FIXTURES / "gosec.sarif").read_text()
    report.write_text(before)
    assert main(["show", "-o", str(report), str(report)]) == 2
    assert report.read_text() == before


def test_empty_sections_need_verbose() -> None:
    """Sections and notes without information are hidden unless asked for."""
    report = report_of(finding(severity=Severity.LOW, cwe="CWE-400", owasp=()))
    quiet = render(report, list(Detail), Format.TEXT)
    verbose = render(report, list(Detail), Format.TEXT, verbose=True)
    for hidden in ("OWASP", "Vulnerability classes", "Languages", "Top 25"):
        assert hidden not in quiet
        assert hidden in verbose


def test_latest_owasp_table_points_at_other_editions() -> None:
    """Older categories are announced, even when no latest one exists."""
    output = render(report_of(finding(owasp=("A10:2021",))), [Detail.OWASP], Format.TEXT)
    assert "2021 (--owasp-2021)" in output
    assert "without a 2025 category: 1" in output
    assert "2017" not in output


def test_ranked_totals_give_the_number_of_rows() -> None:
    """The total reads 'findings in entries'."""
    report = report_of(finding("a.py"), finding("b.py"), finding("b.py"))
    assert "3 in 2" in render(report, [Detail.FILES], Format.TEXT)
