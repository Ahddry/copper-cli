"""Tests of the sca command and of direct dependencies, with fake tools."""

import json
import stat
import sys
from pathlib import Path

import pytest

from copper.cli import main
from copper.loader import load_any
from copper.manifests import read_declared
from copper.sca import Package, ScaReport, sca_from_dict, sca_to_dict
from copper.sca_scan import SbomTool, ScaEngine, engine_command, sbom_command

FIXTURES = Path(__file__).parent / "fixtures"

# Stands for Syft, cdxgen, Grype or dep-scan, according to its name.
FAKE_TOOL = """#!{python}
import json, os, shutil, sys
from pathlib import Path
name, args = Path(sys.argv[0]).name, sys.argv[1:]
with open({log!r}, "a") as log:
    log.write(json.dumps([name, args, os.getcwd()]) + "\\n")
if name in ("syft", "cdxgen"):
    flag = "-o"
    target = args[args.index(flag) + 1].removeprefix("cyclonedx-json=")
    sbom = {{"bomFormat": "CycloneDX", "components": [{{"name": "x"}}],
            "metadata": {{"tools": {{"components": [{{"name": name, "version": "1.2"}}]}}}}}}
    Path(target).write_text(json.dumps(sbom))
elif name == "grype":
    shutil.copy({fixtures!r} + "/grype.json", args[args.index("--file") + 1])
else:
    reports = Path(args[args.index("--reports-dir") + 1], "scan")
    reports.mkdir(parents=True)
    shutil.copy({fixtures!r} + "/depscan.findings.json", reports)
sys.exit({code})
"""


def project_with_tools(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, code: int = 0) -> Path:
    """Install the fake tools and create a project declaring one of the vulnerable packages."""
    binaries, project = tmp_path / "bin", tmp_path / "project"
    binaries.mkdir()
    project.mkdir()
    for name in ("syft", "cdxgen", "grype", "depscan"):
        tool = binaries / name
        log = str(tmp_path / "calls")
        tool.write_text(
            FAKE_TOOL.format(python=sys.executable, log=log, fixtures=str(FIXTURES), code=code)
        )
        tool.chmod(tool.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", str(binaries))
    (project / "package.json").write_text('{"devDependencies": {"@types/demo": "^13"}}')
    return project


def run(tmp_path: Path, project: Path, *options: str) -> tuple[int, Path, Path]:
    """Run the command with its outputs in the temporary folder."""
    output, sbom = tmp_path / "report", tmp_path / "sbom.json"
    command = ["sca", str(project), "-o", str(output), "--sbom-output", str(sbom), *options]
    return main(command), output, sbom


@pytest.mark.parametrize("sbom_tool", list(SbomTool))
@pytest.mark.parametrize("engine", list(ScaEngine))
def test_every_combination(
    sbom_tool: SbomTool,
    engine: ScaEngine,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The report names both tools and keeps direct dependencies without the sources."""
    project = project_with_tools(tmp_path, monkeypatch)
    code, output, sbom = run(tmp_path, project, "--sbom", sbom_tool.value, "-e", engine.value)
    assert code == 0
    report = load_any(output)
    assert isinstance(report, ScaReport)
    assert report.scan.tool.name == engine.value
    assert report.sbom_tool is not None
    assert (report.sbom_tool.name, report.sbom_tool.version) == (sbom_tool.value, "1.2")
    assert report.findings[0].direct is True
    assert report.findings[0].manifests == ("package.json",)
    assert json.loads(sbom.read_text())["bomFormat"] == "CycloneDX"
    assert sca_from_dict(json.loads(json.dumps(sca_to_dict(report)))) == report
    # The tools run outside the project, so that they do not read its configuration.
    calls = [json.loads(line) for line in (tmp_path / "calls").read_text().splitlines()]
    assert [c[0] for c in calls] == [sbom_tool.value, engine.value]
    assert all(c[2] != str(project) for c in calls)

    project.rename(tmp_path / "moved")
    capsys.readouterr()
    assert main(["show", "-d", str(output), "-F", "text"]) == 0
    shown = capsys.readouterr().out
    assert f"SCA engine: {engine.value}" in shown
    assert f"SBOM by {sbom_tool.value} 1.2" in shown
    assert "@types/demo 13.0.5" in shown


def test_sarif_output_and_failures(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """SARIF points at the manifest; a failing or missing tool writes nothing."""
    project = project_with_tools(tmp_path, monkeypatch)
    code, output, _ = run(tmp_path, project, "-F", "sarif", "-q")
    assert code == 0
    sarif = json.loads(output.read_text())["runs"][0]
    assert sarif["tool"]["driver"]["name"] == "grype"
    location = sarif["results"][0]["locations"][0]
    assert location["physicalLocation"]["artifactLocation"]["uri"] == "package.json"
    assert run(tmp_path, project, "--install-deps")[0] == 2
    (tmp_path / "bin" / "grype").unlink()
    assert run(tmp_path, project)[0] == 2


def test_tool_failure_writes_no_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """An error code stops everything."""
    project = project_with_tools(tmp_path, monkeypatch, code=2)
    code, output, sbom = run(tmp_path, project)
    assert code == 2
    assert "syft failed with code 2" in capsys.readouterr().err
    assert not output.exists() and not sbom.exists()


def test_cdxgen_installs_nothing_unless_asked() -> None:
    """Package managers of the project only run on demand."""
    project, output = Path("p"), Path("o")
    assert "--no-install-deps" in sbom_command(SbomTool.CDXGEN, "c", project, output, False)
    assert "--install-deps" in sbom_command(SbomTool.CDXGEN, "c", project, output, True)
    assert "--install-deps" not in engine_command(ScaEngine.DEPSCAN, "d", project, output)


def test_manifests(tmp_path: Path) -> None:
    """Lock versions, aliases, both ecosystems, and installed trees left out."""
    (tmp_path / "package.json").write_text(
        '{"dependencies": {"postcss": "8", "old": "npm:real-name@1"}}'
    )
    (tmp_path / "package-lock.json").write_text(
        '{"packages": {"node_modules/postcss": {"version": "8.4.18"}}}'
    )
    (tmp_path / "node_modules" / "a").mkdir(parents=True)
    (tmp_path / "node_modules" / "a" / "package.json").write_text('{"dependencies": {"b": "1"}}')
    (tmp_path / "requirements-dev.txt").write_text("# c\n-r other.txt\nTyping_Extensions==1\n")
    (tmp_path / "pyproject.toml").write_text(
        '[project]\ndependencies = ["requests>=2"]\n'
        '[tool.poetry.group.t.dependencies]\nrich = "1"\n'
    )
    declared = read_declared(tmp_path)

    def direct(purl: str, version: str = "1") -> bool | None:
        """Ask about one package."""
        return declared.lookup(Package("x", version, "t", purl))[0]

    assert direct("pkg:npm/postcss@8.4.18", "8.4.18") is True
    assert direct("pkg:npm/postcss@8.4.14", "8.4.14") is False
    assert direct("pkg:npm/real-name@1") is True
    assert direct("pkg:npm/b@1") is False
    assert direct("pkg:pypi/typing-extensions@1") is True
    assert direct("pkg:pypi/requests@2") is True
    assert direct("pkg:pypi/rich@1") is True
    assert direct("pkg:maven/org/lib@1") is None


def test_raw_report_needs_the_sources(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Without manifests the answer is unknown, never no."""
    report = str(FIXTURES / "grype.json")
    assert main(["show", "-d", report, "-F", "text"]) == 0
    assert "unknown: 2" in capsys.readouterr().out
    (tmp_path / "package.json").write_text('{"dependencies": {"@types/demo": "13"}}')
    assert main(["show", "-d", report, "--source", str(tmp_path), "-F", "text"]) == 0
    out = capsys.readouterr().out
    assert "@types/demo 13.0.5" in out and "unknown: 1" in out
