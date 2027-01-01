"""Tests of the sast command, with a fake engine and without network."""

import hashlib
import io
import json
import stat
import sys
import tarfile
from dataclasses import replace
from pathlib import Path

import pytest

from copper import rulesets
from copper.cli import main
from copper.jsontools import ReportError
from copper.loader import load_report
from copper.rulesets import PinnedRules, fetch_rules
from copper.sast_scan import Engine, build_command, clean_url

RULE = b"rules:\n  - id: demo\n"

# Stands for Semgrep or Opengrep: reports one finding of a local rule and one of the Registry.
FAKE_ENGINE = """#!{python}
import json, sys
args = sys.argv[1:]
configs = [args[i + 1] for i, a in enumerate(args) if a == "--config"]
local = [c for c in configs if not c.startswith("p/")]
ids = ["python.registry.rule"] if "p/default" in configs else []
ids += [c.strip("/").replace("/", ".") + ".local-rule" for c in local]
results = [
    {{"check_id": i, "path": "app.py", "start": {{"line": 1, "col": 1}},
     "end": {{"line": 1, "col": 5}},
     "extra": {{"severity": "ERROR", "message": "Bad.", "lines": "x = 1", "metadata": {{}}}}}}
    for i in ids
]
errors = [{{"message": "Rule parse error in rule " + i, "level": "warn"}} for i in ids[-1:]]
document = {{"version": "9.9", "results": results, "errors": errors,
            "paths": {{"scanned": ["app.py"]}}}}
with open(args[args.index("--output") + 1], "w") as out:
    json.dump(document, out)
sys.exit({code})
"""


def fake_engine(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, code: int = 1) -> Path:
    """Install a fake Opengrep on PATH and return a project to scan."""
    binaries, project = tmp_path / "bin", tmp_path / "project"
    binaries.mkdir()
    project.mkdir()
    (project / "app.py").write_text("x = 1\n")
    engine = binaries / "opengrep"
    engine.write_text(FAKE_ENGINE.format(python=sys.executable, code=code))
    engine.chmod(engine.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", str(binaries))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    return project


def pinned(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pin a rule set whose content is served by a fake download."""
    digest = hashlib.sha256(RULE).hexdigest()
    rules = PinnedRules("patched-codes", "https://example.org/r", "a" * 40, "https://x", digest)
    monkeypatch.setitem(rulesets.PINNED, "patched-codes", rules)


def test_scans_with_local_and_registry_rules(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Local identifiers lose their machine-specific prefix and name their set."""
    project = fake_engine(tmp_path, monkeypatch)
    pinned(monkeypatch)
    fetch_rules(rulesets.PINNED["patched-codes"], lambda url: RULE)
    output = tmp_path / "report.json"
    command = ["sast", str(project), "-r", "default", "-r", "patched-codes", "-o", str(output)]
    assert main(command) == 0
    report = load_report(output)
    assert [(f.rule.id, f.rule.rule_set) for f in report.findings] == [
        ("python.registry.rule", "default"),
        ("patched-codes.local-rule", "patched-codes"),
    ]
    assert all(f.fingerprint for f in report.findings)
    assert report.scan.errors[0].message == "Rule parse error in rule patched-codes.local-rule"
    assert [s.name for s in report.scan.rule_sets] == ["default", "patched-codes"]
    assert (report.scan.tool.name, report.scan.tool.version) == ("opengrep", "9.9")
    assert str(tmp_path) not in output.read_text()
    assert "Report saved to" in capsys.readouterr().out


def test_sarif_output_keeps_fingerprints(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A SARIF report read back has the fingerprints of the scan, and -q prints nothing."""
    project = fake_engine(tmp_path, monkeypatch)
    native, sarif = tmp_path / "report.json", tmp_path / "report.sarif"
    assert main(["sast", str(project), "-q", "-o", str(native)]) == 0
    assert main(["sast", str(project), "-q", "-F", "sarif", "-o", str(sarif)]) == 0
    assert capsys.readouterr().out == ""
    (expected,), (read,) = load_report(native).findings, load_report(sarif).findings
    assert read.fingerprint == expected.fingerprint
    assert (read.rule.id, read.severity) == (expected.rule.id, expected.severity)
    assert read.location == expected.location
    assert json.loads(sarif.read_text())["version"] == "2.1.0"


def test_failed_engine_writes_no_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """An engine failure exits with 2, and so does a missing engine."""
    project = fake_engine(tmp_path, monkeypatch, code=7)
    output = tmp_path / "report.json"
    assert main(["sast", str(project), "-o", str(output)]) == 2
    error = capsys.readouterr().err
    assert "failed with code 7" in error
    assert "Rule parse error" in error
    assert main(["sast", str(project), "-e", "semgrep", "-o", str(output)]) == 2
    assert "semgrep is not installed" in capsys.readouterr().err
    assert not output.exists()


def archive(files: dict[str, bytes]) -> bytes:
    """Build a tar.gz with a top folder, as GitLab and GitHub do."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for name, content in files.items():
            entry = tarfile.TarInfo(f"top/{name}")
            entry.size = len(content)
            tar.addfile(entry, io.BytesIO(content))
    return buffer.getvalue()


def test_archive_keeps_only_allowed_rules(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Excluded folders, other files and escaping names are never extracted."""
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    data = archive(
        {
            "rules/a.yml": RULE,
            "rules/gitlab/ee.yml": RULE,
            "rules/config.yml": b"other: 1\n",
            "../../escape.yml": RULE,
        }
    )
    files = rulesets.extract_rules(data, ("rules/gitlab",))
    digest = rulesets.digest_files(files)
    rules = PinnedRules("demo", "s", "b" * 40, "https://x", digest, True, ("rules/gitlab",))
    folder = fetch_rules(rules, lambda url: data)
    written = sorted(folder.iterdir())
    assert all(p.parent == folder for p in written)
    assert not (tmp_path / "escape.yml").exists()
    assert not any("ee.yml" in p.read_text() or "other" in p.read_text() for p in written)


def test_digest_mismatch_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Changed content is rejected and nothing is cached."""
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    rules = PinnedRules("demo", "s", "c" * 40, "https://x", "0" * 64)
    with pytest.raises(ReportError):
        fetch_rules(rules, lambda url: RULE)
    assert not list(tmp_path.rglob("*.yml"))


def test_broken_rule_is_removed_from_a_cached_download(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The listed rule is dropped, the download is reused and a stale exclusion is refused."""
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    data = b"rules:\n- id: good\n  x: 1\n- id: broken\n  x:\n  - 2\n- id: last\n"
    digest = hashlib.sha256(data).hexdigest()
    rules = PinnedRules("demo", "s", "d" * 40, "https://x", digest, removed=("broken",))
    urls: list[str] = []

    def fetch(url: str) -> bytes:
        """Record each download."""
        urls.append(url)
        return data

    for _ in range(2):
        (written,) = fetch_rules(rules, fetch).iterdir()
        assert written.read_bytes() == b"rules:\n- id: good\n  x: 1\n- id: last\n"
    assert len(urls) == 1
    with pytest.raises(ReportError, match="gone"):
        fetch_rules(replace(rules, removed=("gone",)), fetch)


def test_command_options_depend_on_the_engine() -> None:
    """Opengrep has no metrics option."""
    for engine, expected in ((Engine.SEMGREP, True), (Engine.OPENGREP, False)):
        command = build_command(engine, "x", ["p/default"], Path("o"), ".")
        assert ("--metrics=off" in command) is expected


def test_repository_url_loses_its_credentials() -> None:
    """Tokens of CI clone URLs never reach the report."""
    url = "https://gitlab-ci-token:abc@gitlab.example/group/app.git?x=1"
    assert clean_url(url) == "https://gitlab.example/group/app.git"
    assert clean_url("git@github.com:org/app.git") == "git@github.com:org/app.git"
