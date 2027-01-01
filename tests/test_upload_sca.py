"""Tests of the tracking of dependency vulnerabilities."""

import json
import os
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict, replace
from pathlib import Path
from uuid import uuid4

import bson
import pytest
from test_upload import MemoryStore, finding, report

from copper import cli
from copper.cli import main
from copper.model import Scan, ScanError, Severity, Source, Tool
from copper.mongo import MongoStore, vulnerability_from
from copper.sbom import Component, read_components
from copper.sca import Package, ScaFinding, ScaReport, sca_fingerprint, sca_to_dict
from copper.tracking import Status
from copper.upload import Options, Summary, upload, upload_dependencies

FIXTURES = Path(__file__).parent / "fixtures"


def dependency(
    name: str, version: str = "1", *, kev: bool | None = True, direct: bool | None = True
) -> ScaFinding:
    """A vulnerability of a package."""
    package = Package(name, version, "npm", f"pkg:npm/{name}@{version}")
    return ScaFinding(
        fingerprint=sca_fingerprint(package, "CVE-1"),
        vulnerability_id="CVE-1",
        package=package,
        severity=Severity.HIGH,
        title="Title",
        kev=kev,
        direct=direct,
    )


def scan(
    *findings: ScaFinding,
    day: int = 1,
    engine: str = "grype",
    sbom: bool = True,
    errors: tuple[ScanError, ...] = (),
) -> ScaReport:
    """A dependency scan made on a given day."""
    return ScaReport(
        scan=Scan(started_at=f"2027-01-{day:02d}T10:00:00+01:00", tool=Tool(engine), errors=errors),
        sbom_tool=Tool("syft") if sbom else None,
        source=Source(branch="main"),
        findings=findings,
    )


def send(store: MemoryStore, scanned: ScaReport) -> Summary:
    """Upload to the project "app"."""
    return upload_dependencies(store, scanned, Options(project="app"))[0]


def test_any_engine_closes_and_versions_are_grouped() -> None:
    """One entry per package and vulnerability, kept across upgrades and engines."""
    store = MemoryStore()
    first = send(store, scan(dependency("a", "1"), dependency("a", "2"), dependency("b")))
    assert first.new == 2
    later = scan(dependency("a", "3", kev=None, direct=None), day=2, engine="dep-scan")
    assert send(store, later) == Summary(True, 0, 0, 1, 1, 0)
    kept = store.vulnerable["app"][dependency("a").fingerprint]
    assert (kept.versions, kept.kev, kept.direct, kept.tool) == (("3",), True, True, "dep-scan")
    assert store.vulnerable["app"][dependency("b").fingerprint].status is Status.FIXED
    assert send(store, scan(dependency("a"), dependency("b"), day=3)).reopened == 1


@pytest.mark.parametrize(
    "empty",
    [scan(day=2, errors=(ScanError("nothing was checked"),)), scan(day=2, sbom=False)],
)
def test_nothing_is_closed_when_nothing_may_have_been_checked(empty: ScaReport) -> None:
    """A scan error, or an empty raw report, proves no fix."""
    store = MemoryStore()
    send(store, scan(dependency("a")))
    assert send(store, empty).fixed == 0


def test_an_sbom_decides_for_a_raw_report() -> None:
    """With a non-empty SBOM, a clean raw report closes; with an empty one it does not."""
    store = MemoryStore()
    send(store, scan(dependency("a")))
    options = Options(project="app")
    empty = scan(day=2, sbom=False)
    assert upload_dependencies(store, empty, options, ())[0].fixed == 0
    components = (Component("a", "2"),)
    clean = scan(day=3, sbom=False)
    assert upload_dependencies(store, clean, options, components)[0].fixed == 1
    assert store.inventories["app"].components == components


def test_code_and_dependencies_have_their_own_dates() -> None:
    """A recent dependency scan does not make a code scan older."""
    store = MemoryStore()
    send(store, scan(dependency("a"), day=9))
    summary, _ = upload(store, report(finding("x"), day=2), Options(project="app"))
    assert summary.tracked
    assert send(store, scan(day=8)).reason == "older"


def test_documents_can_be_stored_and_read_back() -> None:
    """BSON accepts the documents."""
    store = MemoryStore()
    send(store, scan(dependency("a")))
    (item,) = store.vulnerable["app"].values()
    assert vulnerability_from(bson.decode(bson.encode(asdict(item)))) == item


def test_sbom_components(tmp_path: Path) -> None:
    """Files listed by Syft are not dependencies, and groups belong to the name."""
    path = tmp_path / "sbom.json"
    components = [
        {
            "name": "node",
            "group": "@types",
            "version": "1",
            "licenses": [{"license": {"id": "MIT"}}],
        },
        {"name": "package-lock.json", "type": "file"},
    ]
    path.write_text(json.dumps({"bomFormat": "CycloneDX", "components": components}))
    assert read_components(path) == (Component("@types/node", "1", None, ("MIT",)),)


def test_command(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The command recognises dependency reports and stores the SBOM components."""
    store = MemoryStore()

    @contextmanager
    def opened(uri: str, database: str | None) -> Iterator[MemoryStore]:
        """Give the in-memory store."""
        yield store

    monkeypatch.setattr(cli, "open_store", opened)
    monkeypatch.delenv("COPPER_API_URL", raising=False)
    monkeypatch.setenv("COPPER_MONGODB_URI", "mongodb://example")
    native, sbom = tmp_path / "sca.json", tmp_path / "sbom.json"
    native.write_text(json.dumps(sca_to_dict(scan(dependency("a")))))
    sbom.write_text('{"bomFormat": "CycloneDX", "components": [{"name": "a", "version": "1"}]}')
    assert main(["upload", str(native), "--project", "app", "--sbom", str(sbom)]) == 0
    assert "1 new" in capsys.readouterr().out
    assert len(store.inventories["app"].components) == 1
    assert main(["upload", str(FIXTURES / "grype.json"), "--project", "raw"]) == 0
    assert (
        main(["upload", str(FIXTURES / "semgrep.json"), "--project", "app", "--sbom", str(sbom)])
        == 2
    )
    monkeypatch.delenv("COPPER_MONGODB_URI")
    monkeypatch.setenv("COPPER_API_URL", "https://example.org")
    assert main(["upload", str(native), "--project", "app"]) == 2


@pytest.mark.skipif(
    not os.environ.get("COPPER_TEST_MONGODB_URI"), reason="needs a MongoDB to write to"
)
def test_on_a_real_database() -> None:
    """Vulnerabilities and inventory on MongoDB, in a database dropped afterwards."""
    uri, name = os.environ["COPPER_TEST_MONGODB_URI"], f"copper_test_{uuid4().hex[:8]}"
    store = MongoStore(uri, name)
    try:
        options = Options(project="app")
        components = (Component("a", "1", "pkg:npm/a@1", ("MIT",)),)
        first = scan(dependency("a"))
        assert upload_dependencies(store, first, options, components)[0].new == 1
        store._vulnerabilities.update_one({}, {"$set": {"qualification": "accepted_risk"}})
        assert upload_dependencies(store, scan(day=2), options)[0].fixed == 1
        again = replace(scan(dependency("a"), day=3), report_id=str(uuid4()))
        assert upload_dependencies(store, again, options)[0].reopened == 1
        document = store._vulnerabilities.find_one({})
        assert document is not None
        assert (document["status"], document["qualification"]) == ("open", "accepted_risk")
        assert store._inventories.count_documents({"components.purl": "pkg:npm/a@1"}) == 1
    finally:
        store._client.drop_database(name)
        store.close()
