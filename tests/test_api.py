"""Tests of the API contract, of the tracking cases and of the HTTP client."""

import json
import re
import threading
from collections.abc import Iterator
from dataclasses import fields
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from test_upload import MemoryStore

from copper.api_client import ApiClient
from copper.cli import main
from copper.jsontools import as_list, as_object, as_str, str_tuple
from copper.model import Severity, report_from_dict
from copper.sbom import Component
from copper.sca import sca_from_dict
from copper.tracking import (
    EventKind,
    Qualification,
    Status,
    TrackedFinding,
    TrackedVulnerability,
)
from copper.upload import (
    Options,
    Summary,
    file_exists,
    project_name,
    summary_from,
    upload,
    upload_dependencies,
)

API = Path(__file__).parent.parent / "docs" / "api"
CONTRACT = as_object(json.loads((API / "openapi.json").read_text()), "contract")
CASES = as_list(json.loads((API / "tracking-cases.json").read_text())["cases"], "cases")
REPORT = {
    "schema_version": "1.0",
    "report_id": "r1",
    "scan": {"tool": {"name": "opengrep"}, "scanned_paths": ["a.py"]},
    "findings": [],
}
SUMMARY = {"tracked": True, "new": 1, "reopened": 0, "still_open": 0, "fixed": 0, "untracked": 0}


def components_of(value: object) -> tuple[Component, ...] | None:
    """Components of a request, None when it has none."""
    if value is None:
        return None
    entries = (as_object(item, "component") for item in as_list(value, "components"))
    return tuple(
        Component(
            as_str(entry.get("name"), "name"),
            as_str(entry.get("version"), "version"),
            as_str(entry.get("purl"), "purl"),
            str_tuple(entry.get("licenses")),
        )
        for entry in entries
    )


def schema(name: str) -> dict[str, object]:
    """One schema of the contract."""
    components = as_object(CONTRACT.get("components"), "components")
    return as_object(as_object(components.get("schemas"), "schemas").get(name), name)


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["name"])
def test_tracking_case(case: object) -> None:
    """The rules of this package give what the cases expect of any server."""
    store = MemoryStore()
    for item in as_list(as_object(case, "case").get("steps"), "steps"):
        step = as_object(item, "step")
        request = as_object(step.get("request"), "request")
        expected = as_object(step.get("expected"), "expected")
        options = Options(
            project="app",
            branch=None if request.get("branch") is None else str(request["branch"]),
            files_listed=request.get("files_listed") is True,
            missing_paths=frozenset(str_tuple(request.get("missing_paths"))),
        )
        report = as_object(request.get("report"), "report")
        followed: dict[str, TrackedFinding] | dict[str, TrackedVulnerability]
        if report.get("kind") == "sca":
            components = components_of(request.get("components"))
            summary, added = upload_dependencies(store, sca_from_dict(report), options, components)
            followed = store.vulnerabilities("app")
            inventory = store.inventories.get("app")
            assert (inventory.report_id if inventory else None) == expected.get("inventory")
        else:
            summary, added = upload(store, report_from_dict(report), options)
            followed = store.findings("app")
        assert added is expected.get("added")
        assert summary == summary_from(expected.get("summary"))
        assert {k: v.status.value for k, v in followed.items()} == expected["statuses"]


def test_contract_matches_the_code() -> None:
    """Values and fields of the contract are those of the package."""
    for name, values in (
        ("Severity", Severity),
        ("Status", Status),
        ("Qualification", Qualification),
        ("EventKind", EventKind),
    ):
        assert schema(name)["enum"] == [v.value for v in values]
    assert list(as_object(schema("Summary")["properties"], "p")) == [
        f.name for f in fields(Summary)
    ]
    assert list(as_object(schema("Component")["properties"], "p")) == [
        f.name for f in fields(Component)
    ]
    # The server adds the human fields to what the scans know.
    assert set(as_object(schema("Vulnerability")["properties"], "p")) == {
        f.name for f in fields(TrackedVulnerability)
    } | {"qualification", "severity_override"}


class FakeApi(BaseHTTPRequestHandler):
    """Records requests and answers from a script."""

    seen: list[tuple[str, str, str, bytes]]
    answers: list[tuple[int, dict[str, str], object]]

    def _answer(self) -> None:
        """Keep the request and send the next scripted answer."""
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.seen.append((self.command, self.path, self.headers.get("Authorization", ""), body))
        status, headers, document = self.answers.pop(0)
        data = json.dumps(document).encode()
        self.send_response(status)
        for key, value in {"Content-Length": str(len(data)), **headers}.items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = _answer

    def log_message(self, format: str, *args: object) -> None:
        """Stay quiet."""


@pytest.fixture
def api(monkeypatch: pytest.MonkeyPatch) -> Iterator[str]:
    """A local server standing for the API."""
    FakeApi.seen, FakeApi.answers = [], []
    server = HTTPServer(("127.0.0.1", 0), FakeApi)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_port}"
    monkeypatch.setenv("COPPER_API_URL", url)
    monkeypatch.setenv("COPPER_API_TOKEN", "key-123")
    monkeypatch.delenv("COPPER_MONGODB_URI", raising=False)
    yield url
    server.shutdown()
    server.server_close()


def report_file(tmp_path: Path) -> str:
    """Write the sample report."""
    path = tmp_path / "report.json"
    path.write_text(json.dumps(REPORT))
    return str(path)


def test_command_sends_deleted_files_and_retries(
    api: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The client asks for open paths, reports the missing ones and waits when busy."""
    (tmp_path / "a.py").touch()
    FakeApi.answers = [
        (200, {}, {"paths": ["a.py", "gone.py", "../outside", "/etc/nothing"]}),
        (409, {"Retry-After": "0"}, {"title": "Busy"}),
        (201, {}, {"summary": SUMMARY}),
    ]
    command = ["upload", report_file(tmp_path), "--project", "démo", "--source", str(tmp_path)]
    assert main(command) == 0
    assert "1 new" in capsys.readouterr().out
    assert [(m, p) for m, p, _, _ in FakeApi.seen] == [
        ("GET", "/v1/projects/d%C3%A9mo/open-paths"),
        ("POST", "/v1/projects/d%C3%A9mo/scans"),
        ("POST", "/v1/projects/d%C3%A9mo/scans"),
    ]
    assert all(auth == "Bearer key-123" for _, _, auth, _ in FakeApi.seen)
    sent = json.loads(FakeApi.seen[-1][3])
    assert sent["missing_paths"] == ["gone.py"]
    assert set(sent) <= set(as_object(schema("ScanUpload")["properties"], "properties"))


def test_command_sends_dependencies(api: str, tmp_path: Path) -> None:
    """A dependency report goes with the components of its SBOM, even empty."""
    report = tmp_path / "sca.json"
    report.write_text(
        json.dumps(
            {**REPORT, "kind": "sca", "scan": {"tool": {"name": "grype"}}, "sbom_tool": None}
        )
    )
    sbom = tmp_path / "sbom.json"
    command = ["upload", str(report), "--project", "app", "--branch", "main"]
    component = {"type": "library", "name": "lib", "version": "1.0", "purl": "pkg:npm/lib@1.0"}
    for arguments, components in (([], [component]), (["--sbom", str(sbom)], [component])):
        sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "components": components}))
        FakeApi.answers = [(201, {}, {"summary": SUMMARY})]
        assert main([*command, *arguments]) == 0
    sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "components": []}))
    FakeApi.answers = [(200, {}, {"summary": SUMMARY})]
    assert main([*command, "--sbom", str(sbom)]) == 0
    assert [(m, p) for m, p, _, _ in FakeApi.seen] == [("POST", "/v1/projects/app/scans")] * 3
    without, full, empty = (json.loads(body) for _, _, _, body in FakeApi.seen)
    assert set(without) == {"report", "branch"}
    assert full["components"] == [
        {"name": "lib", "version": "1.0", "purl": "pkg:npm/lib@1.0", "licenses": []}
    ]
    assert empty["components"] == []
    assert full["report"]["kind"] == "sca"
    assert set(full) <= set(as_object(schema("DependencyUpload")["properties"], "properties"))


def test_errors_and_redirects(api: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """A problem is explained, and a redirect never carries the key elsewhere."""
    command = ["upload", report_file(tmp_path), "--project", "app"]
    FakeApi.answers = [(404, {}, {"title": "Unknown project", "detail": "Create it first"})]
    assert main(command) == 2
    assert "Unknown project: Create it first" in capsys.readouterr().err
    FakeApi.answers = [(307, {"Location": f"{api}/elsewhere"}, {})]
    assert main(command) == 2
    assert len(FakeApi.seen) == 2
    assert "key-123" not in capsys.readouterr().err
    assert main([*command, "--track-branch", "--branch", "main"]) == 2


def test_two_destinations_are_refused(
    api: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The destination is never guessed."""
    monkeypatch.setenv("COPPER_MONGODB_URI", "mongodb://example")
    assert main(["upload", report_file(tmp_path), "--project", "app"]) == 2
    assert not FakeApi.seen


def test_project_names() -> None:
    """French accents are accepted, composed or not; the contract has the same rule."""
    pattern = as_str(
        as_object(as_object(schema("ProjectCreate")["properties"], "p")["name"], "name")["pattern"],
        "pattern",
    )
    for name in ("mon-app", "Énergie_2.0", "cœur"):
        assert project_name(name) == name
        assert re.match(pattern, name)
    assert project_name("de\u0301mo") == "démo"
    for name in ("", "a b", "a/b", "-a", "a" * 101, "niño"):
        with pytest.raises(ValueError, match="Invalid project name"):
            project_name(name)
        assert not re.fullmatch(pattern, name)


def test_client_refuses_clear_text_and_missing_key() -> None:
    """The key only travels over HTTPS."""
    for url, key in (("http://example.org", "k"), ("https://example.org", "")):
        with pytest.raises(ValueError, match="COPPER_API"):
            ApiClient(url, key)


def test_paths_outside_the_sources_are_not_looked_up(tmp_path: Path) -> None:
    """A server cannot probe the machine."""
    assert file_exists(tmp_path, "../nothing")
    assert file_exists(tmp_path, "/nothing/here")
    assert not file_exists(tmp_path, "nothing")
