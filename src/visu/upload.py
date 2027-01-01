"""Record a scan in a tracking store and update the findings of its project."""

from collections.abc import Iterable
from contextlib import AbstractContextManager
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path
from typing import Protocol

from visu.adapters.sarif import NO_LOCATION
from visu.jsontools import ReportError
from visu.model import Report
from visu.tracking import Outcome, ScanRef, TrackedFinding, update


@dataclass(frozen=True, slots=True)
class Project:
    """A followed project: one branch of one code base."""

    name: str
    tracked_branch: str | None = None
    # Date of the latest scan that changed the findings.
    last_tracked_at: str | None = None


@dataclass(frozen=True, slots=True)
class Summary:
    """Effect of an upload. For an untracked scan, what it would have changed."""

    tracked: bool
    new: int
    reopened: int
    still_open: int
    fixed: int
    untracked: int
    # Why the findings were left unchanged: "branch" or "older".
    reason: str | None = None


@dataclass(frozen=True, slots=True)
class ScanRecord:
    """Scan as stored: the whole report and what it did."""

    report: Report
    branch: str | None
    received_at: str
    summary: Summary


class Store(Protocol):
    """Persistence needed by an upload."""

    def lock(self, project: str) -> AbstractContextManager[Project]:
        """Create the project if needed and keep other uploads of it waiting."""
        ...

    def scan_summary(self, project: str, report_id: str) -> Summary | None:
        """Effect of a report already uploaded, or None."""
        ...

    def findings(self, project: str) -> dict[str, TrackedFinding]:
        """Followed findings by fingerprint."""
        ...

    def save_findings(self, project: str, findings: Iterable[TrackedFinding]) -> None:
        """Insert or update findings without touching their human fields."""
        ...

    def save_project(self, project: Project) -> None:
        """Update a project."""
        ...

    def save_scan(self, project: str, record: ScanRecord) -> None:
        """Add a scan."""
        ...


@dataclass(frozen=True, slots=True, kw_only=True)
class Options:
    """How to upload a report."""

    project: str
    # Overrides the branch written in the report.
    branch: str | None = None
    # Make this branch the tracked one.
    track_branch: bool = False
    # Root of the scanned code, to detect deleted files.
    source: Path | None = None
    # False when the format of the report does not list the analysed files.
    files_listed: bool = True


def _moment(text: str) -> datetime:
    """Parse a report date, taking a date without time zone as local."""
    try:
        return datetime.fromisoformat(text).astimezone()
    except ValueError as error:
        raise ReportError(f"Invalid scan date: {text!r}") from error


def _check_source(source: Path, report: Report) -> None:
    """Refuse a wrong directory, which would make every file look deleted."""
    if not source.is_dir():
        raise ReportError(f"--source is not a directory: {source}")
    paths = report.scan.scanned_paths or tuple(f.location.path for f in report.findings)
    if paths and not any((source / path).is_file() for path in paths):
        raise ReportError(f"--source holds none of the scanned files: {source}")


def _exists(root: Path, path: str) -> bool:
    """Tell whether the file of a finding is still there. A finding without file never goes."""
    return path == NO_LOCATION or (root / path).exists()


def upload(store: Store, report: Report, options: Options) -> tuple[Summary, bool]:
    """Store a scan. Return its effect, and False when it had already been uploaded.

    Only a scan of the tracked branch, newer than the previous one, changes the findings.
    """
    if options.source is not None:
        _check_source(options.source, report)
    branch = options.branch or (report.source.branch if report.source else None)
    if options.track_branch and branch is None:
        raise ReportError("--track-branch needs a branch: use --branch")

    with store.lock(options.project) as project:
        previous = store.scan_summary(project.name, report.report_id)
        if previous is not None:
            return previous, False
        received = datetime.now().astimezone().isoformat(timespec="seconds")
        at = report.scan.started_at or received
        if branch and (options.track_branch or project.tracked_branch is None):
            project = replace(project, tracked_branch=branch)
        reason = None
        if project.tracked_branch and branch != project.tracked_branch:
            reason = "branch"
        elif project.last_tracked_at and _moment(at) < _moment(project.last_tracked_at):
            reason = "older"

        root = options.source
        outcome: Outcome = update(
            store.findings(project.name),
            report,
            ScanRef(report.report_id, at),
            files_listed=options.files_listed,
            exists=None if root is None else lambda path: _exists(root, path),
        )
        summary = Summary(
            reason is None,
            len(outcome.new),
            len(outcome.reopened),
            len(outcome.still_open),
            len(outcome.fixed),
            outcome.untracked,
            reason,
        )
        # The scan is written last: an interrupted upload can simply be run again.
        if reason is None:
            store.save_findings(project.name, outcome.changed)
            project = replace(project, last_tracked_at=at)
        store.save_project(project)
        store.save_scan(project.name, ScanRecord(report, branch, received, summary))
    return summary, True
