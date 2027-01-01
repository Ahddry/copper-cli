"""Follow findings from one scan of a project to the next.

Pure logic, without any database, so that a future API server can reuse it. The rules are
documented in docs/suivi.md.
"""

from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from enum import StrEnum

from copper.model import Finding, Report, Severity
from copper.sca import ScaFinding, ScaReport, package_key


class Status(StrEnum):
    """Automatic state, decided by the scans."""

    OPEN = "open"
    FIXED = "fixed"


class Qualification(StrEnum):
    """Human decision on a finding. Uploads never change it."""

    TO_QUALIFY = "to_qualify"
    TO_REMEDIATE = "to_remediate"
    FALSE_POSITIVE = "false_positive"
    ACCEPTED_RISK = "accepted_risk"


class EventKind(StrEnum):
    """What an upload changed on a finding."""

    DETECTED = "detected"
    FIXED = "fixed"
    REOPENED = "reopened"


@dataclass(frozen=True, slots=True)
class ScanRef:
    """Uploaded scan in which something happened."""

    report_id: str
    at: str


@dataclass(frozen=True, slots=True)
class Event:
    """One entry of the automatic history."""

    kind: EventKind
    report_id: str
    at: str


@dataclass(frozen=True, slots=True, kw_only=True)
class TrackedFinding:
    """What the scans know about a finding. Human fields are stored next to it."""

    fingerprint: str
    status: Status
    tool: str
    rule_id: str
    rule_set: str | None
    title: str
    severity: Severity
    path: str
    start_line: int
    suppressed: bool
    first_seen: ScanRef
    last_seen: ScanRef
    fixed: ScanRef | None = None
    history: tuple[Event, ...] = ()


@dataclass(frozen=True, slots=True, kw_only=True)
class TrackedVulnerability:
    """What the scans know about a vulnerable dependency, whatever its versions."""

    fingerprint: str
    status: Status
    vulnerability_id: str
    # Package URL without version, such as pkg:npm/next.
    package: str
    name: str
    versions: tuple[str, ...]
    severity: Severity
    title: str
    fixed_versions: tuple[str, ...]
    direct: bool | None
    kev: bool | None
    epss: float | None
    tool: str
    suppressed: bool
    first_seen: ScanRef
    last_seen: ScanRef
    fixed: ScanRef | None = None
    history: tuple[Event, ...] = ()


@dataclass(frozen=True, slots=True)
class Outcome[T]:
    """Findings changed by a scan, by kind of change."""

    new: tuple[T, ...]
    reopened: tuple[T, ...]
    still_open: tuple[T, ...]
    fixed: tuple[T, ...]
    # Findings without fingerprint, which cannot be followed.
    untracked: int

    @property
    def changed(self) -> tuple[T, ...]:
        """Every finding to save."""
        return (*self.new, *self.reopened, *self.still_open, *self.fixed)


def tool_family(name: str) -> str:
    """Opengrep and Semgrep share rules and fingerprints: they count as one tool."""
    lowered = name.lower()
    return "semgrep" if "semgrep" in lowered or "opengrep" in lowered else lowered


def _observed(finding: Finding, fingerprint: str, tool: str, ref: ScanRef) -> TrackedFinding:
    """A finding as seen for the first time."""
    return TrackedFinding(
        fingerprint=fingerprint,
        status=Status.OPEN,
        tool=tool,
        rule_id=finding.rule.id,
        rule_set=finding.rule.rule_set,
        title=finding.title,
        severity=finding.severity,
        path=finding.location.path,
        start_line=finding.location.start_line,
        suppressed=finding.suppressed,
        first_seen=ref,
        last_seen=ref,
        history=(Event(EventKind.DETECTED, ref.report_id, ref.at),),
    )


def _closable(
    known: TrackedFinding,
    report: Report,
    files_listed: bool,
    exists: Callable[[str], bool] | None,
) -> bool:
    """Tell whether the absence of a finding proves that it is gone.

    The scan must have used the same tool and rule set, and have analysed the file without
    error. A deleted file closes its findings when the sources can be checked.
    """
    if known.tool != tool_family(report.scan.tool.name):
        return False
    if known.rule_set and known.rule_set not in {s.name for s in report.scan.rule_sets}:
        return False
    if exists is not None and not exists(known.path):
        return True
    if known.path in {error.path for error in report.scan.errors}:
        return False
    return not files_listed or known.path in report.scan.scanned_paths


def update(
    known: Mapping[str, TrackedFinding],
    report: Report,
    ref: ScanRef,
    *,
    files_listed: bool = True,
    exists: Callable[[str], bool] | None = None,
) -> Outcome[TrackedFinding]:
    """Compare a scan with the findings known so far.

    ``files_listed`` is False for formats that do not list the analysed files, such as SARIF:
    the scan is then assumed to cover the whole project.
    """
    tool = tool_family(report.scan.tool.name)
    seen = {f.fingerprint: f for f in report.findings if f.fingerprint}
    new: list[TrackedFinding] = []
    reopened: list[TrackedFinding] = []
    still_open: list[TrackedFinding] = []
    for fingerprint, finding in seen.items():
        current = _observed(finding, fingerprint, tool, ref)
        previous = known.get(fingerprint)
        if previous is None:
            new.append(current)
            continue
        history = previous.history
        if previous.status is Status.FIXED:
            history = (*history, Event(EventKind.REOPENED, ref.report_id, ref.at))
        merged = replace(
            current,
            # A file imported without rule sets does not erase the one already known.
            rule_set=current.rule_set or previous.rule_set,
            first_seen=previous.first_seen,
            history=history,
        )
        (reopened if previous.status is Status.FIXED else still_open).append(merged)
    fixed = [
        replace(
            item,
            status=Status.FIXED,
            fixed=ref,
            history=(*item.history, Event(EventKind.FIXED, ref.report_id, ref.at)),
        )
        for fingerprint, item in known.items()
        if fingerprint not in seen
        and item.status is Status.OPEN
        and _closable(item, report, files_listed, exists)
    ]
    untracked = sum(1 for finding in report.findings if not finding.fingerprint)
    return Outcome(tuple(new), tuple(reopened), tuple(still_open), tuple(fixed), untracked)


def _any(values: list[bool | None]) -> bool | None:
    """True wins over False, which wins over unknown."""
    known = [value for value in values if value is not None]
    return any(known) if known else None


def _merged(group: list[ScaFinding], tool: str, ref: ScanRef) -> TrackedVulnerability:
    """One vulnerability of a package, gathering the versions it was found in."""
    first = group[0]
    return TrackedVulnerability(
        fingerprint=first.fingerprint,
        status=Status.OPEN,
        vulnerability_id=first.vulnerability_id,
        package=package_key(first.package),
        name=first.package.name,
        versions=tuple(sorted({f.package.version for f in group})),
        severity=min((f.severity for f in group), key=list(Severity).index),
        title=first.title,
        fixed_versions=tuple(dict.fromkeys(v for f in group for v in f.fixed_versions)),
        direct=_any([f.direct for f in group]),
        kev=_any([f.kev for f in group]),
        epss=max((f.epss for f in group if f.epss is not None), default=None),
        tool=tool,
        suppressed=all(f.suppressed for f in group),
        first_seen=ref,
        last_seen=ref,
        history=(Event(EventKind.DETECTED, ref.report_id, ref.at),),
    )


def update_vulnerabilities(
    known: Mapping[str, TrackedVulnerability],
    report: ScaReport,
    ref: ScanRef,
    *,
    closable: bool,
) -> Outcome[TrackedVulnerability]:
    """Compare a dependency scan with the vulnerabilities known so far.

    Any scanner closes what it does not find anymore, unless the scan is not ``closable``:
    nothing proves a fix when it may have checked nothing.
    """
    groups: dict[str, list[ScaFinding]] = {}
    for finding in report.findings:
        groups.setdefault(finding.fingerprint, []).append(finding)
    new: list[TrackedVulnerability] = []
    reopened: list[TrackedVulnerability] = []
    still_open: list[TrackedVulnerability] = []
    for fingerprint, group in groups.items():
        current = _merged(group, report.scan.tool.name, ref)
        previous = known.get(fingerprint)
        if previous is None:
            new.append(current)
            continue
        history = previous.history
        if previous.status is Status.FIXED:
            history = (*history, Event(EventKind.REOPENED, ref.report_id, ref.at))
        merged = replace(
            current,
            first_seen=previous.first_seen,
            history=history,
            # A scanner without this information does not erase it.
            direct=previous.direct if current.direct is None else current.direct,
            kev=previous.kev if current.kev is None else current.kev,
            epss=previous.epss if current.epss is None else current.epss,
        )
        (reopened if previous.status is Status.FIXED else still_open).append(merged)
    fixed = [
        replace(
            item,
            status=Status.FIXED,
            fixed=ref,
            history=(*item.history, Event(EventKind.FIXED, ref.report_id, ref.at)),
        )
        for fingerprint, item in known.items()
        if closable and fingerprint not in groups and item.status is Status.OPEN
    ]
    return Outcome(tuple(new), tuple(reopened), tuple(still_open), tuple(fixed), 0)
