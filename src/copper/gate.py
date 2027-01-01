"""Decide whether the findings of a report should stop a pipeline."""

from collections.abc import Mapping
from dataclasses import dataclass

from copper.model import Report, Severity
from copper.sca import ScaReport

_COUNTED = {Severity.CRITICAL, Severity.HIGH}
# Holds the reason for letting an exceeded limit through.
BREAK_GLASS = "COPPER_BREAK_GLASS"
_MAX_REASON = 500


def break_glass_reason(environment: Mapping[str, str]) -> str | None:
    """Reason given to bypass the gate, on one line so that it cannot forge log lines."""
    text = "".join(c if c.isprintable() else " " for c in environment.get(BREAK_GLASS, ""))
    return " ".join(text.split())[:_MAX_REASON] or None


@dataclass(frozen=True, slots=True)
class Thresholds:
    """Limits of a gate. At least one maximum is required."""

    max_high: int | None = None
    max_high_percent: float | None = None
    # The percentage only applies from this number of findings, to spare small reports.
    min_high: int | None = None
    # Dependency reports only: vulnerabilities known to be exploited.
    max_kev: int | None = None

    def __post_init__(self) -> None:
        """Reject a gate that could never fail or that is misconfigured."""
        if self.max_high is None and self.max_high_percent is None and self.max_kev is None:
            raise ValueError("set --max-high, --max-high-percent or --max-kev")
        if self.max_kev is not None and self.max_kev < 0:
            raise ValueError("--max-kev cannot be negative")
        if self.max_high is not None and self.max_high < 0:
            raise ValueError("--max-high cannot be negative")
        if self.max_high_percent is not None and not 0 <= self.max_high_percent <= 100:
            raise ValueError("--max-high-percent must be between 0 and 100")
        if self.min_high is not None and self.max_high_percent is None:
            raise ValueError("--min-high only applies to --max-high-percent")
        if self.min_high is not None and self.min_high < 1:
            raise ValueError("--min-high must be at least 1")


@dataclass(frozen=True, slots=True)
class Check:
    """Outcome of one limit."""

    passed: bool
    detail: str


@dataclass(frozen=True, slots=True)
class GateResult:
    """Outcome of every configured limit, suppressed findings excluded."""

    high: int
    total: int
    checks: tuple[Check, ...]

    @property
    def passed(self) -> bool:
        """Tell whether no limit is exceeded."""
        return all(check.passed for check in self.checks)

    @property
    def percent(self) -> float:
        """Share of High and Critical findings."""
        return 100 * self.high / self.total if self.total else 0.0


def _exploited(report: Report | ScaReport) -> int:
    """Count active known exploited vulnerabilities, refusing reports that cannot tell.

    Missing data must not pass for an absence of exploited vulnerabilities.
    """
    if not isinstance(report, ScaReport):
        raise ValueError("--max-kev only applies to dependency reports")
    if any(f.kev is None for f in report.findings):
        raise ValueError("--max-kev needs exploitation data, which this report does not carry")
    return sum(bool(f.kev) and not f.suppressed for f in report.findings)


def evaluate(report: Report | ScaReport, thresholds: Thresholds) -> GateResult:
    """Compare the report with the limits. A limit is exceeded only when strictly above it."""
    severities = [f.severity for f in report.findings if not f.suppressed]
    result = GateResult(sum(s in _COUNTED for s in severities), len(severities), ())
    checks: list[Check] = []
    if thresholds.max_high is not None:
        checks.append(
            Check(
                result.high <= thresholds.max_high,
                f"max-high: {result.high} (limit {thresholds.max_high})",
            )
        )
    if thresholds.max_high_percent is not None:
        minimum = thresholds.min_high or 1
        detail = f"max-high-percent: {result.percent:.1f}% (limit {thresholds.max_high_percent:g}%)"
        if result.high < minimum:
            checks.append(Check(True, f"{detail}, not applied below {minimum} findings"))
        else:
            checks.append(Check(result.percent <= thresholds.max_high_percent, detail))
    if thresholds.max_kev is not None:
        kev = _exploited(report)
        checks.append(
            Check(kev <= thresholds.max_kev, f"max-kev: {kev} (limit {thresholds.max_kev})")
        )
    return GateResult(result.high, result.total, tuple(checks))
