"""Decide whether the findings of a report should stop a pipeline."""

from dataclasses import dataclass

from visu.model import Report, Severity

_COUNTED = {Severity.CRITICAL, Severity.HIGH}


@dataclass(frozen=True, slots=True)
class Thresholds:
    """Limits applied to High and Critical findings. At least one maximum is required."""

    max_high: int | None = None
    max_high_percent: float | None = None
    # The percentage only applies from this number of findings, to spare small reports.
    min_high: int | None = None

    def __post_init__(self) -> None:
        """Reject a gate that could never fail or that is misconfigured."""
        if self.max_high is None and self.max_high_percent is None:
            raise ValueError("set --max-high or --max-high-percent")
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


def evaluate(report: Report, thresholds: Thresholds) -> GateResult:
    """Compare the report with the limits. A limit is exceeded only when strictly above it."""
    active = [f for f in report.findings if not f.suppressed]
    result = GateResult(sum(f.severity in _COUNTED for f in active), len(active), ())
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
    return GateResult(result.high, result.total, tuple(checks))
