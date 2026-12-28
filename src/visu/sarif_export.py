"""Write a report as SARIF 2.1.0, for tools that do not read the native format.

SARIF cannot carry everything: the native JSON stays the complete report.
"""

from urllib.parse import quote

from visu.adapters.sarif import FINGERPRINT_KEY
from visu.model import Finding, Report, Severity, SuppressionKind

_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
# Level and "security-severity" score, the GitHub convention, of each severity.
_LEVELS = {
    Severity.CRITICAL: ("error", "9.5"),
    Severity.HIGH: ("error", "8.0"),
    Severity.MEDIUM: ("warning", "5.0"),
    Severity.LOW: ("note", "2.0"),
    Severity.INFO: ("none", None),
}


def _rule(finding: Finding) -> dict[str, object]:
    """Describe a rule from the first finding that uses it."""
    level, score = _LEVELS[finding.severity]
    tags = [w.id for w in finding.cwe] + [f"OWASP-{o.id}" for o in finding.owasp]
    properties: dict[str, object] = {"tags": ["security", *tags]}
    if score:
        properties["security-severity"] = score
    rule: dict[str, object] = {
        "id": finding.rule.id,
        "shortDescription": {"text": finding.title},
        "defaultConfiguration": {"level": level},
        "properties": properties,
    }
    if finding.rule.url:
        rule["helpUri"] = finding.rule.url
    return rule


def _result(finding: Finding) -> dict[str, object]:
    """Convert one finding."""
    level, score = _LEVELS[finding.severity]
    result: dict[str, object] = {
        "ruleId": finding.rule.id,
        "level": level,
        "message": {"text": finding.message},
    }
    if score:
        result["properties"] = {"security-severity": score}
    location = finding.location
    if location.start_line > 0:
        region: dict[str, object] = {"startLine": location.start_line}
        for key, value in (
            ("startColumn", location.start_column),
            ("endLine", location.end_line),
            ("endColumn", location.end_column),
        ):
            if value is not None:
                region[key] = value
        if finding.snippet is not None:
            region["snippet"] = {"text": finding.snippet}
        physical = {"artifactLocation": {"uri": quote(location.path)}, "region": region}
        result["locations"] = [{"physicalLocation": physical}]
    if finding.fingerprint:
        result["partialFingerprints"] = {FINGERPRINT_KEY: finding.fingerprint}
    if finding.suppression:
        kind = "inSource" if finding.suppression.kind is SuppressionKind.IN_SOURCE else "external"
        suppression = {"kind": kind}
        if finding.suppression.justification:
            suppression["justification"] = finding.suppression.justification
        result["suppressions"] = [suppression]
    return result


def report_to_sarif(report: Report) -> dict[str, object]:
    """Serialise a report as a single SARIF run."""
    rules: dict[str, dict[str, object]] = {}
    for finding in report.findings:
        rules.setdefault(finding.rule.id, _rule(finding))
    driver: dict[str, object] = {"name": report.scan.tool.name, "rules": list(rules.values())}
    if report.scan.tool.version:
        driver["semanticVersion"] = report.scan.tool.version
    run: dict[str, object] = {
        "tool": {"driver": driver},
        "results": [_result(finding) for finding in report.findings],
    }
    if report.scan.errors:
        notifications = [
            {
                "level": "warning" if (e.level or "").startswith("warn") else "error",
                "message": {"text": e.message},
            }
            for e in report.scan.errors
        ]
        run["invocations"] = [
            {"executionSuccessful": True, "toolExecutionNotifications": notifications}
        ]
    return {"$schema": _SCHEMA, "version": "2.1.0", "runs": [run]}
