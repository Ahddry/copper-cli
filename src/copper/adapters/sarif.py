"""Read SARIF 2.1.0 reports, whatever the scanner.

Tools fill SARIF very differently, so each piece of information is searched in every place the
specification (or a widespread convention) allows.
"""

from dataclasses import dataclass, replace
from pathlib import Path, PurePosixPath
from urllib.parse import unquote, urlsplit

from copper.adapters.taxonomy import owasp_categories, owasp_ids, weaknesses
from copper.fingerprint import assign_fingerprints, read_snippet
from copper.jsontools import ReportError, as_list, as_object, optional_str, str_tuple
from copper.model import (
    Finding,
    Level,
    Location,
    Recommendation,
    Report,
    Rule,
    Scan,
    ScanError,
    Severity,
    Suppression,
    SuppressionKind,
    Tool,
    Weakness,
)
from copper.redaction import redact_secrets
from copper.titles import make_title

NO_LOCATION = "(no location)"
# Key under which our own SARIF export stores fingerprints.
FINGERPRINT_KEY = "copper/v1"

_LEVELS = {
    "error": Severity.HIGH,
    "warning": Severity.MEDIUM,
    "note": Severity.LOW,
    "none": Severity.INFO,
}
# gosec reports both its HIGH and MEDIUM severities as "error", and keeps the real one in tags.
_GOSEC_SEVERITIES = {"HIGH": Severity.HIGH, "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW}


# Tools rarely give the language in SARIF, so it is deduced from the file extension.
_LANGUAGES = {
    "c": "c", "cpp": "cpp", "cs": "csharp", "go": "go", "java": "java", "js": "javascript",
    "jsx": "javascript", "kt": "kotlin", "php": "php", "py": "python", "rb": "ruby",
    "rs": "rust", "swift": "swift", "tf": "terraform", "ts": "typescript", "tsx": "typescript",
    "yaml": "yaml", "yml": "yaml",
}  # fmt: skip


@dataclass(frozen=True, slots=True)
class _Run:
    """What is shared by all results of one SARIF run."""

    tool: Tool
    rules: list[dict[str, object]]
    rules_by_id: dict[str, dict[str, object]]
    taxa_names: dict[str, str]
    base_uris: tuple[str, ...]
    source_root: Path | None


def _obj(value: object) -> dict[str, object]:
    """Treat a missing or oddly typed optional object as empty."""
    return as_object(value, "sarif") if isinstance(value, dict) else {}


def _items(value: object) -> list[dict[str, object]]:
    """List the objects of an optional array."""
    return [_obj(item) for item in as_list(value, "sarif")] if isinstance(value, list) else []


def _int(value: object) -> int | None:
    """Accept an optional integer."""
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _text(value: object) -> str | None:
    """Read the plain text of a SARIF message object."""
    return optional_str(_obj(value).get("text"))


def _rule_of(result: dict[str, object], run: _Run) -> dict[str, object]:
    """Find the rule of a result by index, then by identifier."""
    reference = _obj(result.get("rule"))
    index = _int(result.get("ruleIndex", reference.get("index")))
    rule_id = optional_str(result.get("ruleId")) or optional_str(reference.get("id"))
    if index is not None and 0 <= index < len(run.rules):
        rule = run.rules[index]
        if rule_id is None or rule.get("id") == rule_id:
            return rule
    return run.rules_by_id.get(rule_id or "", {})


def _score_severity(value: object) -> Severity | None:
    """Map the 'security-severity' score used by GitHub code scanning."""
    try:
        score = float(value) if isinstance(value, str | int | float) else 0.0
    except ValueError:
        return None
    if score >= 9:
        return Severity.CRITICAL
    if score >= 7:
        return Severity.HIGH
    if score >= 4:
        return Severity.MEDIUM
    return Severity.LOW if score > 0 else None


def _severity(
    result: dict[str, object], rule: dict[str, object], run: _Run
) -> tuple[Severity, str | None]:
    """Prefer the most precise information: score, tool convention, then SARIF level.

    Return the severity and the value of the scanner it comes from.
    """
    properties = _obj(rule.get("properties"))
    raw = _obj(result.get("properties")).get("security-severity") or properties.get(
        "security-severity"
    )
    score = _score_severity(raw)
    if score:
        return score, str(raw)
    if run.tool.name.lower() == "gosec":
        for tag in str_tuple(properties.get("tags")):
            if tag in _GOSEC_SEVERITIES:
                return _GOSEC_SEVERITIES[tag], tag
    level = result.get("level") or _obj(rule.get("defaultConfiguration")).get("level")
    if isinstance(level, str) and level in _LEVELS:
        return _LEVELS[level], level
    return Severity.MEDIUM, None


def _cwe(result: dict[str, object], rule: dict[str, object], run: _Run) -> tuple[Weakness, ...]:
    """Collect CWE references from taxonomy relationships, taxa, tags and properties."""
    targets = [_obj(item.get("target")) for item in _items(rule.get("relationships"))]
    targets += _items(result.get("taxa"))
    values = [
        f"CWE-{target['id']}"
        for target in targets
        if str(_obj(target.get("toolComponent")).get("name", "")).upper() == "CWE"
        and isinstance(target.get("id"), str)
    ]
    for owner in (rule, result):
        properties = _obj(owner.get("properties"))
        values += [*str_tuple(properties.get("tags")), *str_tuple(properties.get("cwe"))]
    return tuple(
        Weakness(item.id, item.name or run.taxa_names.get(item.id)) for item in weaknesses(values)
    )


def _relative_path(uri: str, run: _Run) -> str:
    """Turn an artifact URI into a path relative to the project whenever possible."""
    path = unquote(urlsplit(uri).path if uri.startswith("file:") else uri)
    for base in run.base_uris:
        if path.startswith(base):
            return PurePosixPath(path.removeprefix(base).lstrip("/")).as_posix()
    return PurePosixPath(path).as_posix()


def _location(result: dict[str, object], run: _Run) -> Location:
    """Read the first location of a result. Some tools give none."""
    first = next(iter(_items(result.get("locations"))), {})
    physical = _obj(first.get("physicalLocation"))
    uri = optional_str(_obj(physical.get("artifactLocation")).get("uri"))
    region = _obj(physical.get("region"))
    if uri is None:
        logical = next(iter(_items(first.get("logicalLocations"))), {})
        name = optional_str(logical.get("fullyQualifiedName")) or optional_str(logical.get("name"))
        return Location(path=name or NO_LOCATION, start_line=0)
    return Location(
        path=_relative_path(uri, run),
        start_line=_int(region.get("startLine")) or 0,
        start_column=_int(region.get("startColumn")),
        end_line=_int(region.get("endLine")),
        end_column=_int(region.get("endColumn")),
    )


def _message(result: dict[str, object], rule: dict[str, object]) -> str:
    """Read the result message, resolving references to the rule's message templates."""
    message = _obj(result.get("message"))
    text = optional_str(message.get("text"))
    if text is None:
        key = str(message.get("id", ""))
        text = _text(_obj(rule.get("messageStrings")).get(key))
        for index, argument in enumerate(str_tuple(message.get("arguments"))):
            text = text.replace(f"{{{index}}}", argument) if text else text
    return text or _text(rule.get("shortDescription")) or ""


def _finding(result: dict[str, object], run: _Run) -> Finding:
    """Build a self-contained finding from a result and its rule."""
    rule = _rule_of(result, run)
    rule_id = optional_str(result.get("ruleId")) or optional_str(rule.get("id"))
    if rule_id is None:
        raise ReportError("SARIF result without a rule identifier")
    location = _location(result, run)
    first = next(iter(_items(result.get("locations"))), {})
    region = _obj(_obj(first.get("physicalLocation")).get("region"))
    snippet = None
    if run.source_root is not None and location.start_line > 0:
        snippet = read_snippet(run.source_root, location)
    if snippet is None:
        snippet = _text(region.get("snippet"))
    properties = _obj(rule.get("properties"))
    tags = str_tuple(properties.get("tags"))
    precision = str(properties.get("precision", "")).lower()
    help_uri = optional_str(rule.get("helpUri"))
    language = optional_str(region.get("sourceLanguage"))
    if language is None and location.start_line > 0:
        language = _LANGUAGES.get(PurePosixPath(location.path).suffix.lstrip(".").lower())
    cwe = _cwe(result, rule, run)
    reported = owasp_ids(tag for tag in tags if "owasp" in tag.lower())
    severity, original = _severity(result, rule, run)
    return Finding(
        rule=Rule(id=rule_id, name=optional_str(rule.get("name")), url=help_uri),
        title=make_title(
            _text(rule.get("shortDescription")), optional_str(rule.get("name")), rule_id
        ),
        severity=severity,
        original_severity=original,
        message=_message(result, rule),
        location=location,
        snippet=snippet,
        cwe=cwe,
        owasp=owasp_categories(reported, cwe),
        confidence=Level(precision) if precision in set(Level) else None,
        technologies=(language,) if language else (),
        references=(help_uri,) if help_uri else (),
        recommendation=_recommendation(result),
        suppression=_suppression(result),
    )


def _recommendation(result: dict[str, object]) -> Recommendation | None:
    """Read the first fix proposed for a result."""
    fix = next(iter(_items(result.get("fixes"))), {})
    inserted = [
        text
        for change in _items(fix.get("artifactChanges"))
        for replacement in _items(change.get("replacements"))
        if (text := _text(replacement.get("insertedContent")))
    ]
    description = _text(fix.get("description"))
    if not description and not inserted:
        return None
    return Recommendation(description, "\n".join(inserted) or None)


def _suppression(result: dict[str, object]) -> Suppression | None:
    """Read the first suppression of a result."""
    entries = _items(result.get("suppressions"))
    if not entries:
        return None
    in_source = entries[0].get("kind") == "inSource"
    kind = SuppressionKind.IN_SOURCE if in_source else SuppressionKind.EXTERNAL
    return Suppression(kind, optional_str(entries[0].get("justification")))


def _errors(run: dict[str, object]) -> list[ScanError]:
    """List the problems the tool reported while running."""
    notifications = [
        item
        for invocation in _items(run.get("invocations"))
        for item in _items(invocation.get("toolExecutionNotifications"))
        if item.get("level") in {"error", "warning"}
    ]
    errors = []
    for item in notifications:
        first = next(iter(_items(item.get("locations"))), {})
        artifact = _obj(_obj(first.get("physicalLocation")).get("artifactLocation"))
        errors.append(
            ScanError(
                message=_text(item.get("message")) or "unknown error",
                level=optional_str(item.get("level")),
                type=optional_str(_obj(item.get("descriptor")).get("id")),
                path=optional_str(artifact.get("uri")),
            )
        )
    return errors


def _run_context(data: dict[str, object], source_root: Path | None) -> _Run:
    """Index the rules, taxonomies and base directories of a run."""
    tool = _obj(data.get("tool"))
    driver = _obj(tool.get("driver"))
    rules = _items(driver.get("rules"))
    every_rule = [
        *rules,
        *(r for e in _items(tool.get("extensions")) for r in _items(e.get("rules"))),
    ]
    taxa_names = {
        f"CWE-{taxon.get('id')}": name
        for taxonomy in _items(data.get("taxonomies"))
        if str(taxonomy.get("name", "")).upper() == "CWE"
        for taxon in _items(taxonomy.get("taxa"))
        if (name := _text(taxon.get("shortDescription")))
    }
    directories = [_obj(v).get("uri") for v in _obj(data.get("originalUriBaseIds")).values()]
    directories += [
        _obj(item.get("workingDirectory")).get("uri") for item in _items(data.get("invocations"))
    ]
    bases = [unquote(urlsplit(uri).path) for uri in directories if isinstance(uri, str)]
    if source_root is not None:
        bases.append(source_root.resolve().as_posix())
    return _Run(
        tool=Tool(
            optional_str(driver.get("name")) or "unknown",
            optional_str(driver.get("semanticVersion")) or optional_str(driver.get("version")),
        ),
        rules=rules,
        rules_by_id={str(rule.get("id")): rule for rule in every_rule},
        taxa_names=taxa_names,
        base_uris=tuple(f"{base.rstrip('/')}/" for base in bases if base.rstrip("/")),
        source_root=source_root,
    )


def parse_sarif(data: object, source_root: Path | None = None) -> Report:
    """Convert a SARIF report, merging its runs. Results that passed are ignored."""
    document = as_object(data, "report")
    if document.get("version") != "2.1.0":
        raise ReportError(f"Unsupported SARIF version: {document.get('version')!r}")
    tools: list[Tool] = []
    findings: list[Finding] = []
    known: list[str | None] = []
    errors: list[ScanError] = []
    for raw in as_list(document.get("runs"), "runs"):
        run_data = as_object(raw, "runs[]")
        run = _run_context(run_data, source_root)
        tools.append(run.tool)
        errors += _errors(run_data)
        for result in _items(run_data.get("results")):
            if result.get("kind", "fail") != "fail":
                continue
            findings.append(_finding(result, run))
            stored = _obj(result.get("partialFingerprints")).get(FINGERPRINT_KEY)
            known.append(optional_str(stored) if source_root is None else None)
    names = ", ".join(dict.fromkeys(tool.name for tool in tools)) or "unknown"
    scan = Scan(
        tool=Tool(names, tools[0].version if len(tools) == 1 else None),
        scanned_paths=tuple(
            dict.fromkeys(f.location.path for f in findings if f.location.start_line > 0)
        ),
        errors=tuple(errors),
    )
    identified = [
        replace(finding, fingerprint=stored) if stored else finding
        for finding, stored in zip(assign_fingerprints(findings), known, strict=True)
    ]
    return Report(scan=scan, findings=redact_secrets(identified))
