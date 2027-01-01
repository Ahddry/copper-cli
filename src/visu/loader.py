"""Open any supported report file."""

from pathlib import Path

from visu.adapters.depscan import parse_depscan
from visu.adapters.grype import parse_grype
from visu.adapters.sarif import parse_sarif
from visu.adapters.semgrep import parse_semgrep
from visu.jsontools import ReportError, as_object, load_json
from visu.model import Report, report_from_dict
from visu.sca import ScaReport, sca_from_dict


def load_any(path: Path) -> Report | ScaReport:
    """Load a code (SAST) or dependency (SCA) report."""
    data = as_object(load_json(path), str(path))
    if data.get("kind") == "sca":
        return sca_from_dict(data)
    if "matches" in data and "descriptor" in data:
        return parse_grype(data)
    if "findings" in data and "schema_version" not in data:
        return parse_depscan(data)
    return load_report(path)


def load_report(path: Path, source_root: Path | None = None) -> Report:
    """Detect the format from the content and convert the report."""
    data = as_object(load_json(path), str(path))
    if data.get("kind") == "sca":
        raise ReportError(f"{path}: dependency reports are not supported by this command")
    if "schema_version" in data:
        return report_from_dict(data)
    if "runs" in data:
        return parse_sarif(data, source_root)
    if "results" in data:
        return parse_semgrep(data, source_root)
    raise ReportError(f"{path}: not a Semgrep, SARIF or visu report")


def lists_scanned_files(path: Path) -> bool:
    """Tell whether a report lists every analysed file. SARIF only names files with findings."""
    return "runs" not in as_object(load_json(path), str(path))


def is_dependency_report(path: Path) -> bool:
    """Tell from the content whether a report is about dependencies."""
    data = as_object(load_json(path), str(path))
    if data.get("kind") == "sca" or ("matches" in data and "descriptor" in data):
        return True
    return "findings" in data and "schema_version" not in data
