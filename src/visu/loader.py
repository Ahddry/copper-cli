"""Open any supported report file."""

from pathlib import Path

from visu.adapters.sarif import parse_sarif
from visu.adapters.semgrep import parse_semgrep
from visu.jsontools import ReportError, as_object, load_json
from visu.model import Report, report_from_dict


def load_report(path: Path, source_root: Path | None = None) -> Report:
    """Detect the format from the content and convert the report."""
    data = as_object(load_json(path), str(path))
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
