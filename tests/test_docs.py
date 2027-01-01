"""Keep the documented example in step with the code."""

import json
import re
from pathlib import Path

from copper.model import report_from_dict, report_to_dict

EXAMPLE = Path(__file__).parent.parent / "docs" / "datamodel-example.jsonc"
# A JSON string, kept as is, or a line comment, removed.
_TOKEN = re.compile(r'("(?:\\.|[^"\\])*")|//[^\n]*')


def test_example_report_matches_the_format() -> None:
    """Every documented field is read and written back unchanged."""
    text = _TOKEN.sub(lambda match: match[1] or "", EXAMPLE.read_text(encoding="utf-8"))
    document = json.loads(text)
    assert json.loads(json.dumps(report_to_dict(report_from_dict(document)))) == document
