"""Tests of the OWASP mapping."""

from collections import Counter

import pytest

from copper.adapters.taxonomy import owasp_categories
from copper.model import Weakness
from copper.referential import OWASP_2025_BY_CWE, OWASP_TOP10_2025


def test_mapping_matches_the_counts_published_by_owasp() -> None:
    """A CWE listed twice or forgotten would change these totals."""
    counts = Counter(OWASP_2025_BY_CWE.values())
    assert [counts[key] for key in OWASP_TOP10_2025] == [40, 16, 6, 32, 37, 39, 36, 14, 5, 24]


@pytest.mark.parametrize(
    ("reported", "cwe", "expected"),
    [
        ((), "CWE-79", [("A05:2025", "cwe")]),
        (("A01:2017",), "CWE-327", [("A04:2025", "cwe"), ("A01:2017", "scanner")]),
        (("A10:2021",), None, [("A01:2025", "category"), ("A10:2021", "scanner")]),
        (("A02:2025",), "CWE-79", [("A02:2025", "scanner")]),
        ((), "CWE-400", []),
    ],
)
def test_derives_the_latest_category(
    reported: tuple[str, ...], cwe: str | None, expected: list[tuple[str, str]]
) -> None:
    """The scanner's own latest category wins, then the CWE, then an older category."""
    weaknesses = (Weakness(cwe),) if cwe else ()
    assert [(o.id, o.origin) for o in owasp_categories(reported, weaknesses)] == expected
