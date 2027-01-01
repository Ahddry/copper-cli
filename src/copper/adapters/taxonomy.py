"""Normalise the CWE and OWASP references found in scanner metadata."""

import re
from collections.abc import Iterable

from copper.model import OwaspCategory, OwaspOrigin, Weakness
from copper.referential import OWASP_2025_BY_CWE, OWASP_2025_BY_OLDER, OWASP_LATEST_EDITION

# "CWE-79: description", "CWE-79" or "external/cwe/cwe-079".
_CWE = re.compile(r"CWE[-/](\d+)(?:\s*:\s*(.+))?", re.IGNORECASE)
_OWASP = re.compile(r"A0?(\d{1,2})\s*:\s*(\d{4})", re.IGNORECASE)


def weaknesses(values: Iterable[str]) -> tuple[Weakness, ...]:
    """Extract unique CWE references, keeping the first name seen for each."""
    found: dict[str, str | None] = {}
    for value in values:
        for match in _CWE.finditer(value):
            identifier = f"CWE-{int(match[1])}"
            found[identifier] = found.get(identifier) or (match[2] or "").strip() or None
    return tuple(Weakness(identifier, name) for identifier, name in found.items())


def owasp_ids(values: Iterable[str]) -> tuple[str, ...]:
    """Reduce 'A3:2017 - Injection' entries to unique 'A03:2017' identifiers."""
    found = (
        f"A{int(match[1]):02d}:{match[2]}" for value in values for match in _OWASP.finditer(value)
    )
    return tuple(dict.fromkeys(found))


def owasp_categories(
    reported: tuple[str, ...], cwe: tuple[Weakness, ...]
) -> tuple[OwaspCategory, ...]:
    """List the reported categories, preceded by the latest-edition ones when none was given.

    CWEs are preferred, as OWASP maps them officially. Older categories are the fallback.
    """
    listed = tuple(OwaspCategory(entry) for entry in reported)
    if any(entry.endswith(OWASP_LATEST_EDITION) for entry in reported):
        return listed
    origin = OwaspOrigin.CWE
    found = [OWASP_2025_BY_CWE[w.id] for w in cwe if w.id in OWASP_2025_BY_CWE]
    if not found:
        origin = OwaspOrigin.CATEGORY
        found = [OWASP_2025_BY_OLDER[o] for o in reported if o in OWASP_2025_BY_OLDER]
    return (*(OwaspCategory(entry, origin) for entry in dict.fromkeys(found)), *listed)
