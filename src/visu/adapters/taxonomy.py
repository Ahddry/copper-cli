"""Normalise the CWE and OWASP references found in scanner metadata."""

import re
from collections.abc import Iterable

from visu.model import Weakness
from visu.referential import OWASP_2025_BY_CWE, OWASP_LATEST_EDITION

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


def derive_latest_owasp(reported: tuple[str, ...], cwe: tuple[Weakness, ...]) -> tuple[str, ...]:
    """Compute the latest-edition categories of a finding whose scanner did not give any.

    Only the official OWASP mapping of CWEs is used. Older categories are never translated.
    """
    if any(entry.endswith(OWASP_LATEST_EDITION) for entry in reported):
        return ()
    found = (OWASP_2025_BY_CWE[w.id] for w in cwe if w.id in OWASP_2025_BY_CWE)
    return tuple(dict.fromkeys(found))
