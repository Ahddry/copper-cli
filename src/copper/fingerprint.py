"""Stable identifiers to follow a finding from one scan to the next.

A fingerprint depends on the rule, the file path and the matched code, never on line numbers,
so it survives code being added or removed above the finding.
"""

import hashlib
import json
from collections import Counter
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path

from copper.model import Finding, Location

ALGORITHM = "v1"


def normalise_code(code: str) -> str:
    """Ignore indentation, repeated spaces and blank lines."""
    lines = (" ".join(line.split()) for line in code.splitlines())
    return "\n".join(line for line in lines if line)


def read_snippet(source_root: Path, location: Location) -> str | None:
    """Read the lines of a finding, refusing any path that leaves the source root.

    The path comes from a report, which is untrusted input, and the snippet may be uploaded.
    """
    root = source_root.resolve()
    target = (root / location.path).resolve()
    if not target.is_relative_to(root) or not target.is_file():
        return None
    lines = target.read_text(encoding="utf-8", errors="replace").split("\n")
    end = location.end_line or location.start_line
    if not 1 <= location.start_line <= end <= len(lines):
        return None
    return "\n".join(lines[location.start_line - 1 : end]).rstrip()


def _digest(finding: Finding, code: str) -> str:
    """Hash the parts identifying a finding, encoded so that they cannot bleed into each other."""
    identity = json.dumps([finding.rule.id, finding.location.path, normalise_code(code)])
    return hashlib.sha256(identity.encode("utf-8", errors="surrogatepass")).hexdigest()


def assign_fingerprints(findings: Sequence[Finding]) -> tuple[Finding, ...]:
    """Fingerprint every finding that has a snippet, keeping the input order.

    Identical code matched several times in one file is numbered from the top of the file.
    """
    seen: Counter[str] = Counter()
    result = list(findings)
    by_position = sorted(
        range(len(result)),
        key=lambda i: (result[i].location.start_line, result[i].location.start_column or 0),
    )
    for index in by_position:
        finding = result[index]
        if finding.snippet is None or not normalise_code(finding.snippet):
            continue
        digest = _digest(finding, finding.snippet)
        result[index] = replace(finding, fingerprint=f"{ALGORITHM}:{digest}:{seen[digest]}")
        seen[digest] += 1
    return tuple(result)
