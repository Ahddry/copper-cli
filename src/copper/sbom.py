"""Read the list of components of a CycloneDX SBOM."""

from dataclasses import dataclass
from pathlib import Path

from copper.jsontools import ReportError, as_object, load_json, optional_str


@dataclass(frozen=True, slots=True)
class Component:
    """One dependency of a project."""

    name: str
    version: str
    purl: str | None = None
    licenses: tuple[str, ...] = ()


def _licenses(value: object) -> tuple[str, ...]:
    """Identifiers, names or expressions of the licences of a component."""
    found: list[str] = []
    for entry in value if isinstance(value, list) else []:
        if not isinstance(entry, dict):
            continue
        licence = entry.get("license")
        if isinstance(licence, dict):
            text = optional_str(licence.get("id")) or optional_str(licence.get("name"))
        else:
            text = optional_str(entry.get("expression"))
        if text:
            found.append(text)
    return tuple(dict.fromkeys(found))


def read_components(path: Path) -> tuple[Component, ...]:
    """Components of an SBOM file, without duplicates."""
    document = as_object(load_json(path), str(path))
    if document.get("bomFormat") != "CycloneDX":
        raise ReportError(f"{path}: not a CycloneDX SBOM")
    entries = document.get("components")
    found: dict[tuple[str, str, str | None], Component] = {}
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
            continue
        # Syft also lists the files it read: they are not dependencies.
        if entry.get("type") == "file":
            continue
        group = optional_str(entry.get("group"))
        name = f"{group}/{entry['name']}" if group else str(entry["name"])
        version = optional_str(entry.get("version")) or ""
        purl = optional_str(entry.get("purl"))
        found[(name, version, purl)] = Component(
            name, version, purl, _licenses(entry.get("licenses"))
        )
    return tuple(found.values())
