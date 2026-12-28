"""Typed access to untrusted JSON documents."""

import json
from pathlib import Path
from typing import cast


class ReportError(ValueError):
    """Raised when a report cannot be read or has an unexpected shape."""


def load_json(path: Path) -> object:
    """Read a JSON file, turning any read or syntax failure into a ReportError."""
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ReportError(f"Cannot read {path}: {error}") from error


def as_object(value: object, where: str) -> dict[str, object]:
    """Return the value as a JSON object, or fail with its location."""
    if not isinstance(value, dict):
        raise ReportError(f"{where}: expected an object")
    # JSON object keys are always strings.
    return cast(dict[str, object], value)


def as_list(value: object, where: str) -> list[object]:
    """Return the value as a JSON array, or fail with its location."""
    if not isinstance(value, list):
        raise ReportError(f"{where}: expected a list")
    return cast(list[object], value)


def as_str(value: object, where: str) -> str:
    """Return the value as a string, or fail with its location."""
    if not isinstance(value, str):
        raise ReportError(f"{where}: expected a string")
    return value


def as_int(value: object, where: str) -> int:
    """Return the value as an integer (booleans excluded), or fail with its location."""
    if not isinstance(value, int) or isinstance(value, bool):
        raise ReportError(f"{where}: expected an integer")
    return value


def optional_str(value: object) -> str | None:
    """Return the value if it is a non-empty string, otherwise None."""
    return value if isinstance(value, str) and value else None


def str_tuple(value: object) -> tuple[str, ...]:
    """Accept a string, a list of strings or nothing, as scanners use all three."""
    if isinstance(value, str):
        return (value,)
    if isinstance(value, list):
        return tuple(item for item in cast(list[object], value) if isinstance(item, str))
    return ()
