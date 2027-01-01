"""Tests of finding titles."""

import pytest

from copper.titles import make_title


@pytest.mark.parametrize(
    ("description", "name", "expected"),
    [
        ("regex with  non-literal value", "n", "Regex with non-literal value"),
        (None, "unsafe plugin", "Unsafe plugin"),
        ("Opengrep Finding: a.b-c.d", "a.b-c.d", "A b-c d"),
        (None, None, "A b-c d"),
    ],
)
def test_title_fallbacks(description: str | None, name: str | None, expected: str) -> None:
    """Description, then name, then identifier, always capitalised."""
    assert make_title(description, name, "a.b-c.d") == expected


def test_long_titles_are_shortened() -> None:
    """Long identifiers keep their last part, long sentences are cut."""
    rule_id = "yaml.github-actions.security." + "x" * 40 + ".mutable-action-tag"
    assert make_title(None, None, rule_id) == "Mutable-action-tag"
    sentence = "The method does not escape HTML. " + "It can be exploited. " * 5
    assert make_title(sentence, None, "r") == "The method does not escape HTML"
    title = make_title("word " * 40, None, "r")
    assert len(title) <= 80 and title.endswith("word...")
