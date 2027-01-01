"""Give every finding a short readable title."""

import re

MAX_LENGTH = 80
# Placeholder written by Semgrep and Opengrep in their SARIF export.
_GENERIC = re.compile(r"^\w+ Finding: ")


def _shorten(text: str) -> str:
    """Keep the first sentence, then cut at a word boundary if it is still too long."""
    sentence = text.split(". ")[0].rstrip(".")
    if len(sentence) <= MAX_LENGTH:
        return sentence
    return sentence[: MAX_LENGTH - 3].rsplit(" ", 1)[0].rstrip(" ,;:") + "..."


def make_title(description: str | None, rule_name: str | None, rule_id: str) -> str:
    """Prefer the scanner's short description, then the rule name, then the rule identifier."""
    title = " ".join((description or "").split())
    if not title or _GENERIC.match(title):
        name = " ".join((rule_name or "").split())
        title = name if name and name != rule_id else rule_id.replace(".", " ").strip()
        # A long dotted identifier is summed up by its last part.
        if len(title) > MAX_LENGTH and title != name:
            title = rule_id.rsplit(".", 1)[-1]
    if len(title) > MAX_LENGTH:
        title = _shorten(title)
    return title[:1].upper() + title[1:]
