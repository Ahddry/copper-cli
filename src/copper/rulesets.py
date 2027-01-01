"""Rule sets given to the scanner: where they come from and how they are pinned.

Updating a pinned set is described in the README ("Updating the rule sets"). Third-party rules
are downloaded on demand and never stored in this repository.
"""

import hashlib
import io
import os
import re
import tarfile
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from copper.jsontools import ReportError
from copper.model import RuleSet

# Directory name marking our rule files in the identifiers built by the engines.
CACHE_MARKER = "copper-rules"
_MAX_DOWNLOAD = 50 * 1024 * 1024
_RULES = re.compile(rb"^rules:", re.MULTILINE)
# Start of each item of a list written without indentation.
_ITEM = re.compile(rb"^(?=- )", re.MULTILINE)

Fetch = Callable[[str], bytes]


@dataclass(frozen=True, slots=True)
class PinnedRules:
    """A third-party rule set frozen at one commit, with the digest of the files used."""

    name: str
    source: str
    revision: str
    url: str
    digest: str
    # A tar archive of rule files, or a single YAML file.
    archive: bool = False
    excluded: tuple[str, ...] = ()
    # Identifiers of broken rules to leave out.
    removed: tuple[str, ...] = ()


DEFAULT = "default"
# Semgrep Registry pack: fetched by the engine itself and not versioned.
DEFAULT_REFERENCE = "p/default"

_PATCHED_COMMIT = "1118d79823ae756534678378a4aac0cbfa5d3041"
_GITLAB_COMMIT = "0b2d308160562fa28e2c6326f44bf03d3995c6e7"  # tag v2.10.3

PINNED = {
    "patched-codes": PinnedRules(
        name="patched-codes",
        source="https://github.com/patched-codes/semgrep-rules",
        revision=_PATCHED_COMMIT,
        url=(
            "https://raw.githubusercontent.com/patched-codes/semgrep-rules/"
            f"{_PATCHED_COMMIT}/patched-codes-semgrep-rules.yml"
        ),
        digest="40ab4181f092667be7af4f9c0f52a2f18a19242391d365cb1201d4dcba33b098",
        # Invalid C# pattern: Semgrep skips the rule, Opengrep fails the whole scan.
        removed=("csharp_crypto_rule-CertificateValidationDisabled",),
    ),
    "gitlab": PinnedRules(
        name="gitlab",
        source="https://gitlab.com/gitlab-org/security-products/sast-rules",
        revision=_GITLAB_COMMIT,
        url=(
            "https://gitlab.com/gitlab-org/security-products/sast-rules/-/archive/"
            f"{_GITLAB_COMMIT}/sast-rules-{_GITLAB_COMMIT}.tar.gz"
        ),
        digest="6510ce987058b226505251895f242fed841ca93848dc5abd2b8fccd03960a1f3",
        archive=True,
        # "rules/gitlab" is under the GitLab Enterprise licence; the rest is not rules.
        excluded=("rules/gitlab", "qa", "ci", "mappings", "spec", "scripts"),
    ),
}

CHOICES = (DEFAULT, *PINNED)


def download(url: str) -> bytes:
    """Fetch a file over HTTPS, with a size limit."""
    if not url.startswith("https://"):
        raise ReportError(f"Refusing to download over an insecure URL: {url}")
    request = urllib.request.Request(url, headers={"User-Agent": "copper"})  # noqa: S310
    try:
        with urllib.request.urlopen(request, timeout=60) as response:  # noqa: S310
            data: bytes = response.read(_MAX_DOWNLOAD + 1)
    except OSError as error:
        raise ReportError(f"Cannot download {url}: {error}") from error
    if len(data) > _MAX_DOWNLOAD:
        raise ReportError(f"Download larger than expected: {url}")
    return data


def extract_rules(data: bytes, excluded: tuple[str, ...]) -> dict[str, bytes]:
    """Read the rule files of an archive in memory, keyed by their path without the top folder."""
    files: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        for member in archive:
            parts = PurePosixPath(member.name).parts[1:]
            if not member.isfile() or not parts or not member.name.endswith((".yml", ".yaml")):
                continue
            path = "/".join(parts)
            if parts[0].startswith(".") or any(path.startswith(f"{e}/") for e in excluded):
                continue
            handle = archive.extractfile(member)
            content = handle.read() if handle else b""
            if _RULES.search(content):
                files[path] = content
    return files


def digest_files(files: dict[str, bytes]) -> str:
    """Hash names and contents. Archives are not byte-stable, their content is."""
    total = hashlib.sha256()
    for name in sorted(files):
        total.update(f"{name}\0{hashlib.sha256(files[name]).hexdigest()}\n".encode())
    return total.hexdigest()


def cache_root() -> Path:
    """Directory holding the downloaded rules."""
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base).resolve() / CACHE_MARKER


def drop_rules(files: dict[str, bytes], identifiers: tuple[str, ...]) -> dict[str, bytes]:
    """Remove rules by identifier, and fail when one of them is not there anymore."""
    wanted = {identifier.encode() for identifier in identifiers}
    found: set[bytes] = set()
    kept: dict[str, bytes] = {}
    for name, content in files.items():
        items = []
        for item in _ITEM.split(content):
            identifier = item.split(b"\n", 1)[0].removeprefix(b"- id:").strip()
            if identifier in wanted:
                found.add(identifier)
            else:
                items.append(item)
        kept[name] = b"".join(items)
    if found != wanted:
        missing = ", ".join(sorted(i.decode() for i in wanted - found))
        raise ReportError(f"Rules to remove were not found: {missing}")
    return kept


def _read_download(rules: PinnedRules, data: bytes) -> tuple[dict[str, bytes], str]:
    """Rule files of a download, and their digest."""
    if not rules.archive:
        return {f"{rules.name}.yml": data}, hashlib.sha256(data).hexdigest()
    try:
        files = extract_rules(data, rules.excluded)
    except tarfile.TarError as error:
        raise ReportError(f"Rule set '{rules.name}' is not a readable archive: {error}") from error
    return files, digest_files(files)


def fetch_rules(rules: PinnedRules, fetch: Fetch = download) -> Path:
    """Return the directory of a pinned set, downloading and verifying it when needed.

    The download is cached as received and verified at each use. The rules given to the engine
    are rebuilt from it, written flat: the engines derive rule identifiers from folder names,
    which must not change when the source repository is reorganised.
    """
    directory = cache_root() / rules.name / rules.revision[:12]
    cached = directory.with_suffix(".download")
    files, found = _read_download(rules, cached.read_bytes()) if cached.is_file() else ({}, "")
    if found != rules.digest:
        data = fetch(rules.url)
        files, found = _read_download(rules, data)
        if found != rules.digest:
            raise ReportError(
                f"Rule set '{rules.name}' does not match its pinned digest (got {found}). "
                "Nothing was installed."
            )
        cached.parent.mkdir(parents=True, exist_ok=True)
        cached.write_bytes(data)
    files = drop_rules(files, rules.removed)
    directory.mkdir(parents=True, exist_ok=True)
    for stale in directory.glob("*.yml"):
        stale.unlink()
    for index, name in enumerate(sorted(files)):
        (directory / f"{index:04d}.yml").write_bytes(files[name])
    return directory


def describe(name: str) -> RuleSet:
    """Entry of the report for a rule set."""
    if name == DEFAULT:
        return RuleSet(DEFAULT, f"https://semgrep.dev/c/{DEFAULT_REFERENCE}")
    rules = PINNED[name]
    return RuleSet(name, rules.source, rules.revision, rules.digest)
