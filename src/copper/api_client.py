"""Send a scan to the tracking API described in docs/api/openapi.json."""

import json
import time
import urllib.error
import urllib.request
from dataclasses import asdict
from email.message import Message
from typing import IO
from urllib.parse import quote, urlsplit

from copper.jsontools import ReportError, as_list, as_object, as_str, optional_str
from copper.model import Report, report_to_dict
from copper.sbom import Component
from copper.sca import ScaReport, sca_to_dict
from copper.upload import Options, Summary, check_source, file_exists, summary_from

_MAX_RESPONSE = 10 * 1024 * 1024
_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
# A busy project is retried this many times, waiting at most the given seconds.
_ATTEMPTS = 5
_MAX_WAIT = 30


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects, which would send the key to another address."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: Message,
        newurl: str,
    ) -> None:
        """Let the redirect surface as an HTTP error."""


def _problem(body: bytes) -> str:
    """Readable text of an RFC 9457 error, when there is one."""
    try:
        data = as_object(json.loads(body), "problem")
        parts = [optional_str(data.get("title")), optional_str(data.get("detail"))]
    except (ValueError, UnicodeDecodeError):
        return ""
    return ": ".join(p for p in parts if p)[:500]


def _retry_delay(headers: Message) -> int:
    """Seconds asked by the server before trying again."""
    value = headers.get("Retry-After", "")
    return min(int(value), _MAX_WAIT) if value.isdigit() else 2


class ApiClient:
    """Calls made by a CI job, authenticated with a project API key."""

    def __init__(self, url: str, token: str) -> None:
        """Check the address and the key before sending anything."""
        parts = urlsplit(url)
        local = parts.hostname in _LOCAL_HOSTS
        if parts.scheme != "https" and not (parts.scheme == "http" and local):
            raise ReportError("COPPER_API_URL must use https (http only on localhost)")
        if not token or not token.isascii() or not token.isprintable():
            raise ReportError("COPPER_API_TOKEN is missing or malformed")
        self._base = f"{url.rstrip('/')}/v1"
        self._token = token
        handlers: list[urllib.request.BaseHandler] = [_NoRedirect()]
        if local:
            # A proxy would receive the key in clear text.
            handlers.append(urllib.request.ProxyHandler({}))
        self._opener = urllib.request.build_opener(*handlers)

    def _call(
        self, method: str, path: str, body: dict[str, object] | None = None
    ) -> tuple[int, object]:
        """Send one request and decode the JSON answer."""
        request = urllib.request.Request(  # noqa: S310
            f"{self._base}{path}",
            data=None if body is None else json.dumps(body).encode(),
            method=method,
            headers={
                "Accept": "application/json, application/problem+json",
                "Content-Type": "application/json",
                "User-Agent": "copper",
            },
        )
        # Not forwarded to another host, whatever happens.
        request.add_unredirected_header("Authorization", f"Bearer {self._token}")
        for attempt in range(1, _ATTEMPTS + 1):
            try:
                with self._opener.open(request, timeout=60) as response:
                    return response.status, json.loads(response.read(_MAX_RESPONSE))
            except urllib.error.HTTPError as error:
                if error.code == 409 and attempt < _ATTEMPTS:
                    time.sleep(_retry_delay(error.headers))
                    continue
                detail = _problem(error.read(_MAX_RESPONSE))
                raise ReportError(f"API answered {error.code} {error.reason}. {detail}") from error
            except (OSError, ValueError) as error:
                raise ReportError(f"Cannot use the API: {error}") from error
        raise ReportError("API stayed busy")

    def upload(self, report: Report, options: Options) -> tuple[Summary, bool]:
        """Send a scan. Return its effect, and False when it had already been received."""
        project = self._project_path(options)
        missing: list[str] = []
        if options.source is not None:
            check_source(options.source, report)
            _, answer = self._call("GET", f"{project}/open-paths")
            paths = as_list(as_object(answer, "open-paths").get("paths"), "paths")
            missing = [
                path
                for path in (as_str(item, "paths[]") for item in paths)
                if not file_exists(options.source, path)
            ]
        body: dict[str, object] = {
            "report": report_to_dict(report),
            "files_listed": options.files_listed,
            "missing_paths": missing,
        }
        return self._send(project, options, body)

    def upload_dependencies(
        self,
        report: ScaReport,
        options: Options,
        components: tuple[Component, ...] | None = None,
    ) -> tuple[Summary, bool]:
        """Send a dependency scan and, when there is one, the components of its SBOM."""
        project = self._project_path(options)
        body: dict[str, object] = {"report": sca_to_dict(report)}
        # An empty list says that the SBOM is empty, which is not the same as no SBOM.
        if components is not None:
            body["components"] = [asdict(component) for component in components]
        return self._send(project, options, body)

    def _project_path(self, options: Options) -> str:
        """Path of the project, refusing what only the web application may change."""
        if options.track_branch:
            raise ReportError("With the API, the tracked branch is changed in the web application")
        return f"/projects/{quote(options.project, safe='')}"

    def _send(
        self, project: str, options: Options, body: dict[str, object]
    ) -> tuple[Summary, bool]:
        """Post a scan and read what it changed."""
        if options.branch:
            body["branch"] = options.branch
        status, answer = self._call("POST", f"{project}/scans", body)
        return summary_from(as_object(answer, "answer").get("summary")), status == 201
