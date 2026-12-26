#!/usr/bin/env python3
"""The PyPI-side registry and the data-API mocks the scenario cases run against.

One WSGI app on port 8080, reached as `pypi` and as `mocks` on the run's internal Docker network.
It reads /scenario/data.json, which qa/smoke_services.py wrote, and answers:

    /simple/<p>/            PEP 691 JSON, with PEP 700 `upload-time`: what uv and pip need to apply a cutoff
    /pypi/<p>/json          PyPI's JSON API, and /pypi/<p>/<v>/json
    /osv/v1/...             OSV `querybatch`, `query` and `vulns/<id>`
    /epss                   EPSS scores
    /pypistats/..., /npm-downloads/...   download counts
    /changelogiq/v1/<eco>/bulk/packages/meta   `no_repository` for every name asked
    /changelogiq/...                     404, which a scan reads as a package the server does not know

On the host `acme-pypi` it is a private index laid out the way GitLab's is: every request needs a login,
the Simple page is PEP 503 HTML with no upload times, the wheels sit under /files (outside the index
path) and are served by Range, and there is no JSON API. Only the packages `data.json` lists under
`pypi_private` exist there, and none of them exists on the public host.

Everything else (the wheels under /packages, /health) goes to pypiserver. It sends neither PEP 691
nor upload times, which is the reason for the wrapper. Every request is logged to stderr.

`/_received` answers a client with the names it sent to the public index and the data APIs since
it last asked, one `service:name` a line (`osv:acme-lib`), and forgets them. A step checks with it
that a private name never left the private registry: Docker gives each step's container its own
address, so cases running side by side don't see each other's names.

Stdlib only, apart from pypiserver in /opt/qa-services: the offline tests load this file by path.
"""

import base64
import html
import importlib
import json
import os
import re
import sys
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from socketserver import ThreadingMixIn
from typing import Any
from wsgiref.simple_server import WSGIServer, make_server

PORT = 8080
DATA_FILE = Path(os.environ.get("SCENARIO_DATA", "/scenario/data.json"))
PACKAGES_DIR = Path("/scenario/packages")
SIMPLE_JSON = "application/vnd.pypi.simple.v1+json"
PRIVATE_HOST = "acme-pypi"
# A throwaway login for a network that has no route out: the cases name it, so nothing is hidden.
PRIVATE_LOGIN = "Basic " + base64.b64encode(b"ci:acme-pypi-pass").decode()

WsgiApp = Callable[[Mapping[str, Any], Callable[..., Any]], Iterable[bytes]]


def canonical(name: str) -> str:
    """PEP 503 normalisation, which is how data.json keys the PyPI packages."""
    return re.sub(r"[-_.]+", "-", name).lower()


def file_url(base: str, entry: Mapping[str, Any]) -> str:
    return f"{base}/packages/{entry['filename']}"


def simple_page(name: str, project: Mapping[str, Any], base: str) -> dict[str, Any]:
    """The PEP 691 (api-version 1.1) page of a project."""
    return {
        "meta": {"api-version": "1.1"},
        "name": name,
        "versions": list(dict.fromkeys(entry["version"] for entry in project["files"])),
        "files": [
            {
                "filename": entry["filename"],
                "url": file_url(base, entry),
                "hashes": {"sha256": entry["sha256"]},
                "size": entry["size"],
                "upload-time": entry["upload_time"],
                "yanked": False,
                "requires-python": project["requires_python"],
            }
            for entry in project["files"]
        ],
    }


def json_file(base: str, project: Mapping[str, Any], entry: Mapping[str, Any]) -> dict[str, Any]:
    """One file as PyPI's JSON API lists it."""
    return {
        "filename": entry["filename"],
        "packagetype": "bdist_wheel",
        "python_version": "py3",
        "requires_python": project["requires_python"],
        "upload_time_iso_8601": entry["upload_time"],
        "upload_time": entry["upload_time"].rstrip("Z").split(".")[0],
        "yanked": False,
        "digests": {"sha256": entry["sha256"]},
        "size": entry["size"],
        "url": file_url(base, entry),
    }


def pypi_json(name: str, project: Mapping[str, Any], base: str, version: str | None) -> dict[str, Any] | None:
    """`/pypi/<p>/json` (the latest release plus every release), or `/pypi/<p>/<v>/json` for one version."""
    by_version: dict[str, list[dict[str, Any]]] = {}
    for entry in project["files"]:
        by_version.setdefault(entry["version"], []).append(json_file(base, project, entry))
    shown = version or list(by_version)[-1]
    if shown not in by_version:
        return None
    info = {
        "name": name,
        "version": shown,
        "summary": "A fixture package of the OSS IQ QA scenarios",
        "requires_python": project["requires_python"],
        "requires_dist": None,
        "project_urls": None,
        "classifiers": [],
        "package_url": f"{base}/project/{name}/",
    }
    body: dict[str, Any] = {"info": info, "urls": by_version[shown]}
    if version is None:
        body["releases"] = by_version
    return body


def private_page(project: Mapping[str, Any], base: str) -> str:
    """The PEP 503 page of a project on the private host: one anchor per wheel, and not a word about upload times."""
    anchors = "".join(
        f'<a href="{base}/files/{entry["filename"]}#sha256={entry["sha256"]}" '
        f'data-requires-python="{html.escape(project["requires_python"])}">{entry["filename"]}</a><br/>\n'
        for entry in project["files"]
    )
    return f"<!DOCTYPE html>\n<html><body>\n{anchors}</body></html>\n"


def byte_range(spec: str | None, size: int) -> tuple[int, int] | None:
    """The (first, last) byte of a `Range: bytes=...` header, or None when there is none to honour."""
    match = re.fullmatch(r"bytes=(\d*)-(\d*)", spec or "")
    if not match or not any(match.groups()):
        return None
    first, last = match.groups()
    if not first:
        return max(size - int(last), 0), size - 1
    return int(first), min(int(last) if last else size - 1, size - 1)


def make_app(data: Mapping[str, Any], fallback: WsgiApp) -> WsgiApp:
    """Build the app over *data*, handing every route it does not own to *fallback*."""

    def reply(
        start_response: Callable[..., Any],
        status: str,
        body: Any,
        content_type: str = "application/json",
        headers: list[tuple[str, str]] | None = None,
        *,
        raw: bool = False,
    ):
        """Answer with *body*: JSON-encoded unless it is already `bytes`, or text with `raw`."""
        payload = body if isinstance(body, bytes) else body.encode() if raw else json.dumps(body).encode()
        start_response(
            status, [("Content-Type", content_type), ("Content-Length", str(len(payload))), *(headers or [])]
        )
        return [payload]

    def not_found(start_response: Callable[..., Any]):
        return reply(start_response, "404 Not Found", {"message": "Not Found"})

    def advisory_ids(query: dict[str, Any]) -> list[str]:
        """The ids affecting the query's version, or every id of the package when it names none."""
        package = query["package"]
        name = canonical(package["name"]) if package["ecosystem"] == "PyPI" else package["name"]
        by_version = data["osv"]["affected"].get(package["ecosystem"], {}).get(name, {})
        if (version := query.get("version")) is not None:
            return by_version.get(version, [])
        return sorted({vuln_id for ids in by_version.values() for vuln_id in ids})

    def osv_querybatch(queries: list[dict[str, Any]]) -> dict[str, Any]:
        results = []
        for query in queries:
            ids = advisory_ids(query)
            results.append(
                {"vulns": [{"id": vuln_id, "modified": "2026-01-01T00:00:00Z"} for vuln_id in ids]} if ids else {}
            )
        return {"results": results}

    def private(environ: Mapping[str, Any], start_response: Callable[..., Any], path: str, base: str):
        """The `acme-pypi` host: nothing without the login, then pages, wheels and a 404 for the rest."""
        if environ.get("HTTP_AUTHORIZATION") != PRIVATE_LOGIN:
            start_response("401 Unauthorized", [("WWW-Authenticate", 'Basic realm="acme"'), ("Content-Length", "0")])
            return [b""]
        if match := re.fullmatch(r"/simple/([^/]+)/?", path):
            project = data.get("pypi_private", {}).get(canonical(match[1]))
            if project is None:
                return not_found(start_response)
            return reply(start_response, "200 OK", private_page(project, base), "text/html", raw=True)
        # Look the name up in the folder's listing rather than join it on, so a request can't name a path.
        if (match := re.fullmatch(r"/files/([^/]+)", path)) and (
            wheel := next((file for file in PACKAGES_DIR.iterdir() if file.name == match[1] and file.is_file()), None)
        ):
            body = wheel.read_bytes()
            if span := byte_range(environ.get("HTTP_RANGE"), len(body)):
                first, last = span
                headers = [("Content-Range", f"bytes {first}-{last}/{len(body)}")]
                return reply(start_response, "206 Partial Content", body[first : last + 1], "application/zip", headers)
            return reply(start_response, "200 OK", body, "application/zip")
        return not_found(start_response)

    # What each client asked the public stand-ins about, as `service:name`, until it reads it back.
    received: dict[str, list[str]] = {}

    def record(environ: Mapping[str, Any], service: str, names: Iterable[str]) -> None:
        received.setdefault(environ.get("REMOTE_ADDR", ""), []).extend(f"{service}:{name}" for name in names)

    def public_names(environ: Mapping[str, Any], path: str) -> None:
        """Note a name that reached the public index or a data API, by the client that sent it."""
        if match := re.fullmatch(r"/(?:simple|pypi)/([^/]+)(?:/.*)?", path):
            record(environ, "pypi", [canonical(match[1])])
        elif match := re.fullmatch(r"/pypistats/packages/([^/]+)/recent|/npm-downloads/point/last-month/(.+)", path):
            record(environ, "downloads", [match[1] or match[2]])
        elif match := re.fullmatch(r"/changelogiq/(.+)", path):
            record(environ, "changelogiq", [match[1]])

    def app(environ: Mapping[str, Any], start_response: Callable[..., Any]):
        path = environ["PATH_INFO"]
        host = environ.get("HTTP_HOST", f"pypi:{PORT}")
        base = f"{environ['wsgi.url_scheme']}://{host}"

        if host.partition(":")[0] == PRIVATE_HOST:
            return private(environ, start_response, path, base)

        if path == "/_received":
            # Read and forget: a later container on the same address starts clean.
            names = received.pop(environ.get("REMOTE_ADDR", ""), [])
            return reply(start_response, "200 OK", "".join(f"{name}\n" for name in names), "text/plain", raw=True)
        public_names(environ, path)

        if match := re.fullmatch(r"/simple/([^/]+)/?", path):
            project = data["pypi"].get(canonical(match[1]))
            if project is None:
                return not_found(start_response)
            return reply(start_response, "200 OK", simple_page(canonical(match[1]), project, base), SIMPLE_JSON)
        if match := re.fullmatch(r"/pypi/([^/]+)/(?:([^/]+)/)?json", path):
            project = data["pypi"].get(canonical(match[1]))
            body = pypi_json(canonical(match[1]), project, base, match[2]) if project else None
            return reply(start_response, "200 OK", body) if body else not_found(start_response)
        if path == "/osv/v1/querybatch" and environ["REQUEST_METHOD"] == "POST":
            length = int(environ.get("CONTENT_LENGTH") or 0)
            queries = json.loads(environ["wsgi.input"].read(length))["queries"]
            record(environ, "osv", [query["package"]["name"] for query in queries])
            return reply(start_response, "200 OK", osv_querybatch(queries))
        if path == "/osv/v1/query" and environ["REQUEST_METHOD"] == "POST":
            query = json.loads(environ["wsgi.input"].read(int(environ.get("CONTENT_LENGTH") or 0)))
            record(environ, "osv", [query["package"]["name"]])
            vulns = [data["osv"]["vulns"][vuln_id] for vuln_id in advisory_ids(query)]
            return reply(start_response, "200 OK", {"vulns": vulns})
        if match := re.fullmatch(r"/osv/v1/vulns/(.+)", path):
            vuln = data["osv"]["vulns"].get(match[1])
            return reply(start_response, "200 OK", vuln) if vuln else not_found(start_response)
        if path == "/epss":
            wanted = re.search(r"(?:^|&)cve=([^&]*)", environ.get("QUERY_STRING", ""))
            ids = wanted[1].replace("%2C", ",").split(",") if wanted else []
            rows = [
                {"cve": cve, "epss": f"{data['epss'][cve]:.9f}", "percentile": "0.500000000", "date": "2026-01-01"}
                for cve in ids
                if cve in data["epss"]
            ]
            return reply(
                start_response, "200 OK", {"status": "OK", "status-code": 200, "total": len(rows), "data": rows}
            )
        if match := re.fullmatch(r"/pypistats/packages/([^/]+)/recent", path):
            count = data["downloads"].get(canonical(match[1]), 0)
            return reply(start_response, "200 OK", {"data": {"last_month": count}, "package": match[1]})
        if match := re.fullmatch(r"/npm-downloads/point/last-month/(.+)", path):
            return reply(
                start_response, "200 OK", {"downloads": data["downloads"].get(match[1], 0), "package": match[1]}
            )
        if re.fullmatch(r"/changelogiq/v1/(?:npm|pypi)/bulk/packages/meta", path):
            length = int(environ.get("CONTENT_LENGTH") or 0)
            names = json.loads(environ["wsgi.input"].read(length))["packages"]
            record(environ, "changelogiq", names)
            answer = {"status": "ok", "meta": {"repository": {"status": "no_repository"}}}
            return reply(start_response, "200 OK", {"results": dict.fromkeys(names, answer)})
        if path.startswith("/changelogiq/"):
            return not_found(start_response)
        return fallback(environ, start_response)

    return app


class ThreadingServer(ThreadingMixIn, WSGIServer):
    """One thread per request: uv and pip fetch many files at once, and a slow one must not queue the rest."""

    daemon_threads = True


def main() -> None:
    # Only the services venv has pypiserver; a static import would make `ty` and the offline tests need it too.
    pypiserver = importlib.import_module("pypiserver")
    data = json.loads(DATA_FILE.read_text(encoding="utf-8"))
    # authenticate=[] with password_file="." is pypiserver's "no auth at all"; no fallback, no redirect to pypi.org.
    files = pypiserver.app(roots=[PACKAGES_DIR], authenticate=[], password_file=".", disable_fallback=True)
    print(f"serving {len(data['pypi'])} package(s) on :{PORT}", file=sys.stderr, flush=True)
    make_server("0.0.0.0", PORT, make_app(data, files), server_class=ThreadingServer).serve_forever()


if __name__ == "__main__":
    main()
