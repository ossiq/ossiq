#!/usr/bin/env python3
"""The PyPI-side registry and the data-API mocks the scenario cases run against.

One WSGI app on port 8080, reached as `pypi` and as `mocks` on the run's internal Docker network.
It reads /scenario/data.json, which qa/smoke_services.py wrote, and answers:

    /simple/<p>/            PEP 691 JSON, with PEP 700 `upload-time`: what uv and pip need to apply a cutoff
    /pypi/<p>/json          PyPI's JSON API, and /pypi/<p>/<v>/json
    /osv/v1/...             OSV `querybatch` and `vulns/<id>`
    /epss                   EPSS scores
    /pypistats/..., /npm-downloads/...   download counts
    /changelogiq/..., /github/...        404: the scenarios name no repository, so a scan never needs them

Everything else (the wheels under /packages, /health) goes to pypiserver. It sends neither PEP 691
nor upload times, which is the reason for the wrapper. Every request is logged to stderr.

Stdlib only, apart from pypiserver in /opt/qa-services: the offline tests load this file by path.
"""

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


def make_app(data: Mapping[str, Any], fallback: WsgiApp) -> WsgiApp:
    """Build the app over *data*, handing every route it does not own to *fallback*."""

    def reply(start_response: Callable[..., Any], status: str, body: Any, content_type: str = "application/json"):
        payload = json.dumps(body).encode()
        start_response(status, [("Content-Type", content_type), ("Content-Length", str(len(payload)))])
        return [payload]

    def not_found(start_response: Callable[..., Any]):
        return reply(start_response, "404 Not Found", {"message": "Not Found"})

    def osv_querybatch(queries: list[dict[str, Any]]) -> dict[str, Any]:
        affected = data["osv"]["affected"]
        results = []
        for query in queries:
            package = query["package"]
            ecosystem_names = affected.get(package["ecosystem"], {})
            name = canonical(package["name"]) if package["ecosystem"] == "PyPI" else package["name"]
            ids = ecosystem_names.get(name, {}).get(query["version"], [])
            results.append(
                {"vulns": [{"id": vuln_id, "modified": "2026-01-01T00:00:00Z"} for vuln_id in ids]} if ids else {}
            )
        return {"results": results}

    def app(environ: Mapping[str, Any], start_response: Callable[..., Any]):
        path = environ["PATH_INFO"]
        base = f"{environ['wsgi.url_scheme']}://{environ.get('HTTP_HOST', f'pypi:{PORT}')}"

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
            return reply(start_response, "200 OK", osv_querybatch(queries))
        if match := re.fullmatch(r"/osv/v1/vulns/(.+)", path):
            record = data["osv"]["vulns"].get(match[1])
            return reply(start_response, "200 OK", record) if record else not_found(start_response)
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
        if path.startswith(("/changelogiq/", "/github/")):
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
