"""
One project, one CVE, and a fix the package manager's release cutoff refuses, served entirely from localhost.

The fake registries publish dates relative to the real now, because the package managers measure their
cutoffs from the wall clock (`exclude-newer = "7 days"`, `minimumReleaseAge`, `min-release-age`) and never
see `--cutoff-date`. OSS IQ keeps its default 7-day cooldown, so the CVE lifts the cooldown and only the
package manager's cutoff holds the fix back.

| Version | Age | CVE | Role |
|---|---|---|---|
| 1.0.0 | 200 days | affected | installed |
| 1.1.0 | 30 days | affected | the only release the cutoff admits |
| 1.2.0 | 3 days | clear | the nearest fix, refused by the cutoff |
| 1.3.0 | 1 day | clear | what `standard` recommends when no cutoff holds it |
"""

from __future__ import annotations

import json
import shutil
import subprocess
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import urllib3.util.connection
import yaml
from pytest import MonkeyPatch
from pytest_httpserver import HTTPServer
from werkzeug.wrappers import Request, Response

FIXTURES = Path(__file__).parents[2] / "testdata" / "regression" / "release-cutoff"
GLOBAL_OPTIONS = ("--no-cache", "--no-stability", "--no-probe-runtime")

INSTALLED, VULNERABLE, FIX, NEWEST = "1.0.0", "1.1.0", "1.2.0", "1.3.0"
AGE_DAYS = {INSTALLED: 200, VULNERABLE: 30, FIX: 3, NEWEST: 1}
AFFECTED = {INSTALLED, VULNERABLE}
ADVISORY, CVE_ID = "GHSA-rcut-0000-0001", "CVE-2026-90001"
PACKAGE = {"uv": "certifi", "pip": "certifi", "pnpm": "minimist", "npm": "minimist"}

# The line each fixture's cutoff lives on, so a control project can lose it.
CUTOFF_LINE = {
    "uv": ("pyproject.toml", 'exclude-newer = "7 days"\n'),
    "pnpm": ("pnpm-workspace.yaml", "minimumReleaseAge: 10080\n"),
    "npm": (".npmrc", "min-release-age=7\n"),
}

# Captured before any test patches it, so the fake can hand other commands to the real one.
REAL_RUN = subprocess.run
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}


def published(version: str, now: datetime) -> datetime:
    """When `version` was published, counted back from `now`."""
    return now - timedelta(days=AGE_DAYS[version])


def iso(moment: datetime) -> str:
    return moment.isoformat().replace("+00:00", "Z")


def pypi_document(now: datetime) -> dict[str, Any]:
    """The PyPI JSON for `certifi`; it names no repository, so a scan never calls GitHub."""
    return {
        "info": {"name": "certifi", "version": NEWEST, "summary": "A fixture package", "requires_dist": None},
        "releases": {
            version: [
                {
                    "filename": f"certifi-{version}-py3-none-any.whl",
                    "packagetype": "bdist_wheel",
                    "upload_time_iso_8601": iso(published(version, now)),
                    "yanked": False,
                }
            ]
            for version in AGE_DAYS
        },
    }


def simple_page(document: dict[str, Any]) -> dict[str, Any]:
    """The PEP 691 page uv and OSS IQ list `certifi`'s releases from, with the files of `pypi_document`."""
    return {
        "meta": {"api-version": "1.1"},
        "name": document["info"]["name"],
        "versions": list(document["releases"]),
        "files": [
            {
                "filename": entry["filename"],
                "url": f"/files/{entry['filename']}",
                "upload-time": entry["upload_time_iso_8601"],
                "yanked": False,
                "hashes": {},
            }
            for files in document["releases"].values()
            for entry in files
        ],
    }


def npm_packument(now: datetime) -> dict[str, Any]:
    """The npm packument for `minimist`, with no repository and no maintainers."""
    return {
        "name": "minimist",
        "dist-tags": {"latest": NEWEST},
        "versions": {version: {"name": "minimist", "version": version} for version in AGE_DAYS},
        "time": {"modified": iso(now), **{version: iso(published(version, now)) for version in AGE_DAYS}},
    }


def advisory() -> dict[str, Any]:
    """One advisory for both ecosystems: every release before `FIX` is affected."""
    events = [{"introduced": "0"}, {"fixed": FIX}]
    return {
        "id": ADVISORY,
        "aliases": [CVE_ID],
        "summary": "A fixture vulnerability",
        "affected": [
            {"package": {"ecosystem": ecosystem, "name": name}, "ranges": [{"type": "ECOSYSTEM", "events": events}]}
            for ecosystem, name in (("PyPI", "certifi"), ("npm", "minimist"))
        ],
    }


def querybatch(request: Request) -> Response:
    """OSV's batch answer: one result per query, the advisory only for an affected version."""
    queries = request.get_json()["queries"]
    # A query without a version asks for the package's every advisory.
    results = [{"vulns": [{"id": ADVISORY}]} if q.get("version") in (None, *AFFECTED) else {} for q in queries]
    return Response(json.dumps({"results": results}), content_type="application/json")


def serve_scenario(httpserver: HTTPServer, monkeypatch: MonkeyPatch, *, epss: float) -> datetime:
    """Point the endpoint settings at `httpserver` and serve the scenario; returns when the dates count back from.

    Args:
        httpserver: The pytest-httpserver fixture.
        monkeypatch: Restores the environment after the test.
        epss: The EPSS score of the advisory's CVE.
    """
    now = datetime.now(UTC)
    # A request the server doesn't know gets 500 by default, which the batch client retries with sleeps.
    httpserver.no_handler_status_code = 404
    base = httpserver.url_for("/").rstrip("/")
    for setting, path in (
        ("PYPI_JSON_URL", "/pypi"),
        ("PYPI_SIMPLE_URL", "/simple"),
        ("NPM_REGISTRY_URL", "/npm"),
        ("OSV_API_URL", "/osv"),
        ("EPSS_API_URL", "/epss"),
        # Left unserved: the 404 reads as "unknown downloads" and "no changelog", and neither is part of this flow.
        ("PYPISTATS_API_URL", "/pypistats"),
        ("NPM_DOWNLOADS_API_URL", "/npm-downloads"),
        ("CHANGELOGIQ_API_URL", "/changelogiq"),
    ):
        monkeypatch.setenv(f"OSSIQ_{setting}", base + path)

    document = pypi_document(now)
    httpserver.expect_request("/simple/certifi/").respond_with_json(
        simple_page(document), content_type="application/vnd.pypi.simple.v1+json"
    )
    httpserver.expect_request(f"/pypi/certifi/{NEWEST}/json").respond_with_json({"info": document["info"]})
    httpserver.expect_request("/npm/minimist").respond_with_json(npm_packument(now))
    httpserver.expect_request("/osv/querybatch", method="POST").respond_with_handler(querybatch)
    httpserver.expect_request(f"/osv/vulns/{ADVISORY}").respond_with_json(advisory())
    httpserver.expect_request("/osv/query", method="POST").respond_with_json({"vulns": [advisory()]})
    httpserver.expect_request("/epss").respond_with_json(
        {"status": "OK", "data": [{"cve": CVE_ID, "epss": str(epss), "percentile": "0.5"}]}
    )

    # The status table shortens "Check for the Fix" below 110 columns.
    monkeypatch.setenv("COLUMNS", "200")
    return now


def block_network(monkeypatch: MonkeyPatch) -> list[str]:
    """Refuse every connection that isn't to localhost, and record the hosts that tried.

    Every HTTP request in `src/` goes through urllib3. The refusal is a RuntimeError, not an OSError:
    an OSError becomes a ConnectionError, which the batch client retries after sleeping. Batch callers
    swallow errors, so the test asserts the returned list is empty rather than trusting the exception.

    Returns:
        The hosts that were refused, filled in as they try.
    """
    refused: list[str] = []
    create = urllib3.util.connection.create_connection

    def guarded(address: tuple[str, int], *args: Any, **kwargs: Any) -> Any:
        if address[0] not in LOCAL_HOSTS:
            refused.append(address[0])
            raise RuntimeError(f"tried to reach {address[0]}")
        return create(address, *args, **kwargs)

    monkeypatch.setattr(urllib3.util.connection, "create_connection", guarded)
    return refused


def copy_project(kind: str, tmp_path: Path, *, cutoff: bool = True) -> Path:
    """Copy a fixture project into `tmp_path`, so the session folder and every edit land outside the repo.

    Args:
        kind: `uv`, `pnpm`, `npm` or `pip`.
        tmp_path: The test's own directory.
        cutoff: False deletes the project's cutoff line, for the control case.
    """
    root = tmp_path / kind
    shutil.copytree(FIXTURES / kind, root)
    if not cutoff and kind in CUTOFF_LINE:
        name, line = CUTOFF_LINE[kind]
        text = (root / name).read_text(encoding="utf-8")
        assert line in text, f"{name} lost the cutoff line the control case removes"
        (root / name).write_text(text.replace(line, ""), encoding="utf-8")
    return root


def write_pnpm_lock(root: Path) -> None:
    """Write the `pnpm-lock.yaml` a `pnpm install` of `package.json` would leave, so the landed-check passes."""
    dependencies: dict[str, str] = json.loads((root / "package.json").read_text(encoding="utf-8"))["dependencies"]
    versions = {name: spec.lstrip("^~") for name, spec in dependencies.items()}
    lock = {
        "lockfileVersion": "9.0",
        "settings": {"autoInstallPeers": True, "excludeLinksFromLockfile": False},
        "importers": {
            ".": {
                "dependencies": {
                    name: {"specifier": dependencies[name], "version": version} for name, version in versions.items()
                }
            }
        },
        "packages": {
            f"{name}@{version}": {"resolution": {"integrity": "sha512-AAAA"}} for name, version in versions.items()
        },
        "snapshots": {f"{name}@{version}": {} for name, version in versions.items()},
    }
    (root / "pnpm-lock.yaml").write_text(yaml.safe_dump(lock, sort_keys=False), encoding="utf-8")


@dataclass(frozen=True)
class Call:
    argv: list[str]
    cwd: str | None
    env: Mapping[str, str] | None


@dataclass
class FakeToolchain:
    """Stands in for uv, npm, pnpm and pip: answers their config probes and records everything else.

    Attributes:
        npm_knows_exclude: Whether `npm config get min-release-age-exclude` answers; an old npm prints `undefined`.
        pip_config: What `pip config list` prints.
        calls: Every call to one of the four tools, in order.
    """

    npm_knows_exclude: bool = True
    pip_config: str = ":env:.uploaded-prior-to='P7D'\n"
    calls: list[Call] = field(default_factory=list)

    def __call__(self, args: Any, *rest: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if not isinstance(args, list) or not args or args[0] not in ("uv", "npm", "pnpm", "pip"):
            return REAL_RUN(args, *rest, **kwargs)
        cwd = kwargs.get("cwd")
        self.calls.append(Call(list(args), str(cwd) if cwd else None, kwargs.get("env")))
        return subprocess.CompletedProcess(args, 0, stdout=self.answer(args, Path(cwd or ".")), stderr="")

    def answer(self, argv: list[str], cwd: Path) -> str:
        if argv[:3] == ["npm", "config", "get"]:
            # Any value but `undefined` means npm knows the key.
            return "\n" if self.npm_knows_exclude else "undefined\n"
        if argv[:3] == ["pip", "config", "list"]:
            return self.pip_config
        if argv[:2] == ["pnpm", "install"]:
            write_pnpm_lock(cwd)
        return ""

    def runs(self, *prefix: str) -> list[Call]:
        """The calls that start with `prefix`; filter, never count, since npm is probed on every scan."""
        return [call for call in self.calls if call.argv[: len(prefix)] == list(prefix)]
