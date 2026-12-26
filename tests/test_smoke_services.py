"""Tests for qa/smoke_services.py and qa/services/serve.py, over real seeded files and no Docker.

Both are loaded by path: `qa/` is not an importable package. The containers themselves need Docker; what
they would serve is checked here, from the files `seed()` writes and the WSGI app that reads them.
"""

import base64
import hashlib
import importlib.util
import io
import json
import shlex
import sys
import tarfile
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType
from typing import Any
from wsgiref.util import setup_testing_defaults

import pytest

QA_DIR = Path(__file__).resolve().parent.parent / "qa"
NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)


def load(name: str, path: Path) -> ModuleType:
    """Import a script from its file path."""
    sys.path.insert(0, str(QA_DIR))  # smoke_services imports its sibling update_strategies_regression by name
    try:
        spec = importlib.util.spec_from_file_location(name, path)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module  # @dataclass resolves its module through sys.modules
        spec.loader.exec_module(module)
    finally:
        sys.path.remove(str(QA_DIR))
    return module


@pytest.fixture(scope="module")
def services() -> ModuleType:
    return load("smoke_services", QA_DIR / "smoke_services.py")


@pytest.fixture(scope="module")
def serve() -> ModuleType:
    return load("serve", QA_DIR / "services" / "serve.py")


@pytest.fixture
def seeded(services: ModuleType, tmp_path: Path) -> Path:
    services.seed(services.load_scenario(services.SCENARIOS_DIR / "cvefix.toml"), tmp_path, NOW)
    return tmp_path


def packument(root: Path, name: str = "ossiq-fx-cvefix") -> dict[str, Any]:
    return json.loads((root / "verdaccio" / "storage" / "data" / name / "package.json").read_text())


def call(
    app: Any, path: str, body: Any = None, query: str = "", host: str = "pypi:8080", **headers: str
) -> tuple[str, dict[str, str], bytes]:
    """One request through the WSGI app: status, headers and body. *headers* are WSGI keys, `HTTP_RANGE=...`."""
    environ: dict[str, Any] = {}
    setup_testing_defaults(environ)
    environ.update(PATH_INFO=path, QUERY_STRING=query, HTTP_HOST=host, REQUEST_METHOD="GET", **headers)
    if body is not None:
        raw = json.dumps(body).encode()
        environ.update(REQUEST_METHOD="POST", CONTENT_LENGTH=str(len(raw)))
        environ["wsgi.input"] = io.BytesIO(raw)
    seen: dict[str, Any] = {}

    def start_response(status: str, headers: list[tuple[str, str]]) -> None:
        seen.update(status=status, headers=dict(headers))

    payload = b"".join(app(environ, start_response))
    return seen["status"], seen["headers"], payload


@pytest.fixture
def app(seeded: Path, serve: ModuleType) -> Any:
    def fallback(environ: Any, start_response: Any) -> list[bytes]:
        start_response("200 OK", [("Content-Type", "text/plain")])
        return [b"pypiserver"]

    return serve.make_app(json.loads((seeded / "data.json").read_text()), fallback)


class TestSeededFiles:
    def test_the_packument_integrity_is_the_hash_of_the_tarball(self, seeded: Path):
        directory = seeded / "verdaccio" / "storage" / "data" / "ossiq-fx-cvefix"
        versions = packument(seeded)["versions"]

        assert set(versions) == {"1.0.0", "1.1.0", "1.2.0", "1.3.0"}
        for version, manifest in versions.items():
            tarball = (directory / f"ossiq-fx-cvefix-{version}.tgz").read_bytes()
            assert (
                manifest["dist"]["integrity"] == "sha512-" + base64.b64encode(hashlib.sha512(tarball).digest()).decode()
            )
            assert manifest["dist"]["shasum"] == hashlib.sha1(tarball).hexdigest()

    def test_release_times_count_back_from_the_start_of_the_run(self, seeded: Path):
        time = packument(seeded)["time"]

        assert time["1.2.0"] == "2026-05-29T12:00:00.000Z"
        assert time["1.3.0"] == "2026-05-31T12:00:00.000Z"
        assert time["created"] == time["1.0.0"]
        assert packument(seeded)["dist-tags"] == {"latest": "1.3.0"}

    def test_every_wheel_record_hash_is_right(self, seeded: Path):
        wheels = sorted((seeded / "packages").glob("*.whl"))

        assert len(wheels) == 13
        for path in wheels:
            with zipfile.ZipFile(path) as archive:
                record = next(name for name in archive.namelist() if name.endswith("/RECORD"))
                for line in archive.read(record).decode().splitlines():
                    member, digest, size = line.split(",")
                    if not digest:  # RECORD lists itself without a hash
                        continue
                    content = archive.read(member)
                    expected = base64.urlsafe_b64encode(hashlib.sha256(content).digest()).rstrip(b"=").decode()
                    assert digest == f"sha256={expected}"
                    assert int(size) == len(content)

    def test_seeding_twice_writes_the_same_bytes(self, services: ModuleType, seeded: Path, tmp_path_factory):
        again = tmp_path_factory.mktemp("again")
        services.seed(services.load_scenario(services.SCENARIOS_DIR / "cvefix.toml"), again, NOW)

        for path in (p for p in seeded.rglob("*") if p.is_file()):
            assert path.read_bytes() == (again / path.relative_to(seeded)).read_bytes(), path.name

    def test_a_scoped_package_is_seeded_for_npm_only_under_a_tarball_name_without_its_scope(
        self, services: ModuleType, tmp_path: Path
    ):
        services.seed(services.load_scenario(services.SCENARIOS_DIR / "scoped.toml"), tmp_path, NOW)

        directory = tmp_path / "verdaccio" / "storage" / "data" / "@acme" / "lib"
        assert (directory / "lib-1.0.0.tgz").is_file()
        manifest = packument(tmp_path, "@acme/lib")["versions"]["1.0.0"]
        assert manifest["dist"]["tarball"].endswith("/@acme/lib/-/lib-1.0.0.tgz")
        data = json.loads((tmp_path / "data.json").read_text())
        assert set(data["pypi"]) == {"ossiq-fx-public"}
        assert list((tmp_path / "packages").glob("*acme*")) == []

    def test_ages_resolve_against_the_run_start(self, services: ModuleType):
        assert services.resolve_age("-3d", NOW) == NOW - timedelta(days=3)
        for bad in ("3d", "-3h", "yesterday"):
            with pytest.raises(services.FixtureError):
                services.resolve_age(bad, NOW)

    def test_a_misspelt_scenario_key_is_an_error(self, services: ModuleType, tmp_path: Path):
        path = tmp_path / "bad.toml"
        path.write_text('[[packages]]\nname = "ossiq-fx-a"\nrelease = []\n')

        with pytest.raises(services.FixtureError, match="release"):
            services.load_scenario(path)

    def test_an_advisory_for_an_unknown_package_is_an_error(self, services: ModuleType, tmp_path: Path):
        path = tmp_path / "bad.toml"
        path.write_text('[[advisories]]\nid = "GHSA-x"\npackages = ["nope"]\nfixed = "1.0.0"\nepss = 0.1\n')

        with pytest.raises(services.FixtureError, match="nope"):
            services.load_scenario(path)

    def test_a_release_carries_its_dependencies_and_a_prerelease_is_not_latest(
        self, services: ModuleType, tmp_path: Path
    ):
        services.seed(services.load_scenario(services.SCENARIOS_DIR / "prerelease.toml"), tmp_path, NOW)

        host = packument(tmp_path, "ossiq-fx-host")
        assert host["versions"]["1.1.0"]["dependencies"] == {"ossiq-fx-env": "^2.0.0-rc.2"}
        directory = tmp_path / "verdaccio" / "storage" / "data" / "ossiq-fx-host"
        with tarfile.open(directory / "ossiq-fx-host-1.1.0.tgz") as archive:
            member = archive.extractfile("package/package.json")
            assert member is not None
            assert json.loads(member.read())["dependencies"] == {"ossiq-fx-env": "^2.0.0-rc.2"}
        assert packument(tmp_path, "ossiq-fx-env")["dist-tags"] == {"latest": "1.0.0"}
        assert (tmp_path / "packages" / "ossiq_fx_env-2.0.0rc2-py3-none-any.whl").is_file()

    def test_a_dependency_on_an_unknown_package_is_an_error(self, services: ModuleType, tmp_path: Path):
        path = tmp_path / "bad.toml"
        path.write_text(
            '[[packages]]\nname = "ossiq-fx-a"\n'
            'releases = [{ version = "1.0.0", age = "-1d", dependencies = { nope = "^1" } }]\n'
        )

        with pytest.raises(services.FixtureError, match="nope"):
            services.load_scenario(path)


class TestServices:
    def test_a_pep_691_page_carries_upload_times_and_hashes(self, app: Any, seeded: Path):
        # uv treats a file with no `upload-time` as unavailable under `exclude-newer`.
        status, headers, body = call(app, "/simple/Ossiq_FX.Cvefix/")
        page = json.loads(body)

        assert status.startswith("200")
        assert headers["Content-Type"] == "application/vnd.pypi.simple.v1+json"
        assert page["meta"] == {"api-version": "1.1"}
        assert page["versions"] == ["1.0.0", "1.1.0", "1.2.0", "1.3.0"]
        by_version = {file["filename"].split("-")[1]: file for file in page["files"]}
        assert by_version["1.2.0"]["upload-time"] == "2026-05-29T12:00:00.000000Z"
        wheel = seeded / "packages" / by_version["1.0.0"]["filename"]
        assert by_version["1.0.0"]["hashes"] == {"sha256": hashlib.sha256(wheel.read_bytes()).hexdigest()}
        assert by_version["1.0.0"]["url"] == f"http://pypi:8080/packages/{wheel.name}"
        assert by_version["1.0.0"]["requires-python"] == ">=3.9"

    def test_the_pypi_json_api_lists_every_release_and_one_version(self, app: Any):
        everything = json.loads(call(app, "/pypi/ossiq-fx-cvefix/json")[2])
        one = json.loads(call(app, "/pypi/ossiq-fx-cvefix/1.1.0/json")[2])

        assert everything["info"]["version"] == "1.3.0"
        assert everything["releases"]["1.2.0"][0]["upload_time_iso_8601"] == "2026-05-29T12:00:00.000000Z"
        assert one["info"]["version"] == "1.1.0"
        assert one["info"]["requires_dist"] is None
        assert call(app, "/pypi/ossiq-fx-cvefix/9.9.9/json")[0].startswith("404")

    def test_querybatch_answers_only_for_affected_versions(self, app: Any):
        queries = [
            {"package": {"name": "ossiq-fx-cvefix", "ecosystem": "npm"}, "version": version}
            for version in ("1.0.0", "1.1.0", "1.2.0", "1.3.0")
        ] + [
            {"package": {"name": "Ossiq_FX.cvefix", "ecosystem": "PyPI"}, "version": "1.0.0"},
            {"package": {"name": "ossiq-fx-lowepss", "ecosystem": "npm"}, "version": "1.0.0"},
            {"package": {"name": "lodash", "ecosystem": "npm"}, "version": "4.17.21"},
        ]

        results = json.loads(call(app, "/osv/v1/querybatch", {"queries": queries})[2])["results"]

        ids = [[vuln["id"] for vuln in result.get("vulns", [])] for result in results]
        assert ids == [
            ["GHSA-qafx-0000-0001"],
            ["GHSA-qafx-0000-0001"],
            [],
            [],
            ["GHSA-qafx-0000-0001"],
            ["GHSA-qafx-0000-0002"],
            [],
        ]

    def test_a_vulnerability_record_names_its_fix_in_both_ecosystems(self, app: Any):
        record = json.loads(call(app, "/osv/v1/vulns/GHSA-qafx-0000-0001")[2])

        assert record["aliases"] == ["CVE-2026-90001"]
        assert {entry["package"]["ecosystem"] for entry in record["affected"]} == {"npm", "PyPI"}
        for entry in record["affected"]:
            assert entry["ranges"][0]["events"] == [{"introduced": "0"}, {"fixed": "1.2.0"}]
            assert entry["versions"] == ["1.0.0", "1.1.0"]
        assert call(app, "/osv/v1/vulns/GHSA-nope")[0].startswith("404")

    def test_epss_and_download_counts(self, app: Any):
        epss = json.loads(call(app, "/epss", query="cve=CVE-2026-90001,CVE-2026-90002,CVE-1999-0001")[2])
        pypistats = json.loads(call(app, "/pypistats/packages/ossiq-fx-cvefix/recent")[2])
        npm = json.loads(call(app, "/npm-downloads/point/last-month/ossiq-fx-cvefix")[2])

        assert {row["cve"]: float(row["epss"]) for row in epss["data"]} == {
            "CVE-2026-90001": 0.03,
            "CVE-2026-90002": 0.001,
        }
        assert pypistats["data"]["last_month"] == npm["downloads"] == 100_000

    def test_changelog_iq_answers_404_off_the_meta_route_and_the_rest_goes_to_pypiserver(self, app: Any):
        assert call(app, "/changelogiq/v1/npm/packages/x/changelog")[0].startswith("404")
        assert call(app, "/simple/not-seeded/")[0].startswith("404")
        assert call(app, "/health")[2] == b"pypiserver"
        assert call(app, "/packages/ossiq_fx_cvefix-1.0.0-py3-none-any.whl")[2] == b"pypiserver"

    def test_every_name_asked_of_the_bulk_meta_route_has_no_repository(self, app: Any):
        body = call(app, "/changelogiq/v1/pypi/bulk/packages/meta", body={"packages": ["a", "b"]})[2]

        results = json.loads(body)["results"]
        assert [results[name]["meta"]["repository"]["status"] for name in ("a", "b")] == ["no_repository"] * 2


class TestReceivedNames:
    """`/_received`: what one step's container sent to the public stand-ins, to prove a name stayed private."""

    A = {"REMOTE_ADDR": "10.0.0.2"}
    B = {"REMOTE_ADDR": "10.0.0.3"}

    def test_each_client_reads_back_only_its_own_names_once(self, app: Any):
        query = {"package": {"name": "acme-lib", "ecosystem": "PyPI"}, "version": "1.0.0"}
        call(app, "/osv/v1/querybatch", body={"queries": [query]}, **self.A)
        call(app, "/simple/acme-lib/", **self.A)
        call(app, "/npm-downloads/point/last-month/@acme/lib", **self.A)

        assert call(app, "/_received", **self.B)[2] == b""
        assert call(app, "/_received", **self.A)[2].decode().splitlines() == [
            "osv:acme-lib",
            "pypi:acme-lib",
            "downloads:@acme/lib",
        ]
        assert call(app, "/_received", **self.A)[2] == b""

    def test_the_private_index_is_not_a_public_service(self, app: Any):
        call(app, "/simple/acme-lib/", host="acme-pypi:8080", **self.A)

        assert call(app, "/_received", **self.A)[2] == b""


class TestNexusSeed:
    """`seed_nexus`: the files Nexus is loaded with, and the hosted repository each one goes to."""

    def test_company_packages_go_to_the_private_repository_and_the_rest_to_the_public_copy(
        self, services: ModuleType, tmp_path: Path
    ):
        script = services.seed_nexus(services.load_scenario(services.SCENARIOS_DIR / "nexus.toml"), tmp_path)

        uploads = {}
        for line in script.splitlines():
            if "components?repository=" in line:
                args = shlex.split(line)
                uploads[args[args.index("-F") + 1].partition("@/seed/")[2]] = args[-1].rpartition("=")[2]
        assert uploads == {
            "@acme%2fnexus-lib-1.0.0.tgz": "npm-private",
            "@acme%2fnexus-secret-1.0.0.tgz": "npm-private",
            "acme-nexus-lib-1.0.0.tgz": "npm-private",
            "acme_nexus_lib-1.0.0-py3-none-any.whl": "pypi-private",
            "ossiq-fx-nexus-1.0.0.tgz": "npm-public-copy",
            "ossiq_fx_nexus-1.0.0-py3-none-any.whl": "pypi-public-copy",
        }
        assert sorted(path.name for path in tmp_path.iterdir()) == sorted(uploads)


class TestPrivateIndexHost:
    """`acme-pypi`: a GitLab-style index that needs a login, serves HTML and ranges, and has no JSON API."""

    HOST = "acme-pypi:8080"
    LOGIN = {"HTTP_AUTHORIZATION": "Basic Y2k6YWNtZS1weXBpLXBhc3M="}  # ci:acme-pypi-pass

    @pytest.fixture
    def private(
        self, services: ModuleType, serve: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> tuple[Any, Path]:
        services.seed(services.load_scenario(services.SCENARIOS_DIR / "private-pypi.toml"), tmp_path, NOW)
        # In the container the wheels are mounted at /scenario/packages.
        monkeypatch.setattr(serve, "PACKAGES_DIR", tmp_path / "packages")
        data = json.loads((tmp_path / "data.json").read_text())

        def fallback(environ: Any, start_response: Any) -> list[bytes]:
            start_response("200 OK", [("Content-Type", "text/plain")])
            return [b"pypiserver"]

        return serve.make_app(data, fallback), tmp_path

    def test_every_request_needs_the_login(self, private: tuple[Any, Path]):
        app, _ = private

        status, headers, _ = call(app, "/simple/acme-lib/", host=self.HOST)

        assert status.startswith("401")
        assert headers["WWW-Authenticate"].startswith("Basic")
        assert call(app, "/simple/acme-lib/", host=self.HOST, HTTP_AUTHORIZATION="Basic d3Jvbmc=")[0].startswith("401")

    def test_the_page_is_html_with_files_outside_the_index_path_and_no_upload_times(self, private: tuple[Any, Path]):
        app, _ = private

        status, headers, body = call(app, "/simple/Acme_Lib/", host=self.HOST, **self.LOGIN)
        page = body.decode()

        assert status.startswith("200") and headers["Content-Type"] == "text/html"
        assert 'href="http://acme-pypi:8080/files/acme_lib-1.0.0-py3-none-any.whl#sha256=' in page
        assert 'data-requires-python="&gt;=3.9"' in page
        assert "upload" not in page

    def test_a_wheel_comes_whole_or_by_range(self, private: tuple[Any, Path]):
        app, root = private
        wheel = (root / "packages" / "acme_lib-1.0.0-py3-none-any.whl").read_bytes()
        path = "/files/acme_lib-1.0.0-py3-none-any.whl"

        whole = call(app, path, host=self.HOST, **self.LOGIN)
        tail = call(app, path, host=self.HOST, HTTP_RANGE="bytes=-100", **self.LOGIN)

        assert whole[0].startswith("200") and whole[2] == wheel
        assert tail[0].startswith("206") and tail[2] == wheel[-100:]
        assert tail[1]["Content-Range"] == f"bytes {len(wheel) - 100}-{len(wheel) - 1}/{len(wheel)}"

    def test_it_has_no_json_api_and_only_its_own_packages(self, private: tuple[Any, Path]):
        app, _ = private

        assert call(app, "/pypi/acme-lib/json", host=self.HOST, **self.LOGIN)[0].startswith("404")
        assert call(app, "/simple/ossiq-fx-open/", host=self.HOST, **self.LOGIN)[0].startswith("404")

    def test_the_public_host_has_never_heard_of_its_packages(self, private: tuple[Any, Path]):
        app, _ = private

        assert call(app, "/simple/acme-lib/")[0].startswith("404")
        assert call(app, "/simple/ossiq-fx-open/")[0].startswith("200")
