"""Tests for qa/smoke_services.py and qa/services/serve.py, over real seeded files and no Docker.

Both are loaded by path: `qa/` is not an importable package. The containers themselves need Docker; what
they would serve is checked here, from the files `seed()` writes and the WSGI app that reads them.
"""

import base64
import hashlib
import importlib.util
import io
import json
import sys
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


def call(app: Any, path: str, body: Any = None, query: str = "") -> tuple[str, dict[str, str], bytes]:
    """One request through the WSGI app: status, headers and body."""
    environ: dict[str, Any] = {}
    setup_testing_defaults(environ)
    environ.update(PATH_INFO=path, QUERY_STRING=query, HTTP_HOST="pypi:8080", REQUEST_METHOD="GET")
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

        assert len(wheels) == 8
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

    def test_github_and_changelog_iq_answer_404_and_the_rest_goes_to_pypiserver(self, app: Any):
        assert call(app, "/github/repos/a/b")[0].startswith("404")
        assert call(app, "/changelogiq/v1/npm/packages/x/changelog")[0].startswith("404")
        assert call(app, "/simple/not-seeded/")[0].startswith("404")
        assert call(app, "/health")[2] == b"pypiserver"
        assert call(app, "/packages/ossiq_fx_cvefix-1.0.0-py3-none-any.whl")[2] == b"pypiserver"
