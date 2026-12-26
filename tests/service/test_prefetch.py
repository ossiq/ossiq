"""Tests for CVE enrichment in service/project/prefetch.py."""

from datetime import UTC, datetime
from unittest.mock import MagicMock, call, patch

import pytest
from packaging.version import Version
from pytest_httpserver import HTTPServer

from ossiq.adapters.api_pypi import PackageRegistryApiPypi
from ossiq.domain.common import (
    ConstraintType,
    CveDatabase,
    DataSourceStatus,
    DegradeReason,
    ProjectPackagesRegistry,
    RegistryCredential,
    ScanStep,
    SourceFetch,
)
from ossiq.domain.cve import CVE, Severity
from ossiq.domain.exceptions import PackageNotOnRegistry, RegistryAuthError, UnableLoadPackage, UnknownPackageVersion
from ossiq.domain.package import Package
from ossiq.domain.prereleases import Prereleases
from ossiq.domain.privacy import EgressService, PrivateNames
from ossiq.domain.project import ConstraintSource, Dependency
from ossiq.domain.provenance import SourceLevel
from ossiq.domain.repository import RepositoryStatus
from ossiq.domain.version import PackageVersion
from ossiq.service.project.models import DependencyDescriptor
from ossiq.service.project.prefetch import (
    enrich_cves_with_epss_and_fix_age,
    fetch_epss_scores,
    installed_versions_missing,
    package_meta,
    prefetch_package_meta,
    prefetch_packages_info,
    prefetch_remote_maintenance,
    registry_moves,
    unread_requirement_releases,
)
from ossiq.service.project.scan import ScanProgress
from ossiq.service.project.scan.fetch import apply_cutoff_date, prefetch_scan_data
from ossiq.settings import Settings
from tests.service.test_strategy_apply import make_record


def make_cve(
    cve_id: str,
    *,
    aliases: tuple[str, ...] = (),
    fix_versions: tuple[str, ...] = (),
    package_name: str = "foo",
) -> CVE:
    return CVE(
        id=cve_id,
        cve_ids=aliases,
        source=CveDatabase.OSV,
        package_name=package_name,
        package_registry=ProjectPackagesRegistry.PYPI,
        summary="Test vulnerability",
        severity=Severity.HIGH,
        affected_versions=("1.0.0",),
        affected_ranges=(),
        published="2024-01-01T00:00:00Z",
        link=f"https://osv.dev/{cve_id}",
        fix_available=bool(fix_versions),
        fix_versions=fix_versions,
    )


def make_release(version: str, published: str | None) -> PackageVersion:
    return PackageVersion(
        version=version,
        license=None,
        package_url=f"https://example.com/{version}",
        declared_dependencies={},
        published_date_iso=published,
    )


@pytest.fixture(autouse=True)
def no_repository_lookup():
    """Every scan asks changelog IQ for repository facts; no scan in this file may reach it for real."""
    with patch("ossiq.service.project.scan.fetch.prefetch_package_meta", return_value=SourceFetch({})):
        yield


def mock_sources() -> MagicMock:
    """Sources whose registry serves every package from its default index, as a scan with no routing sees it."""
    sources = MagicMock()
    sources.packages_registry.registry_url = sources.packages_registry.registry_url_for.return_value = (
        "https://registry.test"
    )
    sources.packages_registry.package_registry = ProjectPackagesRegistry.NPM
    sources.settings.cutoff_date = None
    return sources


def make_registry(versions_by_package: dict[str, list[PackageVersion]]) -> MagicMock:
    registry = MagicMock()
    registry.package_versions.side_effect = lambda package_name: versions_by_package.get(package_name, [])

    def compare_versions(left: str, right: str) -> int:
        left_version = Version(left)
        right_version = Version(right)
        return (left_version > right_version) - (left_version < right_version)

    registry.compare_versions.side_effect = compare_versions
    return registry


def test_enriches_epss_and_uses_nearest_fix_release_age():
    fixable = make_cve(
        "GHSA-xxxx-0001",
        aliases=("GHSA-yyyy-0002", "CVE-2024-0001", "CVE-2024-0003", "CVE-2024-0001"),
        fix_versions=("2.0.0", "not-a-registry-version", "1.2.0"),
    )
    unscored = make_cve("CVE-2024-0002", package_name="bar")
    cve_map = {
        ("foo", "1.0.0"): {fixable},
        ("bar", "3.0.0"): {unscored},
    }
    epss_client = MagicMock()
    epss_client.get_epss_batch.return_value = SourceFetch({"CVE-2024-0003": 0.75})
    scores = fetch_epss_scores(epss_client, cve_map).data
    registry = make_registry(
        {
            "foo": [
                make_release("1.2.0", "2025-01-01T00:00:00Z"),
                make_release("2.0.0", "2025-01-09T00:00:00Z"),
            ]
        }
    )

    result = enrich_cves_with_epss_and_fix_age(
        cve_map,
        scores,
        registry,
        now=datetime(2025, 1, 11, tzinfo=UTC),
    )

    enriched_fixable = next(iter(result[("foo", "1.0.0")]))
    enriched_unscored = next(iter(result[("bar", "3.0.0")]))
    assert enriched_fixable.epss == 0.75
    assert enriched_fixable.fix_age_days == 10
    assert enriched_unscored.epss is None
    assert enriched_unscored.fix_age_days is None
    assert fixable.epss is None
    assert fixable.fix_age_days is None

    epss_client.get_epss_batch.assert_called_once()
    requested_ids = set(epss_client.get_epss_batch.call_args.args[0])
    assert requested_ids == {
        "GHSA-xxxx-0001",
        "GHSA-yyyy-0002",
        "CVE-2024-0001",
        "CVE-2024-0002",
        "CVE-2024-0003",
    }
    registry.package_versions.assert_called_once_with("foo")


def test_uses_highest_epss_score_across_cve_aliases():
    cve = make_cve("CVE-2024-0001", aliases=("CVE-2024-0002",))
    scores = {"CVE-2024-0001": 0.0, "CVE-2024-0002": 0.9}

    result = enrich_cves_with_epss_and_fix_age({("foo", "1.0.0"): {cve}}, scores, make_registry({}), now=None)

    assert next(iter(result[("foo", "1.0.0")])).epss == 0.9


def test_zero_epss_score_is_not_treated_as_missing():
    cve = make_cve("CVE-2024-0001")

    result = enrich_cves_with_epss_and_fix_age(
        {("foo", "1.0.0"): {cve}}, {"CVE-2024-0001": 0.0}, make_registry({}), now=None
    )

    assert next(iter(result[("foo", "1.0.0")])).epss == 0.0


def test_missing_registry_fix_release_leaves_age_unknown():
    cve = make_cve("CVE-2024-0001", fix_versions=("1.1.0",))
    registry = make_registry({"foo": [make_release("1.2.0", "2025-01-01T00:00:00Z")]})

    result = enrich_cves_with_epss_and_fix_age(
        {("foo", "1.0.0"): {cve}}, {}, registry, now=datetime(2025, 1, 11, tzinfo=UTC)
    )

    enriched = next(iter(result[("foo", "1.0.0")]))
    assert enriched.fix_available is True
    assert enriched.fix_age_days is None


def test_unknown_package_versions_do_not_abort_enrichment():
    cve = make_cve("CVE-2024-0001", fix_versions=("1.1.0",))
    registry = make_registry({})
    registry.package_versions.side_effect = UnknownPackageVersion("foo")

    result = enrich_cves_with_epss_and_fix_age(
        {("foo", "1.0.0"): {cve}}, {"CVE-2024-0001": 0.4}, registry, now=datetime(2025, 1, 11, tzinfo=UTC)
    )

    enriched = next(iter(result[("foo", "1.0.0")]))
    assert enriched.epss == 0.4
    assert enriched.fix_age_days is None


def test_empty_maps_do_not_call_external_services():
    epss_client = MagicMock()

    fetch = fetch_epss_scores(epss_client, {}, {})

    assert fetch.data == {}
    # Nothing to enrich is not a degraded EPSS source.
    assert fetch.status == DataSourceStatus.OK
    epss_client.get_epss_batch.assert_not_called()


def test_prefetch_scan_data_enriches_cves_after_osv_fetch():
    raw_cve_map = {("foo", "1.0.0"): set()}
    enriched_cve_map = {("foo", "1.0.0"): {make_cve("CVE-2024-0001")}}
    sources = mock_sources()
    sources.private_names = PrivateNames()
    sources.prereleases = Prereleases()
    sources.settings.stability = False
    sources.packages_registry.packages_info_batch.return_value = SourceFetch({})
    sources.cve_database.get_cves_batch.return_value = SourceFetch(raw_cve_map, DataSourceStatus.PARTIAL)
    sources.cve_database.get_package_advisories.return_value = SourceFetch({})
    on_step_start = MagicMock()
    on_step_done = MagicMock()
    progress = ScanProgress(on_step_start=on_step_start, on_step_done=on_step_done)
    now = datetime(2025, 1, 11, tzinfo=UTC)

    with (
        patch(
            "ossiq.service.project.scan.fetch.fetch_epss_scores",
            return_value=SourceFetch({}, DataSourceStatus.RATE_LIMITED),
        ),
        patch(
            "ossiq.service.project.scan.fetch.enrich_cves_with_epss_and_fix_age", return_value=enriched_cve_map
        ) as enrich,
    ):
        result = prefetch_scan_data(sources, [], now, progress)

    # Enrichment runs on the raw map OSV returned, not on the SourceFetch wrapper.
    enrich.assert_called_once_with(
        raw_cve_map,
        {},
        sources.packages_registry,
        now,
    )
    assert result.cve_map == enriched_cve_map
    cve_status = DataSourceStatus.PARTIAL
    assert on_step_start.call_args_list == [
        call(ScanStep.PACKAGES),
        call(ScanStep.REPOSITORIES),
        call(ScanStep.VULNERABILITIES),
        call(ScanStep.EPSS),
        call(ScanStep.VERSIONS),
    ]
    # Every outcome now carries its diagnostics: the status says the step degraded, the
    # diagnostics say why, and the renderer needs both to name a cause.
    assert [(args[0], args[1]) for args, _ in on_step_done.call_args_list] == [
        (ScanStep.PACKAGES, DataSourceStatus.OK),
        (ScanStep.REPOSITORIES, DataSourceStatus.OK),
        (ScanStep.VULNERABILITIES, cve_status),
        (ScanStep.EPSS, DataSourceStatus.RATE_LIMITED),
    ]
    assert result.data_completeness.status_for(ScanStep.EPSS) == DataSourceStatus.RATE_LIMITED


def _make_dep(canonical_name: str, dependency_path: list[str] | None) -> DependencyDescriptor:
    return DependencyDescriptor(
        name=canonical_name,
        canonical_name=canonical_name,
        version="1.0.0",
        is_optional=False,
        dependency_path=dependency_path,
        version_constraint=None,
        constraint_info=ConstraintSource(type=ConstraintType.DECLARED, source_file="pyproject.toml"),
    )


def _make_package(name: str, repo_url: str) -> Package:
    return Package(
        registry=ProjectPackagesRegistry.PYPI,
        name=name,
        latest_version=None,
        next_version=None,
        repo_url=repo_url,
    )


def api_mode_sources(*, stability: bool = True, cutoff: datetime | None = None) -> MagicMock:
    """Sources for a scan with two direct dependencies, one of them off GitHub, and one transitive."""
    sources = mock_sources()
    sources.private_names = PrivateNames()
    sources.prereleases = Prereleases()
    sources.settings.stability = stability
    sources.settings.cutoff_date = cutoff
    sources.settings.changelogiq_api_url = "http://changelogiq.test"
    sources.settings.http_pool_size = 16
    sources.packages_registry.packages_info_batch.return_value = SourceFetch(
        {
            "foo": _make_package("foo", "https://github.com/org/foo"),
            "gl": _make_package("gl", "https://gitlab.com/org/gl"),
            "bar": _make_package("bar", "https://github.com/org/bar"),
        }
    )
    sources.packages_registry.package_versions.return_value = []
    sources.cve_database.get_cves_batch.return_value = SourceFetch({})
    sources.cve_database.get_package_advisories.return_value = SourceFetch({})
    sources.epss_score_database.get_epss_batch.return_value = SourceFetch({})
    return sources


API_MODE_DEPS = [_make_dep("foo", None), _make_dep("gl", None), _make_dep("bar", ["foo"])]


def prefetch_with_changelogiq_patched(sources: MagicMock, progress: ScanProgress | None = None):
    with (
        patch("ossiq.service.project.scan.fetch.prefetch_package_meta", return_value=SourceFetch({})) as meta,
        patch("ossiq.service.project.scan.fetch.prefetch_remote_maintenance") as remote,
    ):
        remote.return_value = SourceFetch({"foo": "verdict"}, DataSourceStatus.PARTIAL)
        result = prefetch_scan_data(
            sources, API_MODE_DEPS, datetime(2025, 1, 11, tzinfo=UTC), progress or ScanProgress()
        )
    return result, meta, remote


def test_prefetch_scan_data_asks_about_every_package_and_for_the_verdicts_of_direct_ones():
    on_start, on_done = MagicMock(), MagicMock()
    progress = ScanProgress(on_step_start=on_start, on_step_done=on_done)

    result, meta, remote = prefetch_with_changelogiq_patched(api_mode_sources(), progress)

    meta.assert_called_once_with("npm", ["foo", "gl", "bar"], "http://changelogiq.test", 16)
    remote.assert_called_once_with("npm", ["foo", "gl"], "http://changelogiq.test", 16)
    assert result.meta == {}
    assert result.remote_maintenance == {"foo": "verdict"}
    assert result.data_completeness.status_for(ScanStep.MAINTENANCE) == DataSourceStatus.PARTIAL
    assert [args[0] for args, _ in on_done.call_args_list[:3]] == [
        ScanStep.PACKAGES,
        ScanStep.REPOSITORIES,
        ScanStep.MAINTENANCE,
    ]


@pytest.mark.parametrize(
    "changes",
    [{"stability": False}, {"cutoff": datetime(2025, 1, 11, tzinfo=UTC)}],
    ids=["--no-stability", "--cutoff-date"],
)
def test_prefetch_scan_data_reads_facts_but_no_verdicts(changes):
    result, meta, remote = prefetch_with_changelogiq_patched(api_mode_sources(**changes))

    meta.assert_called_once()
    remote.assert_not_called()
    assert result.remote_maintenance is None
    assert ScanStep.MAINTENANCE not in result.data_completeness.by_step


class TestPackageMeta:
    """`package_meta` is the trust boundary for changelog IQ's repository answer."""

    FACTS = {
        "status": "found",
        "url": "https://codeberg.org/allauth/django-allauth",
        "provider": "forgejo",
        "archived": False,
        "description": "Accounts",
        "topics": ["django"],
        "pushed_at": "2026-12-10T18:22:03Z",
        "licenses": [{"spdx_id": None, "path": "LICENSES/x"}, {"spdx_id": "MIT", "path": "LICENSE"}],
        "source_level": "protected-history",
    }

    def test_the_facts_of_a_found_repository_are_read(self) -> None:
        meta = package_meta({"repository": self.FACTS, "added_later": 1})

        assert meta is not None and meta.repository is not None
        assert (meta.status, meta.source_level) == (RepositoryStatus.FOUND, SourceLevel.PROTECTED_HISTORY)
        repository = meta.repository
        assert (repository.owner, repository.name, repository.license) == ("allauth", "django-allauth", "MIT")
        assert (repository.archived, repository.topics, repository.html_url) == (False, ["django"], meta.url)

    def test_null_facts_stay_unknown(self) -> None:
        meta = package_meta({"repository": {"status": "found"}})

        assert meta is not None and meta.repository is not None
        assert (meta.repository.archived, meta.repository.pushed_at, meta.source_level) == (None, None, None)

    def test_an_unread_repository_carries_no_facts(self) -> None:
        meta = package_meta({"repository": {"status": "unsupported_host", "url": "https://git.acme.test/a/b"}})

        assert meta is not None
        assert (meta.status, meta.url, meta.repository) == (
            RepositoryStatus.UNSUPPORTED_HOST,
            "https://git.acme.test/a/b",
            None,
        )

    def test_a_url_that_is_not_http_is_dropped_because_reports_link_it(self) -> None:
        meta = package_meta({"repository": {"status": "found", "url": "javascript:alert(1)"}})

        assert meta is not None and meta.repository is not None
        assert (meta.url, meta.repository.html_url) == (None, None)

    @pytest.mark.parametrize(
        "damage",
        [
            {"status": "haunted"},
            {"archived": "no"},
            {"topics": [1]},
            {"topics": 5},
            {"pushed_at": "yesterday"},
            {"pushed_at": "2026-12-10T18:22:03"},
            {"source_level": "trusted"},
            {"licenses": ["MIT"]},
            {"url": 7},
        ],
    )
    def test_anything_malformed_is_not_trusted(self, damage) -> None:
        assert package_meta({"repository": {**self.FACTS, **damage}}) is None

    @pytest.mark.parametrize("payload", [None, {}, {"repository": None}, []])
    def test_a_payload_without_a_repository_is_not_trusted(self, payload) -> None:
        assert package_meta(payload) is None


class TestPrefetchPackageMeta:
    @staticmethod
    def fetch(httpserver: HTTPServer, results: dict, names: list[str]):
        httpserver.expect_request("/v1/pypi/bulk/packages/meta", method="POST").respond_with_json({"results": results})
        return prefetch_package_meta("pypi", names, httpserver.url_for("").rstrip("/"), 16)

    def test_a_name_the_server_does_not_know_is_absent_but_not_a_failure(self, httpserver: HTTPServer) -> None:
        results = {
            "foo": {"status": "ok", "meta": {"repository": {"status": "no_repository"}}},
            "ghost": {"status": "not_found"},
        }

        fetch = self.fetch(httpserver, results, ["foo", "ghost"])

        assert fetch.status is DataSourceStatus.OK
        assert list(fetch.data) == ["foo"]

    def test_an_answer_that_fails_validation_is_a_failed_fetch(self, httpserver: HTTPServer) -> None:
        results = {
            "foo": {"status": "ok", "meta": {"repository": {"status": "found"}}},
            "bar": {"status": "ok", "meta": {"repository": {"status": "haunted"}}},
        }

        fetch = self.fetch(httpserver, results, ["foo", "bar"])

        assert fetch.status is DataSourceStatus.PARTIAL
        assert list(fetch.data) == ["foo"]
        assert fetch.diagnostics.failures == ((DegradeReason.UNKNOWN, 1),)

    def test_nothing_to_ask_is_not_a_failure(self) -> None:
        assert prefetch_package_meta("npm", [], "http://127.0.0.1:1", 16).status is DataSourceStatus.OK


class TestPrefetchRemoteMaintenance:
    def answer(self, name: str, **changes) -> dict:
        return {
            "package": name,
            "maintenance": None,
            "stability": None,
            "deprecation": {"signals": [], "successor": None},
            **changes,
        }

    def test_every_readable_answer_is_a_verdict(self, httpserver: HTTPServer) -> None:
        httpserver.expect_request("/v1/pypi/packages/foo/maintenance").respond_with_json(self.answer("foo"))

        fetch = prefetch_remote_maintenance("pypi", ["foo"], httpserver.url_for("").rstrip("/"), 16)

        assert fetch.status is DataSourceStatus.OK
        assert list(fetch.data) == ["foo"]

    def test_an_answer_that_fails_validation_is_a_failed_fetch(self, httpserver: HTTPServer) -> None:
        httpserver.expect_request("/v1/pypi/packages/foo/maintenance").respond_with_json(self.answer("foo"))
        httpserver.expect_request("/v1/pypi/packages/bar/maintenance").respond_with_json(
            self.answer("bar", deprecation={"signals": ["haunted"], "successor": None})
        )

        fetch = prefetch_remote_maintenance("pypi", ["foo", "bar"], httpserver.url_for("").rstrip("/"), 16)

        assert fetch.status is DataSourceStatus.PARTIAL
        assert list(fetch.data) == ["foo"]
        assert fetch.diagnostics.failures == ((DegradeReason.UNKNOWN, 1),)

    def test_a_package_the_server_does_not_know_is_not_a_failed_fetch(self, httpserver: HTTPServer) -> None:
        httpserver.expect_request("/v1/pypi/packages/internal/maintenance").respond_with_json({}, status=404)

        fetch = prefetch_remote_maintenance("pypi", ["internal"], httpserver.url_for("").rstrip("/"), 16)

        assert (fetch.status, fetch.data, fetch.diagnostics.failures) == (DataSourceStatus.OK, {}, ())

    def test_when_nothing_is_readable_the_source_is_unreachable(self) -> None:
        fetch = prefetch_remote_maintenance("pypi", ["foo"], "http://127.0.0.1:1", 16)

        assert fetch.status is DataSourceStatus.UNREACHABLE
        assert fetch.data == {}

    def test_nothing_to_ask_is_not_a_failure(self) -> None:
        fetch = prefetch_remote_maintenance("npm", [], "http://127.0.0.1:1", 16)

        assert fetch.status is DataSourceStatus.OK


def test_prefetch_scan_data_records_data_completeness_per_step():
    """B4: the report's actual scenario, end to end through prefetch_scan_data — a firewalled
    OSV host and a rate-limited changelog IQ must show up in the result's data_completeness, not
    just vanish into an empty-looking but "successful" cve_map/meta.
    """
    direct_dep = _make_dep("foo", dependency_path=None)
    sources = mock_sources()
    sources.private_names = PrivateNames()
    sources.prereleases = Prereleases()
    sources.settings.stability = False
    sources.packages_registry.packages_info_batch.return_value = SourceFetch(
        {
            "foo": _make_package("foo", "https://github.com/org/foo"),
        }
    )
    sources.packages_registry.package_versions.return_value = []

    # OSV: host unreachable, every chunk failed.
    sources.cve_database.get_cves_batch.return_value = SourceFetch({}, DataSourceStatus.UNREACHABLE)
    sources.cve_database.get_package_advisories.return_value = SourceFetch({}, DataSourceStatus.UNREACHABLE)

    # EPSS: fine, so the two degraded sources above are the only ones reported.
    sources.epss_score_database.get_epss_batch.return_value = SourceFetch({})

    # changelog IQ: rate limited mid-fetch.
    with patch(
        "ossiq.service.project.scan.fetch.prefetch_package_meta",
        return_value=SourceFetch({}, DataSourceStatus.RATE_LIMITED),
    ):
        result = prefetch_scan_data(sources, [direct_dep], datetime(2025, 1, 11, tzinfo=UTC), MagicMock())

    assert result.data_completeness.status_for(ScanStep.REPOSITORIES) == DataSourceStatus.RATE_LIMITED
    assert result.data_completeness.status_for(ScanStep.VULNERABILITIES) == DataSourceStatus.UNREACHABLE
    assert result.data_completeness.status_for(ScanStep.EPSS) == DataSourceStatus.OK
    assert result.data_completeness.overall == DataSourceStatus.RATE_LIMITED


def test_prefetch_scan_data_completeness_is_ok_on_a_clean_run():
    direct_dep = _make_dep("foo", dependency_path=None)
    sources = mock_sources()
    sources.private_names = PrivateNames()
    sources.prereleases = Prereleases()
    sources.settings.stability = False
    sources.packages_registry.packages_info_batch.return_value = SourceFetch(
        {
            "foo": _make_package("foo", "https://github.com/org/foo"),
        }
    )
    sources.packages_registry.package_versions.return_value = []
    sources.cve_database.get_cves_batch.return_value = SourceFetch({})
    sources.cve_database.get_package_advisories.return_value = SourceFetch({})
    sources.epss_score_database.get_epss_batch.return_value = SourceFetch({})

    result = prefetch_scan_data(sources, [direct_dep], datetime(2025, 1, 11, tzinfo=UTC), MagicMock())

    assert result.data_completeness.overall == DataSourceStatus.OK
    assert result.data_completeness.degraded_steps == {}


def test_prefetch_scan_data_scores_the_package_advisories():
    sources = mock_sources()
    sources.private_names = PrivateNames()
    sources.prereleases = Prereleases()
    sources.settings.stability = False
    package = _make_package("foo", "https://github.com/org/foo")
    package.latest_version = "2.0.0"
    sources.packages_registry.packages_info_batch.return_value = SourceFetch({"foo": package})
    sources.packages_registry.package_versions.return_value = []
    sources.cve_database.get_cves_batch.return_value = SourceFetch({})
    sources.cve_database.get_package_advisories.return_value = SourceFetch({"foo": {make_cve("CVE-2024-0009")}})
    sources.epss_score_database.get_epss_batch.return_value = SourceFetch({"CVE-2024-0009": 0.7})

    with patch("ossiq.service.project.scan.fetch.prefetch_package_meta", return_value=SourceFetch({})):
        result = prefetch_scan_data(sources, [_make_dep("foo", None)], datetime(2025, 1, 11, tzinfo=UTC), MagicMock())

    assert [cve.epss for cve in result.advisories["foo"]] == [0.7]


class TestApplyCutoffDatePrerelease:
    """D6 reproduction: the cutoff-date override of latest_version picks pre-releases."""

    @staticmethod
    def release(version: str, published: str) -> PackageVersion:
        return PackageVersion(
            version=version,
            license=None,
            package_url=f"https://pypi.org/project/pydantic/{version}/",
            declared_dependencies={},
            published_date_iso=published,
            is_prerelease=Version(version).is_prerelease,
        )

    def test_cutoff_keeps_latest_version_stable(self):
        registry = PackageRegistryApiPypi(Settings())
        releases = [
            self.release("1.10.26", "2025-06-01T00:00:00Z"),
            self.release("2.13.0", "2026-07-01T00:00:00Z"),
            self.release("2.14.0b1", "2026-09-01T00:00:00Z"),
        ]
        package = Package(
            registry=ProjectPackagesRegistry.PYPI,
            name="pydantic",
            latest_version="2.13.0",
            next_version=None,
            repo_url=None,
        )

        with patch.object(registry, "package_versions", return_value=releases):
            apply_cutoff_date({"pydantic": package}, registry, datetime(2026, 9, 8, tzinfo=UTC))

        assert package.latest_version == "2.13.0"

    def test_cutoff_keeps_the_prerelease_when_prereleases_are_allowed(self):
        registry = PackageRegistryApiPypi(Settings())
        releases = [
            self.release("2.13.0", "2026-07-01T00:00:00Z"),
            self.release("2.14.0b1", "2026-09-01T00:00:00Z"),
        ]
        package = Package(
            registry=ProjectPackagesRegistry.PYPI,
            name="pydantic",
            latest_version="2.13.0",
            next_version=None,
            repo_url=None,
        )

        with patch.object(registry, "package_versions", return_value=releases):
            apply_cutoff_date(
                {"pydantic": package},
                registry,
                datetime(2026, 9, 8, tzinfo=UTC),
                prereleases=Prereleases(packages=frozenset({"pydantic"})),
            )

        assert package.latest_version == "2.14.0b1"


def test_prefetch_scan_data_leaves_out_what_the_registry_did_not_return_and_reports_it():
    kept, gone, blocked = (_make_dep(name, dependency_path=None) for name in ("kept", "gone", "blocked"))
    sources = mock_sources()
    sources.private_names = PrivateNames()
    sources.prereleases = Prereleases()
    sources.settings.stability = False
    failed = {"gone": DegradeReason.NOT_FOUND, "blocked": DegradeReason.REJECTED}
    sources.packages_registry.packages_info_batch.return_value = SourceFetch(
        {"kept": _make_package("kept", "https://github.com/org/kept")}, DataSourceStatus.PARTIAL, failed=failed
    )
    sources.packages_registry.package_versions.return_value = []
    sources.cve_database.get_cves_batch.return_value = SourceFetch({})
    sources.cve_database.get_package_advisories.return_value = SourceFetch({})
    sources.epss_score_database.get_epss_batch.return_value = SourceFetch({})
    on_done = MagicMock()

    result = prefetch_scan_data(
        sources, [kept, gone, blocked], datetime(2025, 1, 11, tzinfo=UTC), ScanProgress(on_step_done=on_done)
    )

    assert result.unavailable == failed
    assert list(result.packages_info) == ["kept"]
    assert result.data_completeness.status_for(ScanStep.PACKAGES) == DataSourceStatus.PARTIAL
    assert on_done.call_args_list[0].args[:2] == (ScanStep.PACKAGES, DataSourceStatus.PARTIAL)
    # OSV is asked only about what the registry delivered.
    asked = sources.cve_database.get_cves_batch.call_args.args[0]
    assert [pkg.name for pkg, _ in asked] == ["kept"]


class TestPrefetchPackagesInfoStopRule:
    @staticmethod
    def registry(
        failed: dict[str, DegradeReason],
        url: str = "https://user:secret@npm.corp.example:8443/repo/",
        credential: RegistryCredential | None = None,
        package_registry: ProjectPackagesRegistry = ProjectPackagesRegistry.NPM,
        routes: dict[str, str] | None = None,
    ) -> MagicMock:
        registry = MagicMock()
        registry.registry_url = url
        registry.registry_url_for.side_effect = lambda name: (routes or {}).get(name, url)
        registry.registry_credential_for.return_value = credential
        registry.package_registry = package_registry
        registry.packages_info_batch.return_value = SourceFetch({}, DataSourceStatus.UNREACHABLE, failed=failed)
        return registry

    def test_a_registry_that_refused_everything_stops_the_scan_naming_only_its_host(self):
        registry = self.registry({"a": DegradeReason.UNAUTHORIZED, "b": DegradeReason.ABORTED})

        with pytest.raises(RegistryAuthError) as raised:
            prefetch_packages_info(registry, ["a", "b"])

        assert raised.value.host == "npm.corp.example"
        assert "secret" not in str(raised.value)

    REFUSED = {"a": DegradeReason.UNAUTHORIZED}

    def test_npm_with_no_token_is_told_which_npmrc_line_to_add(self):
        registry = self.registry(self.REFUSED, url="https://npm.corp.example/repo/")

        with pytest.raises(RegistryAuthError) as raised:
            prefetch_packages_info(registry, ["a"])

        assert "//npm.corp.example/repo/:_authToken" in str(raised.value.hint)

    def test_a_token_that_names_an_unset_variable_is_told_to_set_it(self):
        credential = RegistryCredential("`//npm.corp/:_authToken` in the project .npmrc", None, "NPM_TOKEN")

        with pytest.raises(RegistryAuthError) as raised:
            prefetch_packages_info(self.registry(self.REFUSED, credential=credential), ["a"])

        assert "`NPM_TOKEN`, which is not set" in str(raised.value.hint)
        assert "`//npm.corp/:_authToken` in the project .npmrc" in str(raised.value.hint)

    def test_a_token_the_registry_refused_names_the_line_it_came_from(self):
        credential = RegistryCredential("`//npm.corp/:_authToken` in the user .npmrc", "Bearer secret")

        with pytest.raises(RegistryAuthError) as raised:
            prefetch_packages_info(self.registry(self.REFUSED, credential=credential), ["a"])

        assert "refused the login from `//npm.corp/:_authToken` in the user .npmrc" in str(raised.value.hint)
        assert "secret" not in str(raised.value.hint)

    def test_a_pypi_index_with_no_login_is_told_where_a_package_manager_takes_one(self):
        registry = self.registry(self.REFUSED, package_registry=ProjectPackagesRegistry.PYPI)

        with pytest.raises(RegistryAuthError) as raised:
            prefetch_packages_info(registry, ["a"])

        hint = str(raised.value.hint)
        assert "PIP_INDEX_URL" in hint
        assert "UV_INDEX_<NAME>_USERNAME" in hint
        assert "~/.netrc" in hint

    def test_a_pypi_login_naming_an_unset_variable_is_told_to_set_it(self):
        credential = RegistryCredential("your uv settings for the `acme` index", None, "UV_INDEX_ACME_PASSWORD")
        registry = self.registry(self.REFUSED, credential=credential, package_registry=ProjectPackagesRegistry.PYPI)

        with pytest.raises(RegistryAuthError) as raised:
            prefetch_packages_info(registry, ["a"])

        assert "`UV_INDEX_ACME_PASSWORD`, which is not set" in str(raised.value.hint)

    ACME = "https://npm.acme.example/"

    def test_a_scoped_registry_that_refused_everything_stops_the_scan_even_when_the_default_served_the_rest(self):
        failed = {"@acme/lib": DegradeReason.UNAUTHORIZED}
        registry = self.registry(failed, routes={"@acme/lib": self.ACME})
        registry.packages_info_batch.return_value = SourceFetch(
            {"a": _make_package("a", "x")}, DataSourceStatus.PARTIAL, failed=failed
        )

        with pytest.raises(RegistryAuthError) as raised:
            prefetch_packages_info(registry, ["a", "@acme/lib"])

        assert raised.value.host == "npm.acme.example"
        registry.registry_credential_for.assert_called_with(self.ACME)
        assert "//npm.acme.example/:_authToken" in str(raised.value.hint)

    def test_a_scoped_registry_that_served_something_only_leaves_out_the_package_it_refused(self):
        failed = {"@acme/secret": DegradeReason.REJECTED}
        registry = self.registry(failed, routes={"@acme/lib": self.ACME, "@acme/secret": self.ACME})
        registry.packages_info_batch.return_value = SourceFetch(
            {"@acme/lib": _make_package("@acme/lib", "x")}, DataSourceStatus.PARTIAL, failed=failed
        )

        assert prefetch_packages_info(registry, ["@acme/lib", "@acme/secret"]).failed == failed

    def test_a_one_package_scope_that_answers_403_leaves_the_package_out_without_stopping_the_scan(self):
        # A 403 is the registry refusing this package, which no count of packages turns into a bad login.
        failed = {"@acme/lib": DegradeReason.REJECTED}
        registry = self.registry(failed, routes={"@acme/lib": self.ACME})
        registry.packages_info_batch.return_value = SourceFetch(
            {"a": _make_package("a", "x")}, DataSourceStatus.PARTIAL, failed=failed
        )

        assert prefetch_packages_info(registry, ["a", "@acme/lib"]).failed == failed

    def test_scoped_packages_the_run_never_reached_do_not_blame_their_registry(self):
        # A quorum of 401s from the default registry aborts the run, so the scope's packages are only ABORTED.
        failed = {"a": DegradeReason.UNAUTHORIZED, "@acme/lib": DegradeReason.ABORTED}
        registry = self.registry(failed, routes={"@acme/lib": self.ACME})

        with pytest.raises(RegistryAuthError) as raised:
            prefetch_packages_info(registry, ["a", "@acme/lib"])

        assert raised.value.host == "npm.corp.example"

    def test_a_registry_that_found_nothing_keeps_the_old_error(self):
        registry = self.registry({"a": DegradeReason.NOT_FOUND, "b": DegradeReason.REJECTED})

        with pytest.raises(UnableLoadPackage) as raised:
            prefetch_packages_info(registry, ["a", "b"])

        assert not isinstance(raised.value, PackageNotOnRegistry)

    def test_a_name_every_registry_answered_not_found_for_says_so(self):
        registry = self.registry({"a": DegradeReason.NOT_FOUND})

        with pytest.raises(PackageNotOnRegistry) as raised:
            prefetch_packages_info(registry, ["a"])

        assert raised.value.package == "a"

    def test_a_registry_that_delivered_something_does_not_stop_the_scan(self):
        registry = MagicMock()
        registry.packages_info_batch.return_value = SourceFetch(
            {"a": _make_package("a", "x")}, DataSourceStatus.PARTIAL, failed={"b": DegradeReason.REJECTED}
        )

        assert prefetch_packages_info(registry, ["a", "b"]).failed == {"b": DegradeReason.REJECTED}

    def test_a_project_with_no_packages_is_not_an_error(self):
        registry = MagicMock()
        registry.packages_info_batch.return_value = SourceFetch({})

        assert prefetch_packages_info(registry, []).data == {}


class TestInstalledVersionsMissing:
    @staticmethod
    def release(version: str) -> PackageVersion:
        return make_release(version, "2024-01-01T00:00:00Z")

    def test_names_the_installed_release_the_registry_no_longer_lists(self):
        deps = [_make_dep("listed", None), _make_dep("blocked", None)]
        infos = {"listed": _make_package("listed", "x"), "blocked": _make_package("blocked", "x")}
        # `blocked` is installed at 1.0.0, but its metadata starts at 1.1.0.
        since = {
            ("listed", "1.0.0"): [self.release("1.0.0"), self.release("2.0.0")],
            ("blocked", "1.0.0"): [self.release("1.1.0")],
        }

        assert installed_versions_missing(deps, infos, since) == ["blocked@1.0.0"]

    def test_names_nothing_when_every_installed_release_is_listed(self):
        deps = [_make_dep("listed", None)]
        infos = {"listed": _make_package("listed", "x")}

        assert installed_versions_missing(deps, infos, {("listed", "1.0.0"): [self.release("1.0.0")]}) == []


class TestRegistryMoves:
    @staticmethod
    def node(name: str, source: str | None, defined: str | None = "^1.0.0") -> Dependency:
        return Dependency(name, "1.0.0", name, version_defined=defined, source=source)

    @staticmethod
    def route(name: str) -> str:
        return "https://npm.pkg.github.com" if name.startswith("@acme/") else "https://registry.example.com"

    def test_names_a_package_installed_from_another_host_than_its_registry_now(self):
        nodes = [self.node("@acme/lib", "https://npm.corp.example/@acme/lib/-/lib-1.0.0.tgz")]

        assert registry_moves(nodes, self.route) == ["@acme/lib (npm.corp.example → npm.pkg.github.com)"]

    def test_a_package_installed_from_the_host_it_is_routed_to_has_not_moved(self):
        nodes = [self.node("@acme/lib", "https://npm.pkg.github.com/download/@acme/lib/1.0.0/abc")]

        assert registry_moves(nodes, self.route) == []

    def test_a_lockfile_written_against_npmjs_has_not_moved_because_npm_rewrites_that_host(self):
        nodes = [self.node("lodash", "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz")]

        assert registry_moves(nodes, self.route) == []

    def test_git_and_url_sources_are_not_registry_installs(self):
        nodes = [
            self.node("a", "git+ssh://git@github.com/o/a.git#abc", "github:o/a"),
            self.node("b", "https://codeload.github.com/o/b/tar.gz/abc", "o/b#abc"),
            self.node("c", None),
        ]

        assert registry_moves(nodes, self.route) == []


class TestPrivateNamesStayOffPublicServices:
    """`foo` is the private package: a direct dependency beside `gl` (direct) and `bar` (transitive)."""

    @staticmethod
    def prefetch(private: PrivateNames):
        sources = api_mode_sources()
        sources.private_names = private
        with (
            patch("ossiq.service.project.scan.fetch.prefetch_package_meta", return_value=SourceFetch({})) as meta,
            patch(
                "ossiq.service.project.scan.fetch.prefetch_remote_maintenance", return_value=SourceFetch({})
            ) as remote,
        ):
            result = prefetch_scan_data(sources, API_MODE_DEPS, datetime(2025, 1, 11, tzinfo=UTC), ScanProgress())
        osv_names = sorted(package.name for package, _ in sources.cve_database.get_cves_batch.call_args.args[0])
        return result, sorted(meta.call_args.args[1]), remote.call_args.args[1], osv_names

    def test_a_private_package_reaches_neither_changelog_iq_nor_osv(self):
        result, meta_names, maintenance, osv_names = self.prefetch(PrivateNames(patterns=("foo",)))

        assert meta_names == ["bar", "gl"]
        assert maintenance == ["gl"]
        assert osv_names == ["bar", "gl"]
        assert result.private_names.covers("foo")

    def test_sharing_with_a_service_sends_it_the_private_names_again(self):
        shared = frozenset({EgressService.CHANGELOG_IQ, EgressService.OSV})

        _, meta_names, maintenance, osv_names = self.prefetch(PrivateNames(patterns=("foo",), shared_with=shared))

        assert meta_names == ["bar", "foo", "gl"]
        assert maintenance == ["foo", "gl"]
        assert osv_names == ["bar", "foo", "gl"]

    def test_sharing_with_one_service_leaves_the_others_closed(self):
        private = PrivateNames(patterns=("foo",), shared_with=frozenset({EgressService.OSV}))

        _, meta_names, maintenance, osv_names = self.prefetch(private)

        assert "foo" not in meta_names
        assert maintenance == ["gl"]
        assert osv_names == ["bar", "foo", "gl"]


class TestUnreadRequirementReleases:
    """Only the releases a report acts on are named; the solver asks about many more."""

    def test_names_the_installed_and_the_recommended_release(self):
        record = make_record("Idna", "3.4")
        record.recommended_version = "3.7"
        unread = {("idna", "3.4"), ("idna", "3.7"), ("idna", "3.5")}

        assert unread_requirement_releases(unread, [record]) == ["Idna@3.4", "Idna@3.7"]

    def test_a_release_nobody_picked_is_not_named(self):
        record = make_record("six", "1.16.0")

        assert unread_requirement_releases({("six", "1.17.0")}, [record]) == []

    def test_a_record_without_a_recommendation_names_only_what_is_installed(self):
        record = make_record("six", "1.16.0")

        assert unread_requirement_releases({("six", "1.16.0")}, [record]) == ["six@1.16.0"]
