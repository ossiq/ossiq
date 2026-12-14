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
    RateLimitBudget,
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
from ossiq.domain.repository import Repository
from ossiq.domain.version import PackageVersion
from ossiq.service.project.models import DependencyDescriptor
from ossiq.service.project.prefetch import (
    enrich_cves_with_epss_and_fix_age,
    forecast_github_budget,
    installed_versions_missing,
    prefetch_packages_info,
    prefetch_remote_maintenance,
    prefetch_repository_source_levels,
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


def mock_sources() -> MagicMock:
    """Sources whose registry serves every package from its default index, as a scan with no routing sees it."""
    sources = MagicMock()
    sources.packages_registry.registry_url = sources.packages_registry.registry_url_for.return_value = (
        "https://registry.test"
    )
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
        epss_client,
        registry,
        now=datetime(2025, 1, 11, tzinfo=UTC),
    ).data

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
    epss_client = MagicMock()
    epss_client.get_epss_batch.return_value = SourceFetch(
        {
            "CVE-2024-0001": 0.0,
            "CVE-2024-0002": 0.9,
        }
    )
    registry = make_registry({})

    result = enrich_cves_with_epss_and_fix_age(
        {("foo", "1.0.0"): {cve}},
        epss_client,
        registry,
        now=None,
    ).data

    enriched = next(iter(result[("foo", "1.0.0")]))
    assert enriched.epss == 0.9


def test_zero_epss_score_is_not_treated_as_missing():
    cve = make_cve("CVE-2024-0001")
    epss_client = MagicMock()
    epss_client.get_epss_batch.return_value = SourceFetch({"CVE-2024-0001": 0.0})
    registry = make_registry({})

    result = enrich_cves_with_epss_and_fix_age(
        {("foo", "1.0.0"): {cve}},
        epss_client,
        registry,
        now=None,
    ).data

    enriched = next(iter(result[("foo", "1.0.0")]))
    assert enriched.epss == 0.0


def test_missing_registry_fix_release_leaves_age_unknown():
    cve = make_cve("CVE-2024-0001", fix_versions=("1.1.0",))
    epss_client = MagicMock()
    epss_client.get_epss_batch.return_value = SourceFetch({})
    registry = make_registry({"foo": [make_release("1.2.0", "2025-01-01T00:00:00Z")]})

    result = enrich_cves_with_epss_and_fix_age(
        {("foo", "1.0.0"): {cve}},
        epss_client,
        registry,
        now=datetime(2025, 1, 11, tzinfo=UTC),
    ).data

    enriched = next(iter(result[("foo", "1.0.0")]))
    assert enriched.fix_available is True
    assert enriched.fix_age_days is None


def test_unknown_package_versions_do_not_abort_enrichment():
    cve = make_cve("CVE-2024-0001", fix_versions=("1.1.0",))
    epss_client = MagicMock()
    epss_client.get_epss_batch.return_value = SourceFetch({"CVE-2024-0001": 0.4})
    registry = make_registry({})
    registry.package_versions.side_effect = UnknownPackageVersion("foo")

    result = enrich_cves_with_epss_and_fix_age(
        {("foo", "1.0.0"): {cve}},
        epss_client,
        registry,
        now=datetime(2025, 1, 11, tzinfo=UTC),
    ).data

    enriched = next(iter(result[("foo", "1.0.0")]))
    assert enriched.epss == 0.4
    assert enriched.fix_age_days is None


def test_empty_map_does_not_call_external_services():
    epss_client = MagicMock()
    registry = MagicMock()

    fetch = enrich_cves_with_epss_and_fix_age({}, epss_client, registry, now=None)
    assert fetch.data == {}
    # Nothing to enrich is not a degraded EPSS source.
    assert fetch.status == DataSourceStatus.OK
    epss_client.get_epss_batch.assert_not_called()
    registry.package_versions.assert_not_called()


def test_prefetch_scan_data_enriches_cves_after_osv_fetch():
    raw_cve_map = {("foo", "1.0.0"): set()}
    enriched_cve_map = {("foo", "1.0.0"): {make_cve("CVE-2024-0001")}}
    sources = mock_sources()
    sources.private_names = PrivateNames()
    sources.prereleases = Prereleases()
    sources.packages_registry.packages_info_batch.return_value = SourceFetch({})
    sources.cve_database.get_cves_batch.return_value = SourceFetch(raw_cve_map, DataSourceStatus.PARTIAL)
    sources.get_source_code_provider.return_value.repositories_info_batch.return_value = SourceFetch(
        {}, DataSourceStatus.OK
    )
    on_step_start = MagicMock()
    on_step_done = MagicMock()
    progress = ScanProgress(on_step_start=on_step_start, on_step_done=on_step_done)
    now = datetime(2025, 1, 11, tzinfo=UTC)

    with patch(
        "ossiq.service.project.scan.fetch.enrich_cves_with_epss_and_fix_age",
        return_value=SourceFetch(enriched_cve_map, DataSourceStatus.RATE_LIMITED),
    ) as enrich:
        result = prefetch_scan_data(sources, [], now, progress)

    # Enrichment runs on the raw map OSV returned, not on the SourceFetch wrapper.
    enrich.assert_called_once_with(
        raw_cve_map,
        sources.epss_score_database,
        sources.packages_registry,
        now,
    )
    assert result.cve_map == enriched_cve_map
    repo_status = DataSourceStatus.OK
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
        (ScanStep.REPOSITORIES, repo_status),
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


def test_prefetch_scan_data_fetches_stability_signals_for_direct_deps_only():
    direct_dep = _make_dep("foo", dependency_path=None)
    transitive_dep = _make_dep("bar", dependency_path=["foo"])
    sources = mock_sources()
    sources.private_names = PrivateNames()
    sources.prereleases = Prereleases()
    sources.settings.stability = True
    sources.settings.measures_locally.return_value = True
    sources.settings.responsiveness_enabled.return_value = True
    sources.packages_registry.packages_info_batch.return_value = SourceFetch(
        {
            "foo": _make_package("foo", "https://github.com/org/foo"),
            "bar": _make_package("bar", "https://github.com/org/bar"),
        }
    )
    sources.packages_registry.package_versions.return_value = []
    sources.cve_database.get_cves_batch.return_value = SourceFetch({})
    sources.epss_score_database.get_epss_batch.return_value = SourceFetch({})
    progress = ScanProgress()
    now = datetime(2025, 1, 11, tzinfo=UTC)

    with (
        patch(
            "ossiq.service.project.scan.fetch.prefetch_source_code_repositories_info",
            return_value=SourceFetch({}),
        ) as repos_info,
        patch("ossiq.service.project.scan.fetch.prefetch_repository_commits", return_value=SourceFetch({})) as commits,
        patch("ossiq.service.project.scan.fetch.prefetch_repository_readmes", return_value=SourceFetch({})),
        patch(
            "ossiq.service.project.scan.fetch.prefetch_repository_activity", return_value=SourceFetch({})
        ) as activity,
    ):
        prefetch_scan_data(sources, [direct_dep, transitive_dep], now, progress)

    assert repos_info.call_args.args[1] == {"https://github.com/org/foo", "https://github.com/org/bar"}
    assert commits.call_args.args[2] == {"https://github.com/org/foo"}
    assert activity.call_args.args[2] == {"https://github.com/org/foo"}


def test_prefetch_scan_data_skips_activity_when_responsiveness_disabled():
    direct_dep = _make_dep("foo", dependency_path=None)
    sources = mock_sources()
    sources.private_names = PrivateNames()
    sources.prereleases = Prereleases()
    sources.settings.stability = True
    sources.settings.measures_locally.return_value = True
    sources.settings.responsiveness_enabled.return_value = False
    sources.packages_registry.packages_info_batch.return_value = SourceFetch(
        {
            "foo": _make_package("foo", "https://github.com/org/foo"),
        }
    )
    sources.packages_registry.package_versions.return_value = []
    sources.cve_database.get_cves_batch.return_value = SourceFetch({})

    with (
        patch("ossiq.service.project.scan.fetch.prefetch_source_code_repositories_info", return_value=SourceFetch({})),
        patch("ossiq.service.project.scan.fetch.prefetch_repository_commits", return_value=SourceFetch({})),
        patch("ossiq.service.project.scan.fetch.prefetch_repository_readmes", return_value=SourceFetch({})),
        patch(
            "ossiq.service.project.scan.fetch.prefetch_repository_activity", return_value=SourceFetch({})
        ) as activity,
    ):
        result = prefetch_scan_data(sources, [direct_dep], datetime(2025, 1, 11, tzinfo=UTC), MagicMock())

    activity.assert_not_called()
    assert result.activity == {}


def api_mode_sources(*, stability: bool = True, locally: bool = False) -> MagicMock:
    """Sources for a scan with two direct dependencies, one of them off GitHub, and one transitive."""
    sources = mock_sources()
    sources.private_names = PrivateNames()
    sources.prereleases = Prereleases()
    sources.settings.stability = stability
    sources.settings.measures_locally.return_value = locally
    sources.settings.responsiveness_enabled.return_value = True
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
    sources.epss_score_database.get_epss_batch.return_value = SourceFetch({})
    return sources


API_MODE_DEPS = [_make_dep("foo", None), _make_dep("gl", None), _make_dep("bar", ["foo"])]


def prefetch_with_local_fetches_patched(sources: MagicMock, progress: ScanProgress | None = None):
    with (
        patch("ossiq.service.project.scan.fetch.prefetch_source_code_repositories_info", return_value=SourceFetch({})),
        patch("ossiq.service.project.scan.fetch.prefetch_repository_commits", return_value=SourceFetch({})) as commits,
        patch("ossiq.service.project.scan.fetch.prefetch_repository_readmes", return_value=SourceFetch({})) as readmes,
        patch(
            "ossiq.service.project.scan.fetch.prefetch_repository_activity", return_value=SourceFetch({})
        ) as activity,
        patch("ossiq.service.project.scan.fetch.prefetch_remote_maintenance") as remote,
    ):
        remote.return_value = SourceFetch({"foo": "verdict"}, DataSourceStatus.PARTIAL)
        result = prefetch_scan_data(
            sources, API_MODE_DEPS, datetime(2025, 1, 11, tzinfo=UTC), progress or ScanProgress()
        )
    return result, commits, readmes, activity, remote


def test_prefetch_scan_data_asks_changelogiq_for_github_direct_deps_and_skips_the_local_signals():
    on_start, on_done = MagicMock(), MagicMock()
    progress = ScanProgress(on_step_start=on_start, on_step_done=on_done)

    result, commits, readmes, activity, remote = prefetch_with_local_fetches_patched(api_mode_sources(), progress)

    remote.assert_called_once_with("npm", ["foo"], "http://changelogiq.test", 16)
    commits.assert_not_called()
    readmes.assert_not_called()
    activity.assert_not_called()
    assert result.remote_maintenance == {"foo": "verdict"}
    assert result.data_completeness.status_for(ScanStep.MAINTENANCE) == DataSourceStatus.PARTIAL
    assert call(ScanStep.MAINTENANCE) in on_start.call_args_list
    assert on_done.call_args_list[2].args[:2] == (ScanStep.MAINTENANCE, DataSourceStatus.PARTIAL)


def test_prefetch_scan_data_budget_forecast_leaves_out_the_signals_changelogiq_serves():
    sources = api_mode_sources()

    with patch("ossiq.service.project.scan.fetch.forecast_github_budget", return_value=()) as forecast:
        prefetch_with_local_fetches_patched(sources)

    assert forecast.call_args.kwargs["stability"] is False


@pytest.mark.parametrize(
    ("stability", "locally"),
    [(True, True), (False, False)],
    ids=["--disable-ossiq-api or --cutoff-date", "--no-stability"],
)
def test_prefetch_scan_data_does_not_ask_changelogiq_unless_it_serves_the_signals(stability, locally):
    result, _, _, _, remote = prefetch_with_local_fetches_patched(
        api_mode_sources(stability=stability, locally=locally)
    )

    remote.assert_not_called()
    assert result.remote_maintenance is None
    assert ScanStep.MAINTENANCE not in result.data_completeness.by_step


def test_prefetch_scan_data_measures_locally_when_told_to():
    result, commits, readmes, activity, _ = prefetch_with_local_fetches_patched(api_mode_sources(locally=True))

    assert commits.call_args.args[2] == {"https://github.com/org/foo", "https://gitlab.com/org/gl"}
    readmes.assert_called_once()
    activity.assert_called_once()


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

    def test_when_nothing_is_readable_the_source_is_unreachable(self) -> None:
        fetch = prefetch_remote_maintenance("pypi", ["foo"], "http://127.0.0.1:1", 16)

        assert fetch.status is DataSourceStatus.UNREACHABLE
        assert fetch.data == {}

    def test_nothing_to_ask_is_not_a_failure(self) -> None:
        fetch = prefetch_remote_maintenance("npm", [], "http://127.0.0.1:1", 16)

        assert fetch.status is DataSourceStatus.OK


class TestForecastGithubBudget:
    """A quota that can't cover the scan is worth saying before the scan spends minutes finding
    out - and a warm cache means the run may never touch the network to discover it at all."""

    def provider(self, *budgets: RateLimitBudget) -> MagicMock:
        provider = MagicMock()
        provider.rate_limit_budgets.return_value = budgets
        return provider

    def test_forecast_counts_every_repo_for_rest_and_direct_repos_for_graphql(self):
        provider = self.provider(
            RateLimitBudget(resource="core", limit=5000, remaining=4000),
            RateLimitBudget(resource="graphql", limit=5000, remaining=5000),
        )
        forecast = forecast_github_budget(
            provider,
            ["https://github.com/org/a", "https://github.com/org/b"],
            ["https://github.com/org/a"],
            stability=True,
            responsiveness=True,
        )

        assert {budget.resource: budget.needed for budget in forecast} == {"core": 4, "graphql": 2}

    def test_a_disabled_channel_is_not_forecast_for(self):
        provider = self.provider(
            RateLimitBudget(resource="core", remaining=100),
            RateLimitBudget(resource="graphql", remaining=100),
        )
        forecast = forecast_github_budget(
            provider,
            ["https://github.com/org/a"],
            ["https://github.com/org/a"],
            stability=False,
            responsiveness=False,
        )

        assert [budget.resource for budget in forecast] == ["core"]

    def test_non_github_urls_are_not_counted(self):
        provider = self.provider(RateLimitBudget(resource="core", remaining=100))
        forecast = forecast_github_budget(
            provider,
            ["https://gitlab.com/org/a", "https://github.com/org/b"],
            [],
            stability=True,
            responsiveness=True,
        )

        assert [budget.needed for budget in forecast] == [1]

    def test_nothing_to_fetch_asks_github_nothing(self):
        provider = self.provider(RateLimitBudget(resource="core", remaining=100))

        assert forecast_github_budget(provider, [], [], stability=True, responsiveness=True) == ()
        provider.rate_limit_budgets.assert_not_called()

    def test_source_controls_cost_two_more_requests_per_direct_repo(self):
        provider = self.provider(RateLimitBudget(resource="core", remaining=100))
        repos = ["https://github.com/org/a", "https://github.com/org/b"]
        direct = ["https://github.com/org/a"]

        without = forecast_github_budget(provider, repos, direct, stability=False, responsiveness=False)
        with_source = forecast_github_budget(
            provider, repos, direct, stability=False, responsiveness=False, source_controls=True
        )

        assert (without[0].needed, with_source[0].needed) == (2, 4)


class TestPrefetchRepositorySourceLevels:
    URL = "https://github.com/org/a"

    @staticmethod
    def repository(branch: str | None) -> Repository:
        return Repository(
            provider="github", name="a", owner="org", description=None, html_url=None, default_branch=branch
        )

    def test_asks_for_the_default_branch_each_repo_names(self):
        provider = MagicMock()
        provider.branch_controls_batch.return_value = SourceFetch({self.URL: SourceLevel.REVIEWED})

        fetch = prefetch_repository_source_levels(provider, {self.URL: self.repository("trunk")}, [self.URL])

        provider.branch_controls_batch.assert_called_once_with({self.URL: "trunk"})
        assert fetch.data == {self.URL: SourceLevel.REVIEWED}

    def test_a_repo_whose_metadata_was_lost_has_no_branch_to_ask_about(self):
        provider = MagicMock()

        fetch = prefetch_repository_source_levels(provider, {}, [self.URL])

        assert fetch.data == {}
        provider.branch_controls_batch.assert_not_called()

    def test_a_repo_that_named_no_default_branch_is_skipped(self):
        provider = MagicMock()

        prefetch_repository_source_levels(provider, {self.URL: self.repository(None)}, [self.URL])

        provider.branch_controls_batch.assert_not_called()

    def test_non_github_repos_are_not_asked_about(self):
        provider = MagicMock()
        gitlab = "https://gitlab.com/org/a"

        prefetch_repository_source_levels(provider, {gitlab: self.repository("main")}, [gitlab])

        provider.branch_controls_batch.assert_not_called()


def test_prefetch_scan_data_records_data_completeness_per_step():
    """B4: the report's actual scenario, end to end through prefetch_scan_data — a firewalled
    OSV host and an exhausted GitHub quota must show up in the result's data_completeness, not
    just vanish into an empty-looking but "successful" cve_map/repositories_info.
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

    # GitHub: quota exhausted mid-fetch.
    provider = sources.get_source_code_provider.return_value
    provider.repositories_info_batch.return_value = SourceFetch({}, DataSourceStatus.RATE_LIMITED)

    # OSV: host unreachable, every chunk failed.
    sources.cve_database.get_cves_batch.return_value = SourceFetch({}, DataSourceStatus.UNREACHABLE)

    # EPSS: fine, so the two degraded sources above are the only ones reported.
    sources.epss_score_database.get_epss_batch.return_value = SourceFetch({})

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
    sources.get_source_code_provider.return_value.repositories_info_batch.return_value = SourceFetch({})
    sources.cve_database.get_cves_batch.return_value = SourceFetch({})
    sources.epss_score_database.get_epss_batch.return_value = SourceFetch({})

    result = prefetch_scan_data(sources, [direct_dep], datetime(2025, 1, 11, tzinfo=UTC), MagicMock())

    assert result.data_completeness.overall == DataSourceStatus.OK
    assert result.data_completeness.degraded_steps == {}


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
    sources.get_source_code_provider.return_value.repositories_info_batch.return_value = SourceFetch({})
    sources.cve_database.get_cves_batch.return_value = SourceFetch({})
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
    """`foo` is the private package: a direct dependency on GitHub, beside `gl` (GitLab) and `bar` (transitive)."""

    @staticmethod
    def prefetch(private: PrivateNames):
        sources = api_mode_sources()
        sources.private_names = private
        with (
            patch(
                "ossiq.service.project.scan.fetch.prefetch_source_code_repositories_info", return_value=SourceFetch({})
            ) as repositories,
            patch(
                "ossiq.service.project.scan.fetch.prefetch_remote_maintenance", return_value=SourceFetch({})
            ) as remote,
        ):
            result = prefetch_scan_data(sources, API_MODE_DEPS, datetime(2025, 1, 11, tzinfo=UTC), ScanProgress())
        osv_names = sorted(package.name for package, _ in sources.cve_database.get_cves_batch.call_args.args[0])
        return result, repositories.call_args.args[1], remote.call_args.args[1], osv_names

    def test_a_private_package_reaches_neither_github_changelog_iq_nor_osv(self):
        result, repo_urls, maintenance, osv_names = self.prefetch(PrivateNames(patterns=("foo",)))

        assert repo_urls == {"https://gitlab.com/org/gl", "https://github.com/org/bar"}
        assert maintenance == []
        assert osv_names == ["bar", "gl"]
        assert result.private_names.covers("foo")

    def test_sharing_with_a_service_sends_it_the_private_names_again(self):
        shared = frozenset({EgressService.GITHUB, EgressService.CHANGELOG_IQ, EgressService.OSV})

        _, repo_urls, maintenance, osv_names = self.prefetch(PrivateNames(patterns=("foo",), shared_with=shared))

        assert repo_urls == {"https://github.com/org/foo", "https://gitlab.com/org/gl", "https://github.com/org/bar"}
        assert maintenance == ["foo"]
        assert osv_names == ["bar", "foo", "gl"]

    def test_sharing_with_one_service_leaves_the_others_closed(self):
        private = PrivateNames(patterns=("foo",), shared_with=frozenset({EgressService.OSV}))

        _, repo_urls, maintenance, osv_names = self.prefetch(private)

        assert "https://github.com/org/foo" not in repo_urls
        assert maintenance == []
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
