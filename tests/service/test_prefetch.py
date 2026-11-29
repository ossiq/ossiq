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
    ScanStep,
    SourceFetch,
)
from ossiq.domain.cve import CVE, Severity
from ossiq.domain.exceptions import UnknownPackageVersion
from ossiq.domain.package import Package
from ossiq.domain.project import ConstraintSource
from ossiq.domain.provenance import SourceLevel
from ossiq.domain.repository import Repository
from ossiq.domain.version import PackageVersion
from ossiq.service.project.models import DependencyDescriptor
from ossiq.service.project.prefetch import (
    enrich_cves_with_epss_and_fix_age,
    forecast_github_budget,
    prefetch_remote_maintenance,
    prefetch_repository_source_levels,
)
from ossiq.service.project.scan import ScanProgress, apply_cutoff_date, prefetch_scan_data
from ossiq.settings import Settings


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
    sources = MagicMock()
    sources.allow_prerelease = False
    sources.allow_prerelease_packages = ()
    sources.packages_registry.packages_info_batch.return_value = {}
    sources.cve_database.get_cves_batch.return_value = SourceFetch(raw_cve_map, DataSourceStatus.PARTIAL)
    sources.get_source_code_provider.return_value.repositories_info_batch.return_value = SourceFetch(
        {}, DataSourceStatus.OK
    )
    on_step_start = MagicMock()
    on_step_done = MagicMock()
    progress = ScanProgress(on_step_start=on_step_start, on_step_done=on_step_done)
    now = datetime(2025, 1, 11, tzinfo=UTC)

    with patch(
        "ossiq.service.project.scan.enrich_cves_with_epss_and_fix_age",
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
    sources = MagicMock()
    sources.allow_prerelease = False
    sources.allow_prerelease_packages = ()
    sources.settings.stability = True
    sources.settings.measures_locally.return_value = True
    sources.settings.responsiveness_enabled.return_value = True
    sources.packages_registry.packages_info_batch.return_value = {
        "foo": _make_package("foo", "https://github.com/org/foo"),
        "bar": _make_package("bar", "https://github.com/org/bar"),
    }
    sources.packages_registry.package_versions.return_value = []
    sources.cve_database.get_cves_batch.return_value = SourceFetch({})
    sources.epss_score_database.get_epss_batch.return_value = SourceFetch({})
    progress = ScanProgress()
    now = datetime(2025, 1, 11, tzinfo=UTC)

    with (
        patch(
            "ossiq.service.project.scan.prefetch_source_code_repositories_info",
            return_value=SourceFetch({}),
        ) as repos_info,
        patch("ossiq.service.project.scan.prefetch_repository_commits", return_value=SourceFetch({})) as commits,
        patch("ossiq.service.project.scan.prefetch_repository_readmes", return_value=SourceFetch({})),
        patch("ossiq.service.project.scan.prefetch_repository_activity", return_value=SourceFetch({})) as activity,
    ):
        prefetch_scan_data(sources, [direct_dep, transitive_dep], now, progress)

    assert repos_info.call_args.args[1] == {"https://github.com/org/foo", "https://github.com/org/bar"}
    assert commits.call_args.args[2] == {"https://github.com/org/foo"}
    assert activity.call_args.args[2] == {"https://github.com/org/foo"}


def test_prefetch_scan_data_skips_activity_when_responsiveness_disabled():
    direct_dep = _make_dep("foo", dependency_path=None)
    sources = MagicMock()
    sources.allow_prerelease = False
    sources.allow_prerelease_packages = ()
    sources.settings.stability = True
    sources.settings.measures_locally.return_value = True
    sources.settings.responsiveness_enabled.return_value = False
    sources.packages_registry.packages_info_batch.return_value = {
        "foo": _make_package("foo", "https://github.com/org/foo"),
    }
    sources.packages_registry.package_versions.return_value = []
    sources.cve_database.get_cves_batch.return_value = SourceFetch({})

    with (
        patch("ossiq.service.project.scan.prefetch_source_code_repositories_info", return_value=SourceFetch({})),
        patch("ossiq.service.project.scan.prefetch_repository_commits", return_value=SourceFetch({})),
        patch("ossiq.service.project.scan.prefetch_repository_readmes", return_value=SourceFetch({})),
        patch("ossiq.service.project.scan.prefetch_repository_activity", return_value=SourceFetch({})) as activity,
    ):
        result = prefetch_scan_data(sources, [direct_dep], datetime(2025, 1, 11, tzinfo=UTC), MagicMock())

    activity.assert_not_called()
    assert result.activity == {}


def api_mode_sources(*, stability: bool = True, locally: bool = False) -> MagicMock:
    """Sources for a scan with two direct dependencies, one of them off GitHub, and one transitive."""
    sources = MagicMock()
    sources.allow_prerelease = False
    sources.allow_prerelease_packages = ()
    sources.settings.stability = stability
    sources.settings.measures_locally.return_value = locally
    sources.settings.responsiveness_enabled.return_value = True
    sources.settings.changelogiq_api_url = "http://changelogiq.test"
    sources.settings.http_pool_size = 16
    sources.packages_registry.packages_info_batch.return_value = {
        "foo": _make_package("foo", "https://github.com/org/foo"),
        "gl": _make_package("gl", "https://gitlab.com/org/gl"),
        "bar": _make_package("bar", "https://github.com/org/bar"),
    }
    sources.packages_registry.package_versions.return_value = []
    sources.cve_database.get_cves_batch.return_value = SourceFetch({})
    sources.epss_score_database.get_epss_batch.return_value = SourceFetch({})
    return sources


API_MODE_DEPS = [_make_dep("foo", None), _make_dep("gl", None), _make_dep("bar", ["foo"])]


def prefetch_with_local_fetches_patched(sources: MagicMock, progress: ScanProgress | None = None):
    with (
        patch("ossiq.service.project.scan.prefetch_source_code_repositories_info", return_value=SourceFetch({})),
        patch("ossiq.service.project.scan.prefetch_repository_commits", return_value=SourceFetch({})) as commits,
        patch("ossiq.service.project.scan.prefetch_repository_readmes", return_value=SourceFetch({})) as readmes,
        patch("ossiq.service.project.scan.prefetch_repository_activity", return_value=SourceFetch({})) as activity,
        patch("ossiq.service.project.scan.prefetch_remote_maintenance") as remote,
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
    assert on_done.call_args_list[1].args[:2] == (ScanStep.MAINTENANCE, DataSourceStatus.PARTIAL)


def test_prefetch_scan_data_budget_forecast_leaves_out_the_signals_changelogiq_serves():
    sources = api_mode_sources()

    with patch("ossiq.service.project.scan.forecast_github_budget", return_value=()) as forecast:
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
    sources = MagicMock()
    sources.allow_prerelease = False
    sources.allow_prerelease_packages = ()
    sources.settings.stability = False
    sources.packages_registry.packages_info_batch.return_value = {
        "foo": _make_package("foo", "https://github.com/org/foo"),
    }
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
    sources = MagicMock()
    sources.allow_prerelease = False
    sources.allow_prerelease_packages = ()
    sources.settings.stability = False
    sources.packages_registry.packages_info_batch.return_value = {
        "foo": _make_package("foo", "https://github.com/org/foo"),
    }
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
                allow_prerelease_packages=("pydantic",),
            )

        assert package.latest_version == "2.14.0b1"
