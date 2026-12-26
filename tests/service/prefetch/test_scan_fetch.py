"""Tests for the data a scan fetches up front."""

from datetime import UTC, datetime
from unittest.mock import MagicMock, call, patch

import pytest

from ossiq.domain.common import ProjectPackagesRegistry
from ossiq.domain.diagnostics import DataSourceStatus, DegradeReason, ScanStep, SourceFetch
from ossiq.domain.prereleases import Prereleases
from ossiq.domain.privacy import EgressService, PrivateNames
from ossiq.service.project.scan import ScanProgress
from ossiq.service.project.scan.fetch import prefetch_scan_data
from tests.service.prefetch.helpers import make_cve, make_dep, make_package


def mock_sources() -> MagicMock:
    """Sources whose registry serves every package from its default index, as a scan with no routing sees it."""
    sources = MagicMock()
    sources.packages_registry.registry_url = sources.packages_registry.registry_url_for.return_value = (
        "https://registry.test"
    )
    sources.packages_registry.package_registry = ProjectPackagesRegistry.NPM
    sources.settings.cutoff_date = None
    return sources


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
            "foo": make_package("foo", "https://github.com/org/foo"),
            "gl": make_package("gl", "https://gitlab.com/org/gl"),
            "bar": make_package("bar", "https://github.com/org/bar"),
        }
    )
    sources.packages_registry.package_versions.return_value = []
    sources.cve_database.get_cves_batch.return_value = SourceFetch({})
    sources.cve_database.get_package_advisories.return_value = SourceFetch({})
    sources.epss_score_database.get_epss_batch.return_value = SourceFetch({})
    return sources


API_MODE_DEPS = [make_dep("foo", None), make_dep("gl", None), make_dep("bar", ["foo"])]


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


def test_prefetch_scan_data_records_data_completeness_per_step():
    """B4: the report's actual scenario, end to end through prefetch_scan_data — a firewalled
    OSV host and a rate-limited changelog IQ must show up in the result's data_completeness, not
    just vanish into an empty-looking but "successful" cve_map/meta.
    """
    direct_dep = make_dep("foo", dependency_path=None)
    sources = mock_sources()
    sources.private_names = PrivateNames()
    sources.prereleases = Prereleases()
    sources.settings.stability = False
    sources.packages_registry.packages_info_batch.return_value = SourceFetch(
        {
            "foo": make_package("foo", "https://github.com/org/foo"),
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
    direct_dep = make_dep("foo", dependency_path=None)
    sources = mock_sources()
    sources.private_names = PrivateNames()
    sources.prereleases = Prereleases()
    sources.settings.stability = False
    sources.packages_registry.packages_info_batch.return_value = SourceFetch(
        {
            "foo": make_package("foo", "https://github.com/org/foo"),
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
    package = make_package("foo", "https://github.com/org/foo")
    package.latest_version = "2.0.0"
    sources.packages_registry.packages_info_batch.return_value = SourceFetch({"foo": package})
    sources.packages_registry.package_versions.return_value = []
    sources.cve_database.get_cves_batch.return_value = SourceFetch({})
    sources.cve_database.get_package_advisories.return_value = SourceFetch({"foo": {make_cve("CVE-2024-0009")}})
    sources.epss_score_database.get_epss_batch.return_value = SourceFetch({"CVE-2024-0009": 0.7})

    with patch("ossiq.service.project.scan.fetch.prefetch_package_meta", return_value=SourceFetch({})):
        result = prefetch_scan_data(sources, [make_dep("foo", None)], datetime(2025, 1, 11, tzinfo=UTC), MagicMock())

    assert [cve.epss for cve in result.advisories["foo"]] == [0.7]


def test_prefetch_scan_data_leaves_out_what_the_registry_did_not_return_and_reports_it():
    kept, gone, blocked = (make_dep(name, dependency_path=None) for name in ("kept", "gone", "blocked"))
    sources = mock_sources()
    sources.private_names = PrivateNames()
    sources.prereleases = Prereleases()
    sources.settings.stability = False
    failed = {"gone": DegradeReason.NOT_FOUND, "blocked": DegradeReason.REJECTED}
    sources.packages_registry.packages_info_batch.return_value = SourceFetch(
        {"kept": make_package("kept", "https://github.com/org/kept")}, DataSourceStatus.PARTIAL, failed=failed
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
