"""Tests for service/update_context.py: which facts the diff of one package is judged on."""

from unittest.mock import MagicMock

import pytest

from ossiq.domain.common import CveDatabase, ProjectPackagesRegistry, RegistryStatus
from ossiq.domain.cve import CVE, Severity
from ossiq.domain.diagnostics import DataSourceStatus, SourceFetch
from ossiq.domain.privacy import PrivateNames
from ossiq.service.package.installed import build_installed_detail
from ossiq.service.update_context import update_context_from_scan
from ossiq.settings import Settings
from tests.service.package.helpers import make_package, make_record, make_scan, make_sources, prospective_sources, pv

ADVISORY = CVE(
    id="GHSA-1",
    cve_ids=(),
    source=CveDatabase.OSV,
    package_name="pkg",
    package_registry=ProjectPackagesRegistry.NPM,
    summary="bad",
    severity=Severity.HIGH,
    affected_versions=("1.0.0",),
    affected_ranges=(),
    published=None,
    link="https://example.test",
)


class TestAnOlderTarget:
    """`--to 1.0.0`, a release with a CVE, while 2.0.0 is the newest: the scan had no reason to ask about it."""

    def ask(
        self,
        installed: bool,
        *,
        epss: float = 0.2,
        status: DataSourceStatus = DataSourceStatus.OK,
        private: PrivateNames | None = None,
    ) -> tuple[dict, MagicMock]:
        releases = [pv("1.0.0"), pv("2.0.0")]
        package = make_package(RegistryStatus.ACTIVE, latest="2.0.0")
        sources = make_sources(releases) if installed else prospective_sources(package, releases)
        sources.settings = Settings()
        sources.private_names = private or PrivateNames()
        sources.packages_registry.package_info.return_value = package
        found = {"pkg": {ADVISORY}} if status == DataSourceStatus.OK else {}
        sources.cve_database.get_package_advisories.return_value = SourceFetch(found, status)
        sources.epss_score_database.get_epss_batch.return_value = SourceFetch({"GHSA-1": epss})
        record = make_record(installed="2.0.0", recommended=None)
        record.is_private = sources.private_names.covers("pkg")
        scan = make_scan([record] if installed else [])
        return update_context_from_scan(sources, scan, "pkg", "1.0.0"), sources

    @pytest.mark.parametrize("installed", [True, False], ids=["installed", "not installed"])
    def test_its_cve_makes_it_vulnerable(self, installed: bool) -> None:
        payload, _ = self.ask(installed)

        assert payload["comparison"]["verdict"] == "vulnerable"
        assert payload["cves"] == [{"id": "GHSA-1", "severity": "HIGH", "summary": "bad", "epss": 0.2}]

    @pytest.mark.parametrize("installed", [True, False], ids=["installed", "not installed"])
    def test_its_cve_is_scored(self, installed: bool) -> None:
        payload, _ = self.ask(installed, epss=0.001)

        assert payload["comparison"]["verdict"] != "vulnerable"

    @pytest.mark.parametrize("installed", [True, False], ids=["installed", "not installed"])
    def test_an_osv_that_does_not_answer_is_said(self, installed: bool) -> None:
        payload, _ = self.ask(installed, status=DataSourceStatus.UNREACHABLE)

        assert payload["cves"] is None
        assert "were not fully checked" in payload["comparison"]["reasons"][-1]

    @pytest.mark.parametrize("installed", [True, False], ids=["installed", "not installed"])
    def test_a_private_name_is_not_sent_to_osv_and_that_is_said(self, installed: bool) -> None:
        payload, sources = self.ask(installed, private=PrivateNames(patterns=("pkg",)))

        sources.cve_database.get_package_advisories.assert_not_called()
        assert payload["cves"] is None


def test_a_detail_the_caller_built_is_not_built_again() -> None:
    record = make_record(installed="2.0.0", recommended=None)
    sources = make_sources([pv("1.0.0"), pv("2.0.0")])
    sources.packages_registry.package_info.return_value = make_package(RegistryStatus.ACTIVE, latest="2.0.0")
    sources.cve_database.get_package_advisories.return_value = SourceFetch({})
    scan = make_scan([record])
    detail = build_installed_detail([record], scan, "pkg", sources, Settings(), requested_version="1.0.0")

    update_context_from_scan(sources, scan, "pkg", "1.0.0", detail)

    sources.cve_database.get_package_advisories.assert_called_once()
