"""`ossiq info` must not re-decide what `ossiq status` already decided.

build_installed_detail used to re-run the whole update-strategy selector over every matched record
with no recommendation - direct records included - with degraded inputs: an unfiltered
versions_since, no transitive_by_name, no installed_names, no validator and no engine context. The
two surfaces could therefore disagree about the same package, which is the contradictory-surfaces
class the scan pipeline exists to prevent.
"""

import dataclasses
from unittest.mock import MagicMock, patch

import pytest
from packaging.version import Version

from ossiq.domain.common import (
    ConstraintType,
    CveDatabase,
    DataSourceStatus,
    DegradeReason,
    EngineContext,
    ProjectPackagesRegistry,
    RecommendationRung,
    RegistryCredential,
    RegistryStatus,
    SourceFetch,
)
from ossiq.domain.compatibility import CompatibilityFacts
from ossiq.domain.cve import CVE, Severity
from ossiq.domain.exceptions import PackageNotOnRegistry, RegistryAuthError, UnableLoadPackage, UnknownPackageVersion
from ossiq.domain.gate import GateConfig
from ossiq.domain.package import Package
from ossiq.domain.policy import Policy, PolicyException, PolicyRule
from ossiq.domain.prereleases import Prereleases
from ossiq.domain.privacy import EgressService, PrivateNames
from ossiq.domain.project import ConstraintSource, Dependency
from ossiq.domain.provenance import SourceLevel, TrustTier
from ossiq.domain.version import PackageVersion, VersionsDifference
from ossiq.risk.maintenance import MaintenanceAssessment
from ossiq.service.agent import build_add_decide
from ossiq.service.package import (
    RULE_ADVISORIES_NOT_CHECKED,
    RULE_GATE_DENIED,
    RULE_LOOKALIKE,
    RULE_MAINTENANCE_ABANDONED,
    RULE_MAINTENANCE_DEPRECATED,
    RULE_MAINTENANCE_WINDING_DOWN,
    RULE_MALWARE,
    RULE_NOT_FOUND,
    RULE_PACKAGE_DEPRECATED,
    RULE_PACKAGE_QUARANTINED,
    RULE_POLICY_VIOLATION,
    RULE_PRIVATE_NOT_CHECKED,
    RULE_VERSION_DEPRECATED,
    PackageDetailResult,
    PackageWarning,
    build_installed_detail,
    build_package_insight,
    evaluate_package_rules,
    fetch_prospective_detail,
    is_installed,
    parse_package_spec,
    registry_status_note,
)
from ossiq.service.project.models import ScanRecord, ScanResult
from ossiq.settings import Settings

CONSTRAINT = ConstraintSource(type=ConstraintType.DECLARED, source_file="package.json")


@pytest.fixture(autouse=True)
def no_maintenance_verdicts(monkeypatch):
    """Keep every test here off changelog IQ; one that needs a verdict patches it over this."""
    monkeypatch.setattr("ossiq.service.package.prefetch_remote_maintenance", lambda *args: SourceFetch({}))


def pv(
    version: str,
    *,
    is_prerelease: bool = False,
    is_deprecated: bool = False,
    deprecation_message: str | None = None,
) -> PackageVersion:
    return PackageVersion(
        version=version,
        license=None,
        package_url=f"https://example.com/{version}",
        declared_dependencies={},
        published_date_iso="2024-01-01T00:00:00Z",
        is_prerelease=is_prerelease,
        is_deprecated=is_deprecated,
        deprecation_message=deprecation_message,
    )


def make_record(
    name: str = "pkg",
    *,
    installed: str = "1.0.0",
    recommended: str | None = None,
    rung: RecommendationRung | None = None,
    dependency_path: list[str] | None = None,
    version_constraint: str | None = None,
) -> ScanRecord:
    return ScanRecord(
        package_name=name,
        dependency_name=name,
        is_optional_dependency=False,
        installed_version=installed,
        latest_version="2.0.0",
        versions_diff_index=VersionsDifference(installed, "2.0.0", 5, "DIFF_MAJOR"),
        time_lag_days=None,
        releases_lag=None,
        cve=[],
        constraint_info=CONSTRAINT,
        recommended_version=recommended,
        recommended_from_rung=rung,
        dependency_path=dependency_path,
        version_constraint=version_constraint,
        compatibility=CompatibilityFacts(),
    )


def serve(registry: MagicMock, package: Package) -> None:
    """Have the mocked registry return *package* for any name it is asked about."""
    registry.packages_info_batch.side_effect = lambda names: SourceFetch({name: package for name in names})


def make_sources(releases: list[PackageVersion]) -> MagicMock:
    sources = MagicMock()
    sources.private_names = PrivateNames()
    sources.prereleases = Prereleases()
    sources.release_cutoff = None
    sources.policy = Policy()
    sources.gate = GateConfig()
    sources.packages_manager.installer_caps.return_value = {}
    registry = sources.packages_registry
    registry.package_registry = ProjectPackagesRegistry.NPM
    registry.package_versions.return_value = releases
    # Served from the default registry, so no routing makes a package private.
    registry.registry_url = registry.registry_url_for.return_value = "https://registry.test"

    # Real ordering: the solver and clamp both compare versions, and a MagicMock comparator
    # silently orders by object identity.
    def compare(v1: str, v2: str) -> int:
        p1, p2 = Version(v1), Version(v2)
        return -1 if p1 < p2 else (1 if p1 > p2 else 0)

    registry.compare_versions.side_effect = compare
    registry.newest_version.side_effect = lambda candidates: (
        max(list(candidates), key=lambda p: Version(p.version)) if list(candidates) else None
    )
    serve(
        registry,
        Package(
            registry=ProjectPackagesRegistry.NPM,
            name="pkg",
            latest_version="2.0.0",
            next_version=None,
            repo_url=None,
        ),
    )
    registry.fetch_downloads_recent.return_value = None
    return sources


def make_scan(records: list[ScanRecord], transitive: list[ScanRecord] | None = None) -> ScanResult:
    return ScanResult(
        project_name="proj",
        packages_registry="NPM",
        project_path=".",
        production_packages=records,
        optional_packages=[],
        transitive_packages=transitive or [],
        engine_context=EngineContext(),
    )


class TestDirectRecordsAreNotReDecided:
    def test_a_direct_record_the_selector_blanked_stays_blank(self) -> None:
        """The selector withholding a recommendation is a decision, not a gap to fill in."""
        record = make_record(recommended=None, version_constraint="~1.0.0")
        sources = make_sources([pv("1.0.0"), pv("2.0.0")])

        build_installed_detail([record], make_scan([record]), "pkg", sources, Settings())

        assert record.recommended_version is None
        assert record.recommended_from_rung is None

    def test_an_up_to_date_direct_record_is_left_alone(self) -> None:
        record = make_record(installed="2.0.0", recommended=None)
        sources = make_sources([pv("2.0.0")])

        build_installed_detail([record], make_scan([record]), "pkg", sources, Settings())

        assert record.recommended_version is None

    def test_a_direct_record_keeps_the_scan_recommendation(self) -> None:
        """info reports status's number, verbatim - the whole point of not re-running the selector."""
        record = make_record(recommended="1.5.0", rung=RecommendationRung.IN_RANGE)
        sources = make_sources([pv("1.0.0"), pv("1.5.0"), pv("2.0.0")])

        detail = build_installed_detail([record], make_scan([record]), "pkg", sources, Settings())

        assert record.recommended_version == "1.5.0"
        assert record.recommended_from_rung == RecommendationRung.IN_RANGE
        assert detail.insight is not None
        assert detail.insight.recommended_version == "1.5.0"

    def test_the_scans_maintenance_verdict_reaches_the_rules(self) -> None:
        record = make_record(recommended="1.5.0")
        record.maintenance = MaintenanceAssessment(
            posterior={"deprecated": 1.0}, state="deprecated", p_not_maintained=1.0, observations={}
        )
        sources = make_sources([pv("1.0.0"), pv("1.5.0"), pv("2.0.0")])

        detail = build_installed_detail([record], make_scan([record]), "pkg", sources, Settings())

        assert RULE_MAINTENANCE_DEPRECATED in {warning.rule_id for warning in detail.warnings}

    def test_no_prerelease_can_be_surfaced_that_status_would_not_show(self) -> None:
        """The old synthetic versions_since came straight from package_versions(), which is not
        prerelease-filtered the way prefetch_versions_since is."""
        record = make_record(recommended=None)
        sources = make_sources([pv("1.0.0"), pv("3.0.0-rc.1", is_prerelease=True)])

        build_installed_detail([record], make_scan([record]), "pkg", sources, Settings())

        assert record.recommended_version is None


class TestTransitiveRecordsStillGetADisplayValue:
    def test_an_up_to_date_transitive_record_is_solved_for_display(self) -> None:
        """Transitive records are solved with skip_current=True during the scan, so this is the
        display gap the re-solve exists to fill."""
        record = make_record(installed="1.0.0", recommended=None, dependency_path=["parent"])
        sources = make_sources([pv("1.0.0")])
        scan = make_scan([], transitive=[record])

        build_installed_detail([record], scan, "pkg", sources, Settings())

        assert record.recommended_version == "1.0.0"

    def test_the_transitive_solve_does_not_run_the_strategy_selector(self) -> None:
        """The strategy is direct-dependencies-only in v1 (see ScanRecord.strategy_selection), so a
        transitive record must not come back carrying a selector verdict."""
        record = make_record(installed="1.0.0", recommended=None, dependency_path=["parent"])
        sources = make_sources([pv("1.0.0"), pv("2.0.0")])
        scan = make_scan([], transitive=[record])

        build_installed_detail([record], scan, "pkg", sources, Settings())

        assert record.strategy_selection is None


# ---------------------------------------------------------------------------
# The registry's verdict: deprecated / archived / quarantined packages and releases
# ---------------------------------------------------------------------------

LEFT_PAD_NOTE = "use String.prototype.padStart()"


def make_package(
    status: RegistryStatus | None,
    *,
    registry: ProjectPackagesRegistry = ProjectPackagesRegistry.NPM,
    message: str | None = None,
    latest: str = "2.0.0",
    repo_url: str | None = None,
) -> Package:
    return Package(
        registry=registry,
        name="pkg",
        latest_version=latest,
        next_version=None,
        repo_url=repo_url,
        registry_status=status,
        deprecation_message=message,
    )


def rules_for(
    package: Package,
    versions: list[PackageVersion],
    *,
    requested: str | None = None,
    recommended: str | None = None,
) -> dict[str, PackageWarning]:
    insight = build_package_insight(
        package, versions, Settings(), recommended_version=recommended, requested_version=requested
    )
    return {warning.rule_id: warning for warning in evaluate_package_rules(insight, Settings())}


class TestRetiredPackageRules:
    def test_a_deprecated_npm_package_is_a_critical_warning_quoting_the_maintainer(self) -> None:
        warnings = rules_for(make_package(RegistryStatus.DEPRECATED, message=LEFT_PAD_NOTE), [pv("1.0.0"), pv("2.0.0")])

        warning = warnings[RULE_PACKAGE_DEPRECATED]
        assert warning.severity == "critical"
        assert warning.message == f'Deprecated on npm: "{LEFT_PAD_NOTE}" — look for an alternative'

    def test_an_archived_pypi_package_names_pypi_and_has_no_quote_to_make(self) -> None:
        package = make_package(RegistryStatus.ARCHIVED, registry=ProjectPackagesRegistry.PYPI)

        warning = rules_for(package, [pv("1.0.0"), pv("2.0.0")])[RULE_PACKAGE_DEPRECATED]

        assert warning.severity == "critical"
        assert warning.message == "Archived on PyPI — look for an alternative"

    def test_a_quarantined_package_is_critical_and_not_called_deprecated(self) -> None:
        package = make_package(RegistryStatus.QUARANTINED, registry=ProjectPackagesRegistry.PYPI)

        warnings = rules_for(package, [pv("1.0.0"), pv("2.0.0")])

        assert RULE_PACKAGE_DEPRECATED not in warnings
        assert warnings[RULE_PACKAGE_QUARANTINED].severity == "critical"
        assert "Quarantined on PyPI" in warnings[RULE_PACKAGE_QUARANTINED].message

    @pytest.mark.parametrize("status", [RegistryStatus.ACTIVE, None])
    def test_an_active_or_unjudged_package_raises_none_of_them(self, status: RegistryStatus | None) -> None:
        warnings = rules_for(make_package(status), [pv("1.0.0"), pv("2.0.0")])

        assert not {RULE_PACKAGE_DEPRECATED, RULE_PACKAGE_QUARANTINED, RULE_VERSION_DEPRECATED} & warnings.keys()

    def test_the_registrys_own_words_are_carried_verbatim_for_the_renderer_to_escape(self) -> None:
        warning = rules_for(make_package(RegistryStatus.DEPRECATED, message="see [docs] now"), [pv("1.0.0")])[
            RULE_PACKAGE_DEPRECATED
        ]

        assert '"see [docs] now"' in warning.message


class TestRequestedReleaseRule:
    VERSIONS = [pv("1.0.0"), pv("2.0.0", is_deprecated=True, deprecation_message="update to 3"), pv("3.0.0")]

    def test_a_deprecated_release_asked_for_by_name_is_critical_and_points_at_the_recommendation(self) -> None:
        warnings = rules_for(
            make_package(RegistryStatus.ACTIVE, latest="3.0.0"), self.VERSIONS, requested="2.0.0", recommended="3.0.0"
        )

        warning = warnings[RULE_VERSION_DEPRECATED]
        assert warning.severity == "critical"
        assert warning.message == 'Version 2.0.0 is deprecated on npm: "update to 3" — use 3.0.0 instead'

    def test_no_pointer_when_the_recommendation_is_the_release_itself(self) -> None:
        warning = rules_for(make_package(RegistryStatus.ACTIVE), self.VERSIONS, requested="2.0.0", recommended="2.0.0")[
            RULE_VERSION_DEPRECATED
        ]

        assert "instead" not in warning.message

    def test_a_release_that_is_not_deprecated_raises_nothing(self) -> None:
        warnings = rules_for(make_package(RegistryStatus.ACTIVE), self.VERSIONS, requested="3.0.0", recommended="3.0.0")

        assert RULE_VERSION_DEPRECATED not in warnings

    def test_a_release_that_does_not_exist_raises_nothing(self) -> None:
        warnings = rules_for(make_package(RegistryStatus.ACTIVE), self.VERSIONS, requested="9.9.9", recommended="3.0.0")

        assert RULE_VERSION_DEPRECATED not in warnings

    def test_without_a_request_the_releases_are_not_judged(self) -> None:
        warnings = rules_for(make_package(RegistryStatus.ACTIVE), self.VERSIONS, recommended="3.0.0")

        assert RULE_VERSION_DEPRECATED not in warnings

    def test_it_is_redundant_once_the_whole_package_is_retired(self) -> None:
        warnings = rules_for(
            make_package(RegistryStatus.DEPRECATED, message=LEFT_PAD_NOTE),
            [pv("2.0.0", is_deprecated=True)],
            requested="2.0.0",
            recommended="2.0.0",
        )

        assert RULE_PACKAGE_DEPRECATED in warnings
        assert RULE_VERSION_DEPRECATED not in warnings


class TestRegistryStatusNote:
    @pytest.mark.parametrize("status", [None, RegistryStatus.ACTIVE])
    def test_nothing_to_state_for_an_active_or_unjudged_package(self, status: RegistryStatus | None) -> None:
        assert registry_status_note(status, ProjectPackagesRegistry.NPM, "ignored") is None

    def test_names_the_registry_and_quotes_the_message(self) -> None:
        note = registry_status_note(RegistryStatus.DEPRECATED, ProjectPackagesRegistry.NPM, LEFT_PAD_NOTE)

        assert note == f'deprecated on npm: "{LEFT_PAD_NOTE}"'

    def test_omits_the_quote_when_there_is_no_message(self) -> None:
        assert registry_status_note(RegistryStatus.ARCHIVED, ProjectPackagesRegistry.PYPI, None) == "archived on PyPI"

    def test_omits_the_registry_when_the_caller_does_not_know_it(self) -> None:
        assert registry_status_note(RegistryStatus.DEPRECATED, None, "moved") == 'deprecated: "moved"'


@pytest.fixture(autouse=True)
def no_similarity_lookup():
    """Keep every test off changelog IQ; the look-alike tests below supply an answer."""
    with patch("ossiq.service.package.fetch_package_batch", return_value=SourceFetch({})) as fetch:
        yield fetch


def prospective_sources(package: Package, releases: list[PackageVersion]) -> MagicMock:
    sources = make_sources(releases)
    serve(sources.packages_registry, package)
    sources.cve_database.get_package_advisories.return_value = SourceFetch({})
    sources.epss_score_database.get_epss_batch.return_value = SourceFetch({})
    return sources


def recommended_of(detail: PackageDetailResult) -> str | None:
    assert detail.insight is not None
    return detail.insight.recommended_version


class TestProspectiveAddOfARetiredPackage:
    """`fetch_prospective_detail`, which `ossiq add` and `ossiq_evaluate_dependency` both run."""

    def test_left_pad_is_blocked_with_the_npm_message(self) -> None:
        # Every release deprecated, as on npm: the old soft penalty is the same for all of them.
        releases = [pv(v, is_deprecated=True, deprecation_message=LEFT_PAD_NOTE) for v in ("1.0.0", "1.1.0", "1.3.0")]
        package = make_package(RegistryStatus.DEPRECATED, message=LEFT_PAD_NOTE, latest="1.3.0")

        detail = fetch_prospective_detail("pkg", prospective_sources(package, releases), Settings())

        critical = [w for w in detail.warnings if w.severity == "critical"]
        assert [w.rule_id for w in critical] == [RULE_PACKAGE_DEPRECATED]
        assert LEFT_PAD_NOTE in critical[0].message
        # Nothing clean to prefer, so a forced add gets the usual pick rather than none.
        assert recommended_of(detail) == "1.3.0"

    def test_a_deprecated_release_is_never_recommended_for_a_live_package(self) -> None:
        # Three deprecated releases above one clean one: the solver's penalty alone is 10k against a
        # 5k-per-rank preference, so 4.0.0 still wins unless deprecated releases are not candidates.
        releases = [pv("1.0.0")] + [pv(f"{major}.0.0", is_deprecated=True) for major in (2, 3, 4)]
        package = make_package(RegistryStatus.ACTIVE, latest="4.0.0")

        detail = fetch_prospective_detail("pkg", prospective_sources(package, releases), Settings())

        assert recommended_of(detail) == "1.0.0"
        assert not [w for w in detail.warnings if w.severity == "critical"]

    def test_the_requested_release_reaches_the_rule(self) -> None:
        releases = [pv("1.0.0"), pv("2.0.0", is_deprecated=True, deprecation_message="update to 3"), pv("3.0.0")]
        package = make_package(RegistryStatus.ACTIVE, latest="3.0.0")

        detail = fetch_prospective_detail(
            "pkg", prospective_sources(package, releases), Settings(), requested_version="2.0.0"
        )

        assert recommended_of(detail) == "3.0.0"
        warning = next(w for w in detail.warnings if w.rule_id == RULE_VERSION_DEPRECATED)
        assert warning.message == 'Version 2.0.0 is deprecated on npm: "update to 3" — use 3.0.0 instead'

    def test_asking_for_nothing_in_particular_judges_only_the_package(self) -> None:
        releases = [pv("1.0.0"), pv("2.0.0", is_deprecated=True)]
        package = make_package(RegistryStatus.ACTIVE, latest="2.0.0")

        detail = fetch_prospective_detail("pkg", prospective_sources(package, releases), Settings())

        assert RULE_VERSION_DEPRECATED not in {w.rule_id for w in detail.warnings}


def tiered(version: str, tier: TrustTier | None, published: str, *, is_prerelease: bool = False) -> PackageVersion:
    return dataclasses.replace(
        pv(version, is_prerelease=is_prerelease), trust_tier=tier, published_date_iso=f"{published}T00:00:00Z"
    )


NO_DOWNGRADE = Policy(no_downgrade=True)
DROPPED_PROVENANCE = [
    tiered("1.0.0", TrustTier.TRUSTED_PUBLISHER, "2024-01-01"),
    tiered("1.1.0", TrustTier.TRUSTED_PUBLISHER, "2024-02-01"),
    tiered("1.2.0", TrustTier.NONE, "2024-03-01"),
]


class TestProspectiveAddUnderACap:
    """A package manager cap (`[tool.uv] constraint-dependencies`) binds a package before it is declared."""

    def test_the_recommendation_stays_under_the_cap(self) -> None:
        sources = prospective_sources(make_package(None, latest="2.0.0"), [pv("1.0.0"), pv("1.5.0"), pv("2.0.0")])
        sources.packages_manager.installer_caps.return_value = {"pkg": "<2"}

        assert recommended_of(fetch_prospective_detail("pkg", sources, Settings())) == "1.5.0"

    def test_the_latest_is_no_fallback_when_the_cap_rules_it_out(self) -> None:
        """With nothing under the cap, `add` passes no version and the installer picks under it itself."""
        sources = prospective_sources(make_package(None, latest="2.0.0"), [pv("2.0.0")])
        sources.packages_manager.installer_caps.return_value = {"pkg": "<2"}

        assert recommended_of(fetch_prospective_detail("pkg", sources, Settings())) is None


class TestProspectiveAddOfAPrivatePackage:
    """`ossiq add pkg` for a name the project keeps off public services sends it to none of them."""

    @staticmethod
    def fetch(private: PrivateNames) -> tuple[MagicMock, PackageDetailResult]:
        package = make_package(None, latest="2.0.0")
        package.package_url = "https://www.npmjs.com/package/pkg/"
        sources = prospective_sources(package, [pv("1.0.0"), pv("2.0.0")])
        sources.private_names = private
        return sources, fetch_prospective_detail("pkg", sources, Settings())

    def test_it_is_not_looked_up_for_downloads_or_advisories_and_has_no_registry_page(self) -> None:
        sources, detail = self.fetch(PrivateNames(patterns=("pkg",)))

        sources.packages_registry.fetch_downloads_recent.assert_not_called()
        sources.cve_database.get_package_advisories.assert_not_called()
        assert detail.prospective_package is not None
        assert detail.prospective_package.package_url is None

    def test_it_warns_that_its_advisories_were_not_checked(self) -> None:
        # Otherwise zero CVEs reads as clean, to `add --format agent` most of all.
        _, detail = self.fetch(PrivateNames(patterns=("pkg",)))

        warning = next(w for w in detail.warnings if w.rule_id == RULE_PRIVATE_NOT_CHECKED)
        assert "pkg" in warning.message

    def test_a_service_the_project_shares_with_is_asked_again(self) -> None:
        shared = frozenset({EgressService.DOWNLOADS, EgressService.OSV})

        sources, detail = self.fetch(PrivateNames(patterns=("pkg",), shared_with=shared))

        sources.packages_registry.fetch_downloads_recent.assert_called_once_with("pkg")
        sources.cve_database.get_package_advisories.assert_called_once()
        assert RULE_PRIVATE_NOT_CHECKED not in [w.rule_id for w in detail.warnings]

    def test_a_public_package_is_asked_everywhere(self) -> None:
        sources, detail = self.fetch(PrivateNames(patterns=("other",)))

        sources.packages_registry.fetch_downloads_recent.assert_called_once_with("pkg")
        sources.cve_database.get_package_advisories.assert_called_once()
        assert detail.prospective_package is not None
        assert detail.prospective_package.package_url == "https://www.npmjs.com/package/pkg/"


def test_a_prospective_package_the_registry_refuses_names_the_unset_token() -> None:
    """`ossiq add @acme/new` with ACME_TOKEN unset says so, as a scan does, instead of blaming the network."""
    sources = make_sources([])
    registry = sources.packages_registry
    registry.packages_info_batch.side_effect = None
    registry.packages_info_batch.return_value = SourceFetch({}, failed={"@acme/new": DegradeReason.UNAUTHORIZED})
    registry.registry_url_for.return_value = "https://npm.acme.test"
    registry.registry_credential_for.return_value = RegistryCredential(
        "`//npm.acme.test/:_authToken` in the project .npmrc", missing_variable="ACME_TOKEN"
    )

    with pytest.raises(RegistryAuthError) as raised:
        fetch_prospective_detail("@acme/new", sources, Settings())

    assert "ACME_TOKEN" in (raised.value.hint or "")


class TestProspectiveAddAgainstAdvisories:
    """The gate judges the release it would install by every advisory of the package."""

    def fetch(self, *advisories, status=DataSourceStatus.OK, requested=None, gate=None):
        releases = [pv("1.0.0"), pv("1.1.0")]
        sources = prospective_sources(make_package(RegistryStatus.ACTIVE, latest="1.1.0"), releases)
        sources.gate = gate or GateConfig()
        data = {"pkg": set(advisories)}
        sources.cve_database.get_package_advisories.return_value = SourceFetch(data, status)
        return fetch_prospective_detail("pkg", sources, Settings(), requested_version=requested)

    def advisory(self, advisory_id: str, *versions: str) -> CVE:
        return CVE(
            id=advisory_id,
            cve_ids=(),
            source=CveDatabase.OSV,
            package_name="pkg",
            package_registry=ProjectPackagesRegistry.NPM,
            summary="bad",
            severity=Severity.CRITICAL,
            affected_versions=versions,
            affected_ranges=(),
            published=None,
            link="https://example.test",
        )

    def rules(self, detail):
        return [w.rule_id for w in detail.warnings]

    def test_one_malicious_release_is_passed_over(self) -> None:
        detail = self.fetch(self.advisory("MAL-1", "1.1.0"))

        assert recommended_of(detail) == "1.0.0"
        assert RULE_MALWARE not in self.rules(detail)

    def test_asking_for_it_is_a_stop_that_gate_allow_cannot_lift(self) -> None:
        detail = self.fetch(self.advisory("MAL-1", "1.1.0"), requested="1.1.0", gate=GateConfig(allow=("pkg",)))

        warning = next(w for w in detail.warnings if w.rule_id == RULE_MALWARE)
        assert warning.severity == "critical"
        assert "MAL-1" in warning.message

    def test_a_wholly_malicious_package_is_a_stop(self) -> None:
        detail = self.fetch(self.advisory("MAL-1", "1.0.0", "1.1.0"))

        assert RULE_MALWARE in self.rules(detail)

    def test_an_advisory_too_unlikely_to_be_exploited_does_not_push_back_to_an_old_major(self) -> None:
        releases = [pv("1.0.0"), pv("2.0.0"), pv("3.0.0")]
        sources = prospective_sources(make_package(RegistryStatus.ACTIVE, latest="3.0.0"), releases)
        data = {"pkg": {self.advisory("GHSA-low", "2.0.0", "3.0.0")}}
        sources.cve_database.get_package_advisories.return_value = SourceFetch(data)
        sources.epss_score_database.get_epss_batch.return_value = SourceFetch({"GHSA-low": 0.001})

        assert recommended_of(fetch_prospective_detail("pkg", sources, Settings())) == "3.0.0"

    @pytest.mark.parametrize(
        ("affected", "requested", "fetched"),
        [("1.1.0", "1.1.0", False), ("1.1.0", "1.1.0", True), ("1.0.0", None, False)],
        ids=["asked for, known from the scan", "asked for, fetched now", "installed"],
    )
    def test_malware_on_an_installed_package_is_a_stop(self, affected, requested, fetched) -> None:
        record = make_record()
        sources = make_sources([pv("1.0.0"), pv("1.1.0")])
        malware = self.advisory("MAL-1", affected)
        sources.packages_registry.package_info.return_value = make_package(RegistryStatus.ACTIVE, latest="1.1.0")
        if requested is None:
            record.cve = [malware]
        elif not fetched:
            record.package_advisories = [malware]
        sources.cve_database.get_package_advisories.return_value = SourceFetch({"pkg": {malware}} if fetched else {})

        detail = build_installed_detail(
            [record], make_scan([record]), "pkg", sources, Settings(), requested_version=requested
        )
        decision = build_add_decide(detail, requested)

        assert decision["next_action"] == "do not install"
        assert any("MAL-1" in reason and f"version {affected}" in reason.lower() for reason in decision["reasons"])

    def test_an_unreachable_osv_is_said(self) -> None:
        detail = self.fetch(status=DataSourceStatus.UNREACHABLE)

        assert RULE_ADVISORIES_NOT_CHECKED in self.rules(detail)


class TestProspectiveAddUnderAPolicy:
    """`ossiq add` and the MCP dependency check judge a package that is not installed under the user's policy."""

    def fetch(self, releases, policy=NO_DOWNGRADE, *, requested=None, repo_url=None):
        package = make_package(RegistryStatus.ACTIVE, latest=releases[-1].version, repo_url=repo_url)
        sources = prospective_sources(package, releases)
        sources.policy = policy
        return fetch_prospective_detail("pkg", sources, Settings(), requested_version=requested)

    def test_the_recommendation_skips_a_release_that_dropped_provenance(self) -> None:
        detail = self.fetch(DROPPED_PROVENANCE)

        assert recommended_of(detail) == "1.1.0"
        assert not [w for w in detail.warnings if w.severity == "critical"]

    def test_asking_for_the_release_that_dropped_provenance_is_a_stop(self) -> None:
        detail = self.fetch(DROPPED_PROVENANCE, requested="1.2.0")

        warning = next(w for w in detail.warnings if w.rule_id == RULE_POLICY_VIOLATION)
        assert warning.severity == "critical"
        assert warning.message.startswith("Version 1.2.0 breaks your supply-chain policy: trust downgrade")

    def test_when_nothing_clean_is_left_the_fallback_release_is_stopped(self) -> None:
        releases = [tiered("1.0.0", TrustTier.NONE, "2024-01-01"), tiered("1.1.0", TrustTier.NONE, "2024-02-01")]
        policy = Policy(min_build=TrustTier.PROVENANCE)

        detail = self.fetch(releases, policy)

        critical = [w for w in detail.warnings if w.severity == "critical"]
        assert [w.rule_id for w in critical] == [RULE_POLICY_VIOLATION]
        assert "below the required provenance" in critical[0].message

    def test_a_release_numbered_like_the_solvers_stand_in_is_not_mistaken_for_an_install(self) -> None:
        # left-pad really has a 0.0.0, and the solver is told "0.0.0" is installed.
        releases = [tiered("0.0.0", TrustTier.NONE, "2024-01-01"), tiered("1.0.0", TrustTier.NONE, "2024-02-01")]
        policy = Policy(min_build=TrustTier.PROVENANCE)

        detail = self.fetch(releases, policy)

        assert recommended_of(detail) == "1.0.0"
        warning = next(w for w in detail.warnings if w.rule_id == RULE_POLICY_VIOLATION)
        assert warning.message.startswith("Version 1.0.0 breaks")

    def test_every_reason_is_in_the_one_warning(self) -> None:
        policy = Policy(no_downgrade=True, min_build=TrustTier.PROVENANCE)

        detail = self.fetch(DROPPED_PROVENANCE, policy, requested="1.2.0")

        warnings = [w for w in detail.warnings if w.rule_id == RULE_POLICY_VIOLATION]
        assert len(warnings) == 1
        assert "trust downgrade" in warnings[0].message and "below the required provenance" in warnings[0].message

    def test_without_a_policy_nothing_is_judged(self) -> None:
        detail = self.fetch(DROPPED_PROVENANCE, Policy(), requested="1.2.0")

        assert RULE_POLICY_VIOLATION not in {w.rule_id for w in detail.warnings}
        assert recommended_of(detail) == "1.2.0"

    def test_a_waived_release_is_not_stopped(self) -> None:
        waiver = PolicyException(package="pkg", reason="test", versions=("1.2.0",), rules=frozenset({PolicyRule.BUILD}))
        policy = Policy(no_downgrade=True, exceptions=(waiver,))

        detail = self.fetch(DROPPED_PROVENANCE, policy, requested="1.2.0")

        assert RULE_POLICY_VIOLATION not in {w.rule_id for w in detail.warnings}

    def test_the_agent_decision_is_do_not_install(self) -> None:
        detail = self.fetch(DROPPED_PROVENANCE, requested="1.2.0")

        assert build_add_decide(detail, "1.2.0")["next_action"] == "do not install"

    def test_a_weak_repository_stops_the_add(self) -> None:
        policy = Policy(min_source=SourceLevel.PROTECTED_HISTORY)
        releases = [tiered("1.0.0", TrustTier.NONE, "2024-01-01")]

        with patch("ossiq.service.package.fetch_source_level", return_value=SourceLevel.VERSION_CONTROLLED):
            detail = self.fetch(releases, policy, repo_url="https://github.com/org/pkg")

        warning = next(w for w in detail.warnings if w.rule_id == RULE_POLICY_VIOLATION)
        assert "source repository is version-controlled, below the required protected-history" in warning.message

    def test_a_repository_that_could_not_be_read_does_not_stop_the_add(self) -> None:
        policy = Policy(min_source=SourceLevel.PROTECTED_HISTORY)
        releases = [tiered("1.0.0", TrustTier.NONE, "2024-01-01")]

        with patch("ossiq.service.package.fetch_source_level", return_value=None):
            detail = self.fetch(releases, policy, repo_url="https://github.com/org/pkg")

        assert RULE_POLICY_VIOLATION not in {w.rule_id for w in detail.warnings}

    def test_the_repository_is_not_asked_about_without_a_source_policy(self) -> None:
        with patch("ossiq.service.package.fetch_source_level") as fetch_level:
            self.fetch(DROPPED_PROVENANCE, repo_url="https://github.com/org/pkg")

        fetch_level.assert_not_called()


class TestIsInstalled:
    @staticmethod
    def dep(name: str, *children: Dependency, optional: tuple[Dependency, ...] = (), canonical: str | None = None):
        return Dependency(
            name=name,
            version_installed="1.0.0",
            canonical_name=canonical or name,
            dependencies={child.name: child for child in children},
            optional_dependencies={child.name: child for child in optional},
        )

    @pytest.mark.parametrize(
        ("needle", "expected"),
        [
            ("direct", True),
            ("Direct", True),
            ("transitive", True),
            ("dev-tool", True),
            ("chalk-legacy", True),
            ("chalk", True),
            ("left-pad", False),
        ],
    )
    def test_it_finds_what_the_lockfile_installs_and_nothing_else(self, needle, expected) -> None:
        tree = self.dep(
            "root",
            self.dep("direct", self.dep("transitive")),
            self.dep("chalk-legacy", canonical="chalk"),
            optional=(self.dep("dev-tool"),),
        )

        assert is_installed(MagicMock(dependency_tree=tree), needle) is expected


class TestParsePackageSpec:
    @pytest.mark.parametrize(
        ("spec", "expected"),
        [
            ("left-pad", ("left-pad", None)),
            ("left-pad@^1.2", ("left-pad", "^1.2")),
            ("@scope/pkg", ("@scope/pkg", None)),
            ("@scope/pkg@^2", ("@scope/pkg", "^2")),
            ("requests@>=2,<3", ("requests", ">=2,<3")),
            ("pkg@", ("pkg", None)),
        ],
    )
    def test_the_range_starts_at_the_last_at_sign_past_the_first_character(self, spec, expected) -> None:
        assert parse_package_spec(spec) == expected


class TestMaintenanceAndLookalikeRules:
    @staticmethod
    def rules(**insight_kwargs) -> dict[str, PackageWarning]:
        package = make_package(insight_kwargs.pop("status", RegistryStatus.ACTIVE))
        insight = build_package_insight(package, [pv("1.0.0"), pv("2.0.0")], Settings(), **insight_kwargs)
        return {warning.rule_id: warning for warning in evaluate_package_rules(insight, Settings())}

    @pytest.mark.parametrize(
        ("state", "rule", "severity"),
        [
            ("deprecated", RULE_MAINTENANCE_DEPRECATED, "critical"),
            ("abandoned", RULE_MAINTENANCE_ABANDONED, "warning"),
            ("winding_down", RULE_MAINTENANCE_WINDING_DOWN, "warning"),
        ],
    )
    def test_only_a_deprecated_verdict_blocks(self, state, rule, severity) -> None:
        assert self.rules(maintenance_state=state)[rule].severity == severity

    def test_a_maintained_or_unmeasured_package_raises_no_maintenance_rule(self) -> None:
        for state in ("maintained", None):
            assert not {r for r in self.rules(maintenance_state=state) if r.startswith("MAINTENANCE_")}

    def test_a_retired_package_is_not_blamed_twice(self) -> None:
        rules = self.rules(maintenance_state="deprecated", status=RegistryStatus.DEPRECATED)

        assert RULE_PACKAGE_DEPRECATED in rules
        assert RULE_MAINTENANCE_DEPRECATED not in rules

    def test_a_lookalike_warns_and_names_the_package_it_resembles(self) -> None:
        warning = self.rules(lookalike_of="react")[RULE_LOOKALIKE]

        assert warning.severity == "warning"
        assert "'react'" in warning.message


class TestGateSettings:
    """`gate:` in `.ossiq.yaml` moves a rule's severity or drops it; a missing name is out of its reach."""

    @staticmethod
    def rules(gate: GateConfig, *, status=RegistryStatus.ACTIVE, **insight_kwargs) -> dict[str, str]:
        insight = build_package_insight(make_package(status), [pv("1.0.0"), pv("2.0.0")], Settings(), **insight_kwargs)
        warnings = evaluate_package_rules(insight, Settings(), name="pkg", gate=gate)
        return {warning.rule_id: warning.severity for warning in warnings}

    def test_block_and_warn_move_a_rule_both_ways(self) -> None:
        gate = GateConfig(block=frozenset({"lookalike"}), warn=frozenset({"deprecated"}))

        rules = self.rules(gate, lookalike_of="react", maintenance_state="deprecated")

        assert rules == {RULE_LOOKALIKE: "critical", RULE_MAINTENANCE_DEPRECATED: "warning"}

    def test_allow_lifts_health_signals_and_a_registry_deprecation(self) -> None:
        gate = GateConfig(allow=("p*",))

        assert self.rules(gate, status=RegistryStatus.DEPRECATED, lookalike_of="react") == {}

    def test_allow_never_lifts_a_quarantine(self) -> None:
        rules = self.rules(GateConfig(allow=("pkg",)), status=RegistryStatus.QUARANTINED)

        assert rules == {RULE_PACKAGE_QUARANTINED: "critical"}

    def test_deny_blocks_even_a_name_that_allow_matches(self) -> None:
        assert self.rules(GateConfig(allow=("pkg",), deny=("PKG",))) == {RULE_GATE_DENIED: "critical"}

    def test_a_name_no_glob_matches_is_judged_as_before(self) -> None:
        gate = GateConfig(allow=("other",), deny=("@scope/*",))

        assert self.rules(gate, lookalike_of="react") == {RULE_LOOKALIKE: "warning"}

    def test_a_name_the_registry_does_not_have_stays_blocked_when_allowed(self) -> None:
        sources = prospective_sources(make_package(None), [pv("1.0.0")])
        sources.gate = GateConfig(allow=("*",))
        sources.packages_registry.packages_info_batch.side_effect = PackageNotOnRegistry("pkg")

        detail = fetch_prospective_detail("pkg", sources, Settings())

        assert [warning.rule_id for warning in detail.warnings] == [RULE_NOT_FOUND]


class TestProspectiveCheck:
    """What `ossiq check` adds to `fetch_prospective_detail`: a range, a missing name, a maintenance verdict."""

    RELEASES = [pv("1.0.0"), pv("1.5.0"), pv("2.0.0")]

    def test_a_range_stands_in_for_latest_and_bounds_the_pick(self) -> None:
        sources = prospective_sources(make_package(None, latest="2.0.0"), self.RELEASES)

        detail = fetch_prospective_detail("pkg", sources, Settings(), version_range="^1")

        assert detail.insight is not None
        assert (detail.insight.latest_version, recommended_of(detail)) == ("1.5.0", "1.5.0")

    def test_a_range_no_release_satisfies_is_an_error_not_a_verdict(self) -> None:
        sources = prospective_sources(make_package(None, latest="2.0.0"), self.RELEASES)

        with pytest.raises(UnknownPackageVersion):
            fetch_prospective_detail("pkg", sources, Settings(), version_range="^9")

    @pytest.mark.parametrize("tag", ["next", "beta"])
    def test_a_dist_tag_is_refused_rather_than_read_as_any_release(self, tag: str) -> None:
        sources = prospective_sources(make_package(None, latest="2.0.0"), self.RELEASES)

        with pytest.raises(UnknownPackageVersion, match="not a version range"):
            fetch_prospective_detail("pkg", sources, Settings(), version_range=tag)

    def test_latest_is_the_one_dist_tag_read(self) -> None:
        sources = prospective_sources(make_package(None, latest="2.0.0"), self.RELEASES)

        assert recommended_of(fetch_prospective_detail("pkg", sources, Settings(), version_range="latest")) == "2.0.0"

    def test_a_range_and_a_cap_both_bind(self) -> None:
        # Caps exist only for PyPI (uv, pip), where a comma joins specifiers into one set.
        sources = prospective_sources(
            make_package(None, registry=ProjectPackagesRegistry.PYPI, latest="2.0.0"), self.RELEASES
        )
        sources.packages_registry.package_registry = ProjectPackagesRegistry.PYPI
        sources.packages_manager.installer_caps.return_value = {"pkg": "<1.5.0"}

        assert recommended_of(fetch_prospective_detail("pkg", sources, Settings(), version_range=">=1")) == "1.0.0"

    def test_a_name_the_registry_does_not_have_is_a_critical_warning_and_no_insight(self) -> None:
        sources = prospective_sources(make_package(None), [])
        sources.packages_registry.packages_info_batch.side_effect = lambda names: SourceFetch(
            {}, DataSourceStatus.UNREACHABLE, failed={name: DegradeReason.NOT_FOUND for name in names}
        )

        detail = fetch_prospective_detail("pkg", sources, Settings())

        assert detail.insight is None
        assert [(w.rule_id, w.severity) for w in detail.warnings] == [(RULE_NOT_FOUND, "critical")]
        assert "Not found on npm" in detail.warnings[0].message

    def test_an_unreachable_registry_is_still_an_error(self) -> None:
        sources = prospective_sources(make_package(None), [])
        sources.packages_registry.packages_info_batch.side_effect = lambda names: SourceFetch(
            {}, DataSourceStatus.UNREACHABLE, failed={name: DegradeReason.UNAVAILABLE for name in names}
        )

        with pytest.raises(UnableLoadPackage) as error:
            fetch_prospective_detail("pkg", sources, Settings())

        assert not isinstance(error.value, PackageNotOnRegistry)

    @staticmethod
    def maintained_by(state: str | None) -> MagicMock:
        verdict = MagicMock()
        verdict.maintenance.state = state
        return MagicMock(data={"pkg": verdict} if state else {})

    def test_the_maintenance_verdict_of_a_package_on_any_host_reaches_the_rules(self) -> None:
        sources = prospective_sources(make_package(None, repo_url="https://codeberg.org/o/pkg"), self.RELEASES)

        with patch("ossiq.service.package.prefetch_remote_maintenance", return_value=self.maintained_by("deprecated")):
            detail = fetch_prospective_detail("pkg", sources, Settings())

        assert RULE_MAINTENANCE_DEPRECATED in {w.rule_id for w in detail.warnings}

    @pytest.mark.parametrize(
        ("repo_url", "settings", "private"),
        [
            ("https://github.com/o/pkg", Settings(cutoff_date="2026-01-01"), PrivateNames()),
            ("https://github.com/o/pkg", Settings(), PrivateNames(patterns=("pkg",))),
        ],
        ids=["cutoff date", "name kept private"],
    )
    def test_changelog_iq_is_not_asked_when_it_should_not_be(self, repo_url, settings, private) -> None:
        sources = prospective_sources(make_package(None, repo_url=repo_url), self.RELEASES)
        sources.private_names = private

        with patch("ossiq.service.package.prefetch_remote_maintenance") as asked:
            fetch_prospective_detail("pkg", sources, settings)

        asked.assert_not_called()

    def test_a_failed_maintenance_fetch_is_no_verdict(self) -> None:
        sources = prospective_sources(make_package(None, repo_url="https://github.com/o/pkg"), self.RELEASES)

        with patch("ossiq.service.package.prefetch_remote_maintenance", return_value=self.maintained_by(None)):
            detail = fetch_prospective_detail("pkg", sources, Settings())

        assert detail.insight is not None and detail.insight.maintenance_state is None


class TestProspectiveLookalike:
    """`fetch_prospective_detail` takes the look-alike warning from changelog IQ's `similar` answer."""

    RELEASES = [pv("1.0.0"), pv("2.0.0")]

    def detail(self, settings: Settings | None = None, private: PrivateNames | None = None) -> PackageDetailResult:
        sources = prospective_sources(make_package(None), self.RELEASES)
        sources.private_names = private or PrivateNames()
        return fetch_prospective_detail("pkg", sources, settings or Settings())

    def test_a_similar_verdict_warns_and_names_the_package(self, no_similarity_lookup) -> None:
        answer = {"verdict": "similar", "matches": [{"package": "react"}]}
        no_similarity_lookup.return_value = SourceFetch({"pkg": answer})

        warnings = {w.rule_id: w for w in self.detail().warnings}

        assert warnings[RULE_LOOKALIKE].severity == "warning"
        assert "'react'" in warnings[RULE_LOOKALIKE].message

    def test_changelog_iq_is_asked_without_waiting(self, no_similarity_lookup) -> None:
        self.detail()

        # A 429 from `similar` is a rate limit, never an answer being prepared: the gate must not hang on it.
        assert no_similarity_lookup.call_args.kwargs["budget"] == 0.0

    @pytest.mark.parametrize(
        "answer",
        [
            None,
            {"verdict": "none", "matches": []},
            {"verdict": "similar", "matches": []},
            {"verdict": "similar", "matches": ["react"]},
            {"verdict": "similar", "matches": [{"package": 7}]},
        ],
        ids=["no answer", "none", "no matches", "match not an object", "match not a name"],
    )
    def test_no_usable_match_raises_no_warning(self, no_similarity_lookup, answer) -> None:
        no_similarity_lookup.return_value = SourceFetch({} if answer is None else {"pkg": answer})

        assert RULE_LOOKALIKE not in {w.rule_id for w in self.detail().warnings}

    def test_changelog_iq_is_not_asked_about_a_private_name(self, no_similarity_lookup) -> None:
        self.detail(private=PrivateNames(patterns=("pkg",)))

        no_similarity_lookup.assert_not_called()
