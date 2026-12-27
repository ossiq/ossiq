"""Tests for the deep-dive of a package that is not installed yet."""

import dataclasses
from datetime import UTC, datetime
from unittest.mock import MagicMock, patch

import pytest

from ossiq.domain.common import CveDatabase, ProjectPackagesRegistry, RegistryCredential, RegistryStatus
from ossiq.domain.cve import CVE, Severity
from ossiq.domain.diagnostics import DataSourceStatus, DegradeReason, SourceFetch
from ossiq.domain.exceptions import PackageNotOnRegistry, RegistryAuthError, UnableLoadPackage, UnknownPackageVersion
from ossiq.domain.gate import GateConfig
from ossiq.domain.policy import Policy, PolicyException, PolicyRule
from ossiq.domain.privacy import EgressService, PrivateNames
from ossiq.domain.provenance import SourceLevel, TrustTier
from ossiq.domain.version import PackageVersion
from ossiq.service.agent.install import build_add_decide
from ossiq.service.package.installed import build_installed_detail
from ossiq.service.package.models import PackageDetailResult
from ossiq.service.package.prospective import fetch_prospective_detail, parse_package_spec
from ossiq.service.package.rules import (
    RULE_ADVISORIES_NOT_CHECKED,
    RULE_LOOKALIKE,
    RULE_MAINTENANCE_DEPRECATED,
    RULE_MALWARE,
    RULE_NOT_FOUND,
    RULE_PACKAGE_DEPRECATED,
    RULE_POLICY_VIOLATION,
    RULE_PRIVATE_NOT_CHECKED,
    RULE_VERSION_DEPRECATED,
)
from ossiq.settings import Settings
from tests.service.package.helpers import (
    LEFT_PAD_NOTE,
    make_package,
    make_record,
    make_scan,
    make_sources,
    prospective_sources,
    pv,
)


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

    def test_every_refused_release_is_on_the_detail(self) -> None:
        assert set(self.fetch(DROPPED_PROVENANCE).policy_blocks) == {"1.2.0"}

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

    @pytest.mark.parametrize(
        ("waived", "expected"),
        [((), "1.0.0"), (("1.1.0",), "1.1.0"), (("1.0.9",), "1.0.0")],
        ids=["no exception", "this release", "another release"],
    )
    def test_a_cooldown_exception_lets_add_pick_the_fresh_release(self, waived, expected) -> None:
        rules = frozenset({PolicyRule.COOLDOWN})
        exceptions = (PolicyException(package="pkg", reason="test", versions=waived, rules=rules),) if waived else ()
        today = datetime.now(UTC).date().isoformat()
        releases = [tiered("1.0.0", TrustTier.NONE, "2024-01-01"), tiered("1.1.0", TrustTier.NONE, today)]

        assert recommended_of(self.fetch(releases, Policy(exceptions=exceptions))) == expected

    def test_the_agent_decision_is_do_not_install(self) -> None:
        detail = self.fetch(DROPPED_PROVENANCE, requested="1.2.0")

        assert build_add_decide(detail, "1.2.0")["next_action"] == "do not install"

    def test_a_weak_repository_stops_the_add(self) -> None:
        policy = Policy(min_source=SourceLevel.PROTECTED_HISTORY)
        releases = [tiered("1.0.0", TrustTier.NONE, "2024-01-01")]

        with patch("ossiq.service.package.prospective.fetch_source_level", return_value=SourceLevel.VERSION_CONTROLLED):
            detail = self.fetch(releases, policy, repo_url="https://github.com/org/pkg")

        warning = next(w for w in detail.warnings if w.rule_id == RULE_POLICY_VIOLATION)
        assert "source repository is version-controlled, below the required protected-history" in warning.message

    def test_a_repository_that_could_not_be_read_does_not_stop_the_add(self) -> None:
        policy = Policy(min_source=SourceLevel.PROTECTED_HISTORY)
        releases = [tiered("1.0.0", TrustTier.NONE, "2024-01-01")]

        with patch("ossiq.service.package.prospective.fetch_source_level", return_value=None):
            detail = self.fetch(releases, policy, repo_url="https://github.com/org/pkg")

        assert RULE_POLICY_VIOLATION not in {w.rule_id for w in detail.warnings}

    def test_the_repository_is_not_asked_about_without_a_source_policy(self) -> None:
        with patch("ossiq.service.package.prospective.fetch_source_level") as fetch_level:
            self.fetch(DROPPED_PROVENANCE, repo_url="https://github.com/org/pkg")

        fetch_level.assert_not_called()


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

        with patch(
            "ossiq.service.package.prospective.prefetch_remote_maintenance",
            return_value=self.maintained_by("deprecated"),
        ):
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

        with patch("ossiq.service.package.prospective.prefetch_remote_maintenance") as asked:
            fetch_prospective_detail("pkg", sources, settings)

        asked.assert_not_called()

    def test_a_failed_maintenance_fetch_is_no_verdict(self) -> None:
        sources = prospective_sources(make_package(None, repo_url="https://github.com/o/pkg"), self.RELEASES)

        with patch(
            "ossiq.service.package.prospective.prefetch_remote_maintenance", return_value=self.maintained_by(None)
        ):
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
