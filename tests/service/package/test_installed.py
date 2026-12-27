"""Tests for the deep-dive of an installed package."""

import dataclasses
from unittest.mock import MagicMock

import pytest

from ossiq.domain.common import RegistryStatus
from ossiq.domain.diagnostics import DataCompleteness, DataSourceStatus, ScanStep, SourceFetch
from ossiq.domain.gate import GateConfig
from ossiq.domain.policy import Policy, PolicyException, PolicyRule
from ossiq.domain.privacy import EgressService, PrivateNames
from ossiq.domain.project import Dependency
from ossiq.domain.provenance import SourceLevel, TrustTier
from ossiq.domain.strategy import RecommendationRung
from ossiq.risk.maintenance import MaintenanceAssessment
from ossiq.service.agent.install import build_add_decide
from ossiq.service.agent.schema import AgentDecision
from ossiq.service.package.installed import build_installed_detail, is_installed
from ossiq.service.package.rules import (
    RULE_ADVISORIES_NOT_CHECKED,
    RULE_MAINTENANCE_DEPRECATED,
    RULE_POLICY_VIOLATION,
    RULE_PRIVATE_NOT_CHECKED,
)
from ossiq.settings import Settings
from tests.service.package.helpers import make_package, make_record, make_scan, make_sources, pv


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


class TestARequestedVersionUnderAPolicy:
    """`ossiq_evaluate_dependency` on an installed package, asked about one version of it."""

    WAIVER = PolicyException(package="pkg", reason="test", versions=("1.1.0",), rules=frozenset({PolicyRule.BUILD}))

    def violations(self, policy: Policy, requested: str | None, level: SourceLevel | None = None) -> list[str]:
        record = make_record(installed="1.0.0", recommended=None)
        record.provenance = MagicMock(source_level=level)
        sources = make_sources(
            [
                dataclasses.replace(pv("1.0.0"), trust_tier=TrustTier.PROVENANCE),
                dataclasses.replace(pv("1.1.0"), trust_tier=TrustTier.NONE),
            ]
        )
        sources.policy = policy

        detail = build_installed_detail([record], make_scan([record]), "pkg", sources, Settings(), requested)

        found = [w for w in detail.warnings if w.rule_id == RULE_POLICY_VIOLATION]
        assert all(w.severity == "critical" for w in found)
        return [w.message for w in found]

    def test_a_version_that_breaks_a_build_rule_is_critical(self) -> None:
        (message,) = self.violations(Policy(min_build=TrustTier.PROVENANCE), "1.1.0")

        assert message.startswith("Version 1.1.0 breaks your supply-chain policy: ")
        assert "below the required provenance" in message

    def test_every_refused_release_is_on_the_detail_even_with_no_version_asked_for(self) -> None:
        record = make_record(installed="1.0.0", recommended=None)
        sources = make_sources([dataclasses.replace(pv(v), trust_tier=TrustTier.NONE) for v in ("1.0.0", "1.1.0")])
        sources.policy = Policy(min_build=TrustTier.PROVENANCE)

        detail = build_installed_detail([record], make_scan([record]), "pkg", sources, Settings())

        assert set(detail.policy_blocks) == {"1.0.0", "1.1.0"}

    def test_a_repository_below_the_source_floor_is_critical(self) -> None:
        policy = Policy(min_source=SourceLevel.REVIEWED)

        assert len(self.violations(policy, "1.0.0", SourceLevel.VERSION_CONTROLLED)) == 1
        assert self.violations(policy, "1.0.0", SourceLevel.REVIEWED) == []

    @pytest.mark.parametrize(
        ("policy", "requested"),
        [
            (Policy(min_build=TrustTier.PROVENANCE), "1.0.0"),
            (Policy(min_build=TrustTier.PROVENANCE), None),
            (Policy(min_build=TrustTier.PROVENANCE, exceptions=(WAIVER,)), "1.1.0"),
            (Policy(), "1.1.0"),
        ],
        ids=["passes", "no version asked for", "waived", "no policy"],
    )
    def test_nothing_else_is_reported(self, policy: Policy, requested: str | None) -> None:
        assert self.violations(policy, requested) == []


class TestAdvisoriesThatWereNotChecked:
    """No CVE found means nothing when OSV was not asked or did not answer, so the add decision must say which."""

    def decide(
        self,
        *,
        requested: str | None = None,
        scan_status: DataSourceStatus = DataSourceStatus.OK,
        fetch_status: DataSourceStatus = DataSourceStatus.OK,
        is_private: bool = False,
        private: PrivateNames | None = None,
        gate: GateConfig | None = None,
    ) -> tuple[AgentDecision, MagicMock]:
        record = make_record(installed="2.0.0", recommended=None)
        record.is_private = is_private
        sources = make_sources([pv("1.0.0"), pv("2.0.0")])
        sources.private_names = private or PrivateNames()
        sources.gate = gate or GateConfig()
        sources.packages_registry.package_info.return_value = make_package(RegistryStatus.ACTIVE, latest="2.0.0")
        sources.cve_database.get_package_advisories.return_value = SourceFetch({}, fetch_status)
        completeness = DataCompleteness(by_step={ScanStep.VULNERABILITIES: scan_status})
        scan = dataclasses.replace(make_scan([record]), data_completeness=completeness)

        detail = build_installed_detail([record], scan, "pkg", sources, Settings(), requested)
        return build_add_decide(detail, requested), sources

    @pytest.mark.parametrize(
        ("requested", "scan_status", "fetch_status"),
        [
            ("1.0.0", DataSourceStatus.OK, DataSourceStatus.UNREACHABLE),
            ("1.0.0", DataSourceStatus.OK, DataSourceStatus.PARTIAL),
            ("2.0.0", DataSourceStatus.UNREACHABLE, DataSourceStatus.OK),
            (None, DataSourceStatus.UNREACHABLE, DataSourceStatus.OK),
            (None, DataSourceStatus.RATE_LIMITED, DataSourceStatus.OK),
        ],
        ids=["down when asked", "partial when asked", "down in the scan", "no version asked for", "rate limited"],
    )
    def test_an_osv_that_did_not_answer_is_a_caution(self, requested, scan_status, fetch_status) -> None:
        decision, _ = self.decide(requested=requested, scan_status=scan_status, fetch_status=fetch_status)

        assert decision["next_action"] == "install with caution"
        assert decision["warnings"] == [RULE_ADVISORIES_NOT_CHECKED]

    def test_gate_allow_does_not_hide_it(self) -> None:
        decision, _ = self.decide(scan_status=DataSourceStatus.UNREACHABLE, gate=GateConfig(allow=("pkg",)))

        assert decision["warnings"] == [RULE_ADVISORIES_NOT_CHECKED]

    @pytest.mark.parametrize("requested", ["1.0.0", None])
    def test_a_package_only_the_scan_found_private_is_a_caution_and_its_name_stays_home(self, requested) -> None:
        """An extra index served it, so the config names nothing private."""
        decision, sources = self.decide(requested=requested, is_private=True)

        assert decision["next_action"] == "install with caution"
        assert decision["warnings"] == [RULE_PRIVATE_NOT_CHECKED]
        sources.cve_database.get_package_advisories.assert_not_called()
        sources.packages_registry.fetch_downloads_recent.assert_not_called()

    @pytest.mark.parametrize(
        ("is_private", "private"),
        [
            (False, PrivateNames()),
            (False, PrivateNames(routed=("pkg",))),
            (True, PrivateNames(patterns=("pkg",), shared_with=frozenset({EgressService.OSV}))),
        ],
        ids=["public", "a mirror the scan cleared", "private but shared with OSV"],
    )
    def test_a_package_osv_answered_for_has_no_warning(self, is_private: bool, private: PrivateNames) -> None:
        decision, sources = self.decide(requested="1.0.0", is_private=is_private, private=private)

        sources.cve_database.get_package_advisories.assert_called_once()
        assert decision["next_action"] == "install"
        assert decision["warnings"] == []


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
