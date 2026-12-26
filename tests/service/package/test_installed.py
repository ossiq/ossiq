"""Tests for the deep-dive of an installed package."""

from unittest.mock import MagicMock

import pytest

from ossiq.domain.project import Dependency
from ossiq.domain.strategy import RecommendationRung
from ossiq.risk.maintenance import MaintenanceAssessment
from ossiq.service.package.installed import build_installed_detail, is_installed
from ossiq.service.package.rules import RULE_MAINTENANCE_DEPRECATED
from ossiq.settings import Settings
from tests.service.package.helpers import make_record, make_scan, make_sources, pv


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
