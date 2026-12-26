"""Tests for how cooldown, release cutoff, policy and installer caps limit a strategy's pick."""

import dataclasses
from datetime import UTC, datetime
from unittest.mock import MagicMock

import pytest
from packaging.version import Version

from ossiq.domain.common import ConstraintType, CveDatabase, ProjectPackagesRegistry
from ossiq.domain.cve import CVE, Severity
from ossiq.domain.prereleases import Prereleases
from ossiq.domain.project import ConstraintSource
from ossiq.domain.release_cutoff import ReleaseCutoff
from ossiq.service.project.models import ScanRecord
from ossiq.service.project.next_action import WAIT_FOR_COOLDOWN, next_action_label
from ossiq.service.project.strategy.apply import apply_update_strategy
from ossiq.strategy.overrides import StrategyPlan
from ossiq.strategy.pyramid import UpdateStrategy
from tests.service.strategy.helpers import NOW, STANDARD_PLAN, make_record, make_registry, pv


class TestApplyUpdateStrategyCooldown:
    """The cooldown reaches `recommended_version` here, not only at `plan`/`apply` time.

    The reported defect: `status` recommended a 5-day-old release with "Update Immediately" while
    `apply` refused it as too fresh — and an aged release sat in between, recommended by nobody.
    """

    def test_prefers_the_newest_aged_release_over_a_fresher_one(self) -> None:
        # common-expression-language, the reported case: 0.9.0 is 12 days old, 0.10.0 is 5.
        registry = make_registry(
            {
                "cel": [
                    pv("0.9.0", published="2024-05-20T00:00:00Z"),
                    pv("0.10.0", published="2024-05-27T00:00:00Z"),
                ]
            }
        )
        record = make_record("cel", "0.8.0")

        apply_update_strategy(
            [record],
            registry,
            STANDARD_PLAN,
            versions_since={("cel", "0.8.0"): list(registry.package_versions("cel"))},
            transitive_by_name={},
            installed_names=set(),
            prereleases=Prereleases(),
            now=NOW,
            cooldown_period=7,
        )

        assert record.recommended_version == "0.9.0"
        assert record.recommended_version_reason is not None
        assert record.recommended_version_reason.age_days == 12
        assert record.strategy_selection is not None
        assert record.strategy_selection.cooldown_hold is None

    def test_no_recommendation_when_every_reachable_release_is_fresh(self) -> None:
        registry = make_registry({"cel": [pv("0.10.0", published="2024-05-27T00:00:00Z")]})
        record = make_record("cel", "0.8.0")

        apply_update_strategy(
            [record],
            registry,
            STANDARD_PLAN,
            versions_since={("cel", "0.8.0"): list(registry.package_versions("cel"))},
            transitive_by_name={},
            installed_names=set(),
            prereleases=Prereleases(),
            now=NOW,
            cooldown_period=7,
        )

        assert record.recommended_version is None
        assert record.recommended_from_rung is None
        assert record.strategy_selection is not None
        hold = record.strategy_selection.cooldown_hold
        assert hold is not None
        assert (hold.version, hold.age_days, hold.cooldown_period) == ("0.10.0", 5, 7)

    def test_default_cooldown_period_of_zero_changes_nothing(self) -> None:
        registry = make_registry(
            {
                "cel": [
                    pv("0.9.0", published="2024-05-20T00:00:00Z"),
                    pv("0.10.0", published="2024-05-27T00:00:00Z"),
                ]
            }
        )
        record = make_record("cel", "0.8.0")

        apply_update_strategy(
            [record],
            registry,
            STANDARD_PLAN,
            versions_since={("cel", "0.8.0"): list(registry.package_versions("cel"))},
            transitive_by_name={},
            installed_names=set(),
            prereleases=Prereleases(),
            now=NOW,
        )

        assert record.recommended_version == "0.10.0"

    def test_a_reason_blanked_by_clamp_recommendations_is_rebuilt(self) -> None:
        # clamp_recommendations blanks the reason for the pick it re-fitted, so an unchanged target
        # used to reach `plan` with no age_days at all - no cooldown hold, and "—" in the Age column.
        registry = make_registry({"pkg": [pv("1.1.0", published="2024-05-20T00:00:00Z")]})
        record = make_record("pkg", "1.0.0")
        record.recommended_version = "1.1.0"
        record.recommended_version_reason = None

        apply_update_strategy(
            [record],
            registry,
            STANDARD_PLAN,
            versions_since={("pkg", "1.0.0"): list(registry.package_versions("pkg"))},
            transitive_by_name={},
            installed_names=set(),
            prereleases=Prereleases(),
            now=NOW,
        )

        assert record.recommended_version == "1.1.0"
        assert record.recommended_version_reason is not None
        assert record.recommended_version_reason.age_days == 12


# uv's `exclude-newer = "14 days"`, resolved at NOW.
UV_CUTOFF = ReleaseCutoff("uv exclude-newer", default=datetime(2024, 5, 18, tzinfo=UTC))


class TestApplyUpdateStrategyReleaseCutoff:
    """The package manager's own cutoff binds the selector, and the hold names the package manager."""

    def run(self, record: ScanRecord, registry: MagicMock, **kwargs) -> None:
        apply_update_strategy(
            [record],
            registry,
            STANDARD_PLAN,
            versions_since={
                (record.package_name, record.installed_version): list(registry.package_versions(record.package_name))
            },
            transitive_by_name={},
            installed_names=set(),
            prereleases=Prereleases(),
            now=NOW,
            release_cutoff=UV_CUTOFF,
            **kwargs,
        )

    def test_prefers_the_newest_release_the_package_manager_accepts(self) -> None:
        registry = make_registry(
            {
                "cel": [
                    pv("0.9.0", published="2024-05-10T00:00:00Z"),
                    pv("0.10.0", published="2024-05-20T00:00:00Z"),
                ]
            }
        )
        record = make_record("cel", "0.8.0")

        self.run(record, registry, cooldown_period=7)

        # 0.10.0 is 12 days old - past OSS IQ's 7-day cooldown, but not uv's 14 days.
        assert record.recommended_version == "0.9.0"

    def test_hold_is_attributed_to_the_package_manager(self) -> None:
        registry = make_registry({"cel": [pv("0.10.0", published="2024-05-20T00:00:00Z")]})
        record = make_record("cel", "0.8.0")

        self.run(record, registry, cooldown_period=7)

        assert record.recommended_version is None
        assert record.strategy_selection is not None
        hold = record.strategy_selection.cooldown_hold
        assert hold is not None
        assert (hold.version, hold.enforced_by, hold.cutoff) == ("0.10.0", "uv exclude-newer", UV_CUTOFF.default)
        assert next_action_label(record) == WAIT_FOR_COOLDOWN

    def test_a_cve_does_not_lift_the_package_manager_hold(self) -> None:
        registry = make_registry({"cel": [pv("0.10.0", published="2024-05-20T00:00:00Z")]})
        record = make_record("cel", "0.8.0")
        record.cve = [
            CVE(
                id="GHSA-cel",
                cve_ids=("GHSA-cel",),
                source=CveDatabase.OSV,
                package_name="cel",
                package_registry=ProjectPackagesRegistry.PYPI,
                summary="cel < 0.10.0",
                severity=Severity.HIGH,
                affected_versions=("0.8.0",),
                affected_ranges=(),
                published=None,
                link="https://osv.dev/vulnerability/GHSA-cel",
            )
        ]

        self.run(record, registry, cooldown_period=7)

        assert record.recommended_version is None
        assert record.strategy_selection is not None
        assert record.strategy_selection.cooldown_hold is not None
        assert record.strategy_selection.cooldown_hold.enforced_by == "uv exclude-newer"

    def test_an_installed_version_past_the_cutoff_is_left_alone(self) -> None:
        """uv keeps a locked release past its cutoff, so there is nothing to recommend - or hold."""
        registry = make_registry({"cel": [pv("0.10.0", published="2024-05-20T00:00:00Z")]})
        record = make_record("cel", "0.10.0")

        self.run(record, registry)

        assert record.recommended_version is None
        assert record.strategy_selection is not None
        assert record.strategy_selection.cooldown_hold is None


class TestApplyUpdateStrategyPolicyBlocks:
    """A release the supply-chain policy rules out is held back, and the record says why."""

    DOWNGRADE = ("trust downgrade: no provenance, but earlier releases of this major line had provenance",)

    def run(self, record: ScanRecord, registry: MagicMock, blocks, **kwargs) -> None:
        apply_update_strategy(
            [record],
            registry,
            STANDARD_PLAN,
            versions_since={
                (record.package_name, record.installed_version): list(registry.package_versions(record.package_name))
            },
            transitive_by_name={},
            installed_names=set(),
            prereleases=Prereleases(),
            now=NOW,
            version_blocks=blocks,
            **kwargs,
        )

    def test_the_newest_release_is_skipped_for_the_newest_clean_one(self) -> None:
        registry = make_registry({"pkg": [pv("1.1.0"), pv("1.2.0"), pv("1.3.0")]})
        record = make_record("pkg", "1.0.0")

        self.run(record, registry, {"pkg": {"1.3.0": self.DOWNGRADE}})

        assert record.recommended_version == "1.2.0"

    def test_the_skipped_release_is_recorded_as_held_by_policy(self) -> None:
        registry = make_registry({"pkg": [pv("1.1.0"), pv("1.2.0")]})
        record = make_record("pkg", "1.0.0")

        self.run(record, registry, {"pkg": {"1.2.0": self.DOWNGRADE}})

        (rejected,) = record.rejected_candidates
        assert (rejected.version, rejected.held_by_policy) == ("1.2.0", True)
        assert "trust downgrade" in rejected.reason

    def test_every_reason_is_kept_when_a_release_breaks_two_rules(self) -> None:
        registry = make_registry({"pkg": [pv("1.1.0")]})
        record = make_record("pkg", "1.0.0")

        self.run(record, registry, {"pkg": {"1.1.0": ("no provenance, below the required provenance", "second rule")}})

        assert record.rejected_candidates[0].reason == "no provenance, below the required provenance; second rule"

    def test_no_recommendation_is_made_when_every_newer_release_is_blocked(self) -> None:
        registry = make_registry({"pkg": [pv("1.1.0"), pv("1.2.0")]})
        record = make_record("pkg", "1.0.0")

        self.run(record, registry, {"pkg": {"1.1.0": self.DOWNGRADE, "1.2.0": self.DOWNGRADE}})

        assert record.recommended_version is None
        assert all(rc.held_by_policy for rc in record.rejected_candidates)

    def test_a_cve_does_not_lift_a_policy_block(self) -> None:
        # A takeover release that "fixes" a CVE is exactly what the policy exists to refuse.
        registry = make_registry({"pkg": [pv("1.1.0")]})
        record = make_record("pkg", "1.0.0")
        record.cve = [
            CVE(
                id="GHSA-pkg",
                cve_ids=("GHSA-pkg",),
                source=CveDatabase.OSV,
                package_name="pkg",
                package_registry=ProjectPackagesRegistry.PYPI,
                summary="pkg < 1.1.0",
                severity=Severity.HIGH,
                affected_versions=("1.0.0",),
                affected_ranges=(),
                published=None,
                link="https://osv.dev/vulnerability/GHSA-pkg",
            )
        ]

        self.run(record, registry, {"pkg": {"1.1.0": self.DOWNGRADE}})

        assert record.recommended_version is None

    def test_blocks_for_another_package_change_nothing(self) -> None:
        registry = make_registry({"pkg": [pv("1.1.0")]})
        record = make_record("pkg", "1.0.0")

        self.run(record, registry, {"other": {"1.1.0": self.DOWNGRADE}})

        assert record.recommended_version == "1.1.0"
        assert record.rejected_candidates == []


class TestApplyUpdateStrategyInstallerCap:
    """A `[tool.uv] constraint-dependencies` cap binds every tier: uv refuses a lock past it."""

    CAPPED = ConstraintSource(type=ConstraintType.DECLARED, source_file="pyproject.toml", constraint_range="<2")

    def run(self, strategy: UpdateStrategy) -> ScanRecord:
        from ossiq.domain.common import CveDatabase

        registry = make_registry({"pkg": [pv("1.1.0"), pv("1.2.0"), pv("2.0.0")]})
        record = dataclasses.replace(make_record("pkg", "1.0.0", ">=1.0", ">=1.0"), constraint_info=self.CAPPED)
        # A CVE gives the security tier a motive too; 2.0.0, the newest, would clear it with the rest.
        record.cve = [
            CVE(
                id="CVE-1",
                cve_ids=("CVE-1",),
                source=CveDatabase.OSV,
                package_name="pkg",
                package_registry=ProjectPackagesRegistry.PYPI,
                summary="bad",
                severity=Severity.HIGH,
                affected_versions=("1.0.0",),
                affected_ranges=(),
                published=None,
                link="https://example.test",
                epss=0.5,
            )
        ]
        apply_update_strategy(
            [record],
            registry,
            StrategyPlan(default=strategy),
            versions_since={("pkg", "1.0.0"): list(registry.package_versions("pkg"))},
            transitive_by_name={},
            installed_names=set(),
            prereleases=Prereleases(everywhere=strategy == UpdateStrategy.CUTTING_EDGE),
            now=NOW,
        )
        return record

    @pytest.mark.parametrize("strategy", list(UpdateStrategy))
    def test_no_tier_recommends_past_the_cap(self, strategy: UpdateStrategy) -> None:
        record = self.run(strategy)

        assert record.recommended_version is not None
        assert Version(record.recommended_version) < Version("2")

    def test_the_release_past_the_cap_is_recorded_with_the_reason(self) -> None:
        record = self.run(UpdateStrategy.LATEST)

        assert record.recommended_version == "1.2.0"
        (rejected,) = record.rejected_candidates
        assert rejected.version == "2.0.0"
        assert "outside <2" in rejected.reason
