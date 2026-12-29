"""Tests for what an update plan holds back, and why."""

from __future__ import annotations

import dataclasses
from datetime import UTC, datetime
from unittest.mock import MagicMock

import pytest

from ossiq.domain.holds import CooldownHold, CutoffHeldFix, PeerHold, RejectedCandidate
from ossiq.domain.policy import Policy, PolicyException, PolicyRule
from ossiq.domain.provenance import PolicyHold
from ossiq.domain.strategy import RecommendationRung
from ossiq.domain.update_plan import (
    ConfigHold,
    ImpactKind,
)
from ossiq.service.project.models import ScanRecord
from ossiq.service.update import plan as plan_service
from ossiq.service.update.models import PlanOptions
from ossiq.service.update.plan import build_update_plan
from ossiq.strategy.overrides import StrategyPlan
from ossiq.strategy.pyramid import UpdateStrategy
from ossiq.strategy.targeting import StrategySelection
from tests.service.update.helpers import (
    PUBLISHED,
    RELEASE_CUTOFF,
    impact_of,
    make_cve,
    make_pinned_record,
    make_record,
    make_scan_result,
    reason_with_age,
)


def selection_with(
    *,
    target_version: str | None = None,
    cooldown_hold: CooldownHold | None = None,
    cooldown_bypassed: bool = False,
    widening_authorized: bool = False,
) -> StrategySelection:
    return StrategySelection(
        strategy=UpdateStrategy.STANDARD,
        target_version=target_version,
        rung=RecommendationRung.IN_RANGE if target_version else None,
        motives=frozenset(),
        requires_widening=False,
        withheld_reason=None,
        available_at=None,
        escalation=None,
        cooldown_hold=cooldown_hold,
        cooldown_bypassed=cooldown_bypassed,
        widening_authorized=widening_authorized,
    )


class TestCooldownHold:
    def fresh_record(self, name: str, installed: str, recommended: str, age_days: int) -> ScanRecord:
        record = make_record(name, installed, recommended)
        record.recommended_version_reason = reason_with_age(recommended, age_days)
        return record

    def test_fresh_transitive_held_back(self):
        result = make_scan_result(transitive=[self.fresh_record("@vue/reactivity", "3.5.35", "3.5.38", age_days=0)])
        plan = build_update_plan(result, "npm", cooldown_period=7)
        assert not plan.transitive_entries
        assert [e.package_name for e in plan.held_for_cooldown] == ["@vue/reactivity"]

    def test_fresh_direct_held_back(self):
        result = make_scan_result(production=[self.fresh_record("requests", "2.28.0", "2.32.0", age_days=2)])
        plan = build_update_plan(result, "uv", cooldown_period=7)
        assert not plan.direct_entries
        assert [e.package_name for e in plan.held_for_cooldown] == ["requests"]

    def test_mature_version_recommended_normally(self):
        result = make_scan_result(transitive=[self.fresh_record("open", "10.2.0", "11.0.0", age_days=208)])
        plan = build_update_plan(result, "npm", cooldown_period=7)
        assert [e.package_name for e in plan.transitive_entries] == ["open"]
        assert not plan.held_for_cooldown

    def test_security_fresh_not_held(self):
        record = self.fresh_record("urllib3", "1.26.0", "1.26.19", age_days=1)
        record.cve = [make_cve("urllib3")]
        result = make_scan_result(production=[record])
        plan = build_update_plan(result, "uv", cooldown_period=7)
        assert [e.package_name for e in plan.direct_entries] == ["urllib3"]
        assert plan.direct_entries[0].is_security is True
        assert not plan.held_for_cooldown

    def test_no_cooldown_when_period_zero(self):
        result = make_scan_result(transitive=[self.fresh_record("@vue/reactivity", "3.5.35", "3.5.38", age_days=0)])
        plan = build_update_plan(result, "npm", cooldown_period=0)
        assert [e.package_name for e in plan.transitive_entries] == ["@vue/reactivity"]
        assert not plan.held_for_cooldown

    def test_a_release_the_policy_waives_is_not_held(self):
        waiver = PolicyException(
            package="@vue/*", reason="our own", rules=frozenset({PolicyRule.COOLDOWN}), versions=("3.5.38",)
        )
        result = make_scan_result(transitive=[self.fresh_record("@vue/reactivity", "3.5.35", "3.5.38", age_days=0)])
        plan = build_update_plan(result, "npm", cooldown_period=7, policy=Policy(exceptions=(waiver,)))
        assert [e.package_name for e in plan.transitive_entries] == ["@vue/reactivity"]
        assert not plan.held_for_cooldown

    def test_a_waiver_for_another_rule_does_not_lift_the_cooldown(self):
        waiver = PolicyException(package="@vue/*", reason="x", rules=frozenset({PolicyRule.BUILD}))
        result = make_scan_result(transitive=[self.fresh_record("@vue/reactivity", "3.5.35", "3.5.38", age_days=0)])
        plan = build_update_plan(result, "npm", cooldown_period=7, policy=Policy(exceptions=(waiver,)))
        assert [e.package_name for e in plan.held_for_cooldown] == ["@vue/reactivity"]

    def test_missing_reason_not_held(self):
        result = make_scan_result(production=[make_record("requests", "2.28.0", "2.32.0")])
        plan = build_update_plan(result, "uv", cooldown_period=7)
        assert [e.package_name for e in plan.direct_entries] == ["requests"]
        assert not plan.held_for_cooldown


class TestCooldownBlankedRecords:
    """Direct records apply_update_strategy left with no recommendation at all, because every
    reachable release was fresher than the cooldown. They can never become an UpdateEntry, so the
    plan has to name them from the record or drop them silently."""

    def blanked_record(self, name: str, installed: str, held: str, age_days: int) -> ScanRecord:
        record = make_record(name, installed, recommended=None)
        record.strategy_selection = selection_with(
            cooldown_hold=CooldownHold(version=held, age_days=age_days, cooldown_period=7)
        )
        return record

    def test_blanked_record_is_still_listed_as_held(self):
        result = make_scan_result(production=[self.blanked_record("cel", "0.8.0", "0.10.0", age_days=5)])
        plan = build_update_plan(result, "uv", cooldown_period=7)

        assert not plan.direct_entries
        assert [e.package_name for e in plan.held_for_cooldown] == ["cel"]
        entry = plan.held_for_cooldown[0]
        assert entry.recommended_version == "0.10.0"
        assert entry.current_version == "0.8.0"
        assert entry.reason is not None and entry.reason.age_days == 5
        assert entry.held_by is None

    def test_a_package_manager_hold_keeps_its_attribution(self):
        cutoff = datetime(2026, 9, 24, tzinfo=UTC)
        record = make_record("cel", "0.8.0", recommended=None)
        record.strategy_selection = selection_with(
            cooldown_hold=CooldownHold(
                version="0.10.0", age_days=12, cooldown_period=7, enforced_by="uv exclude-newer", cutoff=cutoff
            )
        )
        plan = build_update_plan(make_scan_result(production=[record]), "uv", cooldown_period=7)

        entry = plan.held_for_cooldown[0]
        assert (entry.held_by, entry.held_cutoff) == ("uv exclude-newer", cutoff)

    def test_an_override_on_a_blanked_record_wins_over_the_hold(self):
        result = make_scan_result(production=[self.blanked_record("cel", "0.8.0", "0.10.0", age_days=5)])
        plan = build_update_plan(result, "uv", cooldown_period=7, forced_overrides={"cel": "0.10.0"})

        assert [e.package_name for e in plan.direct_entries] == ["cel"]
        assert not plan.held_for_cooldown

    def test_a_bypassed_entry_is_not_re_held(self):
        # select_target took a fresh release because an end-of-life motive left nothing aged that
        # resolved it. is_security does not cover that case, so without cooldown_bypassed the hold
        # downstream would contradict the recommendation `status` just made.
        record = make_record("abandoned-pkg", "1.0.0", "2.0.0")
        record.recommended_version_reason = reason_with_age("2.0.0", age_days=2)
        record.strategy_selection = selection_with(target_version="2.0.0", cooldown_bypassed=True)
        result = make_scan_result(production=[record])

        plan = build_update_plan(result, "uv", cooldown_period=7)
        assert [e.package_name for e in plan.direct_entries] == ["abandoned-pkg"]
        assert plan.direct_entries[0].cooldown_bypassed is True
        assert not plan.held_for_cooldown


class TestHeldForWidening:
    def rung_record(self, name: str, installed: str, recommended: str, rung: RecommendationRung) -> ScanRecord:
        record = make_record(name, installed, recommended)
        record.version_constraint = f"=={installed}"
        record.recommended_from_rung = rung
        return record

    def test_in_major_rung_held_for_widening(self):
        record = self.rung_record("pydantic", "1.10.13", "1.10.26", RecommendationRung.IN_MAJOR)
        plan = build_update_plan(make_scan_result(production=[record]), "uv")
        assert not plan.direct_entries
        assert [e.package_name for e in plan.held_for_widening] == ["pydantic"]

    def test_latest_rung_held_for_widening(self):
        record = self.rung_record("numpy", "1.26.4", "2.5.3", RecommendationRung.LATEST)
        plan = build_update_plan(make_scan_result(production=[record]), "uv")
        assert not plan.direct_entries
        assert [e.package_name for e in plan.held_for_widening] == ["numpy"]

    def test_in_range_rung_written(self):
        record = self.rung_record("requests", "2.28.0", "2.28.5", RecommendationRung.IN_RANGE)
        plan = build_update_plan(make_scan_result(production=[record]), "uv")
        assert [e.package_name for e in plan.direct_entries] == ["requests"]
        assert not plan.held_for_widening

    def test_solver_rung_written(self):
        record = self.rung_record("requests", "2.28.0", "2.32.0", RecommendationRung.SOLVER)
        plan = build_update_plan(make_scan_result(production=[record]), "uv")
        assert [e.package_name for e in plan.direct_entries] == ["requests"]
        assert not plan.held_for_widening

    def test_transitive_in_major_rung_held_for_widening(self):
        record = self.rung_record("urllib3", "1.26.0", "1.26.19", RecommendationRung.IN_MAJOR)
        plan = build_update_plan(make_scan_result(transitive=[record]), "uv")
        assert not plan.transitive_entries
        assert [e.package_name for e in plan.held_for_widening] == ["urllib3"]

    @pytest.mark.parametrize(
        ("options", "expected"),
        [
            ({}, "3.0.1"),
            ({"strategy": StrategyPlan(default=UpdateStrategy.LATEST)}, "3.1.0"),
            ({"forced_overrides": {"flake8": "6.1.0"}}, "3.1.0"),
        ],
    )
    def test_a_held_update_does_not_move_the_packages_it_would_need(self, options, expected):
        """flake8 6.0.0 rules pyflakes 3.1.0 out, so that version may only come along with flake8 6.1.0."""
        flake8 = self.rung_record("flake8", "6.0.0", "6.1.0", RecommendationRung.IN_MAJOR)
        flake8.update_transitive_impacts = [impact_of(ImpactKind.UPGRADE, "pyflakes", "3.0.0", "3.1.0")]
        pyflakes = make_record("pyflakes", "3.0.0", "3.0.1")

        plan = build_update_plan(make_scan_result(production=[flake8], transitive=[pyflakes]), "uv", **options)

        assert [e.recommended_version for e in plan.transitive_entries] == [expected]

    def test_forced_override_never_held_for_widening(self):
        record = self.rung_record("pydantic", "1.10.13", "1.10.26", RecommendationRung.IN_MAJOR)
        result = make_scan_result(production=[record])
        plan = build_update_plan(result, "uv", forced_overrides={"pydantic": "2.13.5"})
        assert [e.package_name for e in plan.direct_entries] == ["pydantic"]
        assert plan.direct_entries[0].is_forced is True
        assert not plan.held_for_widening

    def test_widening_entry_not_double_held_for_cooldown(self):
        record = self.rung_record("pydantic", "1.10.13", "1.10.26", RecommendationRung.IN_MAJOR)
        record.recommended_version_reason = reason_with_age("1.10.26", age_days=0)
        plan = build_update_plan(make_scan_result(production=[record]), "uv", cooldown_period=7)
        assert [e.package_name for e in plan.held_for_widening] == ["pydantic"]
        assert not plan.held_for_cooldown

    def test_in_major_rung_written_under_latest_tier(self):
        """Picking `latest` IS the authorization to widen — see is_held_for_widening."""
        record = self.rung_record("pydantic", "1.10.13", "1.10.26", RecommendationRung.IN_MAJOR)
        plan = build_update_plan(
            make_scan_result(production=[record]), "uv", strategy=StrategyPlan(default=UpdateStrategy.LATEST)
        )
        assert [e.package_name for e in plan.direct_entries] == ["pydantic"]
        assert plan.direct_entries[0].widens_constraint is True
        assert not plan.held_for_widening

    def test_per_package_override_authorizes_widening(self):
        record = self.rung_record("pydantic", "1.10.13", "1.10.26", RecommendationRung.IN_MAJOR)
        plan = build_update_plan(
            make_scan_result(production=[record]),
            "uv",
            strategy=StrategyPlan(default=UpdateStrategy.STANDARD, overrides={"pydantic": UpdateStrategy.LATEST}),
        )
        assert [e.package_name for e in plan.direct_entries] == ["pydantic"]
        assert not plan.held_for_widening

    def test_fresh_in_range_ladder_pick_still_held_for_cooldown(self):
        record = self.rung_record("requests", "2.28.0", "2.28.5", RecommendationRung.IN_RANGE)
        record.recommended_version_reason = reason_with_age("2.28.5", age_days=0)
        plan = build_update_plan(make_scan_result(production=[record]), "uv", cooldown_period=7)
        assert not plan.direct_entries
        assert [e.package_name for e in plan.held_for_cooldown] == ["requests"]
        assert not plan.held_for_widening

    def test_an_escalated_pick_is_written_not_held(self):
        record = self.rung_record("requests", "2.31.0", "2.32.4", RecommendationRung.IN_MAJOR)
        record.strategy_selection = selection_with(target_version="2.32.4", widening_authorized=True)
        plan = build_update_plan(make_scan_result(production=[record]), "uv")
        assert [e.package_name for e in plan.direct_entries] == ["requests"]
        assert not plan.held_for_widening
        entry = plan.direct_entries[0]
        assert entry.widening_authorized is True
        # apply's own widening confirmation reads this, so authorizing the write must not clear it.
        assert entry.widens_constraint is True

    def test_a_widening_pick_without_the_authorization_stays_held(self):
        record = self.rung_record("requests", "2.31.0", "2.32.4", RecommendationRung.IN_MAJOR)
        record.strategy_selection = selection_with(target_version="2.32.4")
        plan = build_update_plan(make_scan_result(production=[record]), "uv")
        assert not plan.direct_entries
        assert [e.package_name for e in plan.held_for_widening] == ["requests"]


class TestHeldForWideningUnderRewriteVersions:
    """--rewrite-versions exists to move `==x.y.z` pins past the range they declare.

    Holding those picks back for widening authorization made the flag a no-op: every pinned dep
    landed in held_for_widening and `Direct: 0` came out the other end.
    """

    def pinned_record(self, name: str, installed: str, recommended: str) -> ScanRecord:
        record = make_pinned_record(name, installed, recommended)
        record.version_constraint = f"=={installed}"
        record.recommended_from_rung = RecommendationRung.IN_MAJOR
        return record

    def test_pinned_entry_held_without_the_flag(self):
        record = self.pinned_record("black", "25.11.0", "26.5.1")
        plan = build_update_plan(make_scan_result(production=[record]), "uv")
        assert not plan.direct_entries
        assert [e.package_name for e in plan.held_for_widening] == ["black"]

    def test_pinned_entry_written_with_the_flag(self):
        record = self.pinned_record("black", "25.11.0", "26.5.1")
        plan = build_update_plan(make_scan_result(production=[record]), "uv", rewrite_versions=True)
        assert [e.package_name for e in plan.direct_entries] == ["black"]
        assert not plan.held_for_widening
        # Still flagged as widening so `upgrade all` keeps asking about it.
        assert plan.direct_entries[0].widens_constraint is True

    def test_npm_alias_pin_is_written_with_the_flag(self):
        record = make_pinned_record("chalk", "4.1.2", "5.6.2")
        record.version_constraint = "npm:chalk@4.1.2"
        record.version_constraint_declared = "npm:chalk@4.1.2"
        record.recommended_from_rung = RecommendationRung.LATEST
        plan = build_update_plan(make_scan_result(production=[record]), "npm", rewrite_versions=True)
        assert [e.package_name for e in plan.direct_entries] == ["chalk"]
        assert not plan.held_for_widening

    def test_unpinned_out_of_range_entry_stays_held_with_the_flag(self):
        # The flag drops `==` pins only; a declared range is still the user's to widen.
        record = make_record("requests", "2.31.0", "2.34.2")
        record.version_constraint = "~=2.31.0"
        record.recommended_from_rung = RecommendationRung.IN_MAJOR
        plan = build_update_plan(make_scan_result(production=[record]), "uv", rewrite_versions=True)
        assert not plan.direct_entries
        assert [e.package_name for e in plan.held_for_widening] == ["requests"]


class TestHeldByPeers:
    """A package whose newer release an installed peer range rules out must not just vanish."""

    @staticmethod
    def refused(version: str, requirer: str, spec: str, others: int = 0) -> RejectedCandidate:
        return RejectedCandidate(
            version,
            f"{requirer} peer-requires typescript",
            held_by_peer=PeerHold("typescript", version, requirer, spec, others),
        )

    def test_the_newest_refused_release_stands_for_the_package(self):
        """rejected_candidates run lowest rung first, so the last peer hold is the furthest reach."""
        typescript = make_record("typescript", "6.0.3")
        typescript.rejected_candidates = [
            self.refused("6.1.0", "ts-eslint", "<6.1.0"),
            self.refused("7.0.2", "ts-eslint", "<6.1.0", others=7),
        ]

        plan = build_update_plan(make_scan_result(production=[typescript]), "npm")

        assert plan.held_by_peers == [PeerHold("typescript", "7.0.2", "ts-eslint", "<6.1.0", 7)]

    def test_holds_are_listed_by_package_name(self):
        zod = make_record("zod", "3.0.0")
        zod.rejected_candidates = [
            RejectedCandidate("4.0.0", "x", held_by_peer=PeerHold("zod", "4.0.0", "form-lib", "^3")),
        ]
        typescript = make_record("typescript", "6.0.3")
        typescript.rejected_candidates = [self.refused("7.0.2", "ts-eslint", "<6.1.0")]

        plan = build_update_plan(make_scan_result(production=[zod, typescript]), "npm")

        assert [h.package for h in plan.held_by_peers] == ["typescript", "zod"]

    def test_a_rejection_that_is_not_a_peer_is_not_listed(self):
        vue = make_record("vue", "3.5.42")
        vue.rejected_candidates = [RejectedCandidate("3.5.43", "@vue/shared is held by an override")]

        plan = build_update_plan(make_scan_result(production=[vue]), "npm")

        assert plan.held_by_peers == []


class TestPolicyHoldsInThePlan:
    DOWNGRADE = "trust downgrade: no provenance, but earlier releases of this major line had provenance"

    def refused(self, version: str, reason: str = DOWNGRADE) -> RejectedCandidate:
        return RejectedCandidate(version, reason, held_by_policy=True)

    def test_the_newest_refused_release_is_named_with_its_reason(self):
        axios = make_record("axios", "1.6.0")
        axios.rejected_candidates = [self.refused("1.7.0"), self.refused("1.8.0")]

        plan = build_update_plan(make_scan_result(production=[axios]), "npm")

        assert plan.held_by_policy == [PolicyHold("axios", "1.8.0", self.DOWNGRADE)]

    def test_holds_are_listed_by_package_name(self):
        zod = make_record("zod", "3.0.0")
        zod.rejected_candidates = [self.refused("4.0.0")]
        axios = make_record("axios", "1.6.0")
        axios.rejected_candidates = [self.refused("1.7.0")]

        plan = build_update_plan(make_scan_result(production=[zod, axios]), "npm")

        assert [h.package for h in plan.held_by_policy] == ["axios", "zod"]

    def test_a_rejection_for_another_reason_is_not_a_policy_hold(self):
        vue = make_record("vue", "3.5.42")
        vue.rejected_candidates = [RejectedCandidate("3.5.43", "@vue/shared is held by an override")]

        plan = build_update_plan(make_scan_result(production=[vue]), "npm")

        assert plan.held_by_policy == []


def with_held_fix(record: ScanRecord, version: str = "2026.10.18") -> ScanRecord:
    record.cutoff_held_fix = CutoffHeldFix(
        package_name=record.package_name,
        installed_version=record.installed_version,
        version=version,
        published_at=PUBLISHED,
        enforced_by="uv exclude-newer",
        exception_setting="[tool.uv] exclude-newer-package",
        cutoff=RELEASE_CUTOFF.default,
        fixes=("GHSA-6q48-6c7w-9gw2",),
    )
    return record


class TestCutoffHeldFixesInThePlan:
    """The plan names what the cutoff holds, and marks a forced release the package manager must exempt."""

    def test_lists_held_fixes_direct_and_transitive(self):
        result = make_scan_result(
            production=[with_held_fix(make_record("requests", "2.28.0"), "2.32.4")],
            transitive=[with_held_fix(make_record("certifi", "2026.7.22"))],
        )

        plan = build_update_plan(result, "uv")

        assert [fix.package_name for fix in plan.held_cve_fixes] == ["requests", "certifi"]

    def test_a_package_the_plan_already_forces_is_not_offered_again(self):
        result = make_scan_result(transitive=[with_held_fix(make_record("certifi", "2026.7.22"))])

        plan = build_update_plan(result, "uv", forced_overrides={"certifi": "2026.10.18"})

        assert plan.held_cve_fixes == []

    def test_a_forced_release_the_cutoff_refuses_carries_its_publish_instant(self):
        result = make_scan_result(transitive=[make_record("certifi", "2026.7.22")])

        plan = build_update_plan(
            result,
            "uv",
            forced_overrides={"certifi": "2026.10.18"},
            past_cutoff=lambda name, version: PUBLISHED if (name, version) == ("certifi", "2026.10.18") else None,
        )

        assert plan.transitive_entries[0].published_past_cutoff == PUBLISHED

    def test_without_a_lookup_nothing_is_marked(self):
        result = make_scan_result(transitive=[make_record("certifi", "2026.7.22")])

        plan = build_update_plan(result, "uv", forced_overrides={"certifi": "2026.10.18"})

        assert plan.transitive_entries[0].published_past_cutoff is None


class TestConfigHolds:
    def test_a_held_package_is_planned_as_ignored_and_beats_a_stored_override(self, tmp_path, monkeypatch):
        (tmp_path / ".ossiq.yaml").write_text(
            "version: 1\nupgrade:\n  holds:\n    - package: requests\n      reason: x\n", encoding="utf-8"
        )
        seen: dict = {}
        sources = MagicMock()
        sources.release_cutoff = None
        sources.settings.cooldown_period = 0
        sources.policy = Policy()
        sources.holds = (ConfigHold("requests", "x"),)
        scanned = make_scan_result(production=[make_record("requests", "2.28.0")])

        def fake_build(*args, **kwargs):
            seen["ignore"] = kwargs["ignore_packages"]
            return sources

        monkeypatch.setattr(plan_service.project_sources, "build_project_sources", fake_build)
        monkeypatch.setattr(
            plan_service,
            "scan",
            lambda sources, progress=None: dataclasses.replace(scanned, holds=[ConfigHold("requests", "x")]),
        )
        monkeypatch.setattr(plan_service, "check_security_data_complete", lambda *a, **k: None)
        options = PlanOptions(project_path=str(tmp_path), ignore_packages=("a",), overrides=(("requests", "3.0.0"),))

        _, _, plan = plan_service.plan_project(MagicMock(), options)

        assert seen["ignore"] == ("a", "requests")
        assert plan.direct_entries == [] and plan.held_by_config == [ConfigHold("requests", "x")]
        assert plan.has_holds
