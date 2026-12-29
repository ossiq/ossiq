"""Tests for overrides and nested copies in an update plan."""

from __future__ import annotations

import dataclasses

import pytest

from ossiq.domain.common import ConstraintType
from ossiq.domain.holds import OverrideHold, RejectedCandidate
from ossiq.domain.project import ConstraintSource
from ossiq.domain.update_plan import (
    ImpactKind,
)
from ossiq.service.project.models import ScanResult
from ossiq.service.update.entries import override_bump_entry
from ossiq.service.update.overrides import find_override_record, override_alias_siblings
from ossiq.service.update.plan import build_update_plan
from ossiq.strategy.overrides import StrategyPlan
from ossiq.strategy.pyramid import UpdateStrategy
from tests.service.update.helpers import impact_of, make_record, make_scan_result


class TestForcedOverrides:
    def test_forced_replaces_solver_recommendation(self):
        result = make_scan_result(production=[make_record("requests", "2.28.0", "2.32.0")])
        plan = build_update_plan(result, "uv", forced_overrides={"requests": "2.30.0"})
        assert len(plan.direct_entries) == 1
        entry = plan.direct_entries[0]
        assert entry.recommended_version == "2.30.0"
        assert entry.is_forced is True
        assert entry.reason is None

    def test_forced_creates_entry_without_solver_recommendation(self):
        result = make_scan_result(production=[make_record("requests", "2.28.0")])
        plan = build_update_plan(result, "uv", forced_overrides={"requests": "2.30.0"})
        assert [e.package_name for e in plan.direct_entries] == ["requests"]
        assert plan.direct_entries[0].is_forced is True

    def test_forced_transitive_marked_override(self):
        result = make_scan_result(transitive=[make_record("urllib3", "1.26.0")])
        plan = build_update_plan(result, "uv", forced_overrides={"urllib3": "1.26.19"})
        assert [e.package_name for e in plan.transitive_entries] == ["urllib3"]
        entry = plan.transitive_entries[0]
        assert entry.is_forced is True
        assert entry.constraint_type == ConstraintType.OVERRIDE

    def test_unknown_override_collected(self):
        result = make_scan_result(production=[make_record("requests", "2.28.0")])
        plan = build_update_plan(result, "uv", forced_overrides={"no-such-pkg": "1.0.0"})
        assert plan.unknown_override_packages == ("no-such-pkg",)
        assert not plan.direct_entries

    def test_forced_equal_to_installed_skipped(self):
        result = make_scan_result(production=[make_record("requests", "2.28.0", "2.32.0")])
        plan = build_update_plan(result, "uv", forced_overrides={"requests": "2.28.0"})
        assert not plan.direct_entries

    def test_forced_never_held_for_cooldown(self):
        result = make_scan_result(production=[make_record("requests", "2.28.0")])
        plan = build_update_plan(result, "uv", cooldown_period=7, forced_overrides={"requests": "2.32.0"})
        assert [e.package_name for e in plan.direct_entries] == ["requests"]
        assert not plan.held_for_cooldown

    def test_forced_survives_under_security_tier(self):
        result = make_scan_result(production=[make_record("requests", "2.28.0", "2.32.0")])
        plan = build_update_plan(
            result,
            "uv",
            strategy=StrategyPlan(default=UpdateStrategy.SECURITY),
            forced_overrides={"requests": "2.30.0"},
        )
        assert [e.package_name for e in plan.direct_entries] == ["requests"]
        assert plan.direct_entries[0].is_forced is True


def npm_override(value: str, *, ossiq: bool, key: str | None = None) -> ConstraintSource:
    return ConstraintSource(
        type=ConstraintType.OVERRIDE,
        source_file="package.json",
        is_ossiq_authored=ossiq,
        override_key=key,
        override_value=value,
    )


class TestNestedCopiesInThePlan:
    """What a candidate's impact on an npm tree does to the entries the writers see."""

    def test_a_new_copy_does_not_retarget_the_solvers_pick(self):
        vue = make_record("vue", "3.5.42", "3.5.43")
        vue.update_transitive_impacts = [impact_of(ImpactKind.NEW_COPY, "minimatch", "10.2.5", "11.0.0")]
        minimatch = make_record("minimatch", "10.2.5", "10.2.6")

        plan = build_update_plan(make_scan_result(production=[vue], transitive=[minimatch]), "npm")

        assert [(e.package_name, e.recommended_version) for e in plan.transitive_entries] == [("minimatch", "10.2.6")]

    def test_an_upgrade_still_retargets_the_solvers_pick(self):
        vue = make_record("vue", "3.5.42", "3.5.43")
        vue.update_transitive_impacts = [impact_of(ImpactKind.UPGRADE, "minimatch", "10.2.5", "10.3.0")]
        minimatch = make_record("minimatch", "10.2.5", "10.2.6")

        plan = build_update_plan(make_scan_result(production=[vue], transitive=[minimatch]), "npm")

        assert [(e.package_name, e.recommended_version) for e in plan.transitive_entries] == [("minimatch", "10.3.0")]

    def test_an_override_bump_becomes_a_transitive_entry_without_a_solver_pick(self):
        vue = make_record("vue", "3.5.42", "3.5.43")
        vue.update_transitive_impacts = [impact_of(ImpactKind.OVERRIDE_BUMP, "@vue/shared", "3.5.42", "3.5.43")]
        shared = make_record("@vue/shared", "3.5.42")
        shared.constraint_info = npm_override("3.5.42", ossiq=True)

        plan = build_update_plan(make_scan_result(production=[vue], transitive=[shared]), "npm")

        (entry,) = plan.transitive_entries
        assert (entry.package_name, entry.current_version, entry.recommended_version) == (
            "@vue/shared",
            "3.5.42",
            "3.5.43",
        )
        assert entry.constraint_type == ConstraintType.OVERRIDE
        assert entry.is_direct is False
        assert plan.held_by_user_overrides == []

    def test_a_transitive_pick_on_a_package_the_user_overrode_is_held_and_named(self):
        minimatch = make_record("minimatch", "9.0.9", "9.0.10")
        minimatch.constraint_info = npm_override("9.0.9", ossiq=False, key="^9.0.0")

        plan = build_update_plan(make_scan_result(transitive=[minimatch]), "npm")

        assert plan.transitive_entries == []
        assert [(h.package, h.key, h.value, h.blocked) for h in plan.held_by_user_overrides] == [
            ("minimatch", "^9.0.0", "9.0.9", ("minimatch@9.0.10",))
        ]

    def test_an_override_ossiq_wrote_is_not_a_hold(self):
        minimatch = make_record("minimatch", "9.0.9", "9.0.10")
        minimatch.constraint_info = npm_override("9.0.9", ossiq=True)

        plan = build_update_plan(make_scan_result(transitive=[minimatch]), "npm")

        assert [e.package_name for e in plan.transitive_entries] == ["minimatch"]
        assert plan.held_by_user_overrides == []

    @pytest.mark.parametrize("is_direct", [False, True])
    @pytest.mark.parametrize(
        ("value", "held"),
        [("==2.5.0", True), (">=2,<2.6", True), ("a direct URL", True), (">=2,<3", False), ("", False)],
    )
    def test_uv_moves_a_package_only_to_what_the_users_override_admits(self, value, held, is_direct):
        urllib3 = make_record("urllib3", "2.5.0", "2.8.1")
        urllib3.constraint_info = ConstraintSource(
            type=ConstraintType.OVERRIDE, source_file="pyproject.toml", override_value=value
        )
        scan_result = make_scan_result(**{"production" if is_direct else "transitive": [urllib3]})

        plan = build_update_plan(scan_result, "uv")

        assert [e.package_name for e in plan.all_entries] == ([] if held else ["urllib3"])
        assert [(h.value, h.source_file, h.blocked) for h in plan.held_by_user_overrides] == (
            [(value, "pyproject.toml", ("urllib3@2.8.1",))] if held else []
        )

    def test_rejected_candidates_name_the_user_override_that_blocked_them(self):
        vue = make_record("vue", "3.5.42")
        vue.rejected_candidates = [
            RejectedCandidate(
                "3.5.43",
                "@vue/shared is held by an override in package.json",
                held_by_override=OverrideHold(
                    package="@vue/shared", value="3.5.42", source_file="package.json", blocked=("vue@3.5.43",)
                ),
            ),
        ]
        runtime = make_record("vue-router", "5.0.4")
        runtime.rejected_candidates = [
            RejectedCandidate(
                "5.0.5",
                "@vue/shared is held by an override in package.json",
                held_by_override=OverrideHold(
                    package="@vue/shared", value="3.5.42", source_file="package.json", blocked=("vue-router@5.0.5",)
                ),
            ),
        ]

        plan = build_update_plan(make_scan_result(production=[vue, runtime]), "npm")

        (hold,) = plan.held_by_user_overrides
        assert (hold.package, hold.value) == ("@vue/shared", "3.5.42")
        assert hold.blocked == ("vue@3.5.43", "vue-router@5.0.5")

    def test_a_transitive_pick_brings_the_family_moves_it_carries(self):
        ts_eslint = make_record("typescript-eslint", "8.68.0", "8.71.0")
        ts_eslint.update_transitive_impacts = [
            impact_of(ImpactKind.OVERRIDE_BUMP, "@typescript-eslint/parser", "8.68.0", "8.71.0")
        ]
        parser = make_record("@typescript-eslint/parser", "8.68.0")

        plan = build_update_plan(make_scan_result(transitive=[ts_eslint, parser]), "npm")

        assert [(e.package_name, e.current_version, e.recommended_version) for e in plan.transitive_entries] == [
            ("@typescript-eslint/parser", "8.68.0", "8.71.0"),
            ("typescript-eslint", "8.68.0", "8.71.0"),
        ]

    def test_a_split_name_gets_one_entry_per_copy(self):
        """The solver's pick targets the primary copy; the family move targets the stale hoisted one."""
        vue = make_record("vue", "3.5.43", "3.5.44")
        vue.update_transitive_impacts = [impact_of(ImpactKind.OVERRIDE_BUMP, "@vue/shared", "3.5.42", "3.5.44")]
        shared = make_record("@vue/shared", "3.5.43", "3.5.44")

        plan = build_update_plan(make_scan_result(production=[vue], transitive=[shared]), "npm")

        assert [(e.package_name, e.current_version, e.recommended_version) for e in plan.transitive_entries] == [
            ("@vue/shared", "3.5.42", "3.5.44"),
            ("@vue/shared", "3.5.43", "3.5.44"),
        ]


class TestUserOverridesOnDirectPackages:
    """An override the user wrote for a direct package beats the spec the writers put in the manifest.

    pnpm resolves the package against the override and records its value as the importer's
    specifier; npm refuses a direct spec that differs from its override. Either way the bump would
    not land, so the plan holds it at every tier and names the override.
    """

    @staticmethod
    def pnpm_override(value: str, *, ossiq: bool = False) -> ConstraintSource:
        return dataclasses.replace(npm_override(value, ossiq=ossiq), source_file="pnpm-workspace.yaml")

    def test_a_direct_package_the_user_overrode_is_held_and_named(self):
        lodash = make_record("lodash", "4.17.21", "4.18.1")
        lodash.constraint_info = self.pnpm_override("4.17.21")
        debug = make_record("debug", "4.3.4", "4.4.3")

        plan = build_update_plan(make_scan_result(production=[lodash, debug]), "pnpm")

        assert [e.package_name for e in plan.direct_entries] == ["debug"]
        assert [(h.package, h.key, h.value, h.source_file, h.blocked) for h in plan.held_by_user_overrides] == [
            ("lodash", None, "4.17.21", "pnpm-workspace.yaml", ("lodash@4.18.1",))
        ]

    def test_an_exploitable_cve_does_not_lift_the_hold(self):
        """Escalation widens reach, but an override is the user's standing `--override`: it wins at every tier."""
        lodash = make_record("lodash", "4.17.21", "4.18.1")
        lodash.constraint_info = self.pnpm_override("4.17.21")

        plan = build_update_plan(
            make_scan_result(production=[lodash]), "pnpm", strategy=StrategyPlan(default=UpdateStrategy.SECURITY)
        )

        assert plan.direct_entries == []
        assert [h.package for h in plan.held_by_user_overrides] == ["lodash"]

    def test_a_reference_to_the_manifest_spec_moves_with_the_bump(self):
        lodash = make_record("lodash", "4.17.21", "4.18.1")
        lodash.constraint_info = npm_override("$lodash", ossiq=False)

        plan = build_update_plan(make_scan_result(production=[lodash]), "npm")

        assert [e.package_name for e in plan.direct_entries] == ["lodash"]
        assert plan.held_by_user_overrides == []

    def test_an_override_ossiq_wrote_is_not_a_hold(self):
        lodash = make_record("lodash", "4.17.21", "4.18.1")
        lodash.constraint_info = self.pnpm_override("4.17.21", ossiq=True)

        plan = build_update_plan(make_scan_result(production=[lodash]), "pnpm")

        assert [e.package_name for e in plan.direct_entries] == ["lodash"]
        assert plan.held_by_user_overrides == []

    def test_a_forced_version_is_planned_and_not_also_listed_as_held(self):
        lodash = make_record("lodash", "4.17.21", "4.18.1")
        lodash.constraint_info = self.pnpm_override("4.17.21")

        plan = build_update_plan(make_scan_result(production=[lodash]), "pnpm", forced_overrides={"lodash": "4.18.0"})

        assert [(e.package_name, e.recommended_version, e.is_forced) for e in plan.direct_entries] == [
            ("lodash", "4.18.0", True)
        ]
        assert plan.held_by_user_overrides == []


class TestOverrideBumpEntryKey:
    """A family move is keyed to the range from the old copy to the target, not the old copy alone."""

    def test_the_key_spans_old_to_new_so_the_familys_new_edges_match_it(self):
        entry = override_bump_entry(impact_of(ImpactKind.OVERRIDE_BUMP, "@vue/reactivity", "3.5.42", "3.5.43"))

        assert (entry.current_version, entry.recommended_version, entry.override_key) == (
            "3.5.42",
            "3.5.43",
            "3.5.42 - 3.5.43",
        )

    def test_the_range_is_ordered_whichever_way_the_copy_moves(self):
        entry = override_bump_entry(impact_of(ImpactKind.OVERRIDE_BUMP, "x", "2.0.0", "1.9.0"))

        assert entry.override_key == "1.9.0 - 2.0.0"


class TestOverrideTargetResolution:
    """--override has to resolve a user-supplied name the same way everywhere.

    Accepting the alias key in build_update_plan while a sibling validator asked the registry for
    a package literally called `uuid-v11` produced "Unable to load package: uuid-v11" — accepted
    by one half of the command and fatal in the other.
    """

    def scan(self) -> ScanResult:
        first = make_record("uuid", "7.0.3", "11.1.1")
        first.dependency_name = "uuid-v7"
        second = make_record("uuid", "13.0.0", "14.0.2")
        second.dependency_name = "uuid-v11"
        plain = make_record("requests", "2.28.0", "2.32.0")
        return make_scan_result(production=[first, second, plain], transitive=[make_record("urllib3", "1.26.18")])

    def test_an_alias_key_resolves_to_that_alias(self):
        record = find_override_record(self.scan(), "uuid-v11")

        assert record is not None
        assert (record.package_name, record.installed_version) == ("uuid", "13.0.0")

    def test_the_registry_name_resolves_to_a_record_carrying_it(self):
        """Ambiguous by construction — the caller warns; this only has to not crash or invent."""
        record = find_override_record(self.scan(), "uuid")

        assert record is not None
        assert record.package_name == "uuid"

    def test_an_unaliased_direct_dep_resolves_by_its_own_name(self):
        record = find_override_record(self.scan(), "requests")

        assert record is not None and record.package_name == "requests"

    def test_a_transitive_resolves_too(self):
        record = find_override_record(self.scan(), "urllib3")

        assert record is not None and record.package_name == "urllib3"

    def test_an_unknown_name_resolves_to_nothing(self):
        assert find_override_record(self.scan(), "nope") is None

    def test_alias_siblings_are_reported_only_when_there_are_several(self):
        assert override_alias_siblings(self.scan(), "uuid") == ["uuid-v11", "uuid-v7"]
        assert override_alias_siblings(self.scan(), "requests") == []
        assert override_alias_siblings(self.scan(), "nope") == []

    def test_forcing_one_alias_leaves_its_sibling_on_its_own_recommendation(self):
        plan = build_update_plan(self.scan(), "npm", forced_overrides={"uuid-v11": "14.0.2"})

        by_identity = {e.identity: (e.recommended_version, e.is_forced) for e in plan.direct_entries}
        assert by_identity["uuid-v11"] == ("14.0.2", True)
        assert by_identity["uuid-v7"] == ("11.1.1", False)

    def test_forcing_the_registry_name_replaces_every_entry_carrying_it(self):
        plan = build_update_plan(self.scan(), "npm", forced_overrides={"uuid": "14.0.2"})

        uuid_entries = [e for e in plan.direct_entries if e.package_name == "uuid"]
        assert len(uuid_entries) == 1
        assert uuid_entries[0].is_forced is True
