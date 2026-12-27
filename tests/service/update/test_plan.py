"""Tests for building an update plan."""

from __future__ import annotations

import dataclasses
from unittest.mock import MagicMock

from ossiq.domain.common import CapReach, ConstraintType, ProjectPackagesRegistry
from ossiq.domain.holds import RejectionDetail
from ossiq.domain.policy import Policy
from ossiq.domain.release_cutoff import ReleaseCutoff
from ossiq.domain.strategy import RecommendationRung
from ossiq.domain.update_plan import (
    ImpactKind,
    PeerRepair,
    RangeChange,
    TransitiveImpact,
    UpdatePlan,
)
from ossiq.domain.version import PackageVersion
from ossiq.service.project.models import ScanRecord
from ossiq.service.update.models import PlanOptions
from ossiq.service.update.plan import build_update_plan, plan_from_scan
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


class TestBuildUpdatePlan:
    def test_pin_all_defaults_to_false(self):
        plan = build_update_plan(make_scan_result(), "uv")
        assert plan.pin_all is False

    def test_pin_all_propagated(self):
        plan = build_update_plan(make_scan_result(), "uv", pin_all=True)
        assert plan.pin_all is True

    def test_the_managers_cooldown_capability_defaults_to_off_and_is_carried_onto_the_plan(self):
        assert build_update_plan(make_scan_result(), "uv").enforces_cooldown_on_install is False
        assert build_update_plan(
            make_scan_result(), "pnpm", enforces_cooldown_on_install=True
        ).enforces_cooldown_on_install

    def test_pinned_entry_included(self):
        result = make_scan_result(production=[make_pinned_record("requests", "2.28.0", "2.31.0")])
        plan = build_update_plan(result, "uv")
        assert len(plan.direct_entries) == 1
        assert plan.direct_entries[0].package_name == "requests"

    def test_installed_versions_includes_all_packages(self):
        result = make_scan_result(
            production=[make_record("requests", "2.28.0", "2.32.0")],
            optional=[make_record("pytest", "7.0.0")],
            transitive=[make_record("urllib3", "1.26.18")],
        )
        plan = build_update_plan(result, "uv")
        assert plan.installed_versions == {
            "requests": "2.28.0",
            "pytest": "7.0.0",
            "urllib3": "1.26.18",
        }

    def test_installed_versions_includes_packages_without_recommendations(self):
        result = make_scan_result(production=[make_record("stable-pkg", "1.0.0")])
        plan = build_update_plan(result, "uv")
        assert "stable-pkg" in plan.installed_versions

    def test_direct_entries_from_production_and_optional(self):
        result = make_scan_result(
            production=[make_record("requests", "2.28.0", "2.32.0")],
            optional=[make_record("pytest", "7.0.0", "8.0.0")],
        )
        plan = build_update_plan(result, "uv")
        names = {e.package_name for e in plan.direct_entries}
        assert names == {"requests", "pytest"}

    def test_no_entry_when_recommended_equals_installed(self):
        result = make_scan_result(production=[make_record("unchanged", "1.0.0", "1.0.0")])
        plan = build_update_plan(result, "uv")
        assert not plan.direct_entries

    def test_transitive_deduped_and_sorted(self):
        result = make_scan_result(
            transitive=[
                make_record("zlib", "1.2.0", "1.3.0"),
                make_record("attrs", "21.0.0", "23.0.0"),
                make_record("zlib", "1.2.0", "1.4.0"),  # duplicate, last wins
            ]
        )
        plan = build_update_plan(result, "uv")
        assert [e.package_name for e in plan.transitive_entries] == ["attrs", "zlib"]
        zlib_entry = next(e for e in plan.transitive_entries if e.package_name == "zlib")
        assert zlib_entry.recommended_version == "1.4.0"

    def test_transitive_version_overridden_by_impact(self):
        """Impact projected version beats the transitive solver's recommendation.

        Scenario: wagtail 7.4 requires modelsearch>=1.3,<1.4, but the transitive solver
        (using current-lockfile constraints) recommends modelsearch 1.2.2. The impact's
        projected_version (1.3.1) must win to avoid a uv lock conflict.
        """
        modelsearch_impact = TransitiveImpact(
            package_name="modelsearch",
            current_version="1.1.1",
            projected_version="1.3.1",
            new_constraint=">=1.3,<1.4",
            driven_by="wagtail",
            has_conflict=False,
            conflict=None,
        )
        wagtail = make_record("wagtail", "7.3.1", "7.4")
        wagtail.update_transitive_impacts = [modelsearch_impact]

        modelsearch = make_record("modelsearch", "1.1.1", "1.2.2")

        result = make_scan_result(production=[wagtail], transitive=[modelsearch])
        plan = build_update_plan(result, "uv")

        modelsearch_entry = next(e for e in plan.transitive_entries if e.package_name == "modelsearch")
        assert modelsearch_entry.recommended_version == "1.3.1"

    def test_direct_package_not_in_transitive_when_no_direct_update(self):
        """Direct dep with no pending update must not appear in transitive_entries
        even if the transitive solver recommends a higher version."""
        typer_direct = make_record("typer", "0.24.2")
        typer_transitive = make_record("typer", "0.24.2", "0.25.1")

        result = make_scan_result(production=[typer_direct], transitive=[typer_transitive])
        plan = build_update_plan(result, "uv")

        assert not plan.direct_entries
        assert not plan.transitive_entries

    def test_transitive_impact_with_conflict_not_applied(self):
        """Impact with has_conflict=True must not override the solver's recommendation."""
        conflicting_impact = TransitiveImpact(
            package_name="modelsearch",
            current_version="1.1.1",
            projected_version=None,
            new_constraint=">=1.3,<1.4",
            driven_by="wagtail",
            has_conflict=True,
            conflict=RejectionDetail("no version satisfies", ("all constraints",)),
        )
        wagtail = make_record("wagtail", "7.3.1", "7.4")
        wagtail.update_transitive_impacts = [conflicting_impact]

        modelsearch = make_record("modelsearch", "1.1.1", "1.2.2")

        result = make_scan_result(production=[wagtail], transitive=[modelsearch])
        plan = build_update_plan(result, "uv")

        modelsearch_entry = next(e for e in plan.transitive_entries if e.package_name == "modelsearch")
        assert modelsearch_entry.recommended_version == "1.2.2"


class TestSecurityFilter:
    """Which packages carry a recommendation under `security` is now decided upstream by
    service.project.strategy.apply.apply_update_strategy (see tests/strategy/test_targeting.py and
    tests/service/strategy/) — build_update_plan no longer filters by CVE itself,
    it only decides cooldown/widening holds over whatever recommendation is already present."""

    def cve_record(self, name: str, installed: str, recommended: str) -> ScanRecord:
        record = make_record(name, installed, recommended)
        record.cve = [make_cve(name)]
        return record

    def test_held_for_cooldown_empty_for_security_entry(self):
        """A CVE-carrying entry bypasses the cooldown hold regardless of the run's tier."""
        record = self.cve_record("urllib3", "1.26.0", "1.26.19")
        record.recommended_version_reason = reason_with_age("1.26.19", age_days=1)
        result = make_scan_result(production=[record])
        plan = build_update_plan(result, "uv", cooldown_period=7)
        assert [e.package_name for e in plan.direct_entries] == ["urllib3"]
        assert not plan.held_for_cooldown

    def test_default_keeps_non_cve_entries(self):
        result = make_scan_result(production=[make_record("requests", "2.28.0", "2.32.0")])
        plan = build_update_plan(result, "uv")
        assert [e.package_name for e in plan.direct_entries] == ["requests"]


class TestVersionDefined:
    """UpdateEntry.version_defined is what api_uv.resolve_direct_specifier rewrites into
    pyproject.toml, so it must be the root manifest's own spec, not the last-writer-wins
    accumulator some transitive parent contributed to.
    """

    def test_reads_the_declaration_over_the_lww_constraint(self):
        record = make_record("pydantic", "2.12.5", "2.13.5")
        record.version_constraint = ">=2.0.0,<3.0.0"
        record.version_constraint_declared = ">=2.0.0"
        plan = build_update_plan(make_scan_result(production=[record]), "uv")
        assert plan.direct_entries[0].version_defined == ">=2.0.0"

    def test_falls_back_to_the_lww_constraint_when_nothing_is_declared(self):
        record = make_record("urllib3", "2.6.3", "2.7.0")
        record.version_constraint = ">=2.0.0"
        plan = build_update_plan(make_scan_result(transitive=[record]), "uv")
        assert plan.transitive_entries[0].version_defined == ">=2.0.0"

    def test_forced_entry_reads_the_declaration_too(self):
        record = make_record("requests", "2.31.0", None)
        record.version_constraint = ">=2.0.0,<3.0.0"
        record.version_constraint_declared = "~=2.31.0"
        plan = build_update_plan(make_scan_result(production=[record]), "uv", forced_overrides={"requests": "2.34.2"})
        assert plan.direct_entries[0].version_defined == "~=2.31.0"


class TestPeerRepairsInThePlan:
    def test_a_repair_carries_into_the_plan_with_its_family_moves_as_override_entries(self):
        move = impact_of(ImpactKind.OVERRIDE_BUMP, "@vue/shared", "3.5.42", "3.5.43")
        repair = PeerRepair("@vue/server-renderer", "~3.5.43", True, ("@vue/test-utils",), (move,))
        result = dataclasses.replace(
            make_scan_result(transitive=[make_record("@vue/shared", "3.5.43")]), peer_repairs=[repair]
        )

        plan = build_update_plan(result, "npm")

        assert plan.peer_repairs == [repair]
        assert [
            (e.package_name, e.current_version, e.recommended_version, e.constraint_type)
            for e in plan.transitive_entries
        ] == [("@vue/shared", "3.5.42", "3.5.43", ConstraintType.OVERRIDE)]


class TestCarriesKnownBreak:
    """The structural-gate escape hatch: when every installable release is gated, build_candidates
    admits the newest anyway rather than blanking the recommendation. That pick can sit inside the
    declared range - `uuid@>11.0.0` admits ESM-only 14.0.2 - so widens_constraint is False and
    nothing else would ask before writing it.
    """

    def test_a_break_carrying_pick_is_flagged(self) -> None:
        record = make_record("uuid", "11.1.0", recommended="14.0.2")
        record.compatibility.breaking_change = "ESM-only from 12.0.0"

        plan = build_update_plan(make_scan_result(production=[record]), "npm")

        entry = plan.direct_entries[0]
        assert entry.carries_known_break is True
        # In range, so the widening gate would not have caught it - that was the hole.
        assert entry.widens_constraint is False

    def test_it_is_still_applied_not_withheld(self) -> None:
        """The acknowledgement is the gate, so --yes and MCP callers keep working unchanged."""
        record = make_record("uuid", "11.1.0", recommended="14.0.2")
        record.compatibility.breaking_change = "ESM-only from 12.0.0"

        plan = build_update_plan(make_scan_result(production=[record]), "npm")

        assert [e.package_name for e in plan.direct_entries] == ["uuid"]
        assert plan.held_for_widening == []

    def test_a_clean_pick_is_not_flagged(self) -> None:
        record = make_record("lodash", "4.17.20", recommended="4.17.21")

        plan = build_update_plan(make_scan_result(production=[record]), "npm")

        assert plan.direct_entries[0].carries_known_break is False

    def test_an_override_forced_pick_is_never_flagged(self) -> None:
        """--override is explicit user intent, exempt from the acknowledgement prompt for the same
        reason it is exempt from is_held_for_widening."""
        record = make_record("uuid", "11.1.0", recommended="14.0.2")
        record.compatibility.breaking_change = "ESM-only from 12.0.0"

        plan = build_update_plan(
            make_scan_result(production=[record]),
            "npm",
            forced_overrides={"uuid": "14.0.2"},
        )

        entry = plan.direct_entries[0]
        assert entry.is_forced is True
        assert entry.carries_known_break is False

    def test_a_transitive_break_carrying_pick_is_flagged_too(self) -> None:
        record = make_record("uuid", "11.1.0", recommended="14.0.2")
        record.compatibility.breaking_change = "ESM-only from 12.0.0"

        plan = build_update_plan(make_scan_result(transitive=[record]), "npm")

        assert plan.transitive_entries[0].carries_known_break is True


class TestNpmAliasIdentity:
    """Two npm aliases of one package must stay two entries.

    `uuid-v7: "npm:uuid@^7.0.0"` and `uuid-v11: "npm:uuid@>11.0.0"` both carry
    `package_name == "uuid"`, so the widening and cooldown partitions — which subtracted by
    registry name — dropped the sibling of any held entry from the plan entirely. On
    testdata/npm/version-constrained that silently removed uuid 13.0.0 -> ESM-only 14.0.2 from
    both the plan table and the acknowledgement prompt.
    """

    def alias_record(self, alias: str, installed: str, recommended: str) -> ScanRecord:
        record = make_record("uuid", installed, recommended)
        record.dependency_name = alias
        record.version_constraint = f"npm:uuid@^{installed}"
        return record

    def test_holding_one_alias_for_widening_keeps_its_sibling(self):
        held = self.alias_record("uuid-v7", "7.0.3", "11.1.1")
        held.recommended_from_rung = RecommendationRung.LATEST
        kept = self.alias_record("uuid-v11", "13.0.0", "14.0.2")
        kept.recommended_from_rung = RecommendationRung.IN_RANGE

        plan = build_update_plan(make_scan_result(production=[held, kept]), "npm")

        assert [e.identity for e in plan.held_for_widening] == ["uuid-v7"]
        assert [e.identity for e in plan.direct_entries] == ["uuid-v11"]

    def test_holding_one_alias_for_cooldown_keeps_its_sibling(self):
        held = self.alias_record("uuid-v7", "7.0.3", "7.1.0")
        held.recommended_version_reason = reason_with_age("7.1.0", age_days=1)
        kept = self.alias_record("uuid-v11", "13.0.0", "14.0.2")
        kept.recommended_version_reason = reason_with_age("14.0.2", age_days=400)

        plan = build_update_plan(make_scan_result(production=[held, kept]), "npm", cooldown_period=7)

        assert [e.identity for e in plan.held_for_cooldown] == ["uuid-v7"]
        assert [e.identity for e in plan.direct_entries] == ["uuid-v11"]

    def test_override_by_alias_key_resolves_that_alias_only(self):
        first = self.alias_record("uuid-v7", "7.0.3", "7.1.0")
        second = self.alias_record("uuid-v11", "13.0.0", "14.0.2")

        plan = build_update_plan(
            make_scan_result(production=[first, second]),
            "npm",
            forced_overrides={"uuid-v7": "7.5.0"},
        )

        forced = [e for e in plan.direct_entries if e.is_forced]
        assert [(e.identity, e.recommended_version) for e in forced] == [("uuid-v7", "7.5.0")]
        assert [e.recommended_version for e in plan.direct_entries if not e.is_forced] == ["14.0.2"]

    def test_identity_falls_back_to_the_registry_name(self):
        record = make_record("requests", "2.28.0", "2.32.0")
        record.dependency_name = None

        entry = build_update_plan(make_scan_result(production=[record]), "uv").direct_entries[0]

        assert entry.identity == "requests"
        assert entry.display_name == "requests"

    def test_display_name_names_both_spellings_when_aliased(self):
        record = self.alias_record("uuid-v7", "7.0.3", "7.1.0")

        entry = build_update_plan(make_scan_result(production=[record]), "npm").direct_entries[0]

        assert entry.display_name == "uuid-v7 (uuid)"


class TestPlanFromScan:
    """Rebuilding a plan from a scan already made: how `upgrade start` adds an exemption without rescanning."""

    def sources(self, cutoff: ReleaseCutoff | None = RELEASE_CUTOFF) -> MagicMock:
        sources = MagicMock()
        sources.release_cutoff = cutoff
        sources.policy = Policy()
        sources.settings.cooldown_period = 7
        sources.packages_manager.package_manager_type.name = "UV"
        sources.packages_manager.enforces_cooldown_on_install = False
        sources.packages_registry.package_registry = ProjectPackagesRegistry.PYPI
        sources.packages_registry.package_version_peers.return_value = {}
        sources.packages_registry.package_versions.return_value = [
            PackageVersion(
                version=version,
                license=None,
                package_url=f"https://pypi.org/project/certifi/{version}/",
                declared_dependencies={},
                published_date_iso=published,
            )
            for version, published in (
                ("2026.8.1", "2026-08-01T00:00:00Z"),
                ("2026.10.18", "2026-10-18T16:21:00Z"),
            )
        ]
        return sources

    def plan(self, version: str, cutoff: ReleaseCutoff | None = RELEASE_CUTOFF) -> UpdatePlan:
        scan_result = make_scan_result(transitive=[make_record("certifi", "2026.7.22")])
        options = PlanOptions(project_path=".", overrides=(("certifi", version),))
        sources, rescanned, plan = plan_from_scan(self.sources(cutoff), scan_result, options)
        assert rescanned is scan_result
        return plan

    def test_the_plan_shows_the_ranges_the_package_manager_says_it_will_write(self):
        sources = self.sources()
        sources.cap_reach = CapReach.MAJOR
        change = RangeChange(">=1,<2", ">=1,<3")
        tag = RangeChange("latest", "2.1.0")
        sources.packages_manager.range_changes.return_value = {"requests": (change,), "ms": (tag,)}
        scan_result = make_scan_result(production=[make_record("requests", "1.0", "2.5"), make_record("six", "1", "2")])

        _, _, plan = plan_from_scan(sources, scan_result, PlanOptions(project_path="."))

        assert {e.package_name: e.range_changes for e in plan.direct_entries} == {"requests": (change,), "six": ()}
        assert plan.pinned_tags == {"ms": (tag,)}  # a package the plan does not move
        assert plan.cap_reach is CapReach.MAJOR
        assert sources.packages_manager.range_changes.call_args.args[0].cap_reach is CapReach.MAJOR

    def test_the_reach_a_run_asks_for_beats_the_one_the_project_sets(self):
        sources = self.sources()
        sources.cap_reach = CapReach.MAJOR
        sources.packages_manager.range_changes.return_value = {}
        options = PlanOptions(project_path=".", raise_caps_to=CapReach.VERSION)

        _, _, plan = plan_from_scan(sources, make_scan_result(production=[make_record("six", "1", "2")]), options)

        assert plan.cap_reach is CapReach.VERSION

    def test_a_forced_release_past_the_cutoff_is_marked_for_exemption(self):
        assert self.plan("2026.10.18").transitive_entries[0].published_past_cutoff == PUBLISHED

    def test_a_forced_release_the_cutoff_admits_is_not(self):
        assert self.plan("2026.8.1").transitive_entries[0].published_past_cutoff is None

    def test_without_a_cutoff_nothing_is_marked(self):
        assert self.plan("2026.10.18", cutoff=None).transitive_entries[0].published_past_cutoff is None
