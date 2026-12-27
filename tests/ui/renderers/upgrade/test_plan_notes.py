"""Tests for the notes an update plan prints beside its steps: what it holds back, forces and adds."""

from __future__ import annotations

import dataclasses
from datetime import UTC, datetime

from rich.console import Console

from ossiq.domain.common import ConstraintType
from ossiq.domain.holds import OverrideHold, PassOrdering, PeerHold
from ossiq.domain.provenance import PolicyHold
from ossiq.domain.strategy import RecommendationRung
from ossiq.domain.update_plan import (
    ConfigHold,
    ImpactKind,
    RangeChange,
    RecommendationReason,
    TransitiveImpact,
    UpdateEntry,
    UpdatePlan,
)
from ossiq.ui.renderers.upgrade.plan_notes import render_plan_notes


def reason_with_age(version: str, age_days: int) -> RecommendationReason:
    return RecommendationReason(
        selected_version=version,
        constraint=None,
        hard_rejections=[],
        soft_rejections=[],
        lower_semver_alternatives=[],
        age_days=age_days,
        is_latest=False,
    )


def make_entry(
    name: str,
    current: str,
    recommended: str,
    age_days: int,
    is_direct: bool,
    carries_known_break: bool = False,
    dependency_name: str | None = None,
) -> UpdateEntry:
    return UpdateEntry(
        package_name=name,
        dependency_name=dependency_name,
        current_version=current,
        recommended_version=recommended,
        is_direct=is_direct,
        reason=reason_with_age(recommended, age_days),
        constraint_type=ConstraintType.DECLARED,
        carries_known_break=carries_known_break,
    )


def render(plan: UpdatePlan, monkeypatch) -> str:
    recording = Console(record=True, width=120)
    render_plan_notes(recording, plan)
    return recording.export_text()


def make_plan(
    direct_entries: list[UpdateEntry] | None = None,
    transitive_entries: list[UpdateEntry] | None = None,
    held_for_cooldown: list[UpdateEntry] | None = None,
    held_for_widening: list[UpdateEntry] | None = None,
    cooldown_period: int = 7,
) -> UpdatePlan:
    return UpdatePlan(
        project_name="frontend",
        project_path="/tmp/frontend",
        registry_type="NPM",
        package_manager_name="npm",
        direct_entries=direct_entries or [],
        transitive_entries=transitive_entries or [],
        held_for_cooldown=held_for_cooldown or [],
        held_for_widening=held_for_widening or [],
        cooldown_period=cooldown_period,
    )


def test_held_for_cooldown_section_lists_package(monkeypatch):
    plan = make_plan(
        held_for_cooldown=[make_entry("@vue/reactivity", "3.5.35", "3.5.38", 0, is_direct=False)],
        cooldown_period=7,
    )
    output = render(plan, monkeypatch)
    assert "Held for cooldown" in output
    assert "7-day" in output
    assert "@vue/reactivity" in output
    assert "3.5.38" in output


def two_pass_plan() -> UpdatePlan:
    router = dataclasses.replace(make_entry("vue-router", "5.1.0", "5.4.0", 18, is_direct=True), install_pass=1)
    pinia = dataclasses.replace(make_entry("pinia", "3.0.4", "4.1.0", 11, is_direct=True), install_pass=2)
    ordering = PassOrdering(
        requirer_key=router.move_key,
        requirer="vue-router",
        requirer_version="5.1.0",
        peer="pinia",
        peer_version="4.1.0",
        spec="^3.0.4",
    )
    return dataclasses.replace(make_plan(direct_entries=[pinia, router]), pass_orderings=[ordering])


def test_package_manager_holds_get_their_own_section(monkeypatch):
    by_uv = dataclasses.replace(
        make_entry("idna", "3.7", "3.10", 3, is_direct=True),
        held_by="uv exclude-newer",
        held_cutoff=datetime(2026, 9, 24, 12, 0, tzinfo=UTC),
    )
    by_cooldown = make_entry("@vue/reactivity", "3.5.35", "3.5.38", 0, is_direct=False)
    plan = make_plan(held_for_cooldown=[by_uv, by_cooldown], cooldown_period=7)

    output = render(plan, monkeypatch)

    cooldown_section, uv_section = output.split("Held by uv exclude-newer")
    assert "@vue/reactivity" in cooldown_section and "idna" not in cooldown_section
    assert "idna" in uv_section and "@vue/reactivity" not in uv_section
    assert "2026-09-24 12:00 UTC" in uv_section


def test_a_package_manager_hold_with_no_publish_date_says_the_index_sent_no_upload_time(monkeypatch):
    undated = dataclasses.replace(
        make_entry("acme-lib", "1.0.0", "1.1.0", 0, is_direct=True),
        reason=dataclasses.replace(reason_with_age("1.1.0", 0), age_days=None),
        held_by="uv exclude-newer",
        held_cutoff=datetime(2026, 9, 24, 12, 0, tzinfo=UTC),
    )

    output = render(make_plan(held_for_cooldown=[undated], cooldown_period=7), monkeypatch)

    assert "no upload time" in output
    assert "0d" not in output


def test_only_package_manager_holds_print_no_cooldown_header(monkeypatch):
    by_uv = dataclasses.replace(
        make_entry("idna", "3.7", "3.10", 3, is_direct=True),
        held_by="uv exclude-newer",
        held_cutoff=datetime(2026, 9, 24, 12, 0, tzinfo=UTC),
    )
    output = render(make_plan(held_for_cooldown=[by_uv], cooldown_period=7), monkeypatch)
    assert "Held by uv exclude-newer" in output
    assert "7-day cooldown" not in output


def test_held_for_widening_section_lists_package_and_declared_range(monkeypatch):
    entry = UpdateEntry(
        package_name="pydantic",
        current_version="1.10.13",
        recommended_version="1.10.26",
        is_direct=True,
        reason=reason_with_age("1.10.26", 200),
        version_defined="==1.10.13",
        constraint_type=ConstraintType.PINNED,
        from_rung=RecommendationRung.IN_MAJOR,
    )
    plan = make_plan(held_for_widening=[entry])
    output = render(plan, monkeypatch)
    assert "constraint widening" in output
    assert "pydantic" in output
    assert "1.10.13" in output
    assert "==1.10.13" in output
    assert "1.10.26" in output
    assert "same major" in output


def test_user_override_holds_get_their_own_section(monkeypatch):
    plan = dataclasses.replace(
        make_plan(),
        held_by_user_overrides=[
            OverrideHold(
                package="@vue/shared",
                value="3.5.42",
                source_file="package.json",
                blocked=("vue@3.5.43", "vue-router@5.0.5"),
            ),
            OverrideHold(package="minimatch", key="^9.0.0", value="9.0.9", blocked=("minimatch@9.0.10",)),
        ],
    )

    output = render(plan, monkeypatch)

    assert "Held by overrides you wrote" in output
    assert "@vue/shared" in output and "3.5.42" in output
    assert "vue@3.5.43, vue-router@5.0.5" in output
    assert "minimatch@^9.0.0" in output


def test_no_user_override_section_without_holds(monkeypatch):
    output = render(make_plan(direct_entries=[make_entry("vue", "3.5.42", "3.5.43", 20, is_direct=True)]), monkeypatch)

    assert "Held by overrides you wrote" not in output


def test_peer_holds_get_their_own_section(monkeypatch):
    plan = dataclasses.replace(
        make_plan(),
        held_by_peers=[
            PeerHold("typescript", "7.0.2", "@typescript-eslint/utils", ">=4.8.4 <6.1.0", others=7),
            PeerHold("vue", "3.5.44", "@vue/server-renderer", "3.5.43"),
        ],
    )

    output = render(plan, monkeypatch)

    assert "Held by peer dependencies" in output
    assert "typescript" in output and "7.0.2" in output
    assert "@typescript-eslint/utils (+7" in output and ">=4.8.4 <6.1.0" in output
    assert "@vue/server-renderer" in output and "(+0 more)" not in output


def test_policy_holds_get_their_own_section(monkeypatch):
    plan = dataclasses.replace(
        make_plan(),
        held_by_policy=[PolicyHold("axios", "1.8.0", "trust downgrade: no provenance")],
    )

    output = render(plan, monkeypatch)

    assert "Held by your supply-chain policy" in output
    assert "axios" in output and "1.8.0" in output and "trust downgrade: no provenance" in output


def test_config_holds_get_their_own_section(monkeypatch):
    plan = dataclasses.replace(make_plan(), held_by_config=[ConfigHold("vite", "breaks the build")])

    output = render(plan, monkeypatch)

    assert "Held by .ossiq.yaml" in output and "vite" in output and "breaks the build" in output


def test_the_tags_a_step_pins_are_listed(monkeypatch):
    plan = dataclasses.replace(make_plan(), pinned_tags={"ms": (RangeChange("latest", "2.1.0"),)})

    assert "ms  latest → 2.1.0" in render(plan, monkeypatch)
    assert "tags" not in render(make_plan(), monkeypatch)


def test_no_policy_section_without_holds(monkeypatch):
    output = render(make_plan(direct_entries=[make_entry("vue", "3.5.42", "3.5.43", 20, is_direct=True)]), monkeypatch)

    assert "supply-chain policy" not in output


def test_no_peer_section_without_holds(monkeypatch):
    output = render(make_plan(direct_entries=[make_entry("vue", "3.5.42", "3.5.43", 20, is_direct=True)]), monkeypatch)

    assert "Held by peer dependencies" not in output


def make_forced_entry(name: str, current: str, recommended: str, is_direct: bool) -> UpdateEntry:
    return UpdateEntry(
        package_name=name,
        current_version=current,
        recommended_version=recommended,
        is_direct=is_direct,
        reason=None,
        constraint_type=ConstraintType.OVERRIDE,
        is_forced=True,
    )


def test_a_forced_entry_brings_the_warning_that_it_bypasses_the_solver(monkeypatch):
    plan = make_plan(transitive_entries=[make_forced_entry("urllib3", "1.26.0", "1.26.19", is_direct=False)])
    output = render(plan, monkeypatch)
    assert "bypass solver compatibility checks" in output


def test_no_forced_warning_without_forced_entries(monkeypatch):
    plan = make_plan(direct_entries=[make_entry("requests", "2.28.0", "2.32.0", 90, is_direct=True)])
    output = render(plan, monkeypatch)
    assert "bypass solver compatibility checks" not in output


class TestAliasedPackageNames:
    """Two npm aliases of one package must not render as two identical rows."""

    def test_widening_row_names_the_manifest_key(self, monkeypatch):
        entry = make_entry("uuid", "7.0.3", "11.1.1", 30, True, dependency_name="uuid-v7")
        plan = make_plan(held_for_widening=[entry])

        assert "uuid-v7 (uuid)" in render(plan, monkeypatch)


class TestNewDependencyCooldownNotice:
    """A new transitive package younger than the cooldown is warned about, unless the manager holds it."""

    @staticmethod
    def plan_with_fresh_new_dep(**changes) -> UpdatePlan:
        fresh = TransitiveImpact(
            package_name="left-pad",
            current_version=None,
            projected_version="1.3.0",
            new_constraint="^1.3.0",
            driven_by="express",
            has_conflict=False,
            projected_age_days=2,
            kind=ImpactKind.NEW_DEP,
        )
        entry = dataclasses.replace(
            make_entry("express", "4.18.0", "4.19.0", 30, is_direct=True), transitive_impacts=[fresh]
        )
        return dataclasses.replace(make_plan(direct_entries=[entry]), package_manager_name="PNPM", **changes)

    def test_the_warning_stands_when_nothing_holds_the_new_dependency(self, monkeypatch):
        output = render(self.plan_with_fresh_new_dep(), monkeypatch)

        assert "younger than the 7-day cooldown" in output
        assert "installs new dependencies" not in output

    def test_a_manager_that_enforces_the_cooldown_says_so_instead(self, monkeypatch):
        output = render(self.plan_with_fresh_new_dep(enforces_cooldown_on_install=True), monkeypatch)

        assert "pnpm installs new dependencies under the 7-day cooldown" in output
        assert "younger than the 7-day cooldown" not in output

    def test_no_cooldown_means_no_notice_at_all(self, monkeypatch):
        plan = self.plan_with_fresh_new_dep(enforces_cooldown_on_install=True, cooldown_period=0)

        output = render(plan, monkeypatch)

        assert "installs new dependencies" not in output
        assert "younger than" not in output
