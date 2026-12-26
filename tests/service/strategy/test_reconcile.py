"""Tests for reconciling picks against peer and requirement ranges."""

from unittest.mock import MagicMock, patch

import pytest

from ossiq.domain.holds import PeerHold, RejectionDetail
from ossiq.domain.prereleases import Prereleases
from ossiq.domain.project import IncomingEdge, InstalledCopy
from ossiq.domain.update_plan import ImpactKind, TransitiveImpact
from ossiq.domain.version import PackageVersion, PeerDependency
from ossiq.service.project.models import ScanRecord
from ossiq.service.project.strategy.apply import apply_update_strategy
from ossiq.service.project.strategy.conflicts import PeerConflict, find_peer_conflict
from ossiq.service.project.strategy.rejections import peer_hold
from ossiq.service.update_impact.simulate import DirectUpdateImpact
from ossiq.strategy.pyramid import UpdateStrategy, withholds_widening
from tests.service.strategy.helpers import (
    CONSTRAINT_SOURCE,
    NOW,
    STANDARD_PLAN,
    make_npm_registry,
    make_record,
    make_registry,
    pv,
)


class TestPeerReconciliation:
    """Each pick is made alone, so a last pass sends back any that peer-require another pick out."""

    @staticmethod
    def apply(records: list[ScanRecord], registry: MagicMock, **kwargs) -> None:
        kwargs.setdefault("transitive_by_name", {})
        apply_update_strategy(
            records,
            registry,
            STANDARD_PLAN,
            versions_since={
                (r.package_name, r.installed_version): list(registry.package_versions(r.package_name)) for r in records
            },
            installed_names=set(),
            prereleases=Prereleases(),
            now=NOW,
            **kwargs,
        )

    @staticmethod
    def lockstep(*, renderer_follows: bool) -> tuple[MagicMock, ScanRecord, ScanRecord]:
        """vue, and a direct @vue/server-renderer that peer-pins vue exactly."""
        renderer = [pv("3.5.43", peers={"vue": PeerDependency("3.5.43")})]
        if renderer_follows:
            renderer.append(pv("3.5.44", peers={"vue": PeerDependency("3.5.44")}))
        registry = make_npm_registry({"vue": [pv("3.5.43"), pv("3.5.44")], "@vue/server-renderer": renderer})
        return registry, make_record("vue", "3.5.43"), make_record("@vue/server-renderer", "3.5.43")

    def test_a_lockstep_pair_that_can_follow_moves_together(self) -> None:
        registry, vue, renderer = self.lockstep(renderer_follows=True)

        self.apply([vue, renderer], registry)

        assert (vue.recommended_version, renderer.recommended_version) == ("3.5.44", "3.5.44")

    def test_a_pair_where_one_half_cannot_follow_does_not_move_at_all(self) -> None:
        """Never a mismatched pair: vue stays when no server-renderer exists for 3.5.44."""
        registry, vue, renderer = self.lockstep(renderer_follows=False)

        self.apply([vue, renderer], registry)

        assert vue.recommended_version is None
        assert renderer.recommended_version is None

    def test_the_refusal_is_recorded_so_the_plan_can_say_why(self) -> None:
        registry, vue, renderer = self.lockstep(renderer_follows=False)

        self.apply([vue, renderer], registry)

        (refused,) = vue.rejected_candidates
        assert refused.version == "3.5.44"
        assert refused.reason == "@vue/server-renderer peer-requires vue"
        assert refused.detail == RejectionDetail("3.5.44 violates", ("3.5.43",))
        assert refused.held_by_peer == PeerHold("vue", "3.5.44", "@vue/server-renderer", "3.5.43")

    def test_a_refused_pick_falls_back_to_the_newest_release_that_fits(self) -> None:
        registry = make_npm_registry(
            {
                "vue": [pv("3.5.43"), pv("3.5.44"), pv("3.5.45")],
                "@vue/server-renderer": [
                    pv("3.5.43", peers={"vue": PeerDependency("3.5.43")}),
                    pv("3.5.44", peers={"vue": PeerDependency("3.5.44")}),
                ],
            }
        )
        vue, renderer = make_record("vue", "3.5.43"), make_record("@vue/server-renderer", "3.5.43")

        self.apply([vue, renderer], registry)

        assert (vue.recommended_version, renderer.recommended_version) == ("3.5.44", "3.5.44")

    def test_a_sibling_range_that_rules_out_many_releases_holds_the_pick_in_place(self) -> None:
        """quasar-cdk: eslint-plugin-import rules out all 25 eslint 10 releases; ten rounds once let 10.8.1 through."""
        eslint_10 = (
            *("10.0.0", "10.0.1", "10.0.2", "10.0.3", "10.1.0", "10.2.0", "10.2.1", "10.3.0", "10.4.0", "10.4.1"),
            *("10.5.0", "10.6.0", "10.7.0", "10.8.0", "10.8.1", "10.9.0", "10.9.1"),
            *(f"10.{minor}.0" for minor in range(10, 18)),
        )
        import_peer = PeerDependency("^2 || ^3 || ^4 || ^5 || ^6 || ^7.2.0 || ^8 || ^9")
        registry = make_npm_registry(
            {
                "eslint": [pv("9.39.5"), *map(pv, eslint_10)],
                "eslint-plugin-import": [pv("2.32.0", peers={"eslint": import_peer})],
            }
        )
        eslint, plugin = make_record("eslint", "9.39.5"), make_record("eslint-plugin-import", "2.32.0")

        self.apply([eslint, plugin], registry)

        assert eslint.recommended_version is None
        assert [r.reason for r in eslint.rejected_candidates] == ["eslint-plugin-import peer-requires eslint"]

    def test_a_pick_whose_own_peers_clash_release_after_release_settles_past_ten_rounds(self) -> None:
        """Its own peer range refuses one release per round, so twelve rounds must all run."""
        registry = make_npm_registry(
            {
                "host": [pv("1.0.0")],
                "plugin": [
                    pv("1.0.0", peers={"host": PeerDependency("^1")}),
                    *(pv(f"1.{minor}.0", peers={"host": PeerDependency("^2")}) for minor in range(1, 13)),
                ],
            }
        )
        host, plugin = make_record("host", "1.0.0"), make_record("plugin", "1.0.0")

        self.apply([host, plugin], registry)

        assert plugin.recommended_version is None

    def test_a_package_the_plan_never_moves_is_held_in_place(self) -> None:
        """An ignored package is not a record here, but its installed peers still bind."""
        registry = make_npm_registry(
            {"plugin": [pv("1.0.0"), pv("2.0.0", peers={"host": PeerDependency("^2")})], "host": [pv("1.0.0")]}
        )
        plugin = make_record("plugin", "1.0.0")

        self.apply([plugin], registry, fixed_versions={"host": "1.0.0"})

        assert plugin.recommended_version is None
        (refused,) = plugin.rejected_candidates
        assert refused.reason == "plugin 2.0.0 peer-requires host"
        assert refused.detail == RejectionDetail("held at 1.0.0, wanted", ("^2",))
        assert refused.held_by_peer is None

    def test_a_range_the_installed_pair_already_missed_does_not_block_a_bump(self) -> None:
        registry = make_npm_registry(
            {
                "plugin": [
                    pv("1.0.0", peers={"host": PeerDependency("^1")}),
                    pv("1.1.0", peers={"host": PeerDependency("^1")}),
                ]
            }
        )
        plugin = make_record("plugin", "1.0.0")

        self.apply([plugin], registry, fixed_versions={"host": "2.0.0"})

        assert plugin.recommended_version == "1.1.0"

    def test_a_pick_is_held_to_where_a_transitive_package_ends_up(self):
        """The transitive pass moved host to 2.0.0; plugin 1.1.0 still peer-requires ^1, so it can't follow."""
        registry = make_npm_registry(
            {
                "plugin": [
                    pv("1.0.0", peers={"host": PeerDependency("^1 || ^2")}),
                    pv("1.1.0", peers={"host": PeerDependency("^1")}),
                ]
            }
        )
        plugin = make_record("plugin", "1.0.0")

        self.apply([plugin], registry, fixed_versions={"host": "2.0.0"}, fixed_installed={"host": "1.0.0"})

        assert plugin.recommended_version is None
        (refused,) = plugin.rejected_candidates
        assert refused.detail == RejectionDetail("held at 2.0.0, wanted", ("^1",))

    def test_a_transitive_package_that_peer_requires_the_pick_holds_it(self):
        registry = make_npm_registry(
            {
                "vue": [pv("3.5.43"), pv("3.5.44")],
                "@vue/server-renderer": [pv("3.5.43", peers={"vue": PeerDependency("3.5.43")})],
            }
        )
        vue = make_record("vue", "3.5.43")

        self.apply([vue], registry, fixed_versions={"@vue/server-renderer": "3.5.43"})

        assert vue.recommended_version is None
        assert vue.rejected_candidates[0].held_by_peer == PeerHold("vue", "3.5.44", "@vue/server-renderer", "3.5.43")

    @pytest.mark.parametrize(
        ("kind", "owners", "expected"),
        [
            (ImpactKind.NEW_COPY, ("vue",), "3.5.44"),
            (ImpactKind.NEW_COPY, ("vue", "@vue/test-utils"), None),
            (ImpactKind.OVERRIDE_BUMP, ("vue", "@vue/test-utils"), "3.5.44"),
        ],
    )
    def test_a_lockstep_partner_the_pick_replaces_does_not_hold_it_back(
        self, kind: ImpactKind, owners: tuple[str, ...], expected: str | None
    ) -> None:
        """vue pins its renderer to its own version, so the renderer's old copy goes when vue lands.

        Unless another package still asks for that copy (NEW_COPY): then it stays and holds vue. An
        override bump moves the copy in place whoever owns it.
        """
        registry = make_npm_registry(
            {
                "vue": [pv("3.5.43"), pv("3.5.44")],
                "@vue/server-renderer": [
                    pv("3.5.43", peers={"vue": PeerDependency("3.5.43")}),
                    pv("3.5.44", peers={"vue": PeerDependency("3.5.44")}),
                ],
            }
        )
        renderer = make_record("@vue/server-renderer", "3.5.43")
        renderer.installed_copies = [
            InstalledCopy("3.5.43", tuple(IncomingEdge(o, "1.0.0", "3.5.43") for o in owners), CONSTRAINT_SOURCE)
        ]
        moves = DirectUpdateImpact(
            package_name="vue",
            recommended_version="3.5.44",
            transitive_impacts=[
                TransitiveImpact("@vue/server-renderer", "3.5.43", "3.5.44", "3.5.44", "vue", False, kind=kind)
            ],
            is_actionable=True,
        )
        vue = make_record("vue", "3.5.43")

        with patch("ossiq.service.project.strategy.apply.simulate_single", return_value=moves):
            self.apply(
                [vue],
                registry,
                transitive_by_name={"@vue/server-renderer": renderer},
                fixed_versions={"@vue/server-renderer": "3.5.43"},
            )

        assert vue.recommended_version == expected

    def test_a_python_project_is_untouched(self) -> None:
        registry = make_registry({"a": [pv("1.0.0"), pv("1.1.0")], "b": [pv("2.0.0"), pv("2.1.0")]})
        a, b = make_record("a", "1.0.0"), make_record("b", "2.0.0")

        self.apply([a, b], registry)

        assert (a.recommended_version, b.recommended_version) == ("1.1.0", "2.1.0")
        assert a.rejected_candidates == [] and b.rejected_candidates == []


class TestRequirementReconciliation:
    """Where one copy is installed per name, a pick's requirements on another direct package bind like peers."""

    @staticmethod
    def apply(
        records: list[ScanRecord],
        versions_by_name: dict[str, list[PackageVersion]],
        requires: dict[tuple[str, str], dict[str, str]],
        **kwargs,
    ) -> None:
        registry = make_registry(versions_by_name)
        registry.package_version_requires.side_effect = lambda name, version: requires.get((name, version), {})
        TestPeerReconciliation.apply(records, registry, **kwargs)

    def test_a_requirement_the_siblings_range_cannot_meet_sends_the_pick_back(self) -> None:
        """mkdocs-material 9.8.1 needs requests>=2.33.0; requests stays, declared ~=2.32.5."""
        app = make_record("app", "1.0.0")

        self.apply(
            [app],
            {"app": [pv("1.0.0"), pv("1.0.5"), pv("1.1.0")], "lib": [pv("2.0.0"), pv("2.1.0"), pv("3.0.0")]},
            {("app", "1.1.0"): {"lib": ">=3"}},
            fixed_versions={"lib": "2.0.0"},
            declared_ranges={"app": None, "lib": "~=2.0"},
        )

        assert app.recommended_version == "1.0.5"
        (refused,) = app.rejected_candidates
        assert refused.reason == "app 1.1.0 requires lib"
        assert refused.detail == RejectionDetail("held at ~=2.0, wanted", (">=3",))

    def test_a_sibling_left_in_place_can_still_move_inside_its_range(self) -> None:
        app = make_record("app", "1.0.0")

        self.apply(
            [app],
            {"app": [pv("1.0.0"), pv("1.1.0")], "lib": [pv("2.0.0"), pv("2.1.0")]},
            {("app", "1.1.0"): {"lib": ">=2.1"}},
            fixed_versions={"lib": "2.0.0"},
            declared_ranges={"app": None, "lib": "~=2.0"},
        )

        assert app.recommended_version == "1.1.0"
        assert app.rejected_candidates == []

    def test_a_sibling_left_in_place_caps_the_pick(self) -> None:
        """More releases past the cap than there are reconciliation rounds: all are refused together."""
        lib = make_record("lib", "2.0.0")

        self.apply(
            [lib],
            {"app": [pv("1.0.0")], "lib": [pv("2.0.0"), pv("2.1.0"), *[pv(f"3.{n}.0") for n in range(12)]]},
            {("app", "1.0.0"): {"lib": "<3"}},
            fixed_versions={"app": "1.0.0"},
            declared_ranges={"app": "~=1.0.0", "lib": ">=2"},
        )

        assert lib.recommended_version == "2.1.0"
        (refused,) = lib.rejected_candidates
        assert (refused.version, refused.reason) == ("3.11.0", "app requires lib")
        assert refused.held_by_peer is None

    def test_a_sibling_that_can_move_to_a_release_admitting_the_pick_does_not_cap_it(self) -> None:
        lib = make_record("lib", "2.0.0")

        self.apply(
            [lib],
            {"app": [pv("1.0.0"), pv("1.0.5")], "lib": [pv("2.0.0"), pv("3.0.0")]},
            {("app", "1.0.0"): {"lib": "<3"}, ("app", "1.0.5"): {"lib": "<4"}},
            fixed_versions={"app": "1.0.0"},
            declared_ranges={"app": "~=1.0", "lib": ">=2"},
        )

        assert lib.recommended_version == "3.0.0"

    def test_a_sibling_the_plan_moves_is_held_to_its_pick(self) -> None:
        app, lib = make_record("app", "1.0.0"), make_record("lib", "2.0.0")

        self.apply(
            [app, lib],
            {"app": [pv("1.0.0"), pv("1.1.0")], "lib": [pv("2.0.0"), pv("2.1.0")]},
            {("app", "1.1.0"): {"lib": "<2.1"}},
            declared_ranges={"app": None, "lib": ">=2"},
        )

        assert (app.recommended_version, lib.recommended_version) == (None, "2.1.0")
        assert app.rejected_candidates[0].detail == RejectionDetail("held at 2.1.0, wanted", ("<2.1",))

    def test_a_sibling_pick_the_plan_holds_for_widening_stays_in_its_range(self) -> None:
        """requests is picked at 2.34.2, past ~=2.32.5, but the plan holds that back, so it stays."""
        app = make_record("app", "1.0.0")
        lib = make_record("lib", "2.0.0", version_constraint="~=2.0.0", version_constraint_declared="~=2.0.0")

        self.apply(
            [app, lib],
            {"app": [pv("1.0.0"), pv("1.1.0")], "lib": [pv("2.0.0"), pv("2.1.0")]},
            {("app", "1.1.0"): {"lib": ">=2.1"}},
            declared_ranges={"app": None, "lib": "~=2.0.0"},
        )

        assert withholds_widening(UpdateStrategy.STANDARD, lib.recommended_from_rung, False)
        assert app.recommended_version is None
        assert app.rejected_candidates[0].detail == RejectionDetail("held at ~=2.0.0, wanted", (">=2.1",))


class TestFindPeerConflict:
    @staticmethod
    def registry() -> MagicMock:
        return make_npm_registry(
            {
                "plugin": [
                    pv("1.0.0", peers={"host": PeerDependency("^1")}),
                    pv("2.0.0", peers={"host": PeerDependency("^2"), "absent": PeerDependency("^1")}),
                    pv("3.0.0", peers={"host": PeerDependency("")}),
                ],
                "host": [pv("1.0.0"), pv("2.0.0")],
            }
        )

    def test_the_picks_own_peer_against_where_the_other_ends_up(self) -> None:
        conflict = find_peer_conflict(
            "plugin",
            "2.0.0",
            {"plugin": "2.0.0", "host": "1.0.0"},
            {"plugin": "1.0.0", "host": "1.0.0"},
            self.registry(),
        )

        assert conflict == PeerConflict(requirer="plugin", package="host", spec="^2", held_at="1.0.0")

    def test_the_others_peer_on_the_pick(self) -> None:
        conflict = find_peer_conflict(
            "host", "2.0.0", {"plugin": "1.0.0", "host": "2.0.0"}, {"plugin": "1.0.0", "host": "1.0.0"}, self.registry()
        )

        assert conflict == PeerConflict(requirer="plugin", package="host", spec="^1", held_at="2.0.0")

    def test_a_peer_on_a_package_outside_the_plan_binds_nothing(self) -> None:
        conflict = find_peer_conflict(
            "plugin",
            "2.0.0",
            {"plugin": "2.0.0", "host": "2.0.0"},
            {"plugin": "1.0.0", "host": "2.0.0"},
            self.registry(),
        )

        assert conflict is None

    def test_a_peer_with_no_range_binds_nothing(self) -> None:
        conflict = find_peer_conflict(
            "plugin",
            "3.0.0",
            {"plugin": "3.0.0", "host": "1.0.0"},
            {"plugin": "1.0.0", "host": "1.0.0"},
            self.registry(),
        )

        assert conflict is None


class TestPeerHold:
    @staticmethod
    def impact(*blockers: TransitiveImpact) -> DirectUpdateImpact:
        return DirectUpdateImpact("typescript", "7.0.2", list(blockers), is_actionable=False)

    @staticmethod
    def blocker(requirer: str, spec: str, kind: ImpactKind = ImpactKind.PEER) -> TransitiveImpact:
        return TransitiveImpact(
            package_name=requirer,
            current_version="8.0.0",
            projected_version=None,
            new_constraint=spec,
            driven_by="typescript",
            has_conflict=True,
            kind=kind,
        )

    def test_names_the_first_requirer_and_counts_the_rest(self) -> None:
        hold = peer_hold(self.impact(self.blocker("utils", "<6.1.0"), self.blocker("parser", "<6.1.0")))

        assert hold == PeerHold("typescript", "7.0.2", "utils", "<6.1.0", others=1)

    def test_anything_that_is_not_a_peer_is_not_a_peer_hold(self) -> None:
        assert peer_hold(self.impact(self.blocker("x", "^1", ImpactKind.UPGRADE))) is None
        assert peer_hold(self.impact()) is None
