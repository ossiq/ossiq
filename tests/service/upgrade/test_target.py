"""Tests for service/upgrade/target.py: the moves `upgrade --to` plans, and what stops it."""

from __future__ import annotations

import dataclasses
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock, call

import pytest
from packaging.version import Version

from ossiq.domain.common import ProjectPackagesRegistry
from ossiq.domain.cve import CVE
from ossiq.domain.diagnostics import SourceFetch
from ossiq.domain.exceptions import PackageManagerExecutionError
from ossiq.domain.package import Package
from ossiq.domain.policy import Policy, PolicyException, PolicyRule
from ossiq.domain.prereleases import Prereleases
from ossiq.domain.privacy import PrivateNames
from ossiq.domain.project import InstalledCopy, PeerRequirement
from ossiq.domain.runtime import EngineContext
from ossiq.domain.update_plan import ConfigHold, UpdateEntry, UpdatePlan
from ossiq.domain.version import VERSION_DIFF_MAJOR, PackageVersion, PeerDependency
from ossiq.service.update.models import PlanOptions
from ossiq.service.upgrade import target
from ossiq.service.upgrade.view import Outcome, UpgradeView
from ossiq.settings import Settings
from ossiq.strategy.pyramid import UpdateStrategy
from tests.service.update.helpers import make_cve, make_record


def release(version: str, *, published: str = "2024-01-01T00:00:00Z", deprecated: bool = False, node: str = "") -> Any:
    return PackageVersion(
        version=version,
        license=None,
        package_url="",
        declared_dependencies={},
        published_date_iso=published,
        is_deprecated=deprecated,
        runtime_requirements={"node": node} if node else None,
    )


class World:
    """Registry releases, requirements and peers for a handful of packages, and the installed versions of them."""

    def __init__(self, installed: dict[str, str], releases: dict[str, list[PackageVersion]]) -> None:
        self.installed = installed
        self.releases = releases
        self.peers: dict[tuple[str, str], dict[str, str]] = {}
        self.requires: dict[tuple[str, str], dict[str, str]] = {}
        self.requirements: dict[str, list[PeerRequirement]] = {}
        self.held: list[ConfigHold] = []
        # Installed packages the manifest does not declare.
        self.transitive: set[str] = set()
        # Every version of a package the lockfile holds, where it is more than the installed one.
        self.copies: dict[str, list[str]] = {}
        self.one_copy = False
        self.files: tuple[str, ...] = ()
        self.install: Any = None
        # Advisories on the installed version, and every advisory of a package.
        self.cves: dict[str, list[CVE]] = {}
        self.advisories: dict[str, list[CVE]] = {}
        self.policy = Policy()

    def sources(self) -> MagicMock:
        sources = MagicMock()
        sources.private_names = PrivateNames()
        sources.prereleases = Prereleases()
        sources.release_cutoff = None
        sources.policy = self.policy
        sources.settings = Settings()
        sources.packages_manager.installer_caps.return_value = {}
        sources.packages_manager.snapshot_files.return_value = self.files
        sources.packages_manager.execute_update.side_effect = self.install
        sources.cve_database.get_package_advisories.side_effect = lambda packages: SourceFetch(
            {p.name: set(self.advisories[p.name]) for p in packages if p.name in self.advisories}
        )
        sources.epss_score_database.get_epss_batch.return_value = SourceFetch({})
        registry = sources.packages_registry
        registry.package_registry = ProjectPackagesRegistry.NPM
        registry.one_copy_per_name = self.one_copy
        registry.unread_requirements.return_value = frozenset()
        registry.registry_url = registry.registry_url_for.return_value = "https://registry.test"
        registry.package_versions.side_effect = lambda name: self.releases[name]
        registry.package_version_requires.side_effect = lambda name, version: dict(
            self.requires.get((name, version), {})
        )
        registry.packages_info_batch.side_effect = lambda names: SimpleNamespace(
            data={n: self.package(n) for n in names}, failed={}, failures={}
        )
        registry.package_version_peers.side_effect = lambda name, version: {
            peer: PeerDependency(spec) for peer, spec in self.peers.get((name, version), {}).items()
        }

        def compare(a: str, b: str) -> int:
            return (Version(a) > Version(b)) - (Version(a) < Version(b))

        registry.compare_versions.side_effect = compare
        registry.newest_version.side_effect = lambda found: max(found, key=lambda p: Version(p.version), default=None)
        registry.difference_versions.side_effect = lambda a, b: SimpleNamespace(
            diff_index=VERSION_DIFF_MAJOR if Version(a).major != Version(b).major else 1
        )
        return sources

    def package(self, name: str) -> Package:
        newest = max(self.releases[name], key=lambda r: Version(r.version)).version
        return Package(
            registry=ProjectPackagesRegistry.NPM, name=name, latest_version=newest, next_version=None, repo_url=None
        )

    def planned(self) -> Any:
        records = []
        for name, version in self.installed.items():
            record = make_record(name, version)
            record.peer_requirements = self.requirements.get(name, [])
            record.installed_copies = [
                InstalledCopy(version=copy, edges=(), constraint_info=record.constraint_info)
                for copy in self.copies.get(name, [])
            ]
            record.cve = self.cves.get(name, [])
            records.append(record)
        scan = SimpleNamespace(
            production_packages=[r for r in records if r.package_name not in self.transitive],
            optional_packages=[],
            transitive_packages=[r for r in records if r.package_name in self.transitive],
            engine_context=EngineContext(versions={"node": "20.0.0"}),
        )
        plan = UpdatePlan("demo", ".", "NPM", "npm", [], [], held_by_config=self.held)
        return self.sources(), scan, plan


@pytest.fixture(autouse=True)
def replan(monkeypatch: pytest.MonkeyPatch) -> None:
    """Stand in for the solver's re-plan: one direct entry per forced version."""

    def fake(sources: Any, scan: Any, options: PlanOptions) -> Any:
        direct = {r.package_name for r in scan.production_packages}
        installed = {r.package_name: r.installed_version for r in scan.production_packages + scan.transitive_packages}
        entries = [
            UpdateEntry(
                package_name=name,
                current_version=installed[name],
                recommended_version=version,
                is_direct=name in direct,
                reason=None,
                is_forced=True,
            )
            for name, version in options.overrides
        ]
        return (
            sources,
            scan,
            UpdatePlan(
                "demo",
                options.project_path,
                "NPM",
                "npm",
                [e for e in entries if e.is_direct],
                [e for e in entries if not e.is_direct],
            ),
        )

    monkeypatch.setattr(target, "plan_from_scan", fake)


def aim(world: World, spec: str, strategy: UpdateStrategy = UpdateStrategy.STANDARD) -> Any:
    return target.plan_target(world.planned(), PlanOptions(project_path=".", update_strategy=strategy), spec)


def blocked_message(result: Any) -> str:
    assert isinstance(result, UpgradeView) and result.outcome is Outcome.BLOCKED and result.attention
    return result.message or ""


def moves(result: Any) -> dict[str, str]:
    assert not isinstance(result, UpgradeView), result.message
    return dict(result[1].overrides)


def vite_world(*releases: Any) -> World:
    return World({"vite": "1.0.0"}, {"vite": [release("1.0.0"), *releases]})


def test_a_fresh_release_the_policy_exempts_from_the_cooldown_is_taken() -> None:
    world = vite_world(release("1.4.0"), release("1.5.0", published=datetime.now(UTC).isoformat()))
    assert moves(aim(world, "vite@^1")) == {"vite": "1.4.0"}

    rules = frozenset({PolicyRule.COOLDOWN})
    world.policy = Policy(exceptions=(PolicyException("vite", reason="test", versions=("1.5.0",), rules=rules),))
    assert moves(aim(world, "vite@^1")) == {"vite": "1.5.0"}


def test_the_newest_release_in_the_range_is_taken() -> None:
    result = aim(vite_world(release("1.5.0"), release("2.0.0")), "vite@^1")

    assert moves(result) == {"vite": "1.5.0"}
    assert result[2] == {"vite": "vite"}


@pytest.mark.parametrize(
    ("fresh", "why"),
    [
        (release("2.0.0", published=datetime.now(UTC).isoformat()), "cooldown"),
        (release("2.0.0", deprecated=True), "deprecated"),
        (release("2.0.0", node=">=22"), "requires node >=22"),
    ],
)
def test_a_refused_release_says_which_filter_refused_it(fresh, why) -> None:
    assert why in blocked_message(aim(vite_world(fresh), "vite@^2"))


def test_the_older_clean_release_wins_over_a_refused_newer_one() -> None:
    world = vite_world(release("1.5.0"), release("1.6.0", node=">=22"))

    assert moves(aim(world, "vite@^1")) == {"vite": "1.5.0"}


def advisory(advisory_id: str, *versions: str) -> CVE:
    return dataclasses.replace(
        make_cve("vite"), id=advisory_id, package_registry=ProjectPackagesRegistry.NPM, affected_versions=versions
    )


def test_a_malicious_release_is_refused_by_name_and_the_cve_stays_open() -> None:
    world = vite_world(release("2.0.0"))
    world.advisories["vite"] = [advisory("MAL-1", "2.0.0")]
    world.cves["vite"] = [advisory("GHSA-old", "1.0.0")]

    result = aim(world, "vite@^2")

    assert "it is malicious (MAL-1)" in blocked_message(result)
    assert [cve.ids[0] for cve in result.plan.open_cves] == ["GHSA-old"]


def test_an_unmet_peer_of_the_target_moves_with_it() -> None:
    world = World(
        {"vite": "1.0.0", "react": "18.0.0"},
        {"vite": [release("1.0.0"), release("2.0.0")], "react": [release("18.0.0"), release("19.0.0")]},
    )
    world.peers[("vite", "2.0.0")] = {"react": "^19"}

    assert moves(aim(world, "vite@^2", UpdateStrategy.LATEST)) == {"vite": "2.0.0", "react": "19.0.0"}
    assert "move react across a major version" in blocked_message(aim(world, "vite@^2"))


def test_a_package_that_peer_requires_the_target_moves_to_a_release_that_accepts_it() -> None:
    world = World(
        {"eslint": "8.0.0", "plugin": "1.0.0"},
        {"eslint": [release("8.0.0"), release("9.0.0")], "plugin": [release("1.0.0"), release("1.1.0")]},
    )
    world.requirements["eslint"] = [PeerRequirement("plugin", "^8")]
    world.peers[("plugin", "1.1.0")] = {"eslint": "^8 || ^9"}

    assert moves(aim(world, "eslint@^9")) == {"eslint": "9.0.0", "plugin": "1.1.0"}

    world.peers[("plugin", "1.1.0")] = {"eslint": "^8"}
    assert "no newer release of plugin accepts eslint 9.0.0" in blocked_message(aim(world, "eslint@^9"))


@pytest.mark.parametrize(
    ("installed", "spec", "outcome"),
    [("2.0.0", "vite@^2", Outcome.NOTHING_TO_DO), ("2.0.0", "vite@^1", Outcome.BLOCKED)],
)
def test_an_installed_target_is_nothing_to_do_and_a_downgrade_is_refused(installed, spec, outcome) -> None:
    world = World({"vite": installed}, {"vite": [release("1.0.0"), release("2.0.0")]})

    result = aim(world, spec)

    assert isinstance(result, UpgradeView) and result.outcome is outcome


def test_only_an_installed_package_that_is_not_held_can_be_aimed_at() -> None:
    world = vite_world(release("2.0.0"))
    assert "not installed" in blocked_message(aim(world, "zod@^2"))

    world.held = [ConfigHold("vite", "breaks the build")]
    assert "breaks the build" in blocked_message(aim(world, "vite@^2"))


def test_the_same_target_plans_the_same_moves_twice() -> None:
    world = vite_world(release("1.5.0"), release("2.0.0"))

    assert moves(aim(world, "vite")) == moves(aim(world, "vite")) == {"vite": "2.0.0"}


def chain_world() -> World:
    """debug (direct) requires ms; debug 2.x pins the old ms, 3.x takes the new one."""
    world = World(
        {"debug": "2.0.0", "ms": "1.0.0"},
        {
            "debug": [release("2.0.0"), release("3.0.0"), release("3.1.0")],
            "ms": [release("1.0.0"), release("1.5.0"), release("2.0.0")],
        },
    )
    world.transitive = {"ms"}
    world.requires = {
        ("debug", "2.0.0"): {"ms": "1.0.0"},
        ("debug", "3.0.0"): {"ms": "^2"},
        ("debug", "3.1.0"): {"ms": "^2"},
    }
    return world


def test_a_transitive_target_lifts_its_parent_to_the_lowest_release_that_accepts_it() -> None:
    result = aim(chain_world(), "ms@^2", UpdateStrategy.LATEST)

    assert moves(result) == {"ms": "2.0.0", "debug": "3.0.0"}
    assert result[2] == {"ms": "ms", "debug": "ms"}
    assert moves(aim(chain_world(), "ms@^2", UpdateStrategy.LATEST)) == moves(result)


def test_a_pypi_lift_reads_the_parents_newer_releases_in_one_batch(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(target, "PackageRegistryApiPypi", MagicMock)  # the stub registry passes as PyPI
    planned = chain_world().planned()

    target.plan_target(planned, PlanOptions(project_path=".", update_strategy=UpdateStrategy.LATEST), "ms@^2")

    warmups = planned[0].packages_registry.warmup_version_requires.call_args_list
    assert call([("debug", "3.0.0"), ("debug", "3.1.0")]) in warmups


def test_a_lift_across_a_major_needs_a_tier_that_allows_it() -> None:
    assert "move debug across a major version" in blocked_message(aim(chain_world(), "ms@^2"))


def test_a_parent_that_already_accepts_the_target_stays() -> None:
    world = chain_world()
    world.requires[("debug", "2.0.0")] = {"ms": "^1"}

    assert moves(aim(world, "ms@^1")) == {"ms": "1.5.0"}


def test_a_target_no_parent_release_accepts_is_named_as_capped() -> None:
    world = chain_world()
    world.requires[("debug", "3.0.0")] = world.requires[("debug", "3.1.0")] = {"ms": "^1"}

    message = blocked_message(aim(world, "ms@^2", UpdateStrategy.LATEST))

    assert "debug requires ms 1.0.0, and no newer release of debug accepts ms 2.0.0" in message


def test_a_deeper_chain_walks_up_until_the_ranges_hold() -> None:
    world = World(
        {"app": "1.0.0", "mid": "1.0.0", "leaf": "1.0.0"},
        {
            "app": [release("1.0.0"), release("1.1.0")],
            "mid": [release("1.0.0"), release("1.1.0")],
            "leaf": [release("1.0.0"), release("1.2.0")],
        },
    )
    world.transitive = {"mid", "leaf"}
    world.requires = {
        ("app", "1.0.0"): {"mid": "1.0.0"},
        ("app", "1.1.0"): {"mid": "1.1.0"},
        ("mid", "1.0.0"): {"leaf": "1.0.0"},
        ("mid", "1.1.0"): {"leaf": "^1.2.0"},
    }

    result = aim(world, "leaf@^1.2")

    assert moves(result) == {"leaf": "1.2.0", "mid": "1.1.0", "app": "1.1.0"}
    assert result[2] == {"leaf": "leaf", "mid": "leaf", "app": "mid"}


def test_only_one_copy_per_name_lets_a_requirer_bind_a_direct_target() -> None:
    world = World(
        {"flake8": "6.0.0", "style": "2.10.0"},
        {"flake8": [release("6.0.0"), release("6.1.0")], "style": [release("2.10.0"), release("2.11.0")]},
    )
    world.requires = {("flake8", "6.0.0"): {"style": "<2.11"}, ("flake8", "6.1.0"): {"style": "<2.12"}}

    assert moves(aim(world, "style@^2.11")) == {"style": "2.11.0"}
    world.one_copy = True
    assert moves(aim(world, "style@^2.11")) == {"style": "2.11.0", "flake8": "6.1.0"}

    # The lifted release asks more of a third package, which uv would move unannounced.
    world.installed["flakes"] = "3.0.0"
    world.releases["flakes"] = [release("3.0.0"), release("3.1.0")]
    world.requires[("flake8", "6.1.0")]["flakes"] = "^3.1"
    result = aim(world, "style@^2.11")
    assert moves(result) == {"style": "2.11.0", "flake8": "6.1.0", "flakes": "3.1.0"}
    assert result[2]["flakes"] == "flake8"


def test_an_older_nested_copy_outside_the_range_is_moved_although_the_newest_is_inside() -> None:
    world = chain_world()
    world.installed["ms"] = "2.0.0"
    world.copies["ms"] = ["2.0.0", "1.0.0"]
    world.requires[("debug", "2.0.0")] = {"ms": "^2 || ^1"}

    assert moves(aim(world, "ms@^2")) == {"ms": "2.0.0"}
    world.copies["ms"] = ["2.0.0"]
    assert aim(world, "ms@^2").outcome is Outcome.NOTHING_TO_DO


def test_a_resolver_refusal_blocks_the_path_and_leaves_the_files_as_they_were(tmp_path: Path) -> None:
    manifest, lockfile = tmp_path / "package.json", tmp_path / "package-lock.json"
    manifest.write_bytes(b"before")

    def install(plan: UpdatePlan, lock_only: bool = False) -> None:
        assert lock_only
        manifest.write_bytes(b"after")
        lockfile.write_bytes(b"new")
        raise PackageManagerExecutionError("ERESOLVE")

    world = vite_world(release("2.0.0"))
    world.files = ("package.json", "package-lock.json")
    world.install = install

    result = target.plan_target(world.planned(), PlanOptions(project_path=str(tmp_path)), "vite@^2")

    assert "refused the step that moves vite" in blocked_message(result) and "ERESOLVE" in blocked_message(result)
    assert manifest.read_bytes() == b"before" and not lockfile.exists()
