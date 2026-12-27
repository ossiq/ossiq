"""Turn an update plan into the ordered queue of upgrade steps, and keep a queued step in line with a fresh plan."""

from __future__ import annotations

import dataclasses
from collections.abc import Callable, Iterable, Mapping, Sequence

from ossiq.domain.exceptions import UpgradeSessionError
from ossiq.domain.update_plan import PeerRepair, TransitiveImpact, UpdateEntry, UpdatePlan
from ossiq.domain.version import VERSION_DIFF_MAJOR
from ossiq.sequence.steps import group_steps
from ossiq.service.upgrade.env import Planned
from ossiq.service.upgrade.models import StepPackage, StepStatus, UpgradeStep
from ossiq.sources.project_sources import ProjectSources

NOTE_NO_LONGER_RECOMMENDED = "no longer recommended"
NOTE_NO_LONGER_NEEDED = "no longer needed"
# A step skipped with one of these has nothing left to do, usually because an earlier step already moved its
# packages. It is no failure, so `run_all` does not count it as one.
NOTHING_LEFT_NOTES = (NOTE_NO_LONGER_RECOMMENDED, NOTE_NO_LONGER_NEEDED)


def repair_key(repair: PeerRepair) -> str:
    """The move key of a peer repair; it names no entry in the plan, so it needs a key of its own."""
    return f"peer-repair:{repair.package}"


def step_package(entry: UpdateEntry, bump: Callable[[str, str], int]) -> StepPackage:
    return StepPackage(
        move_key=entry.move_key,
        name=entry.identity,
        registry_name=entry.package_name,
        is_direct=entry.is_direct,
        current=entry.current_version,
        target=entry.recommended_version,
        is_security=entry.is_security,
        is_private=entry.is_private,
        needs_ack=entry.widens_constraint or entry.carries_known_break,
        widens_constraint=entry.widens_constraint,
        crosses_major=bump(entry.current_version, entry.recommended_version) >= VERSION_DIFF_MAJOR,
        range_changes=entry.range_changes,
    )


def repair_package(repair: PeerRepair) -> StepPackage:
    """A repair adds a package, so it has no installed version and its target is a range."""
    return StepPackage(
        move_key=repair_key(repair),
        name=repair.package,
        registry_name=repair.package,
        is_direct=False,  # a range is not a version: keeps it out of the info, context and changelog lookups
        current="",
        target=repair.spec,
        is_repair=True,
    )


def step_packages(
    plan: UpdatePlan, entries: Iterable[UpdateEntry], bump: Callable[[str, str], int]
) -> dict[str, StepPackage]:
    """Every move of the plan by move key: *entries* in the order given, then the peer repairs."""
    packages = {entry.move_key: step_package(entry, bump) for entry in entries}
    packages.update({repair_key(repair): repair_package(repair) for repair in plan.peer_repairs})
    return packages


def step_of(group: list[str], packages: Mapping[str, StepPackage]) -> tuple[StepPackage, ...]:
    """The group's packages as a step: its direct package first, then a repair, then the rest."""
    return tuple(
        packages[key]
        for key in sorted(group, key=lambda key: (not packages[key].is_direct, not packages[key].is_repair))
    )


def step_links(plan: UpdatePlan) -> list[tuple[str, str]]:
    """Pairs of moves that share a step: a direct package and its riders, and peers that install together.

    A peer repair's family moves ride with the repair the way a direct package's transitive copies do.
    """
    riders = {(e.package_name, e.current_version): e.move_key for e in plan.transitive_entries}
    links = [(o.requirer_key, o.peer_key) for o in plan.pass_orderings if not o.honoured and o.peer_key]
    links += plan.install_together
    carriers: list[tuple[str, Sequence[TransitiveImpact]]] = [
        (direct.move_key, direct.transitive_impacts) for direct in plan.direct_entries
    ]
    carriers += [(repair_key(repair), repair.family_moves) for repair in plan.peer_repairs]
    for key, impacts in carriers:
        for impact in impacts:
            rider = riders.get((impact.package_name, impact.current_version or ""))
            if rider is not None:
                links.append((key, rider))
    return links


def build_queue(
    plan: UpdatePlan,
    epss: Mapping[str, float],
    bump: Callable[[str, str], int],
    parents: Mapping[str, str],
    *,
    package: str | None = None,
    moves: Mapping[str, str] | None = None,
    limit: int | None = None,
) -> list[tuple[StepPackage, ...]]:
    """Order the plan's moves into steps; every move lands in one, and a failure costs only its own.

    A direct package gets a step with what has to land beside it. A transitive move no direct package
    drags along gets a step of its own, right after the step of the first direct package it sits
    under. A peer repair gets one too, right after the first step that moves one of its requirers.

    Steps go by install pass, then CVE fixes by EPSS, then smaller bumps first, then by name. A
    transitive step moves up to its parent only within its own install pass, so it never jumps ahead
    of a step from an earlier pass, and a parent from a later pass does not pull it back. A transitive
    step whose parents do not move stays where that order puts it. A repair describes the final
    tree: with no requirer moving, it goes last.

    Args:
        plan: The plan to split.
        epss: EPSS score per package name, for direct packages.
        bump: Size of a move as a version-difference index; a larger index is a larger bump.
        parents: The direct package each transitive package sits under, by package name.
        package: Keep only the step of this direct package.
        moves: Keep only the steps that move one of these packages, direct or not (target mode). Each maps
            to the package it lands with in one step (itself when it is free).
        limit: Keep only the first this many steps.

    Returns:
        The steps, in the order to run them.
    """

    def order(e: UpdateEntry) -> tuple:
        bump_size = bump(e.current_version, e.recommended_version)
        return (e.install_pass, not e.is_security, -epss.get(e.package_name, 0.0), bump_size, e.identity, e.move_key)

    entries = {e.move_key: e for e in sorted(plan.all_entries, key=order)}
    packages = step_packages(plan, entries.values(), bump)
    repairs = {repair_key(repair): repair for repair in plan.peer_repairs}
    links = step_links(plan)
    if moves:
        keys: dict[str, list[str]] = {}
        for key, moved in packages.items():
            keys.setdefault(moved.registry_name, []).append(key)
        links += [(a, b) for name, lands in moves.items() for a in keys.get(name, ()) for b in keys.get(lands, ())]
    ranked = list(enumerate(group_steps(list(packages), links)))

    def is_direct(group: list[str]) -> bool:
        return any(packages[key].is_direct for key in group)

    def is_repair(group: list[str]) -> bool:
        return not is_direct(group) and any(key in repairs for key in group)

    def install_pass(group: list[str]) -> int:
        return min(entries[key].install_pass for key in group if key in entries)

    if moves is not None:
        names = set(moves)
        wanted = [
            group for _, group in ranked if any({packages[k].name, packages[k].registry_name} & names for k in group)
        ]
        return [step_of(group, packages) for group in wanted[:limit]]

    if package is not None:
        wanted = [
            group
            for _, group in ranked
            if any(
                package in (packages[key].registry_name, packages[key].name) for key in group if packages[key].is_direct
            )
        ]
        return [step_of(group, packages) for group in wanted[:limit]]

    anchors: dict[str, tuple[int, int]] = {}
    for rank, group in ranked:
        for key in group:
            if packages[key].is_direct:
                for name in (packages[key].name, packages[key].registry_name):
                    anchors.setdefault(name, (rank, install_pass(group)))

    def position(rank: int, group: list[str]) -> tuple[int, int, int]:
        if is_direct(group):
            return (rank, 0, 0)
        found = [anchors[parent] for key in group if (parent := parents.get(packages[key].registry_name)) in anchors]
        same_pass = [anchor for anchor in found if anchor[1] == install_pass(group)]
        return (min(same_pass)[0], 1, rank) if same_pass else (rank, 0, 0)

    by_position = sorted(
        ((position(rank, group), group) for rank, group in ranked if not is_repair(group)), key=lambda p: p[0]
    )
    steps = [group for _, group in by_position]

    def after(group: list[str]) -> int:
        requirers = {name for key in group if key in repairs for name in repairs[key].requirers}
        moves_one = (
            any(packages[key].registry_name in requirers for key in step if key not in repairs) for step in steps
        )
        return next((index for index, moved in enumerate(moves_one) if moved), len(steps))

    placed = [((index, 0, 0), group) for index, group in enumerate(steps)]
    placed += [((after(group), 1, rank), group) for rank, group in ranked if is_repair(group)]
    placed.sort(key=lambda p: p[0])
    return [step_of(group, packages) for _, group in placed[:limit]]


def version_bump(sources: ProjectSources) -> Callable[[str, str], int]:
    """The size of a move as a version-difference index, by the project's own registry rules."""
    return lambda current, target: sources.packages_registry.difference_versions(current, target).diff_index


def sync_step(step: UpgradeStep, plan: UpdatePlan, bump: Callable[[str, str], int]) -> UpgradeStep:
    """Bring a step in line with a fresh plan; a step left with nothing to move is skipped.

    An earlier step may already have moved a package, and a newer release may have appeared. That
    release may need a move a later step holds; it joins this step, and the later one skips once
    nothing is left in it. A peer repair stays while the plan still repairs that package, and takes
    the range the plan now writes for it.
    """
    if step.removes_overrides:
        still = tuple(key for key in step.removes_overrides if key in plan.unneeded_overrides)
        if not still:
            return dataclasses.replace(step, status=StepStatus.SKIPPED, note=NOTE_NO_LONGER_NEEDED)
        return dataclasses.replace(step, removes_overrides=still)
    fresh = step_packages(plan, plan.all_entries, bump)
    kept = [fresh[package.move_key] for package in step.packages if package.move_key in fresh]
    if not kept:
        return dataclasses.replace(step, status=StepStatus.SKIPPED, note=NOTE_NO_LONGER_RECOMMENDED)
    have = {package.move_key for package in kept}
    joined = [
        fresh[key]
        for group in group_steps(list(fresh), step_links(plan))
        if have.intersection(group)
        for key in group
        if key not in have
    ]
    return dataclasses.replace(step, packages=(*kept, *joined))


def queue_steps(
    planned: Planned,
    *,
    package: str | None = None,
    moves: Mapping[str, str] | None = None,
    limit: int | None = None,
) -> list[tuple[tuple[StepPackage, ...], tuple[str, ...]]]:
    """Each step a session of this plan runs, as the moves it makes and the overrides it removes.

    Raises:
        UpgradeSessionError: The package manager does not support upgrade sessions.
    """
    sources, scan, plan = planned
    manager = sources.packages_manager
    if not manager.supports_upgrade_session:
        raise UpgradeSessionError(
            f"`ossiq upgrade` does not support {manager.package_manager_type.name} projects yet.",
            hint="It works with npm, pnpm, uv and pip with a requirements.txt.",
        )
    epss = {r.package_name: r.epss or 0.0 for r in scan.production_packages + scan.optional_packages}
    parents = {r.package_name: r.dependency_path[0] for r in scan.transitive_packages if r.dependency_path}
    # Dropping overrides moves nothing, so it goes first: whatever fails after it is not its doing.
    # A run for one package asks for that package only.
    cleanup = [((), plan.unneeded_overrides)] if plan.unneeded_overrides and package is None and moves is None else []
    steps = build_queue(
        plan,
        epss,
        version_bump(sources),
        parents,
        package=package,
        moves=moves,
        limit=None if limit is None else max(0, limit - len(cleanup)),
    )
    return [*cleanup, *((packages, ()) for packages in steps)]


def step_plan(plan: UpdatePlan, packages: tuple[StepPackage, ...], removes_overrides: tuple[str, ...]) -> UpdatePlan:
    """The part of `plan` one step installs."""
    if removes_overrides:
        return plan.overrides_cleanup(removes_overrides)
    return plan.only({p.move_key for p in packages}, {p.name for p in packages if p.is_repair})
