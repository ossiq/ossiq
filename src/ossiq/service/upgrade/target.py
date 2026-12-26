"""Target mode (`upgrade --to`): the moves that get one installed package to the version the engineer asked for.

The pick is judged like a new package (cooldown, supply-chain policy, deprecation, installer cap) and
against the project's runtime. What has to move with it does: peers in both directions, and every
package whose range rejects the new version, walking up until the ranges hold. The moves join the plan
as overrides, so the session re-plans them like anything else.

"Smallest" means, in this order: the closest parent moves first, and a grandparent only when its range
rejects the parent's new release (fewest packages); each parent takes its lowest clean release that
admits the version (smallest version distance); no lower tier crosses a major on a package nobody named.

Before a path is shown, the package manager resolves each step, lockfile only.
"""

from __future__ import annotations

import dataclasses
from collections import defaultdict
from collections.abc import Callable, Mapping
from functools import cmp_to_key
from itertools import chain
from pathlib import Path

from ossiq.adapters.api_interfaces import AbstractPackageRegistryApi
from ossiq.adapters.api_pypi import PackageRegistryApiPypi
from ossiq.domain.common import ProjectPackagesRegistry
from ossiq.domain.exceptions import PackageManagerExecutionError, PackageManagerUpdateIncomplete
from ossiq.domain.naming import normalize_dist_name
from ossiq.domain.policy import PolicyRule
from ossiq.domain.update_plan import UpdateEntry, UpdatePlan
from ossiq.messages import (
    ERROR_PACKAGE_HELD,
    ERROR_TARGET_CAPPED,
    ERROR_TARGET_DOWNGRADE,
    ERROR_TARGET_MAJOR,
    ERROR_TARGET_NOT_INSTALLED,
    ERROR_TARGET_PEER,
    ERROR_TARGET_PEER_CONFLICT,
    ERROR_TARGET_REFUSED,
    ERROR_TARGET_REQUIRER,
    ERROR_TARGET_REQUIRES,
    ERROR_TARGET_RESOLVER,
    HELP_TARGET_ALREADY_THERE,
)
from ossiq.service.package.installed import matches
from ossiq.service.package.prospective import newest_in_range, parse_package_spec, solve_release
from ossiq.service.project.mirrors import with_served_routes
from ossiq.service.project.models import ScanRecord
from ossiq.service.project.prefetch import prefetch_packages_info
from ossiq.service.project.provenance import registry_policy
from ossiq.service.update.models import PlanOptions
from ossiq.service.update.open_cves import open_cves_after
from ossiq.service.update.plan import plan_from_scan
from ossiq.service.upgrade.env import Planned
from ossiq.service.upgrade.models import StepPackage
from ossiq.service.upgrade.queue import queue_steps, step_plan
from ossiq.service.upgrade.view import Outcome, UpgradeView
from ossiq.solver.version_matchers import cve_affects_version, engine_mismatch_reason, version_satisfies_constraint
from ossiq.sources.project_sources import ProjectSources
from ossiq.strategy.pyramid import RecommendationRung, tier_reaches
from ossiq.timeutil import age_days_from_iso, parse_iso_datetime


class Refused(Exception):
    """No way to the target; the message says what stands in the way."""


def pick_release(
    name: str, sources: ProjectSources, engines: dict[str, str], version_range: str | None
) -> tuple[str | None, str]:
    """The release of `name` to move to inside `version_range`.

    Returns:
        The version and an empty string, or None and why the newest release in the range is refused.

    Raises:
        UnknownPackageVersion: No release is inside the range at all.
    """
    registry = sources.packages_registry
    package = prefetch_packages_info(registry, [name]).data[name]
    versions = list(registry.package_versions(name))
    newest = (
        newest_in_range(name, versions, version_range, registry) if version_range else (package.latest_version or "")
    )
    policy = registry_policy(sources.policy, registry.package_registry)
    cooldown = sources.settings.cooldown_period
    refused: dict[str, tuple[str, ...]] = {}
    for release in versions:
        why = []
        if mismatch := engine_mismatch_reason(release.runtime_requirements, engines):
            why.append(mismatch)
        age = age_days_from_iso(release.published_date_iso)
        if age is not None and age < cooldown and not policy.waives(PolicyRule.COOLDOWN, name, release.version):
            why.append(f"inside the {cooldown}-day cooldown")
        if why:
            refused[release.version] = tuple(why)

    private = with_served_routes(sources.private_names, registry, [name])
    solved = solve_release(package, sources, sources.settings, private, version_range, refused)
    if solved.version:
        return solved.version, ""

    release = next((r for r in versions if r.version == newest), None)
    cutoff = sources.release_cutoff
    published = parse_iso_datetime(release.published_date_iso) if release else None
    if hit := next((c for c in solved.advisories if c.is_malware and cve_affects_version(c, newest)), None):
        reason = f"it is malicious ({hit.id})"
    elif newest in solved.blocks:
        reason = "; ".join(solved.blocks[newest])
    elif release is not None and release.is_deprecated:
        reason = "it is deprecated"
    elif solved.constraint and not version_satisfies_constraint(newest, solved.constraint, registry.package_registry):
        reason = f"it is above what the package manager allows ({solved.constraint})"
    elif cutoff is not None and published is not None and not cutoff.admits(name, published, newest):
        reason = f"it is newer than {cutoff.source} allows"
    else:
        reason = "no release in the range resolves"
    return None, f"{newest} is refused: {reason}"


def copies_of(record: ScanRecord) -> set[str]:
    """Every version of the package the lockfile installs."""
    return {copy.version for copy in record.installed_copies} | {record.installed_version}


def declared(registry: AbstractPackageRegistryApi, name: str, version: str) -> dict[str, str]:
    """The ranges `name` at `version` asks of its dependencies, the optional ones included."""
    release = next((r for r in registry.package_versions(name) if r.version == version), None)
    optional = (release.declared_optional_dependencies if release else None) or {}
    return {**registry.package_version_requires(name, version), **optional}


def dependents(
    records: Mapping[str, ScanRecord], registry: AbstractPackageRegistryApi
) -> dict[str, list[tuple[str, str]]]:
    """Package name -> (requirer, range) for every installed release of every scanned package.

    Read from the releases, not the lockfile: uv.lock records no range between two transitive packages.
    """
    pairs = [(name, version) for name, record in sorted(records.items()) for version in sorted(copies_of(record))]
    if isinstance(registry, PackageRegistryApiPypi):
        registry.warmup_version_requires(pairs)
    found: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for name, version in pairs:
        for dependency, spec in declared(registry, name, version).items():
            found[dependency].append((name, spec))
    return found


def moves_for(planned: Planned, spec: str) -> tuple[dict[str, str], dict[str, str]]:
    """The versions to force so the package in `spec` reaches it, the target first.

    Returns:
        The versions by package name, and for each the package it lands with in one step (itself when free).

    Raises:
        Refused: Something stands in the way; the message names it.
    """
    sources, scan, plan = planned
    registry = sources.packages_registry
    engines = scan.engine_context.versions
    pypi = registry.package_registry == ProjectPackagesRegistry.PYPI
    name, version_range = parse_package_spec(spec)

    direct = scan.production_packages + scan.optional_packages
    target = next((r for r in chain(direct, scan.transitive_packages) if matches(r, name)), None)
    if target is None:
        raise Refused(ERROR_TARGET_NOT_INSTALLED.format(name=name))
    records: dict[str, ScanRecord] = {r.package_name: r for r in chain(scan.transitive_packages, direct)}
    direct_names = {r.package_name for r in direct}
    held = {normalize_dist_name(hold.package): hold.reason for hold in plan.held_by_config}
    moves: dict[str, str] = {}

    def admits(version: str, wanted: str) -> bool:
        return version_satisfies_constraint(version, wanted, registry.package_registry)

    def refuse_held(package: str) -> None:
        if reason := held.get(normalize_dist_name(package)):
            raise Refused(ERROR_PACKAGE_HELD.format(package=package, reason=reason))

    def take(package: str, within: str | None, needed_by: str | None = None) -> str:
        """Pick a release of `package` to move to, refusing a hold, an empty pick and a downgrade."""
        refuse_held(package)
        version, why = pick_release(package, sources, engines, within)
        if version is None:
            raise Refused(ERROR_TARGET_REFUSED.format(package=package, why=why, needed_by=needed_by or package))
        installed = records[package].installed_version if package in records else None
        if installed and registry.compare_versions(version, installed) < 0:
            raise Refused(ERROR_TARGET_DOWNGRADE.format(package=package, version=version, installed=installed))
        return version

    def lift(requirer: str, package: str, need: str, asks: Callable[[str], str | None]) -> str:
        """The lowest clean release of `requirer`, above what is installed, whose range admits the new `package`."""
        refuse_held(requirer)
        order = cmp_to_key(registry.compare_versions)
        installed = max(copies_of(records[requirer]), key=order)
        newer = [
            r.version
            for r in registry.package_versions(requirer)
            if not (r.is_prerelease or r.is_yanked or r.is_unpublished)
            and registry.compare_versions(r.version, installed) > 0
        ]
        if isinstance(registry, PackageRegistryApiPypi):
            # One parallel batch: read one by one, a parent that pins a narrow range per release takes minutes.
            registry.warmup_version_requires([(requirer, release) for release in newer])
        refused = None
        # shortcut: only the requirer's own releases are searched, not a grandparent's that drops it.
        for release in sorted(newer, key=order):
            wanted = asks(release)
            # An unread release looks like one that asks nothing, so it does not count.
            if (requirer, release) in registry.unread_requirements() or (wanted and not admits(moves[package], wanted)):
                continue
            picked, why = pick_release(requirer, sources, engines, f"=={release}" if pypi else release)
            if picked:
                return picked
            refused = why
        if refused:
            raise Refused(ERROR_TARGET_REFUSED.format(package=requirer, why=refused, needed_by=need))
        raise Refused(ERROR_TARGET_CAPPED.format(need=need, requirer=requirer, package=package, version=moves[package]))

    root = target.package_name
    moves[root] = take(root, version_range)
    # The target holds for every installed copy; a direct npm move rewrites the manifest and leaves the others.
    settled = root in direct_names or (
        all(admits(v, version_range) for v in copies_of(target)) if version_range else len(copies_of(target)) == 1
    )
    if moves[root] == target.installed_version and settled:
        return {}, {}

    lands = {root: root}
    requirers: dict[str, list[tuple[str, str]]] | None = None
    queue = [root]
    while queue:
        current = queue.pop(0)
        version = moves[current]
        # What the new release asks of its peers, and, with one copy per name, of everything it requires.
        needs = {
            peer: (ERROR_TARGET_PEER.format(package=current, version=version, peer=peer, spec=asked.spec), asked.spec)
            for peer, asked in registry.package_version_peers(current, version).items()
        }
        if registry.one_copy_per_name:
            needs |= {
                dependency: (
                    ERROR_TARGET_REQUIRES.format(requirer=f"{current} {version}", package=dependency, spec=wanted),
                    wanted,
                )
                for dependency, wanted in declared(registry, current, version).items()
            }
        for needed, (need, wanted) in needs.items():
            record = records.get(needed)
            have = moves.get(needed) or (record.installed_version if record else None)
            if have is None or admits(have, wanted):
                continue
            if needed in moves:
                raise Refused(ERROR_TARGET_PEER_CONFLICT.format(need=need, peer=needed, version=moves[needed]))
            moves[needed] = take(needed, wanted, need)
            lands[needed] = current
            queue.append(needed)
        # What the installed packages that peer-require it accept.
        record = records.get(current)
        for requirement in record.peer_requirements if record else []:
            requirer = requirement.requirer_name
            if requirer not in records or requirer in moves or admits(version, requirement.spec):
                continue
            need = ERROR_TARGET_REQUIRER.format(requirer=requirer, package=current, spec=requirement.spec)
            moves[requirer] = lift(
                requirer,
                current,
                need,
                lambda release, r=requirer, c=current: (
                    peer.spec if (peer := registry.package_version_peers(r, release).get(c)) else None
                ),
            )
            lands[requirer] = current
            queue.append(requirer)
        # What the packages that depend on it accept. An override (and a single copy per name) makes their
        # ranges bind; a direct npm move only rewrites the manifest, and the copies others hold stay.
        if current in direct_names and not registry.one_copy_per_name:
            continue
        # shortcut: npm aliases and packages the scan left out (dev-only under --production, ignored,
        # git-hosted) are not read as requirers; their ranges go unchecked.
        requirers = dependents(records, registry) if requirers is None else requirers
        for requirer, wanted in requirers.get(current, []):
            if requirer in moves or admits(version, wanted):
                continue
            need = ERROR_TARGET_REQUIRES.format(requirer=requirer, package=current, spec=wanted)
            moves[requirer] = lift(
                requirer,
                current,
                need,
                lambda release, r=requirer, c=current: declared(registry, r, release).get(c),
            )
            lands[requirer] = current
            queue.append(requirer)

    # A package moved early can be asked for something else by the release of one moved later.
    for package, version in moves.items():
        for dependency, wanted in declared(registry, package, version).items():
            if dependency not in moves or (dependency in direct_names and not registry.one_copy_per_name):
                continue
            if not admits(moves[dependency], wanted):
                need = ERROR_TARGET_REQUIRES.format(requirer=package, package=dependency, spec=wanted)
                raise Refused(ERROR_TARGET_PEER_CONFLICT.format(need=need, peer=dependency, version=moves[dependency]))
    return moves, lands


def blocked(planned: Planned, message: str, outcome: Outcome = Outcome.BLOCKED) -> UpgradeView:
    plan = open_cves_after(planned[2], planned[1], ())
    return UpgradeView(outcome, None, None, message=message, attention=outcome is Outcome.BLOCKED, plan=plan)


def dry_run(
    sources: ProjectSources, plan: UpdatePlan, queued: list[tuple[tuple[StepPackage, ...], tuple[str, ...]]]
) -> str | None:
    """Resolve each step with the package manager, lockfile only, then put the project files back.

    Returns:
        Why the first refused step fails, or None when every step installs.
    """
    manager = sources.packages_manager
    files = [Path(plan.project_path) / name for name in manager.snapshot_files()]
    saved = {file: file.read_bytes() if file.exists() else None for file in files}
    try:
        for packages, removes in queued:
            try:
                manager.execute_update(step_plan(plan, packages, removes), lock_only=True)
            except (PackageManagerExecutionError, PackageManagerUpdateIncomplete) as exc:
                return ERROR_TARGET_RESOLVER.format(packages=", ".join(p.name for p in packages), error=exc.render())
    finally:
        for file, content in saved.items():
            if content is None:
                file.unlink(missing_ok=True)
            else:
                file.write_bytes(content)
    return None


def plan_target(
    planned: Planned, options: PlanOptions, spec: str
) -> tuple[Planned, PlanOptions, Mapping[str, str]] | UpgradeView:
    """Re-plan so the package in `spec` (`name[@range]`) reaches that version, with what has to move.

    Args:
        planned: The first plan and the scan it came from; the scan is reused, not repeated.
        options: The options it was planned with.
        spec: An installed package, direct or not, and optionally the range its new version must come from.

    Returns:
        The new plan, the options a session keeps to re-plan it, and the packages it moves, each mapped to
        the package it lands with; or a BLOCKED (or NOTHING_TO_DO) view saying why there is nothing to start.

    Raises:
        UpgradeSessionError: The package manager does not support upgrade sessions.
    """
    sources, scan, _ = planned
    try:
        moves, lands = moves_for(planned, spec)
    except Refused as refusal:
        return blocked(planned, str(refusal))
    if not moves:
        return blocked(planned, HELP_TARGET_ALREADY_THERE.format(spec=spec), Outcome.NOTHING_TO_DO)

    overrides = tuple((dict(options.overrides) | moves).items())
    options = dataclasses.replace(options, overrides=overrides)
    _, _, plan = plan_from_scan(sources, scan, options)

    def aimed(entries: list[UpdateEntry]) -> list[UpdateEntry]:
        return [dataclasses.replace(entry, is_aimed=entry.package_name in moves) for entry in entries]

    plan = dataclasses.replace(
        plan, direct_entries=aimed(plan.direct_entries), transitive_entries=aimed(plan.transitive_entries)
    )
    planned = (sources, scan, plan)
    queued = queue_steps(planned, moves=lands)

    # A lower tier never crosses a major on a package nobody named.
    if not tier_reaches(options.update_strategy, RecommendationRung.LATEST):
        target = next(iter(moves))
        for package in chain.from_iterable(packages for packages, _ in queued):
            if package.registry_name != target and package.crosses_major:
                return blocked(
                    planned,
                    ERROR_TARGET_MAJOR.format(
                        package=package.name, current=package.current, target=package.target, root=target
                    ),
                )
    if refusal := dry_run(sources, plan, queued):
        return blocked(planned, refusal)
    return planned, options, lands
