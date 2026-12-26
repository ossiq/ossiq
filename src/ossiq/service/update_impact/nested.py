"""Nested projection: a requirement on a package manager that nests copies, with `overrides` rules in play."""

from __future__ import annotations

from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING

from ossiq.adapters.package_managers.npm.manifest import parse_npm_alias
from ossiq.domain.common import ConstraintType
from ossiq.domain.holds import RejectionDetail
from ossiq.domain.prereleases import NO_PRERELEASES, Prereleases
from ossiq.domain.project import IncomingEdge, InstalledCopy
from ossiq.domain.release_cutoff import ReleaseCutoff
from ossiq.domain.update_plan import ImpactKind, TransitiveImpact
from ossiq.domain.version import classify_npm_specifier
from ossiq.service.update_impact.overrides import (
    PendingBump,
    governing_copy,
    has_override_rules,
    known_versions,
    ranges_intersect,
    resolve_override_bump,
)
from ossiq.service.update_impact.projection import assess_new_dependency, find_best_satisfying_package_version
from ossiq.solver.ports import RegistryReader
from ossiq.solver.version_matchers import version_satisfies_constraint
from ossiq.timeutil import age_days_from_iso

if TYPE_CHECKING:
    from ossiq.service.project.models import ScanRecord

# A candidate that drags in more packages than this has no override verdict worth the registry fetches.
MAX_FAMILY_SIZE = 200


@dataclass(frozen=True)
class EdgeVerdict:
    """What one requirement of a moved package does under a package manager that nests copies."""

    impact: TransitiveImpact | None = None
    # The version the dependency would move to, which is what its own requirements are read at.
    moves_to: str | None = None
    bump: PendingBump | None = None


def splits_lockstep_family(spec: str, owned: Sequence[IncomingEdge]) -> bool:
    """Whether the requirer pinned its copy exactly and pins the new version exactly too (vue and @vue/shared).

    Nesting the new copy then splits the family between stale hoisted copies and new nested ones, and whatever
    resolves the hoisted ones runs against a mismatched set.
    """
    return classify_npm_specifier(spec) == ConstraintType.PINNED and all(
        classify_npm_specifier(edge.spec) == ConstraintType.PINNED for edge in owned
    )


def strands_peers(copy: InstalledCopy, movers: set[str]) -> bool:
    """Whether every owner of the copy is moving while something still peers on it (vue's @vue/server-renderer).

    Once its owners move, npm prunes the copy and the new one nests out of reach of those peers
    (@vue/test-utils optionally peers on it).
    """
    owners = {edge.requirer_name for edge in copy.edges if not edge.is_peer}
    return owners <= movers and any(edge.is_peer for edge in copy.edges)


def copy_to_move(copies: Sequence[InstalledCopy], spec: str, requirer: str, movers: set[str]) -> InstalledCopy | None:
    """The copy to move in place instead of nesting a further one beside it, or None to nest.

    npm keeps a locked copy that still satisfies its other users and nests the new one under the requirer. That is
    the wrong answer when it splits a lockstep family or strands a copy that peers rely on, so the copy moves instead.

    Args:
        copies: Every installed copy of the dependency.
        spec: What the requirer now asks of it.
        requirer: The package making the requirement, whose current copy is the one to consider.
        movers: Every package moving with the candidate so far, the candidate included.
    """
    for copy in copies:
        owned = [edge for edge in copy.edges if not edge.is_peer and edge.requirer_name == requirer]
        if owned and (splits_lockstep_family(spec, owned) or strands_peers(copy, movers)):
            return copy
    return None


def assess_nested_edge(
    dep_name: str,
    spec: str,
    driven_by: str,
    chain: tuple[str, ...],
    record: ScanRecord | None,
    registry: RegistryReader,
    prereleases: Prereleases = NO_PRERELEASES,
    installed_names: set[str] | None = None,
    now: datetime | None = None,
    release_cutoff: ReleaseCutoff | None = None,
) -> EdgeVerdict:
    """Assess one requirement of a moved package under a package manager that nests copies.

    When no installed copy satisfies the spec, npm installs one that does and leaves the others be, unless
    `copy_to_move` asks the copy to move instead. An `overrides` rule forces a single version, so it can reject the
    requirement or, when OSS IQ wrote it, ask to be bumped.

    Args:
        driven_by: The direct package whose update this is part of.
        chain: The packages from the candidate down to the one making the requirement.
        record: The scan's record for *dep_name*; None when it is not in the production scan.
    """
    if record is None:
        impact = assess_new_dependency(
            dep_name, spec, driven_by, registry, prereleases, installed_names, now, release_cutoff
        )
        return EdgeVerdict(impact=impact)

    copies = record.installed_copies or [InstalledCopy(record.installed_version, (), record.constraint_info)]
    ancestry = {*chain, *(record.dependency_path or ())}

    governing = governing_copy(dep_name, copies, spec, ancestry, registry)
    if governing is not None:
        info = governing.constraint_info
        forced = info.override_value or ""
        # A `$name` value follows a root dependency's spec, so it has no version of its own to clash.
        if forced.startswith("$") or ranges_intersect(
            forced, spec, known_versions(dep_name, copies, registry), registry
        ):
            return EdgeVerdict()
        if info.is_ossiq_authored:
            best = find_best_satisfying_package_version(
                dep_name, [spec], registry, prereleases, now=now, release_cutoff=release_cutoff
            )
            return EdgeVerdict(moves_to=best.version if best else None, bump=PendingBump(governing, spec))
        return EdgeVerdict(
            impact=TransitiveImpact(
                package_name=dep_name,
                current_version=governing.version,
                projected_version=None,
                new_constraint=spec,
                driven_by=driven_by,
                has_conflict=True,
                conflict=RejectionDetail(f"forced to {forced}, wanted", (spec,)),
                held_by_override=info,
            )
        )

    if any(version_satisfies_constraint(copy.version, spec, registry.package_registry) for copy in copies):
        return EdgeVerdict()

    best = find_best_satisfying_package_version(
        dep_name, [spec], registry, prereleases, now=now, release_cutoff=release_cutoff
    )
    held = copy_to_move(copies, spec, chain[-1], {*chain, driven_by})
    if held is not None:
        # Re-solved in resolve_override_bump once everything that moves is known.
        return EdgeVerdict(moves_to=best.version if best else None, bump=PendingBump(held, spec))
    # A further copy is only a conflict when nothing published could be that copy.
    return EdgeVerdict(
        impact=TransitiveImpact(
            package_name=dep_name,
            current_version=record.installed_version,
            projected_version=best.version if best else None,
            new_constraint=spec,
            driven_by=driven_by,
            has_conflict=best is None,
            conflict=None if best else RejectionDetail("no version satisfies", (spec,)),
            projected_age_days=age_days_from_iso(best.published_date_iso, now=now) if best else None,
            kind=ImpactKind.NEW_COPY,
        ),
        moves_to=best.version if best else None,
    )


def simulate_nested(
    package_name: str,
    candidate_version: str,
    transitive_by_name: dict[str, ScanRecord],
    registry: RegistryReader,
    prereleases: Prereleases = NO_PRERELEASES,
    installed_names: set[str] | None = None,
    now: datetime | None = None,
    release_cutoff: ReleaseCutoff | None = None,
    direct_versions: Mapping[str, str] | None = None,
) -> list[TransitiveImpact]:
    """Project what updating a package does to the tree when the package manager nests copies.

    Every requirement of the candidate is reported. Where the tree has override rules, the packages that move with it
    are followed too (vue pins @vue/compiler-dom, which pins @vue/shared), and only a failure past the candidate's
    own requirements is reported. OSS IQ's own overrides are then re-solved against the whole family at once, so a
    family that moves together is not blocked by its old pins.

    Args:
        direct_versions: {name: version} for direct dependencies; a requirement one of them already meets is no
            impact.
    """
    candidate_requires = registry.package_version_requires(package_name, candidate_version)
    follow_family = has_override_rules(transitive_by_name)

    moved_requires: dict[str, dict[str, str]] = {package_name: candidate_requires}
    frontier: deque[tuple[dict[str, str], tuple[str, ...]]] = deque([(candidate_requires, (package_name,))])
    bumps: dict[str, PendingBump] = {}
    impacts: list[TransitiveImpact] = []

    while frontier:
        requires, chain = frontier.popleft()
        for dep_key, dep_spec in requires.items():
            # An npm alias ("@jest/react-is-18": "npm:react-is@^18.3.1") installs the package it names.
            alias_of, spec = parse_npm_alias(dep_spec)
            dep_name = alias_of or dep_key
            direct = (direct_versions or {}).get(dep_name)
            # The scan keeps no record of a met direct dep, which would otherwise read as a new package.
            if (
                direct
                and dep_name not in transitive_by_name
                and version_satisfies_constraint(direct, spec, registry.package_registry)
            ):
                continue
            verdict = assess_nested_edge(
                dep_name,
                spec,
                package_name,
                chain,
                transitive_by_name.get(dep_name),
                registry,
                prereleases,
                installed_names,
                now,
                release_cutoff,
            )
            if verdict.bump is not None:
                bumps.setdefault(dep_name, verdict.bump)
            impact = verdict.impact
            # Past the candidate's own requirements only a failure (held override, unpublished pin) is reported.
            if impact is not None and (len(chain) == 1 or impact.has_conflict):
                impacts.append(impact)
            if (
                (follow_family or verdict.bump is not None)
                and verdict.moves_to is not None
                and dep_name not in moved_requires
                and len(moved_requires) < MAX_FAMILY_SIZE
            ):
                dep_requires = registry.package_version_requires(dep_name, verdict.moves_to)
                moved_requires[dep_name] = dep_requires
                frontier.append((dep_requires, (*chain, dep_name)))

    for dep_name, pending in bumps.items():
        bump = resolve_override_bump(
            dep_name, pending, moved_requires, package_name, registry, prereleases, now, release_cutoff
        )
        if bump is not None:
            impacts.append(bump)
    return impacts
