"""Overrides: which `overrides` rule governs an edge, and re-solving a copy an override moves."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING

from ossiq.domain.common import ConstraintType
from ossiq.domain.holds import RejectionDetail
from ossiq.domain.prereleases import NO_PRERELEASES, Prereleases
from ossiq.domain.project import InstalledCopy
from ossiq.domain.release_cutoff import ReleaseCutoff
from ossiq.domain.update_plan import ImpactKind, TransitiveImpact
from ossiq.service.update_impact.projection import find_best_satisfying_package_version
from ossiq.solver.ports import RegistryReader
from ossiq.solver.version_matchers import version_satisfies_constraint
from ossiq.timeutil import age_days_from_iso

if TYPE_CHECKING:
    from ossiq.service.project.models import ScanRecord


@dataclass(frozen=True)
class PendingBump:
    """A copy that has to move with the candidate, to be re-solved once everything that moves is known.

    Either an override OSS IQ wrote that the candidate's requirement rules out, or a copy the candidate would
    otherwise leave behind (see `copy_to_move`).
    """

    copy: InstalledCopy
    spec: str


def ranges_intersect(first: str, second: str, versions: Iterable[str], registry: RegistryReader) -> bool:
    """npm's `semver.intersects`, decided over the versions that exist.

    A version is enough to say two ranges overlap, and a published one is what an install would pick, so no range
    algebra is needed.
    """
    kind = registry.package_registry
    return any(
        version_satisfies_constraint(version, first, kind) and version_satisfies_constraint(version, second, kind)
        for version in versions
    )


def known_versions(dep_name: str, copies: list[InstalledCopy], registry: RegistryReader) -> set[str]:
    """Every version of the package worth testing a range against: the published and the installed."""
    return {pv.version for pv in registry.package_versions(dep_name)} | {copy.version for copy in copies}


def governing_copy(
    dep_name: str,
    copies: list[InstalledCopy],
    spec: str,
    ancestry: set[str],
    registry: RegistryReader,
) -> InstalledCopy | None:
    """The installed copy whose override rule would apply to a new edge with this spec, or None.

    Follows npm's own matching (arborist `OverrideSet.getEdgeRule`): a rule keyed to a range applies to an edge whose
    range overlaps it, and one scoped under other packages applies only beneath them. The package's versions are
    only looked up once a keyed rule needs them, which most requirements never do.
    """
    versions: set[str] | None = None
    for copy in copies:
        info = copy.constraint_info
        if info.type != ConstraintType.OVERRIDE or info.override_value is None:
            continue
        if not all(name in ancestry for name in info.scope_path or ()):
            continue
        if info.override_key is not None:
            versions = versions or known_versions(dep_name, copies, registry)
            if not ranges_intersect(info.override_key, spec, versions, registry):
                continue
        return copy
    return None


def has_override_rules(transitive_by_name: dict[str, ScanRecord]) -> bool:
    """Whether any installed copy in the tree is governed by an override rule."""
    return any(
        copy.constraint_info.type == ConstraintType.OVERRIDE and copy.constraint_info.override_value is not None
        for record in transitive_by_name.values()
        for copy in record.installed_copies
    )


def resolve_override_bump(
    dep_name: str,
    pending: PendingBump,
    moved_requires: dict[str, dict[str, str]],
    driven_by: str,
    registry: RegistryReader,
    prereleases: Prereleases = NO_PRERELEASES,
    now: datetime | None = None,
    release_cutoff: ReleaseCutoff | None = None,
) -> TransitiveImpact | None:
    """Re-solve a copy that moves with the candidate, once everything that moves is known.

    The keyed override that moves it covers every edge into the copy. Edges from packages that move are swapped for
    what those packages ask at their new versions; the rest, peer edges included, must still hold. Edges the current
    version already breaches are ignored: an override OSS IQ wrote earlier was written to get past them.

    Returns:
        An OVERRIDE_BUMP at the newest version satisfying what remains, a conflict naming the requirements when none
        does, or None when the current version already satisfies them all.
    """
    copy = pending.copy
    constraints = [
        edge.spec
        for edge in copy.edges
        if edge.requirer_name not in moved_requires
        and version_satisfies_constraint(copy.version, edge.spec, registry.package_registry)
    ]
    constraints += [requires[dep_name] for requires in moved_requires.values() if dep_name in requires]
    constraints = list(dict.fromkeys(constraints))

    best = find_best_satisfying_package_version(
        dep_name, constraints, registry, prereleases, now=now, release_cutoff=release_cutoff
    )
    if best is not None and best.version == copy.version:
        return None
    if best is None:
        return TransitiveImpact(
            package_name=dep_name,
            current_version=copy.version,
            projected_version=None,
            new_constraint=pending.spec,
            driven_by=driven_by,
            has_conflict=True,
            conflict=RejectionDetail("no version satisfies", tuple(constraints)),
            kind=ImpactKind.OVERRIDE_BUMP,
        )
    return TransitiveImpact(
        package_name=dep_name,
        current_version=copy.version,
        projected_version=best.version,
        new_constraint=pending.spec,
        driven_by=driven_by,
        has_conflict=False,
        projected_age_days=age_days_from_iso(best.published_date_iso, now=now),
        kind=ImpactKind.OVERRIDE_BUMP,
    )
