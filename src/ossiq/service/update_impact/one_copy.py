"""One-copy projection: a requirement on a package manager that installs a single copy per name."""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING

from ossiq.domain.common import RejectionDetail
from ossiq.domain.prereleases import NO_PRERELEASES, Prereleases
from ossiq.domain.release_cutoff import ReleaseCutoff
from ossiq.domain.update_plan import TransitiveImpact
from ossiq.service.update_impact.projection import assess_new_dependency, find_best_satisfying_package_version
from ossiq.solver.ports import RegistryReader
from ossiq.solver.version_matchers import version_satisfies_constraint
from ossiq.timeutil import age_days_from_iso

if TYPE_CHECKING:
    from ossiq.service.project.models import ScanRecord


def assess_transitive_impact(
    dep_name: str,
    new_constraint: str,
    driven_by: str,
    transitive_by_name: dict[str, ScanRecord],
    registry: RegistryReader,
    prereleases: Prereleases = NO_PRERELEASES,
    installed_names: set[str] | None = None,
    now: datetime | None = None,
    old_constraint_from_driven_by: str | None = None,
    release_cutoff: ReleaseCutoff | None = None,
) -> TransitiveImpact | None:
    """Assess what a new constraint on *dep_name* does to its one installed copy.

    Returns None when the installed version already satisfies it, or when the package is installed outside the
    production-path scan scope (a transitive dep of a dev package). A package without a scan record is projected as a
    new dependency. Otherwise the result is the newest version satisfying every other parent's constraint too,
    flagged `has_conflict` when none exists or the pick breaks a remaining constraint.

    Args:
        old_constraint_from_driven_by: The spec the update replaces, dropped from the merge instead of kept beside
            the new one.
    """
    record = transitive_by_name.get(dep_name)

    if record is None:
        return assess_new_dependency(
            dep_name, new_constraint, driven_by, registry, prereleases, installed_names, now, release_cutoff
        )

    if version_satisfies_constraint(record.installed_version, new_constraint, registry.package_registry):
        return None

    base_constraints = list(record.all_constraints)
    if old_constraint_from_driven_by and old_constraint_from_driven_by in base_constraints:
        base_constraints.remove(old_constraint_from_driven_by)
    # One entry per parent repeats a shared spec; deduplicated so the conflict message stays readable.
    merged_constraints = list(dict.fromkeys(base_constraints + [new_constraint]))
    best = find_best_satisfying_package_version(
        dep_name, merged_constraints, registry, prereleases, now=now, release_cutoff=release_cutoff
    )

    if best is None:
        return TransitiveImpact(
            package_name=dep_name,
            current_version=record.installed_version,
            projected_version=None,
            new_constraint=new_constraint,
            driven_by=driven_by,
            has_conflict=True,
            conflict=RejectionDetail("no version satisfies", tuple(merged_constraints)),
        )

    projected = best.version
    violating = [
        c for c in base_constraints if not version_satisfies_constraint(projected, c, registry.package_registry)
    ]
    return TransitiveImpact(
        package_name=dep_name,
        current_version=record.installed_version,
        projected_version=projected,
        new_constraint=new_constraint,
        driven_by=driven_by,
        has_conflict=bool(violating),
        conflict=RejectionDetail(f"{projected} violates", tuple(violating)) if violating else None,
        projected_age_days=age_days_from_iso(best.published_date_iso, now=now),
    )


def simulate_one_copy(
    package_name: str,
    candidate_version: str,
    transitive_by_name: dict[str, ScanRecord],
    registry: RegistryReader,
    prereleases: Prereleases = NO_PRERELEASES,
    installed_names: set[str] | None = None,
    now: datetime | None = None,
    installed_version: str | None = None,
    release_cutoff: ReleaseCutoff | None = None,
) -> list[TransitiveImpact]:
    """Project the candidate's requirements where the package manager installs one copy per name.

    Each requirement is merged with what the other parents already ask of that copy. The installed release's own
    requirements are fetched too, so the constraints it imposed are swapped for the new ones instead of merged with
    them. Where copies nest, each edge is judged alone and none of this is needed (see `simulate_nested`).
    """
    new_requires = registry.package_version_requires(package_name, candidate_version)
    old_requires: dict[str, str] = {}
    if installed_version and installed_version != candidate_version:
        old_requires = registry.package_version_requires(package_name, installed_version)

    impacts: list[TransitiveImpact] = []
    for dep_name, constraint in new_requires.items():
        impact = assess_transitive_impact(
            dep_name,
            constraint,
            package_name,
            transitive_by_name,
            registry,
            prereleases,
            installed_names,
            now,
            old_constraint_from_driven_by=old_requires.get(dep_name),
            release_cutoff=release_cutoff,
        )
        if impact is not None:
            impacts.append(impact)
    return impacts
