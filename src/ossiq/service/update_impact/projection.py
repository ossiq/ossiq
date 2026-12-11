"""Projection: the version an install would pick for a package, given the constraints on it."""

from __future__ import annotations

from datetime import datetime

from ossiq.domain.prereleases import NO_PRERELEASES, Prereleases
from ossiq.domain.release_cutoff import ReleaseCutoff
from ossiq.domain.update_plan import ImpactKind, TransitiveImpact
from ossiq.domain.version import PackageVersion
from ossiq.solver.ports import RegistryReader
from ossiq.solver.version_matchers import constraints_admit_prerelease, satisfies_all_constraints
from ossiq.timeutil import age_days_from_iso, parse_iso_datetime


def published_on_or_before(pv: PackageVersion, now: datetime | None) -> bool:
    """True when the version's publish date is unknown or not after the reference time."""
    if now is None or pv.published_date_iso is None:
        return True
    published = parse_iso_datetime(pv.published_date_iso)
    if published is None:
        return True
    return published <= now


def find_best_satisfying_package_version(
    package_name: str,
    constraints: list[str],
    registry: RegistryReader,
    prereleases: Prereleases = NO_PRERELEASES,
    now: datetime | None = None,
    release_cutoff: ReleaseCutoff | None = None,
) -> PackageVersion | None:
    """Return the newest version of *package_name* that satisfies every constraint, or None.

    Skips yanked, unpublished, post-`now` and past-`release_cutoff` versions, plus prereleases that neither
    `prereleases` nor a constraint admits, the same hard filters `SolvablePool.build()` applies. Registry reads are
    cache-warm for scanned packages, and the SAT solver is skipped because only hard constraints matter here, not
    soft penalties.
    """
    filtered = (
        pv
        for pv in registry.package_versions(package_name)
        if not pv.is_yanked
        and not pv.is_unpublished
        and (
            not pv.is_prerelease
            or prereleases.allowed(package_name)
            or constraints_admit_prerelease(pv.version, constraints, registry.package_registry)
        )
        and published_on_or_before(pv, now)
        and (
            release_cutoff is None
            or release_cutoff.admits(package_name, parse_iso_datetime(pv.published_date_iso), pv.version)
        )
        and satisfies_all_constraints(pv.version, constraints, registry.package_registry)
    )
    return registry.newest_version(filtered)


def find_best_satisfying_version(
    package_name: str,
    constraints: list[str],
    registry: RegistryReader,
    prereleases: Prereleases = NO_PRERELEASES,
    now: datetime | None = None,
    release_cutoff: ReleaseCutoff | None = None,
) -> str | None:
    """Return the newest version string satisfying all constraints, or None."""
    best = find_best_satisfying_package_version(
        package_name, constraints, registry, prereleases, now=now, release_cutoff=release_cutoff
    )
    if best is None:
        return None
    return best.version


def assess_new_dependency(
    dep_name: str,
    new_constraint: str,
    driven_by: str,
    registry: RegistryReader,
    prereleases: Prereleases = NO_PRERELEASES,
    installed_names: set[str] | None = None,
    now: datetime | None = None,
    release_cutoff: ReleaseCutoff | None = None,
) -> TransitiveImpact | None:
    """Assess a requirement on a package the scan holds no record of.

    Returns None when the package is installed anyway, outside the production-path scan scope (a transitive dep of
    a dev package). Otherwise the impact is informational, projected at the newest version satisfying the
    requirement, with its age so the plan can flag versions younger than the cooldown (the cooldown hold itself does
    not apply).
    """
    if installed_names and dep_name in installed_names:
        return None
    best = find_best_satisfying_package_version(
        dep_name, [new_constraint], registry, prereleases, now=now, release_cutoff=release_cutoff
    )
    return TransitiveImpact(
        package_name=dep_name,
        current_version=None,
        projected_version=best.version if best else None,
        new_constraint=new_constraint,
        driven_by=driven_by,
        has_conflict=False,
        projected_age_days=age_days_from_iso(best.published_date_iso, now=now) if best else None,
        kind=ImpactKind.NEW_DEP,
    )
