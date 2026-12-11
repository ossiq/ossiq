"""Simulation: the transitive impact of moving a direct dependency to a release, across both copy models."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING

from ossiq.domain.prereleases import NO_PRERELEASES, Prereleases
from ossiq.domain.project import IncomingEdge
from ossiq.domain.release_cutoff import ReleaseCutoff
from ossiq.domain.update_plan import ImpactKind, TransitiveImpact
from ossiq.service.update_impact.candidate_peers import assess_candidate_peers
from ossiq.service.update_impact.incoming_peers import assess_incoming_peers
from ossiq.service.update_impact.nested import simulate_nested
from ossiq.service.update_impact.one_copy import simulate_one_copy
from ossiq.solver.ports import RegistryReader

if TYPE_CHECKING:
    from ossiq.service.project.models import ScanRecord


@dataclass(frozen=True)
class DirectUpdateImpact:
    """Aggregated transitive impact of updating a single direct dependency."""

    package_name: str
    recommended_version: str
    transitive_impacts: list[TransitiveImpact]
    # False if any existing transitive dep cannot be resolved without a constraint violation.
    is_actionable: bool


def simulate_single(
    package_name: str,
    candidate_version: str,
    transitive_by_name: dict[str, ScanRecord],
    registry: RegistryReader,
    prereleases: Prereleases = NO_PRERELEASES,
    installed_names: set[str] | None = None,
    now: datetime | None = None,
    installed_version: str | None = None,
    release_cutoff: ReleaseCutoff | None = None,
    incoming_peers: Sequence[IncomingEdge] = (),
    direct_versions: Mapping[str, str] | None = None,
) -> DirectUpdateImpact:
    """Simulate the transitive impact of updating *package_name* to *candidate_version*.

    The candidate's requirements are projected by `simulate_one_copy` or `simulate_nested`, depending on whether the
    package manager nests copies, then checked against the peers installed packages place on it and the peers it
    declares itself. This is the hot path of the post-solve validator: the registry is cache-warm, no network calls
    are expected, and no SAT solver runs. The candidate is actionable unless some impact is a conflict.

    Args:
        installed_version: The version being replaced; see `simulate_one_copy`.
        release_cutoff: The package manager's own limit on release age; a transitive dep is never projected past it.
        incoming_peers: The peer edges onto the installed copy (see `incoming_peer_edges`). A candidate outside one of
            those ranges is not actionable unless the requirer moves with it.
        direct_versions: {name: version} for direct dependencies, which the peers of a newly pulled-in package may
            name.
    """
    if registry.one_copy_per_name:
        impacts = simulate_one_copy(
            package_name,
            candidate_version,
            transitive_by_name,
            registry,
            prereleases,
            installed_names,
            now,
            installed_version,
            release_cutoff,
        )
    else:
        impacts = simulate_nested(
            package_name,
            candidate_version,
            transitive_by_name,
            registry,
            prereleases,
            installed_names,
            now,
            release_cutoff,
            direct_versions,
        )

    moved: dict[str, str] = {}
    bumped: dict[tuple[str, str], str] = {}
    for impact in impacts:
        if (version := impact.projected_version) is not None and not impact.has_conflict:
            if version != impact.current_version:
                moved[impact.package_name] = version
            if impact.kind == ImpactKind.OVERRIDE_BUMP and impact.current_version is not None:
                bumped[(impact.package_name, impact.current_version)] = version
    impacts.extend(
        assess_incoming_peers(
            package_name,
            candidate_version,
            incoming_peers,
            moved,
            transitive_by_name,
            registry,
            installed_version,
            bumped,
        )
    )
    impacts.extend(
        assess_candidate_peers(
            package_name,
            candidate_version,
            transitive_by_name,
            registry,
            prereleases,
            installed_names,
            now,
            installed_version,
            release_cutoff,
            direct_versions,
        )
    )

    # A new dep with no projection is informational; any conflict blocks, even a required peer nothing satisfies.
    is_actionable = all(
        not i.has_conflict and (i.current_version is None or i.projected_version is not None) for i in impacts
    )
    return DirectUpdateImpact(
        package_name=package_name,
        recommended_version=candidate_version,
        transitive_impacts=impacts,
        is_actionable=is_actionable,
    )


def simulate_update_impacts(
    recommendations: dict[str, str],
    transitive_records: list[ScanRecord],
    registry: RegistryReader,
    prereleases: Prereleases = NO_PRERELEASES,
    installed_names: set[str] | None = None,
    now: datetime | None = None,
    installed_versions: dict[str, str] | None = None,
    release_cutoff: ReleaseCutoff | None = None,
    incoming_peers_by_name: Mapping[str, Sequence[IncomingEdge]] | None = None,
) -> dict[str, DirectUpdateImpact]:
    """Simulate transitive impacts for every recommended direct update, keyed like *recommendations*.

    Each recommendation goes through `simulate_single` against the scan's transitive records. Passing
    `installed_versions` strips the stale constraints a direct dep's installed version imposed, as the post-solve
    validator does.

    Args:
        recommendations: {canonical_package_name: recommended_version} from the solver.
        transitive_records: All transitive ScanRecords from the scan, with `all_constraints` populated.
        installed_names: Every canonical package name installed in the project, dev transitives included, so none is
            flagged as a new transitive dep.
        installed_versions: {canonical_package_name: installed_version} for direct deps.
        now: Reference time (the cutoff date when set) for deterministic projections and ages.
        incoming_peers_by_name: {canonical_package_name: peer edges onto its installed copy}.
    """
    transitive_by_name = {r.package_name: r for r in transitive_records}
    return {
        pkg: simulate_single(
            pkg,
            ver,
            transitive_by_name,
            registry,
            prereleases,
            installed_names,
            now,
            installed_version=installed_versions.get(pkg) if installed_versions else None,
            release_cutoff=release_cutoff,
            incoming_peers=(incoming_peers_by_name or {}).get(pkg, ()),
            direct_versions=installed_versions,
        )
        for pkg, ver in recommendations.items()
    }
