"""Candidate peers: the peers a candidate declares itself, walked against what the tree holds."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import datetime
from typing import TYPE_CHECKING

from ossiq.domain.common import RejectionDetail
from ossiq.domain.prereleases import NO_PRERELEASES, Prereleases
from ossiq.domain.project import InstalledCopy
from ossiq.domain.release_cutoff import ReleaseCutoff
from ossiq.domain.update_plan import ImpactKind, TransitiveImpact
from ossiq.domain.version import PeerDependency
from ossiq.service.update_impact.projection import find_best_satisfying_package_version
from ossiq.solver.ports import RegistryReader
from ossiq.solver.version_matchers import version_satisfies_constraint
from ossiq.timeutil import age_days_from_iso

if TYPE_CHECKING:
    from ossiq.service.project.models import ScanRecord

MAX_PEER_DEPTH = 4


@dataclass(frozen=True)
class PeerSetWalk:
    """The context `assess_candidate_peers` walks a candidate's peer set in."""

    driven_by: str
    transitive_by_name: dict[str, ScanRecord]
    registry: RegistryReader
    prereleases: Prereleases
    installed_names: set[str]
    now: datetime | None
    release_cutoff: ReleaseCutoff | None
    direct_versions: Mapping[str, str]

    def satisfies(self, version: str, spec: str) -> bool:
        return version_satisfies_constraint(version, spec, self.registry.package_registry)

    def peers_of(
        self,
        requirer: str,
        version: str,
        previous: Mapping[str, PeerDependency],
        depth: int,
        planned: dict[str, str],
    ) -> list[TransitiveImpact]:
        """Impacts of the peers *requirer* declares at *version*, resolved as npm 7+ does, the whole set at once.

        An optional peer absent from the tree binds nothing, and a required one is installed alongside
        (`newly_installed`). A present peer out of range moves its copy (`move_copy`), unless the previous release
        declared the same range and the tree already violated it: that is existing drift. *planned* holds what this
        walk already installs or moves ({name: version}, the candidate included), and a peer on one of those is judged
        against that version instead of added again.
        """
        impacts: list[TransitiveImpact] = []
        for dep_name, peer in self.registry.package_version_peers(requirer, version).items():
            if dep_name == requirer:
                continue
            spec = peer.spec or "*"
            if dep_name in planned:
                if not self.satisfies(planned[dep_name], spec):
                    impacts.append(self.conflict(dep_name, None, spec, f"{planned[dep_name]} violates"))
                continue
            record = self.transitive_by_name.get(dep_name)
            held = self.direct_versions.get(dep_name)
            if held is not None:
                current = held
            elif record is not None:
                current = record.installed_version
            else:
                if not peer.optional and dep_name not in self.installed_names:
                    impacts.extend(self.newly_installed(dep_name, spec, depth, planned))
                continue
            if self.satisfies(current, spec):
                continue
            earlier = previous.get(dep_name)
            if earlier is not None and not self.satisfies(current, earlier.spec or "*"):
                continue
            if record is None:
                # At depth 0 a peer on a direct dependency is the solver's and the reconciliation's to settle.
                if depth > 0:
                    impacts.append(self.conflict(dep_name, current, spec, f"held at {current}, wanted"))
                continue
            impacts.append(self.move_copy(dep_name, record, requirer, spec))
        return impacts

    def newly_installed(self, dep_name: str, spec: str, depth: int, planned: dict[str, str]) -> list[TransitiveImpact]:
        """A required peer nothing installed satisfies: npm installs the newest that does, peers and all."""
        best = find_best_satisfying_package_version(
            dep_name, [spec], self.registry, self.prereleases, now=self.now, release_cutoff=self.release_cutoff
        )
        if best is None:
            return [self.conflict(dep_name, None, spec, "no version satisfies")]
        impacts = [
            TransitiveImpact(
                package_name=dep_name,
                current_version=None,
                projected_version=best.version,
                new_constraint=spec,
                driven_by=self.driven_by,
                has_conflict=False,
                projected_age_days=age_days_from_iso(best.published_date_iso, now=self.now),
                kind=ImpactKind.NEW_DEP,
            )
        ]
        planned[dep_name] = best.version
        if depth + 1 < MAX_PEER_DEPTH:
            impacts += self.peers_of(dep_name, best.version, {}, depth + 1, planned)
        return impacts

    def move_copy(self, dep_name: str, record: ScanRecord, requirer: str, spec: str) -> TransitiveImpact:
        """Move the copy *requirer* resolves to a version its peer range accepts, or block when nothing can.

        A conflict names an override the user wrote that pins the copy, or no version satisfying the copy's other
        users as well.
        """
        copies = record.installed_copies or [InstalledCopy(record.installed_version, (), record.constraint_info)]
        copy = next(
            (c for c in copies if any(edge.requirer_name == requirer for edge in c.edges)),
            next((c for c in copies if c.version == record.installed_version), copies[0]),
        )
        info = copy.constraint_info
        if info.is_user_override and info.override_value is not None:
            return replace(
                self.conflict(dep_name, copy.version, spec, f"forced to {info.override_value}, wanted"),
                held_by_override=info,
            )
        constraints = list(
            dict.fromkeys(
                [spec, *(edge.spec for edge in copy.edges if edge.spec and self.satisfies(copy.version, edge.spec))]
            )
        )
        best = find_best_satisfying_package_version(
            dep_name,
            constraints,
            self.registry,
            self.prereleases,
            now=self.now,
            release_cutoff=self.release_cutoff,
        )
        if best is None:
            return self.conflict(dep_name, copy.version, spec, "no version satisfies", tuple(constraints))
        return TransitiveImpact(
            package_name=dep_name,
            current_version=copy.version,
            projected_version=best.version,
            new_constraint=spec,
            driven_by=self.driven_by,
            has_conflict=False,
            projected_age_days=age_days_from_iso(best.published_date_iso, now=self.now),
            kind=ImpactKind.OVERRIDE_BUMP,
        )

    def conflict(
        self, dep_name: str, current: str | None, spec: str, label: str, items: tuple[str, ...] | None = None
    ) -> TransitiveImpact:
        return TransitiveImpact(
            package_name=dep_name,
            current_version=current,
            projected_version=None,
            new_constraint=spec,
            driven_by=self.driven_by,
            has_conflict=True,
            conflict=RejectionDetail(label, items or (spec,)),
            kind=ImpactKind.PEER,
        )


def assess_candidate_peers(
    package_name: str,
    candidate_version: str,
    transitive_by_name: dict[str, ScanRecord],
    registry: RegistryReader,
    prereleases: Prereleases = NO_PRERELEASES,
    installed_names: set[str] | None = None,
    now: datetime | None = None,
    installed_version: str | None = None,
    release_cutoff: ReleaseCutoff | None = None,
    direct_versions: Mapping[str, str] | None = None,
) -> list[TransitiveImpact]:
    """Assess the peers the candidate itself declares against what the tree holds.

    A declared range binds even where an override would let npm install past it: the override silences npm's check,
    not the incompatibility. The walk covers the peers of anything npm would install alongside, bounded by
    `MAX_PEER_DEPTH`, since npm resolves the whole peer set at once.

    Args:
        installed_version: The version being replaced, to tell existing drift from new breakage.
        direct_versions: {name: version} for direct dependencies, which a new peer's peers may name.
    """
    previous = registry.package_version_peers(package_name, installed_version) if installed_version else {}
    walk = PeerSetWalk(
        driven_by=package_name,
        transitive_by_name=transitive_by_name,
        registry=registry,
        prereleases=prereleases,
        installed_names=installed_names or set(),
        now=now,
        release_cutoff=release_cutoff,
        direct_versions=direct_versions or {},
    )
    return walk.peers_of(package_name, candidate_version, previous, depth=0, planned={package_name: candidate_version})
