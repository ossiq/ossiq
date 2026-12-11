"""Incoming peers: the peer ranges installed packages place on the copy a bump would replace."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING

from ossiq.domain.common import RejectionDetail
from ossiq.domain.project import IncomingEdge, InstalledCopy
from ossiq.domain.update_plan import ImpactKind, TransitiveImpact
from ossiq.solver.ports import RegistryReader
from ossiq.solver.version_matchers import version_satisfies_constraint

if TYPE_CHECKING:
    from ossiq.service.project.models import ScanRecord


def incoming_peer_edges(copies: Sequence[InstalledCopy], installed_version: str) -> tuple[IncomingEdge, ...]:
    """The peer requirements installed packages place on the copy a bump would replace.

    Only the copy at *installed_version*: a peer binds the instance its requirer resolves, so edges onto a nested
    copy of the same package are untouched when the primary one moves.
    """
    return tuple(edge for copy in copies if copy.version == installed_version for edge in copy.edges if edge.is_peer)


def moves_with_candidate(requirer: ScanRecord, requirer_version: str, movers: set[str]) -> bool:
    """Whether the requirer's copy is replaced when the candidate is, rather than left behind.

    True when every package that asks for that copy is itself moving (the candidate, or something it pulls along), so
    nothing is left holding the old copy in place. A copy nobody is known to ask for is not assumed to move: refusing
    a bump is the safe error, an install that fails is not.
    """
    copy = next((c for c in requirer.installed_copies if c.version == requirer_version), None)
    if copy is None:
        return False
    owners = {edge.requirer_name for edge in copy.edges if not edge.is_peer}
    return bool(owners) and owners <= movers


def requirer_moves_to(
    edge: IncomingEdge,
    requirer: ScanRecord,
    moved: Mapping[str, str],
    bumped: Mapping[tuple[str, str], str],
    movers: set[str],
) -> str | None:
    """The version a requirer moves to alongside the candidate, or None when it stays where it is.

    A requirer moves when an override bumps its copy in place, or when the candidate pulls it along and nothing but
    movers asks for that copy (vue pins @vue/server-renderer to its own version). Its peers are then read at the new
    version, not the installed one.
    """
    new_version = bumped.get((edge.requirer_name, edge.requirer_version))
    if (
        new_version is None
        and edge.requirer_name in moved
        and moves_with_candidate(requirer, edge.requirer_version, movers)
    ):
        return moved[edge.requirer_name]
    return new_version


def assess_incoming_peers(
    package_name: str,
    candidate_version: str,
    incoming_peers: Sequence[IncomingEdge],
    moved: Mapping[str, str],
    transitive_by_name: dict[str, ScanRecord],
    registry: RegistryReader,
    installed_version: str | None,
    bumped: Mapping[tuple[str, str], str] | None = None,
) -> list[TransitiveImpact]:
    """Report each installed package whose peer range the candidate would fall outside of.

    A peer binds the one instance the requirer resolves, so npm cannot nest its way around it. A requirer that moves
    with the candidate is judged at the version it moves to, and a range the installed version already violates is
    existing drift that does not gate the bump. A requirer outside `transitive_by_name` is a direct dependency, whose
    joint move with the candidate is the solver's to decide.

    Args:
        incoming_peers: The peer edges onto the installed copy (see `incoming_peer_edges`).
        moved: {package: projected version} for what the candidate's own requirements pull along.
        installed_version: The version being replaced, to tell existing drift from new breakage.
        bumped: {(package, copy version): new version} for the copies an override moves in place.

    Returns:
        One conflicting impact per requirer, carrying every range of it the candidate falls outside.
    """
    kind = registry.package_registry
    movers = {package_name, *moved}
    violated: dict[str, tuple[str, list[str]]] = {}
    for edge in incoming_peers:
        requirer = transitive_by_name.get(edge.requirer_name)
        if requirer is None or edge.requirer_name == package_name:
            continue
        spec = edge.spec
        if version_satisfies_constraint(candidate_version, spec, kind):
            continue
        if installed_version and not version_satisfies_constraint(installed_version, spec, kind):
            continue
        new_version = requirer_moves_to(edge, requirer, moved, bumped or {}, movers)
        if new_version is not None:
            new_peer = registry.package_version_peers(edge.requirer_name, new_version).get(package_name)
            if new_peer is None or version_satisfies_constraint(candidate_version, new_peer.spec, kind):
                continue
            spec = new_peer.spec
        specs = violated.setdefault(edge.requirer_name, (edge.requirer_version, []))[1]
        if spec not in specs:
            specs.append(spec)

    return [
        TransitiveImpact(
            package_name=requirer_name,
            current_version=requirer_version,
            projected_version=None,
            new_constraint=specs[0],
            driven_by=package_name,
            has_conflict=True,
            conflict=RejectionDetail(f"{candidate_version} violates", tuple(specs)),
            kind=ImpactKind.PEER,
        )
        for requirer_name, (requirer_version, specs) in violated.items()
    ]
