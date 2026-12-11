"""Conflicts between two direct picks: peer ranges, and requirements where one copy is installed per name."""

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime
from functools import partial

from ossiq.domain.prereleases import Prereleases
from ossiq.domain.release_cutoff import ReleaseCutoff
from ossiq.domain.version import PeerDependency
from ossiq.service.common.package_versions import PackageVersion
from ossiq.service.update_impact.projection import find_best_satisfying_package_version
from ossiq.solver.ports import RegistryReader
from ossiq.solver.version_matchers import version_satisfies_constraint


@dataclass(frozen=True)
class PeerConflict:
    """A range two direct packages cannot both meet at the versions the plan gives them."""

    requirer: str
    """The package that declares the range."""

    package: str
    """The package the range is on."""

    spec: str

    held_at: str
    """The version `package` would be at, or the declared range a package the plan leaves is held to."""

    is_peer: bool = True
    """False for an ordinary requirement, which binds like a peer where one copy is installed per name."""


# (name, version, finals, installed) -> the conflict, or None.
RequirementCheck = Callable[[str, str, Mapping[str, str], Mapping[str, str]], PeerConflict | None]


def find_peer_conflict(
    name: str,
    version: str,
    finals: Mapping[str, str],
    installed: Mapping[str, str],
    registry: RegistryReader,
    peers_of: Callable[[str, str], Mapping[str, PeerDependency]] | None = None,
) -> PeerConflict | None:
    """The first peer range *name* at *version* breaks against another package's final version, either way round.
    A peer binds the one hoisted instance, so unlike an ordinary requirement there is no copy to nest. A range the
    installed pair already missed is existing drift, not something the plan introduces, and does not count.

    Args:
        name: The package whose pick is being checked.
        version: The version it would move to.
        finals: Each package's version once the plan applies (its pick, or as installed).
        installed: Each package's installed version, to tell drift from new breakage.
        registry: Registry, for each release's declared peers.
        peers_of: The peer lookup to use when the caller memoizes it; the registry's otherwise.

    Returns:
        The conflict, or None when *version* fits everything the others will be at.
    """
    kind = registry.package_registry
    peers = peers_of or registry.package_version_peers
    current = installed.get(name)

    def satisfies(candidate: str, spec: str) -> bool:
        return version_satisfies_constraint(candidate, spec, kind)

    for dep, peer in peers(name, version).items():
        held = finals.get(dep)
        if dep == name or held is None or not peer.spec or satisfies(held, peer.spec):
            continue
        earlier = peers(name, current).get(dep) if current else None
        if earlier is not None and dep in installed and not satisfies(installed[dep], earlier.spec):
            continue
        return PeerConflict(requirer=name, package=dep, spec=peer.spec, held_at=held)

    for other, other_version in finals.items():
        if other == name:
            continue
        peer = peers(other, other_version).get(name)
        if peer is None or not peer.spec or satisfies(version, peer.spec):
            continue
        earlier = peers(other, installed[other]).get(name) if other in installed else None
        if earlier is not None and current and not satisfies(current, earlier.spec):
            continue
        return PeerConflict(requirer=other, package=name, spec=peer.spec, held_at=version)
    return None


def find_requirement_conflict(
    name: str,
    version: str,
    finals: Mapping[str, str],
    installed: Mapping[str, str],
    *,
    registry: RegistryReader,
    declared_ranges: Mapping[str, str | None],
    fits: Callable[[str, list[str]], PackageVersion | None],
) -> PeerConflict | None:
    """The first requirement between *name* at *version* and another direct package that the plan cannot meet.
    This is for a package manager that installs one copy per name, where an ordinary requirement binds that copy as a
    peer does. A package the plan moves is pinned at its pick. One it leaves can still move inside its declared range
    when the lock is rebuilt, so it conflicts only when no release in that range meets the requirement, or, for a
    requirement on *name*, when the newest one there does not admit *version*.

    Args:
        name: The package whose pick is being checked.
        version: The version it would move to.
        finals: Each package's version once the plan applies (its pick, or as installed).
        installed: Each package's installed version, to tell a pick from a package left in place.
        registry: Registry, for each release's declared requirements.
        declared_ranges: The range each direct package declares, for those a requirement binds.
        fits: The newest release of a package meeting every given range, or None.

    Returns:
        The conflict, or None when *version* and every direct package can meet each other's requirements.
    """

    def satisfies(candidate: str, spec: str) -> bool:
        return version_satisfies_constraint(candidate, spec, registry.package_registry)

    for dep, spec in registry.package_version_requires(name, version).items():
        if dep == name or not spec or dep not in declared_ranges or dep not in finals:
            continue
        held = finals[dep]
        if satisfies(held, spec):
            continue
        if held != installed.get(dep):
            return PeerConflict(requirer=name, package=dep, spec=spec, held_at=held, is_peer=False)
        declared = declared_ranges[dep]
        if declared and fits(dep, [declared, spec]) is None:
            return PeerConflict(requirer=name, package=dep, spec=spec, held_at=declared, is_peer=False)
    # An override on `name` replaces whatever its siblings require of it.
    if name not in declared_ranges:
        return None
    for requirer, declared in declared_ranges.items():
        # A sibling the plan moves is judged by its own pick, above.
        if requirer == name or requirer not in finals or finals[requirer] != installed.get(requirer):
            continue
        spec = registry.package_version_requires(requirer, finals[requirer]).get(name)
        if not spec or satisfies(version, spec) or not satisfies(installed[name], spec):
            continue
        # shortcut: only the newest release in the sibling's range is asked, search older ones if that holds too much.
        newest = fits(requirer, [declared] if declared else [])
        if newest and satisfies(version, registry.package_version_requires(requirer, newest.version).get(name, "")):
            continue
        return PeerConflict(requirer=requirer, package=name, spec=spec, held_at=version, is_peer=False)
    return None


def requirement_check(
    registry: RegistryReader,
    declared_ranges: Mapping[str, str | None] | None,
    *,
    prereleases: Prereleases,
    now: datetime | None,
    release_cutoff: ReleaseCutoff | None,
) -> RequirementCheck | None:
    """Bind `find_requirement_conflict` to this scan, or return None where requirements need no joint check.
    Only a package manager that installs one copy per name needs it, and only when some direct package declares a
    range to check against.
    """
    if not registry.one_copy_per_name or not declared_ranges:
        return None
    return partial(
        find_requirement_conflict,
        registry=registry,
        declared_ranges=declared_ranges,
        fits=partial(
            find_best_satisfying_package_version,
            registry=registry,
            prereleases=prereleases,
            now=now,
            release_cutoff=release_cutoff,
        ),
    )
