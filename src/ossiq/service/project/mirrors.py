"""Tell a registry that mirrors the public one from a registry that holds private packages."""

from collections.abc import Iterable
from dataclasses import replace

from ossiq.adapters.api_interfaces import AbstractPackageRegistryApi
from ossiq.domain.privacy import PrivateNames
from ossiq.service.project.models import DependencyDescriptor


def with_served_routes(
    private: PrivateNames, registry: AbstractPackageRegistryApi, names: Iterable[str]
) -> PrivateNames:
    """Add to `routed` the packages a non-default index served, which makes them private like a pinned one.

    Call it after the registry has answered: only then is it known which index served a package.

    Args:
        private: What the project and its routing say is private.
        registry: The registry that served *names*.
        names: The packages it was asked for.

    Returns:
        *private*, with the names a non-default index served added to `routed`; the same object when none was.
    """
    served = tuple(sorted(name for name in names if registry.registry_url_for(name) != registry.registry_url))
    return replace(private, routed=(*private.routed, *served)) if served else private


def confirm_mirrored(
    private: PrivateNames, deps: Iterable[DependencyDescriptor], registry: AbstractPackageRegistryApi
) -> PrivateNames:
    """Clear the packages that are private only by routing, once every installed tarball is a public release.

    A scope routed to its own registry is private by inference, but a proxy such as Artifactory or Nexus
    serves public packages under it too. The lockfile's `integrity` is the hash of the tarball npm installed,
    and a proxy passes on the signature npm's public registry made over name, version and that hash, so a
    copy carrying a valid one was never private. The check runs on data already fetched: nothing leaves the
    machine. Whatever cannot be shown public stays private: a copy with no hash, or one without npm's signature.

    Args:
        private: What the project and its routing say is private.
        deps: The installed packages, with their copies.
        registry: The registry that served them, which already holds their releases.

    Returns:
        *private*, with the cleared names recorded; the same object when nothing was cleared.
    """
    cleared = frozenset(
        dep.canonical_name
        for dep in deps
        if private.inferred(dep.canonical_name)
        and dep.installed_copies
        and all(
            copy.integrity and registry.is_public_release(dep.canonical_name, copy.version, copy.integrity)
            for copy in dep.installed_copies
        )
    )
    return replace(private, mirrored=private.mirrored | cleared) if cleared else private
