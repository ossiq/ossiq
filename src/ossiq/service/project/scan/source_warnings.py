"""Warnings about the data a scan ran on: what was left out, what the registry no longer lists, what stayed private."""

from itertools import chain

from ossiq.domain.privacy import EgressService
from ossiq.domain.project import Project
from ossiq.messages import (
    WARNING_INSTALLED_NOT_IN_REGISTRY,
    WARNING_PRIVATE_NOT_CHECKED,
    WARNING_REGISTRY_LEFT_OUT,
    WARNING_REGISTRY_MOVED,
    WARNING_REQUIREMENTS_UNREAD,
)
from ossiq.service.project.models import PrefetchedData, ScanRecord
from ossiq.service.project.prefetch import installed_versions_missing, registry_moves, unread_requirement_releases
from ossiq.service.project.scan.descriptors import ScanDescriptors
from ossiq.sources.core import AbstractProjectSources


def collect_source_warnings(
    sources: AbstractProjectSources,
    project_info: Project,
    descriptors: ScanDescriptors,
    prefetched: PrefetchedData,
    records: list[ScanRecord],
) -> list[str]:
    """List what a reader should know about the data behind the result, starting with the sources' own warnings.
    Each added warning names the packages it concerns: those the registry did not return, installed versions it
    does not list, installs from a different registry, packages kept off public services, and requirement
    files it could not read.
    """
    found = list(sources.warnings)
    if prefetched.unavailable:
        found.append(WARNING_REGISTRY_LEFT_OUT.format(names=", ".join(sorted(prefetched.unavailable))))
    # Without a lockfile the installed version is only the newest the range admits, so it can't be "missing".
    missing = (
        installed_versions_missing(descriptors.all_deps, prefetched.packages_info, prefetched.versions_since_map)
        if project_info.has_lockfile
        else []
    )
    if missing:
        found.append(WARNING_INSTALLED_NOT_IN_REGISTRY.format(names=", ".join(missing)))
    # The walk yields what sits below the direct dependencies, so those come in by hand.
    installed = chain(
        project_info.dependencies.values(),
        project_info.optional_dependencies.values(),
        (
            node
            for node, _ in descriptors.walker.walk_all_paths(include_optional_roots=True, include_enabled_extras=True)
        ),
    )
    if moved := registry_moves(installed, sources.packages_registry.registry_url_for):
        found.append(WARNING_REGISTRY_MOVED.format(names=", ".join(moved)))
    if unchecked := prefetched.private_names.withheld(EgressService.OSV, prefetched.packages_info):
        found.append(WARNING_PRIVATE_NOT_CHECKED.format(names=", ".join(sorted(unchecked))))
    if unread := unread_requirement_releases(sources.packages_registry.unread_requirements(), records):
        found.append(WARNING_REQUIREMENTS_UNREAD.format(names=", ".join(unread)))
    return found
