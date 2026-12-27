"""Turn the project's dependency graph into the descriptors a scan runs on."""

from collections.abc import Mapping
from dataclasses import dataclass, replace

from ossiq.adapters.api_pypi import PackageRegistryApiPypi
from ossiq.adapters.detectors import is_git_hosted_source
from ossiq.domain.diagnostics import DegradeReason
from ossiq.domain.naming import normalize_dist_name
from ossiq.domain.project import Dependency, InstalledCopy, Project
from ossiq.domain.requirement_scope import RequirementScope
from ossiq.messages import DEGRADE_REASON_LABELS, IGNORE_REASON_REGISTRY
from ossiq.service.project.copies import group_nodes_by_copy, installed_copies_by_name
from ossiq.service.project.models import DependencyDescriptor, IgnoredDependency
from ossiq.service.project.prefetch import build_ignored_packages, partition_git_hosted
from ossiq.sources.core import AbstractProjectSources
from ossiq.tree.walker import DependencyWalker


@dataclass
class ScanDescriptors:
    """Direct, optional and transitive dependency descriptors, the ignored-packages report, and the
    dependency graph walker, which later yields the full set of installed names.
    """

    prod_deps: list[DependencyDescriptor]
    opt_deps: list[DependencyDescriptor]
    trans_deps: list[DependencyDescriptor]
    ignored_packages: list[IgnoredDependency]
    ignore_set: frozenset[str]
    walker: DependencyWalker

    @property
    def all_deps(self) -> list[DependencyDescriptor]:
        """Every descriptor the scan runs on: production, optional, then transitive."""
        return self.prod_deps + self.opt_deps + self.trans_deps


def requirement_scope_for(project_info: Project) -> RequirementScope:
    """Collect what the project installs with: the extras enabled on each package and its Python floor.
    A package's declared requirements are gated on both, and only the project knows them. Extras are
    the union over every lockfile edge that enables one.
    """
    extras_by_package: dict[str, set[str]] = {}
    seen: set[int] = set()
    pending = [project_info.dependency_tree]
    while pending:
        node = pending.pop()
        if id(node) in seen:
            continue
        seen.add(id(node))
        if node.extras:
            extras_by_package.setdefault(normalize_dist_name(node.canonical_name), set()).update(node.extras)
        pending.extend(node.dependencies.values())
        pending.extend(node.optional_dependencies.values())
    return RequirementScope(
        extras_by_package={name: frozenset(extras) for name, extras in extras_by_package.items()},
        python_floor=(project_info.engine_constraints or {}).get("python"),
    )


def installed_package_names(descriptors: ScanDescriptors) -> set[str]:
    """Canonical names of every package the lockfile installs, scanned or not.
    Wider than the transitive scan on purpose: it also holds the dependencies of dev/optional packages
    and what an enabled extra pulls in. It tells a truly new package from one already in the lockfile.
    """
    return {dep.canonical_name for dep in descriptors.prod_deps + descriptors.opt_deps} | {
        node.canonical_name
        for node, _ in descriptors.walker.walk_all_paths(include_optional_roots=True, include_enabled_extras=True)
    }


def build_scan_descriptors(project_info: Project, sources: AbstractProjectSources) -> ScanDescriptors:
    """Partition git/URL-hosted and unresolved deps out, build the direct, optional and transitive
    descriptors, and report what was left out. Git-hosted deps can't be fetched from the registry, and
    an unresolved one has no version to judge, so like `--ignore` they are listed as ignored instead of
    crashing the scan.
    """
    ignore_set: frozenset[str] = frozenset(sources.ignore_packages)
    # PyPI strips VCS deps upstream, and a PyPI dep whose metadata mentions github.com is not git-hosted.
    detect_git_hosted = not isinstance(sources.packages_registry, PackageRegistryApiPypi)
    git_hosted_deps: list[Dependency] = []

    prod_source, prod_git = partition_git_hosted(project_info.dependencies.values(), detect_git_hosted)
    git_hosted_deps += prod_git
    unresolved_deps = [dep for dep in prod_source if dep.is_unresolved]
    prod_source = [dep for dep in prod_source if not dep.is_unresolved]
    prod_deps = [direct_descriptor(dep, is_optional=False) for dep in prod_source]

    opt_deps: list[DependencyDescriptor] = []
    opt_source: list[Dependency] = []
    if not sources.production:
        opt_source, opt_git = partition_git_hosted(project_info.optional_dependencies.values(), detect_git_hosted)
        git_hosted_deps += opt_git
        unresolved_deps += [dep for dep in opt_source if dep.is_unresolved]
        opt_source = [dep for dep in opt_source if not dep.is_unresolved]
        # A package under both [project].dependencies and an extra is one package: the production row stands for it.
        prod_names = {dep.canonical_name for dep in prod_deps}
        opt_deps = [
            direct_descriptor(dep, is_optional=True) for dep in opt_source if dep.canonical_name not in prod_names
        ]

    direct_canonical_names = {dep.canonical_name for dep in prod_deps + opt_deps}
    walker = DependencyWalker(project_info.dependency_tree)
    # canonical name -> version -> the node and path the walk last reached it by; npm can install several versions.
    trans_nodes: dict[str, dict[str, tuple[Dependency, list[str]]]] = {}
    last_reached: dict[str, str] = {}
    # Every node the walk reaches, once however many paths lead to it.
    pool: dict[int, Dependency] = {id(node): node for node in [*prod_source, *opt_source]}
    for node, path in walker.walk_all_paths(include_optional_roots=not sources.production):
        pool[id(node)] = node
        if node.canonical_name in direct_canonical_names:
            continue
        if detect_git_hosted and is_git_hosted_source(node.version_defined, node.source):
            git_hosted_deps.append(node)
            continue
        if node.is_unresolved:
            continue
        trans_nodes.setdefault(node.canonical_name, {})[node.version_installed] = (node, path)
        last_reached[node.canonical_name] = node.version_installed

    grouped = group_nodes_by_copy(pool.values())
    copies_by_name = installed_copies_by_name(grouped, sources.packages_registry.compare_versions)
    nests_copies = not sources.packages_registry.one_copy_per_name

    trans_deps: list[DependencyDescriptor] = []
    for canonical_name, by_version in trans_nodes.items():
        copies = copies_by_name[canonical_name]
        if nests_copies:
            # The newest copy stands for the name: deterministic, unlike whichever the walk reached last.
            primary_version = next(copy.version for copy in copies if copy.version in by_version)
            # The name's constraints are the union over its copies, which is what an override on it would rewrite.
            constraints = [
                spec
                for copy in copies
                for member in grouped[(canonical_name, copy.version)]
                for spec in member.parent_constraints
            ]
        else:
            primary_version = last_reached[canonical_name]
            constraints = list(by_version[primary_version][0].parent_constraints)
        node, path = by_version[primary_version]
        trans_deps.append(transitive_descriptor(node, path, copies, constraints))

    # A direct dependency can also be installed nested elsewhere, so it needs the copies too.
    prod_deps = [replace(dep, installed_copies=copies_by_name.get(dep.canonical_name, [])) for dep in prod_deps]
    opt_deps = [replace(dep, installed_copies=copies_by_name.get(dep.canonical_name, [])) for dep in opt_deps]

    return ScanDescriptors(
        prod_deps=prod_deps,
        opt_deps=opt_deps,
        trans_deps=trans_deps,
        ignored_packages=build_ignored_packages(git_hosted_deps, prod_deps + opt_deps, ignore_set, unresolved_deps),
        ignore_set=ignore_set,
        walker=walker,
    )


def transitive_descriptor(
    node: Dependency, path: list[str], copies: list[InstalledCopy], constraints: list[str]
) -> DependencyDescriptor:
    """Build the descriptor that stands for a transitive package, from the node and path the walk reached it by.

    Args:
        node: The copy that stands for the package.
        path: The dependency path the walk reached `node` by.
        copies: Every installed copy of the package, newest first.
        constraints: The version specifiers every requirer puts on the package.

    Returns:
        The descriptor, with `node`'s own version, constraint, extras and peer requirements.
    """
    return DependencyDescriptor(
        name=node.name,
        canonical_name=node.canonical_name,
        version=node.version_installed,
        is_optional=False,
        dependency_path=path,
        version_constraint=node.version_defined,
        constraint_info=node.constraint_info,
        extras=node.extras,
        all_constraints=constraints,
        peer_requirements=list(node.peer_requirements),
        unresolved_peers=list(node.unresolved_peers),
        installed_copies=copies,
        version_constraint_declared=node.version_constraint_declared,
    )


def leave_out_unavailable(descriptors: ScanDescriptors, unavailable: Mapping[str, DegradeReason]) -> ScanDescriptors:
    """Take the packages the registry did not return out of the scan and list them as ignored.
    They leave by the route a git-hosted dependency takes: no record, no solver input, no recommendation,
    and the lockfile keeps them at the installed version. A package already ignored stays listed once.

    Args:
        descriptors: What the scan was built on, before the registry answered.
        unavailable: Canonical name -> why the registry did not return it.

    Returns:
        The descriptors without those packages, and the ignored list naming each with its cause.
    """
    if not unavailable:
        return descriptors
    ignored = list(descriptors.ignored_packages)
    listed = {entry.name for entry in ignored}
    for dep in (*descriptors.prod_deps, *descriptors.opt_deps, *descriptors.trans_deps):
        if dep.canonical_name in unavailable and dep.name not in listed:
            listed.add(dep.name)
            cause = DEGRADE_REASON_LABELS[unavailable[dep.canonical_name]]
            ignored.append(
                IgnoredDependency(
                    name=dep.name,
                    spec=dep.version_constraint or "",
                    reason=IGNORE_REASON_REGISTRY.format(cause=cause),
                )
            )

    def kept(deps: list[DependencyDescriptor]) -> list[DependencyDescriptor]:
        return [dep for dep in deps if dep.canonical_name not in unavailable]

    return replace(
        descriptors,
        prod_deps=kept(descriptors.prod_deps),
        opt_deps=kept(descriptors.opt_deps),
        trans_deps=kept(descriptors.trans_deps),
        ignored_packages=ignored,
    )


def direct_descriptor(dep: Dependency, *, is_optional: bool) -> DependencyDescriptor:
    """Build a descriptor for a root-level dependency, with `all_constraints` left empty on purpose.
    The root manifest's own specifier would be a hard clause that forbids every upgrade past the declared
    range, and the installed peer specs describe the installed release's neighbours, not the candidate's.
    Peers bind each candidate at the version it would have, in `simulate_single` and `build_requires_reason`.
    """
    return DependencyDescriptor(
        name=dep.name,
        canonical_name=dep.canonical_name,
        version=dep.version_installed,
        is_optional=is_optional,
        dependency_path=None,
        version_constraint=dep.version_defined,
        constraint_info=dep.constraint_info,
        extras=dep.extras,
        peer_requirements=list(dep.peer_requirements),
        unresolved_peers=list(dep.unresolved_peers),
        version_constraint_declared=dep.version_constraint_declared,
    )
