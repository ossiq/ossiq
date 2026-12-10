"""
Project scan orchestration: fetch from external sources, run the solver, compute a ScanResult.
"""

import logging
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from datetime import datetime
from itertools import chain
from typing import Protocol

from ossiq.adapters.api_interfaces import AbstractPackageRegistryApi
from ossiq.adapters.api_pypi import PackageRegistryApiPypi
from ossiq.adapters.detectors import is_git_hosted_source, is_github_url
from ossiq.domain.common import (
    ConstraintType,
    DataCompleteness,
    DataSourceStatus,
    DegradeReason,
    EngineContext,
    FetchDiagnostics,
    RateLimitBudget,
    RepositoryProvider,
    ScanStep,
    combine_statuses,
    merge_diagnostics,
    normalize_dist_name,
)
from ossiq.domain.exceptions import ProjectPathNotFoundError
from ossiq.domain.package import Package
from ossiq.domain.privacy import EgressService
from ossiq.domain.project import Dependency, Project
from ossiq.domain.provenance import SourceLevel, VersionBlocks
from ossiq.domain.requirement_scope import RequirementScope
from ossiq.domain.update_plan import ImpactKind
from ossiq.messages import (
    DEGRADE_REASON_LABELS,
    IGNORE_REASON_REGISTRY,
    WARNING_INSTALLED_NOT_IN_REGISTRY,
    WARNING_PRIVATE_NOT_CHECKED,
    WARNING_REGISTRY_LEFT_OUT,
    WARNING_REGISTRY_MOVED,
    WARNING_REQUIREMENTS_UNREAD,
)
from ossiq.service.library_scan import compute_upgrade_paths, resolve_library_constraints
from ossiq.service.project.copies import group_nodes_by_copy, installed_copies_by_name
from ossiq.service.project.cutoff_fixes import annotate_cutoff_held_fixes
from ossiq.service.project.epss import populate_epss
from ossiq.service.project.mirrors import confirm_mirrored, with_served_routes
from ossiq.service.project.models import (
    DependencyDescriptor,
    IgnoredDependency,
    PrefetchedData,
    ScanRecord,
    ScanResult,
)
from ossiq.service.project.peer_repairs import plan_peer_repairs
from ossiq.service.project.prefetch import (
    build_ignored_packages,
    enrich_cves_with_epss_and_fix_age,
    forecast_github_budget,
    installed_versions_missing,
    partition_git_hosted,
    prefetch_packages_info,
    prefetch_remote_maintenance,
    prefetch_repository_activity,
    prefetch_repository_commits,
    prefetch_repository_readmes,
    prefetch_repository_source_levels,
    prefetch_source_code_repositories_info,
    prefetch_versions_since,
    registry_moves,
    unread_requirement_releases,
    update_latest_versions_for_prerelease,
)
from ossiq.service.project.provenance import compute_version_blocks, populate_provenance, registry_policy
from ossiq.service.project.recommendations import (
    apply_conflicts,
    apply_recommendations,
    apply_solver_rejections,
    clamp_recommendations,
    settle_transitive_picks,
)
from ossiq.service.project.records import build_records, scan_sort_key
from ossiq.service.project.runtime_context import (
    detect_engine_context,
    provided_runtime_from_settings,
    runtime_pin_mismatch,
)
from ossiq.service.project.stability import RemoteMaintenance, populate_stability
from ossiq.service.project.strategy import apply_update_strategy
from ossiq.service.update_impact import (
    DirectUpdateImpact,
    incoming_peer_edges,
    simulate_single,
    simulate_update_impacts,
)
from ossiq.solver import dependencies_solver
from ossiq.solver.universe import filter_eligible_versions
from ossiq.sources.core import AbstractProjectSources
from ossiq.strategy.pyramid import MINIMAL_DIFF_TIERS
from ossiq.timeutil import parse_iso_datetime
from ossiq.tree.walker import DependencyWalker

logger = logging.getLogger(__name__)


def ignore_step_start(step: ScanStep) -> None:
    """Default `ScanProgress.on_step_start`: a caller that wants no progress passes nothing."""


class StepOutcome(Protocol):
    """What a scan reports when a step finishes: the outcome, and why it is what it is.

    A protocol rather than a plain `Callable` so `diagnostics` can stay optional - a caller that
    only cares whether the step succeeded still writes a two-argument callback.
    """

    def __call__(
        self, step: ScanStep, status: DataSourceStatus, diagnostics: FetchDiagnostics | None = None
    ) -> None: ...


def ignore_step_done(step: ScanStep, status: DataSourceStatus, diagnostics: FetchDiagnostics | None = None) -> None:
    """Default `ScanProgress.on_step_done`: a caller that wants no progress passes nothing."""


def ignore_budget(budgets: tuple[RateLimitBudget, ...]) -> None:
    """Default `ScanProgress.on_budget`: a caller that wants no progress passes nothing."""


@dataclass(frozen=True)
class ScanProgress:
    """The three distinct events a scan emits, as three callbacks.

    The first two used to be one `on_step(key, status=None)` disambiguated by `status is None` -
    an advance and an outcome report are different events, and every silent caller had to spell
    out a two-argument no-op lambda to say it wanted neither.

    Not every step reports an outcome; see `ScanStep` for which ones can and why.
    """

    on_step_start: Callable[[ScanStep], None] = ignore_step_start
    on_step_done: StepOutcome = ignore_step_done
    on_budget: Callable[[tuple[RateLimitBudget, ...]], None] = ignore_budget
    """A quota reading, forecast against what the scan still needs. Emitted before the fetches
    that spend it, so a doomed run can say so up front instead of after minutes of retries. The
    scan reports the numbers; whether they are worth showing is the renderer's call."""


@dataclass
class ScanDescriptors:
    """Direct/optional/transitive dependency descriptors, the ignored-packages report, and the
    dependency graph walker (re-used later to compute the full set of installed names)."""

    prod_deps: list[DependencyDescriptor]
    opt_deps: list[DependencyDescriptor]
    trans_deps: list[DependencyDescriptor]
    ignored_packages: list[IgnoredDependency]
    ignore_set: frozenset[str]
    walker: DependencyWalker


def requirement_scope_for(project_info: Project) -> RequirementScope:
    """Collect what the project installs with: the extras enabled on each package and its Python floor.

    A package's declared requirements are gated on both, and only the project knows them. Extras
    are the union over every lockfile edge that enables one.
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

    Wider than the transitive scan on purpose: it also holds the dependencies of dev/optional
    packages and what an enabled extra pulls in, which the scan skips. Used to tell a truly new
    package from one already present in the lockfile.
    """
    return {dep.canonical_name for dep in descriptors.prod_deps + descriptors.opt_deps} | {
        node.canonical_name
        for node, _ in descriptors.walker.walk_all_paths(include_optional_roots=True, include_enabled_extras=True)
    }


def held_transitive_versions(
    transitive: list[ScanRecord], direct_names: set[str]
) -> tuple[dict[str, str], dict[str, str]]:
    """Each transitive package's final and installed version, for the copy direct dependencies see.

    A direct dependency sits at the root, so of a package installed at several versions it resolves
    the copy one of them asks for, else the primary one. The plan moves that copy when the transitive
    pick targets it, or when a family move (an OVERRIDE_BUMP the pick carries) does.

    Returns:
        ({name: final version}, {name: installed version}).
    """
    bumps = {
        (impact.package_name, impact.current_version): impact.projected_version
        for record in transitive
        for impact in record.update_transitive_impacts
        if impact.kind == ImpactKind.OVERRIDE_BUMP and impact.projected_version and not impact.has_conflict
    }
    finals: dict[str, str] = {}
    installed: dict[str, str] = {}
    for record in transitive:
        seen = next(
            (
                copy.version
                for copy in record.installed_copies
                if any(edge.requirer_name in direct_names for edge in copy.edges)
            ),
            record.installed_version,
        )
        picked = record.recommended_version if seen == record.installed_version else None
        finals[record.package_name] = bumps.get((record.package_name, seen)) or picked or seen
        installed[record.package_name] = seen
    return finals, installed


def build_scan_descriptors(project_info, sources: AbstractProjectSources) -> ScanDescriptors:
    """Partition git/URL-hosted deps out, build direct/optional/transitive descriptors, and the
    ignored-dependencies report."""
    ignore_set: frozenset[str] = frozenset(sources.ignore_packages)
    # Only npm hosts deps on git/GitHub; PyPI strips VCS deps upstream, so gate detection
    # to avoid false-positives on a PyPI dep whose metadata happens to mention github.com.
    detect_git_hosted = not isinstance(sources.packages_registry, PackageRegistryApiPypi)

    # Git/URL-hosted deps can't be fetched from the registry — skip them (like --ignore) and
    # collect them for the ignored-dependencies report instead of crashing on prefetch.
    git_hosted_deps: list[Dependency] = []

    prod_source, prod_git = partition_git_hosted(project_info.dependencies.values(), detect_git_hosted)
    git_hosted_deps += prod_git
    prod_deps = [direct_descriptor(dep, is_optional=False) for dep in prod_source]

    opt_deps: list[DependencyDescriptor] = []
    opt_source: list[Dependency] = []
    if not sources.production:
        opt_source, opt_git = partition_git_hosted(project_info.optional_dependencies.values(), detect_git_hosted)
        git_hosted_deps += opt_git
        # A package listed under both [project].dependencies and an extra is one package: the
        # production row stands for it, so it is solved, counted and shown once.
        prod_names = {dep.canonical_name for dep in prod_deps}
        opt_deps = [
            direct_descriptor(dep, is_optional=True) for dep in opt_source if dep.canonical_name not in prod_names
        ]

    direct_canonical_names = {dep.canonical_name for dep in prod_deps + opt_deps}
    walker = DependencyWalker(project_info.dependency_tree)
    # canonical name -> version -> the node and path the walk last reached it by. Kept per version
    # because npm can install several; a one-copy-per-name manager only ever fills one.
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
        trans_nodes.setdefault(node.canonical_name, {})[node.version_installed] = (node, path)
        last_reached[node.canonical_name] = node.version_installed

    grouped = group_nodes_by_copy(pool.values())
    copies_by_name = installed_copies_by_name(grouped, sources.packages_registry.compare_versions)
    nests_copies = not sources.packages_registry.one_copy_per_name

    trans_descriptors: dict[str, DependencyDescriptor] = {}
    for canonical_name, by_version in trans_nodes.items():
        copies = copies_by_name[canonical_name]
        if nests_copies:
            # Newest copy stands for the name: deterministic, unlike whichever the walk reached last.
            primary_version = next(copy.version for copy in copies if copy.version in by_version)
        else:
            primary_version = last_reached[canonical_name]
        node, path = by_version[primary_version]
        if nests_copies:
            # A copy's edges are the requirements on that install; the name's constraint set is the
            # union, which is what an override keyed to the primary copy would actually rewrite.
            constraints = [
                spec
                for copy in copies
                for member in grouped[(canonical_name, copy.version)]
                for spec in member.parent_constraints
            ]
        else:
            constraints = list(node.parent_constraints)
        trans_descriptors[canonical_name] = DependencyDescriptor(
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
    trans_deps = list(trans_descriptors.values())

    # A direct dependency can also be installed nested elsewhere, so it needs the copies too.
    prod_deps = [replace(dep, installed_copies=copies_by_name.get(dep.canonical_name, [])) for dep in prod_deps]
    opt_deps = [replace(dep, installed_copies=copies_by_name.get(dep.canonical_name, [])) for dep in opt_deps]

    ignored_packages = build_ignored_packages(git_hosted_deps, prod_deps + opt_deps, ignore_set)

    return ScanDescriptors(
        prod_deps=prod_deps,
        opt_deps=opt_deps,
        trans_deps=trans_deps,
        ignored_packages=ignored_packages,
        ignore_set=ignore_set,
        walker=walker,
    )


def leave_out_unavailable(descriptors: ScanDescriptors, unavailable: Mapping[str, DegradeReason]) -> ScanDescriptors:
    """Take the packages the registry did not return out of the scan and list them as ignored.

    The same route a git-hosted dependency takes: no record, no solver input, so no recommendation,
    and the lockfile keeps it at the version installed. A package already ignored stays listed once.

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
    """Build a descriptor for a root-level dependency.

    all_constraints is empty: neither dep.parent_constraints nor the installed peer specs belong
    there. The former also holds the root manifest's own specifier, which as a hard L1 clause would
    forbid every upgrade past the declared range; the latter describe the installed release's
    neighbours, not the candidate's. Peers bind each candidate at the version it would have, through
    the candidate's own peers and the peers its requirers declare (see `simulate_single` and
    `build_requires_reason`). peer_requirements and installed_copies carry what those read.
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


def apply_cutoff_date(
    packages_info: dict[str, Package],
    registry: AbstractPackageRegistryApi,
    now: datetime | None,
    *,
    allow_prerelease: bool = False,
    allow_prerelease_packages: tuple[str, ...] = (),
) -> None:
    """Override latest_version in-place to the newest release published on/before `now`.

    Pre-releases only count for packages `update_latest_versions_for_prerelease` would also have
    promoted one for — `latest_version` is the newest *stable* release everywhere else, and this
    override replaced the registry's answer without that filter.
    """
    if now is None:
        return
    for pkg in packages_info.values():
        prerelease_ok = allow_prerelease or pkg.name in allow_prerelease_packages
        eligible = [
            v
            for v in registry.package_versions(pkg.name)
            if not v.is_yanked
            and not v.is_unpublished
            and (prerelease_ok or not v.is_prerelease)
            and v.published_date_iso is not None
            and (pdt := parse_iso_datetime(v.published_date_iso)) is not None
            and pdt <= now
        ]
        best = registry.newest_version(iter(eligible))
        if best:
            pkg.latest_version = best.version


def prefetch_scan_data(
    sources: AbstractProjectSources,
    all_deps: list[DependencyDescriptor],
    now: datetime | None,
    progress: ScanProgress,
) -> PrefetchedData:
    """Pass 1: pre-fetch package infos, repositories, CVEs, and versions-since for every dependency."""
    t0 = time.perf_counter()
    progress.on_step_start(ScanStep.PACKAGES)
    packages_fetch = prefetch_packages_info(sources.packages_registry, (dep.canonical_name for dep in all_deps))
    packages_info = packages_fetch.data
    progress.on_step_done(ScanStep.PACKAGES, packages_fetch.status, packages_fetch.diagnostics)
    # A package the registry did not return is out of the scan from here on (see leave_out_unavailable).
    all_deps = [dep for dep in all_deps if dep.canonical_name in packages_info]

    if sources.allow_prerelease or sources.allow_prerelease_packages:
        update_latest_versions_for_prerelease(
            sources.packages_registry,
            packages_info,
            allow_prerelease=sources.allow_prerelease,
            allow_prerelease_packages=sources.allow_prerelease_packages,
        )

    apply_cutoff_date(
        packages_info,
        sources.packages_registry,
        now,
        allow_prerelease=sources.allow_prerelease,
        allow_prerelease_packages=sources.allow_prerelease_packages,
    )

    # Github repository info. One provider instance shared across all 4 fetches below (repo info,
    # commits, activity, readmes): reuses a single session instead of opening a fresh one per call.
    progress.on_step_start(ScanStep.REPOSITORIES)
    provider = sources.get_source_code_provider(RepositoryProvider.PROVIDER_GITHUB)
    # A private package's repository is never asked about: its URL is its name by another route.
    routed = with_served_routes(sources.private_names, sources.packages_registry, packages_info)
    private_names = confirm_mirrored(routed, all_deps, sources.packages_registry)
    kept_from_github = private_names.withheld(EgressService.GITHUB, packages_info)
    repo_urls = {
        pkg.repo_url for name, pkg in packages_info.items() if pkg.repo_url is not None and name not in kept_from_github
    }
    direct_packages = (
        packages_info[dep.canonical_name]
        for dep in all_deps
        if dep.dependency_path is None and dep.canonical_name not in kept_from_github
    )
    direct_repo_urls = {pkg.repo_url for pkg in direct_packages if pkg.repo_url is not None}

    # The Source column rides along with the stability signals, and a source policy needs it even
    # without them. Branch protection is read for direct dependencies only: a transitive's repository
    # is nobody's decision to make, so asking about it would only spend quota.
    measure_source = sources.settings.stability or sources.policy.min_source is not None

    # Where the commit, README and activity signals come from: changelog IQ measured them once for
    # everyone, unless the user opted out or a cutoff date needs history the server does not keep.
    measure_locally = sources.settings.stability and sources.settings.measures_locally()
    ask_changelogiq = sources.settings.stability and not sources.settings.measures_locally()

    # Quota first: it costs nothing against the limit it reports, and it is the only way a scan
    # that is about to run out can say so before it starts paying for it.
    forecast = forecast_github_budget(
        provider,
        repo_urls,
        direct_repo_urls,
        stability=measure_locally,
        responsiveness=sources.settings.responsiveness_enabled(),
        source_controls=measure_source,
    )
    progress.on_budget(forecast)

    repositories_fetch = prefetch_source_code_repositories_info(provider, repo_urls)
    repository_statuses = [repositories_fetch.status]
    repository_diagnostics = [FetchDiagnostics(budgets=forecast), repositories_fetch.diagnostics]

    # Stability signals for the direct-dependency repos only - one commit request and one README
    # request each, plus one GraphQL POST per repo per stream (ACTIVITY_CHUNK_SIZE = 1, PR streams
    # paginate) for the issue/PR/engagement channels. Both share the repositories step and switch
    # off where the GitHub quota is tight.
    commits: dict[str, list[dict]] = {}
    activity: dict[str, dict] = {}
    readmes: dict[str, str] = {}
    source_levels: dict[str, SourceLevel] = {}
    if measure_source:
        source_fetch = prefetch_repository_source_levels(provider, repositories_fetch.data, direct_repo_urls)
        source_levels = source_fetch.data
        repository_statuses.append(source_fetch.status)
        repository_diagnostics.append(source_fetch.diagnostics)
    if measure_locally:
        commits_fetch = prefetch_repository_commits(provider, sources, direct_repo_urls)
        readmes_fetch = prefetch_repository_readmes(provider, direct_repo_urls)
        commits, readmes = commits_fetch.data, readmes_fetch.data
        repository_statuses += [commits_fetch.status, readmes_fetch.status]
        repository_diagnostics += [commits_fetch.diagnostics, readmes_fetch.diagnostics]
        if sources.settings.responsiveness_enabled():
            activity_fetch = prefetch_repository_activity(provider, sources, direct_repo_urls)
            activity = activity_fetch.data
            repository_statuses.append(activity_fetch.status)
            repository_diagnostics.append(activity_fetch.diagnostics)

    # B4: per-step completeness, so a firewalled host or exhausted quota never renders as a
    # silent success. All four GitHub fetches report under one step, combined explicitly here -
    # a step with nothing to fetch (no repo URLs at all) is legitimately ok, not a failure.
    repositories_status = combine_statuses(repository_statuses)
    completeness: dict[ScanStep, DataSourceStatus] = {
        ScanStep.PACKAGES: packages_fetch.status,
        ScanStep.REPOSITORIES: repositories_status,
    }
    diagnostics: dict[ScanStep, FetchDiagnostics] = {
        ScanStep.PACKAGES: packages_fetch.diagnostics,
        ScanStep.REPOSITORIES: merge_diagnostics(repository_diagnostics),
    }
    progress.on_step_done(ScanStep.REPOSITORIES, repositories_status, diagnostics[ScanStep.REPOSITORIES])

    # Its own step, so a changelog IQ outage is not reported as a GitHub one and the warning can point at
    # --disable-ossiq-api. Direct dependencies on GitHub only, the scope a local measurement covers.
    remote_verdicts: dict[str, RemoteMaintenance] | None = None
    if ask_changelogiq:
        progress.on_step_start(ScanStep.MAINTENANCE)
        ecosystem = "pypi" if isinstance(sources.packages_registry, PackageRegistryApiPypi) else "npm"
        asked = sorted(
            {
                dep.canonical_name
                for dep in all_deps
                if dep.dependency_path is None
                and is_github_url(packages_info[dep.canonical_name].repo_url or "")
                and not private_names.holds_back(EgressService.CHANGELOG_IQ, dep.canonical_name)
            }
        )
        maintenance_fetch = prefetch_remote_maintenance(
            ecosystem, asked, sources.settings.changelogiq_api_url, sources.settings.http_pool_size
        )
        remote_verdicts = maintenance_fetch.data
        completeness[ScanStep.MAINTENANCE] = maintenance_fetch.status
        diagnostics[ScanStep.MAINTENANCE] = maintenance_fetch.diagnostics
        progress.on_step_done(ScanStep.MAINTENANCE, maintenance_fetch.status, maintenance_fetch.diagnostics)

    # Batch CVE fetch for all unique packages
    # force unique pair package/version regardless position in the graph
    unique_packages = list(
        {
            (packages_info[dep.canonical_name], dep.version)
            for dep in all_deps
            if not private_names.holds_back(EgressService.OSV, dep.canonical_name)
        }
    )

    progress.on_step_start(ScanStep.VULNERABILITIES)
    cve_fetch = sources.cve_database.get_cves_batch(unique_packages)
    completeness[ScanStep.VULNERABILITIES] = cve_fetch.status
    diagnostics[ScanStep.VULNERABILITIES] = cve_fetch.diagnostics
    progress.on_step_done(ScanStep.VULNERABILITIES, cve_fetch.status, cve_fetch.diagnostics)

    progress.on_step_start(ScanStep.EPSS)
    epss_fetch = enrich_cves_with_epss_and_fix_age(
        cve_fetch.data,
        sources.epss_score_database,
        sources.packages_registry,
        now,
    )
    cve_map = epss_fetch.data
    completeness[ScanStep.EPSS] = epss_fetch.status
    diagnostics[ScanStep.EPSS] = epss_fetch.diagnostics
    progress.on_step_done(ScanStep.EPSS, epss_fetch.status, epss_fetch.diagnostics)

    # Pre-compute versions-since-installed for all unique (package, version) pairs
    progress.on_step_start(ScanStep.VERSIONS)
    versions_since_map = prefetch_versions_since(
        sources.packages_registry,
        {(packages_info[dep.canonical_name].name, dep.version) for dep in all_deps},
        allow_prerelease=sources.allow_prerelease,
        allow_prerelease_packages=sources.allow_prerelease_packages,
    )

    logger.debug("Pass 1 prefetch: %.2fs — %d packages", time.perf_counter() - t0, len(packages_info))

    return PrefetchedData(
        packages_info=packages_info,
        cve_map=cve_map,
        versions_since_map=versions_since_map,
        repositories_info=repositories_fetch.data,
        commits=commits,
        activity=activity,
        readmes=readmes,
        source_levels=source_levels,
        remote_maintenance=remote_verdicts,
        data_completeness=DataCompleteness(by_step=completeness, diagnostics=diagnostics),
        unavailable=dict(packages_fetch.failed),
        private_names=private_names,
    )


def warm_pypi_version_requires_cache(
    sources: AbstractProjectSources, solvable_direct_deps: list[DependencyDescriptor], now: datetime | None
) -> None:
    """Warm the PyPI version-requires cache for top solver candidates before solve_direct runs.

    Converts N sequential per-call HTTP fetches (in post_solve_validator) into one parallel batch.
    Only needed for PyPI - NPM embeds all version deps in its main package JSON.
    Warm the same newest-first candidates the solver will consider - raw package_versions()
    yields releases oldest-first on PyPI, which would warm versions the solver never checks.
    """
    if not isinstance(sources.packages_registry, PackageRegistryApiPypi):
        return
    warmup_pairs = [
        (dep.canonical_name, pv.version)
        for dep in solvable_direct_deps
        for pv in filter_eligible_versions(
            list(sources.packages_registry.package_versions(dep.canonical_name)),
            dep.version,
            sources.allow_prerelease,
            sources.packages_registry,
            now,
            sources.release_cutoff,
            package_name=dep.canonical_name,
        )[:10]  # FIXME: questionable solution for high-frequency released packages
    ]
    # The installed releases bind too, and sit past that slice once ten newer ones exist.
    warmup_pairs += [(dep.canonical_name, dep.version) for dep in solvable_direct_deps]
    sources.packages_registry.warmup_version_requires(list(dict.fromkeys(warmup_pairs)))


def solve_direct_phase(
    solvable_direct_deps: list[DependencyDescriptor],
    descriptors: ScanDescriptors,
    sources: AbstractProjectSources,
    prefetched: PrefetchedData,
    transitive_packages: list[ScanRecord],
    engine_context: EngineContext,
    installed_version_by_name: dict[str, str],
    now: datetime | None,
    *,
    project_declares_esm: bool = False,
    version_blocks: VersionBlocks | None = None,
) -> tuple[
    dependencies_solver.SolverOutput, list[ScanRecord], list[ScanRecord], Callable[[str, str], DirectUpdateImpact]
]:
    """Pass 1.5: run the HPDR solver over direct deps, apply its output, and simulate impacts.

    Returns `simulate_recommendation` alongside the usual outputs — `scan()` reuses it to gate the
    candidate ladder `apply_update_strategy` builds, after `populate_stability` runs, retaining
    the full impact (not just its actionability) so a rejected candidate can be explained.
    """
    transitive_by_name = {r.package_name: r for r in transitive_packages}
    peer_edges_by_name = {
        dep.canonical_name: incoming_peer_edges(dep.installed_copies, dep.version) for dep in solvable_direct_deps
    }

    def simulate_recommendation(pkg_name: str, candidate_version: str) -> DirectUpdateImpact:
        return simulate_single(
            pkg_name,
            candidate_version,
            transitive_by_name,
            sources.packages_registry,
            sources.allow_prerelease,
            now=now,
            installed_version=installed_version_by_name.get(pkg_name),
            release_cutoff=sources.release_cutoff,
            incoming_peers=peer_edges_by_name.get(pkg_name, ()),
            direct_versions=installed_version_by_name,
        )

    def validate_recommendation(pkg_name: str, candidate_version: str) -> bool:
        return simulate_recommendation(pkg_name, candidate_version).is_actionable

    t1 = time.perf_counter()
    solver_output = dependencies_solver.solve_direct(
        solvable_direct_deps,
        sources.packages_registry,
        engine_context.versions,
        allow_prerelease=sources.allow_prerelease,
        post_solve_validator=validate_recommendation,
        _now=now,
        cooldown_period=sources.settings.cooldown_period,
        rewrite_pinned=sources.rewrite_versions,
        release_cutoff=sources.release_cutoff,
        version_blocks=version_blocks,
    )
    logger.debug(
        "Pass 1.5 solve_direct: %.2fs — %d recommendations",
        time.perf_counter() - t1,
        len(solver_output.recommendations),
    )

    production_packages = sorted(
        build_records(
            descriptors.prod_deps,
            sources.packages_registry,
            prefetched,
            now=now,
            engine_context=engine_context,
            project_declares_esm=project_declares_esm,
        ),
        key=scan_sort_key,
        reverse=True,
    )
    optional_packages = sorted(
        build_records(
            descriptors.opt_deps,
            sources.packages_registry,
            prefetched,
            now=now,
            engine_context=engine_context,
            project_declares_esm=project_declares_esm,
        ),
        key=scan_sort_key,
        reverse=True,
    )

    apply_conflicts(solver_output, production_packages + optional_packages)
    if solver_output.recommendations:
        apply_recommendations(production_packages + optional_packages, solver_output)
        clamp_recommendations(
            production_packages + optional_packages,
            sources.packages_registry,
            allow_prerelease=sources.allow_prerelease,
            now=now,
            rewrite_pinned=sources.rewrite_versions,
            cooldown_period=sources.settings.cooldown_period,
            release_cutoff=sources.release_cutoff,
            validator=validate_recommendation,
        )

        all_installed_names = installed_package_names(descriptors)

        t2 = time.perf_counter()
        # Transitive records only, like the validator that gated these picks: the peer checks read a
        # direct requirer's absence as "its joint move is the solver's call", and with direct records
        # present they judged a requirer at its installed version and contradicted that verdict.
        impacts = simulate_update_impacts(
            solver_output.recommendations,
            transitive_packages,
            sources.packages_registry,
            sources.allow_prerelease,
            installed_names=all_installed_names,
            now=now,
            installed_versions=installed_version_by_name,
            release_cutoff=sources.release_cutoff,
            incoming_peers_by_name=peer_edges_by_name,
        )
        logger.debug("Pass 1.5b simulate_impacts: %.2fs — %d packages", time.perf_counter() - t2, len(impacts))
        for record in production_packages + optional_packages:
            impact = impacts.get(record.package_name)
            # Skip clamped records: impacts were simulated for the unclamped solver pick.
            if impact is not None and record.recommended_version == solver_output.recommendations.get(
                record.package_name
            ):
                record.update_transitive_impacts = impact.transitive_impacts

    return solver_output, production_packages, optional_packages, simulate_recommendation


def solve_transitive_phase(
    transitive_packages: list[ScanRecord],
    ignore_set: frozenset[str],
    sources: AbstractProjectSources,
    engine_context: EngineContext,
    installed_version_by_name: dict[str, str],
    solver_output: dependencies_solver.SolverOutput,
    now: datetime | None,
    *,
    project_declares_esm: bool = False,
    version_blocks: VersionBlocks | None = None,
) -> None:
    """Pass 1.6: run the HPDR solver over transitive deps and apply its output in place.

    A transitive dep under a minimal-diff tier (security/deprecation) is solved only when it
    carries a CVE. The tier is `for_package`'s: an override binds only the package it names, and
    the run default governs the rest of the tree. The selector runs on direct deps alone (v1
    scope), so this filter is the one place a transitive dep follows its tier.
    """
    if not transitive_packages:
        return
    records_to_solve = [
        r
        for r in transitive_packages
        if r.package_name not in ignore_set
        and (r.cve or sources.strategy.for_package(r.package_name) not in MINIMAL_DIFF_TIERS)
    ]
    external_targets = {**installed_version_by_name, **solver_output.recommendations}
    if isinstance(sources.packages_registry, PackageRegistryApiPypi):
        # The solver reads what each direct dep requires of a transitive pick; one parallel batch
        # instead of a sequential fetch per direct dep that is not being updated.
        installed = [(r.package_name, r.installed_version) for r in records_to_solve]
        sources.packages_registry.warmup_version_requires(list(dict.fromkeys([*external_targets.items(), *installed])))
    t3 = time.perf_counter()
    transitive_output = dependencies_solver.solve_transitive(
        records_to_solve,
        sources.packages_registry,
        engine_context.versions,
        allow_prerelease=sources.allow_prerelease,
        now=now,
        cooldown_period=sources.settings.cooldown_period,
        external_targets=external_targets,
        release_cutoff=sources.release_cutoff,
        version_blocks=version_blocks,
    )
    logger.debug(
        "Pass 1.6 solve_transitive: %.2fs — %d records, %d recommendations",
        time.perf_counter() - t3,
        len(records_to_solve),
        len(transitive_output.recommendations),
    )
    apply_conflicts(transitive_output, transitive_packages)
    apply_solver_rejections(transitive_output, transitive_packages)
    if transitive_output.recommendations:
        # The only finalization point for a transitive record's recommendation in this pipeline
        # (direct records get a further pass in apply_update_strategy) - resolve
        # recommended_module_system/breaking_change/engine_* here so it isn't silently left null.
        apply_recommendations(
            transitive_packages,
            transitive_output,
            skip_current=True,
            registry=sources.packages_registry,
            project_declares_esm=project_declares_esm,
            engine_context=engine_context,
        )


def scan(sources: AbstractProjectSources, progress: ScanProgress | None = None) -> ScanResult:
    """
    Project scan service: fetch from external sources, compute and return ScanResult.
    """
    progress = progress or ScanProgress()

    with sources:
        progress.on_step_start(ScanStep.PROJECT)
        project_info = sources.packages_manager.project_info()
        project_info = resolve_library_constraints(project_info, sources.packages_registry)
        # FIXME: catch this issue way before as part of command validation
        if not project_info.project_path:
            raise ProjectPathNotFoundError("Project Path is not Specified")

        sources.packages_registry.use_requirement_scope(requirement_scope_for(project_info))

        descriptors = build_scan_descriptors(project_info, sources)
        all_deps = descriptors.prod_deps + descriptors.opt_deps + descriptors.trans_deps

        now = sources.settings.cutoff_date
        prefetched = prefetch_scan_data(sources, all_deps, now, progress)
        descriptors = leave_out_unavailable(descriptors, prefetched.unavailable)
        all_deps = descriptors.prod_deps + descriptors.opt_deps + descriptors.trans_deps

        # Judged once, over every package's whole history: the solver, the strategy and each record's
        # own provenance all read these verdicts, so none of them can disagree about a release.
        source_levels_by_name = {
            dep.canonical_name: prefetched.source_levels[repo_url]
            for dep in all_deps
            if dep.dependency_path is None
            and (repo_url := prefetched.packages_info[dep.canonical_name].repo_url) in prefetched.source_levels
        }
        policy = registry_policy(sources.policy, project_info.package_registry)
        version_blocks = compute_version_blocks(
            {dep.canonical_name for dep in all_deps},
            sources.packages_registry,
            policy,
            source_levels_by_name,
        )

        # Ignored packages still get full ScanRecords (status/export/html show the row), but
        # they're excluded from solver input so they never receive a recommended_version.
        solvable_direct_deps = [
            d for d in descriptors.prod_deps + descriptors.opt_deps if d.canonical_name not in descriptors.ignore_set
        ]
        warm_pypi_version_requires_cache(sources, solvable_direct_deps, now)

        # N3: engine_context has to be known before any build_records call, not just before the
        # solver phases - compute_latest_compatible_major (records.py) needs the detected Node
        # floor to know whether an ESM-only major actually breaks a CommonJS consumer, and that
        # applies to transitive records exactly as much as direct ones.
        engine_context, package_manager_version = detect_engine_context(
            project_info,
            sources.project_path,
            probe_runtime=sources.settings.probe_runtime,
            provided=provided_runtime_from_settings(sources.settings),
        )
        installed_version_by_name = {
            dep.canonical_name: dep.version for dep in descriptors.prod_deps + descriptors.opt_deps
        }

        # Transitive records built first — the Phase 4c validator needs them to assess impacts.
        transitive_packages = build_records(
            descriptors.trans_deps,
            sources.packages_registry,
            prefetched,
            now=now,
            engine_context=engine_context,
            project_declares_esm=project_info.declares_esm,
        )

        progress.on_step_start(ScanStep.SOLVER)
        solver_output, production_packages, optional_packages, simulate_recommendation = solve_direct_phase(
            solvable_direct_deps,
            descriptors,
            sources,
            prefetched,
            transitive_packages,
            engine_context,
            installed_version_by_name,
            now,
            project_declares_esm=project_info.declares_esm,
            version_blocks=version_blocks,
        )

        solve_transitive_phase(
            transitive_packages,
            descriptors.ignore_set,
            sources,
            engine_context,
            installed_version_by_name,
            solver_output,
            now,
            project_declares_esm=project_info.declares_esm,
            version_blocks=version_blocks,
        )
        settle_transitive_picks(
            transitive_packages,
            sources.packages_registry,
            allow_prerelease=sources.allow_prerelease,
            installed_names=installed_package_names(descriptors),
            now=now,
            release_cutoff=sources.release_cutoff,
            direct_versions=installed_version_by_name,
        )

        all_records = production_packages + optional_packages + transitive_packages
        populate_provenance(all_records, prefetched.versions_since_map, version_blocks, source_levels_by_name)
        project_epss = populate_epss(all_records, descriptors.walker)
        vulnerabilities_status = prefetched.data_completeness.status_for(ScanStep.VULNERABILITIES)
        project_stability = populate_stability(
            all_records,
            prefetched.commits,
            now,
            prefetched.activity,
            cve_data_unavailable=vulnerabilities_status != DataSourceStatus.OK,
            remote=prefetched.remote_maintenance,
        )

        # Must run after populate_stability: record.maintenance/triage feed classify_motives's
        # END_OF_LIFE check. Ignored packages are excluded, mirroring solve_direct_phase's old
        # apply_ladder_fallback filter — a package the user asked to leave alone never gets a
        # recommendation from any source.
        all_installed_names = installed_package_names(descriptors)
        direct_records = production_packages + optional_packages
        transitive_finals, transitive_installed = held_transitive_versions(
            transitive_packages, {r.package_name for r in direct_records}
        )
        ignored_versions = {
            r.package_name: r.installed_version for r in direct_records if r.package_name in descriptors.ignore_set
        }
        apply_update_strategy(
            [r for r in production_packages + optional_packages if r.package_name not in descriptors.ignore_set],
            sources.packages_registry,
            sources.strategy,
            versions_since=prefetched.versions_since_map,
            transitive_by_name={r.package_name: r for r in transitive_packages},
            installed_names=all_installed_names,
            allow_prerelease=sources.allow_prerelease,
            now=now,
            validator=simulate_recommendation,
            project_declares_esm=project_info.declares_esm,
            engine_context=engine_context,
            cooldown_period=sources.settings.cooldown_period,
            release_cutoff=sources.release_cutoff,
            fixed_versions={**transitive_finals, **ignored_versions},
            fixed_installed={**transitive_installed, **ignored_versions},
            version_blocks=version_blocks,
            policy=policy,
            # Ignored packages included, since their ranges still bind. An override replaces every
            # requirement on its package, so nothing a sibling requires of it binds.
            declared_ranges={
                r.package_name: r.version_constraint_declared or r.version_constraint
                for r in direct_records
                if r.constraint_info.type != ConstraintType.OVERRIDE
            },
        )
        # After every pick is final, so a fix the picks already reach is never offered as an exemption.
        annotate_cutoff_held_fixes(
            [r for r in direct_records + transitive_packages if r.package_name not in descriptors.ignore_set],
            sources.packages_registry,
            sources.release_cutoff,
            allow_prerelease=sources.allow_prerelease,
            now=now,
            version_blocks=version_blocks,
        )

        peer_repairs = plan_peer_repairs(
            direct_records,
            transitive_packages,
            sources.packages_registry,
            allow_prerelease=sources.allow_prerelease,
            now=now,
            release_cutoff=sources.release_cutoff,
        )

        upgrade_paths = compute_upgrade_paths(project_info, sources.packages_registry)
        source_warnings = list(sources.warnings)
        if prefetched.unavailable:
            source_warnings.append(WARNING_REGISTRY_LEFT_OUT.format(names=", ".join(sorted(prefetched.unavailable))))
        # Without a lockfile the installed version is only the newest the range admits, so it can't be "missing".
        missing = (
            installed_versions_missing(all_deps, prefetched.packages_info, prefetched.versions_since_map)
            if project_info.has_lockfile
            else []
        )
        if missing:
            source_warnings.append(WARNING_INSTALLED_NOT_IN_REGISTRY.format(names=", ".join(missing)))
        # The walk yields what sits below the direct dependencies, so those come in by hand.
        installed = chain(
            project_info.dependencies.values(),
            project_info.optional_dependencies.values(),
            (
                node
                for node, _ in descriptors.walker.walk_all_paths(
                    include_optional_roots=True, include_enabled_extras=True
                )
            ),
        )
        if moved := registry_moves(installed, sources.packages_registry.registry_url_for):
            source_warnings.append(WARNING_REGISTRY_MOVED.format(names=", ".join(moved)))
        if unchecked := prefetched.private_names.withheld(EgressService.OSV, prefetched.packages_info):
            source_warnings.append(WARNING_PRIVATE_NOT_CHECKED.format(names=", ".join(sorted(unchecked))))
        if unread := unread_requirement_releases(
            sources.packages_registry.unread_requirements(),
            [*production_packages, *optional_packages, *transitive_packages],
        ):
            source_warnings.append(WARNING_REQUIREMENTS_UNREAD.format(names=", ".join(unread)))
        return ScanResult(
            project_name=project_info.name,
            project_path=project_info.project_path,
            packages_registry=project_info.package_registry.value,
            production_packages=production_packages,
            optional_packages=optional_packages,
            transitive_packages=transitive_packages,
            manifest_lock_divergent=list(project_info.manifest_lock_divergent),
            unneeded_overrides=project_info.unneeded_overrides,
            upgrade_paths=upgrade_paths,
            ignored_packages=descriptors.ignored_packages,
            project_epss=project_epss,
            project_stability=project_stability,
            data_completeness=prefetched.data_completeness,
            declares_esm=project_info.declares_esm,
            engine_context=engine_context,
            package_manager=project_info.package_manager_type.cli,
            package_manager_version=package_manager_version,
            runtime_mismatch=runtime_pin_mismatch(sources.project_path, project_info.package_registry, engine_context),
            source_warnings=source_warnings,
            peer_repairs=peer_repairs,
        )
