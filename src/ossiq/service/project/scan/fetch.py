"""Fetch the package, repository, vulnerability and version data a scan reads before it solves."""

import logging
import time
from dataclasses import dataclass
from datetime import datetime

from ossiq.adapters.api_interfaces import AbstractPackageRegistryApi
from ossiq.adapters.api_pypi import PackageRegistryApiPypi
from ossiq.adapters.detectors import is_github_url
from ossiq.domain.common import (
    DataCompleteness,
    DataSourceStatus,
    FetchDiagnostics,
    RepositoryProvider,
    ScanStep,
    SourceFetch,
    combine_statuses,
    merge_diagnostics,
)
from ossiq.domain.package import Package
from ossiq.domain.prereleases import NO_PRERELEASES, Prereleases
from ossiq.domain.privacy import EgressService, PrivateNames
from ossiq.domain.provenance import SourceLevel
from ossiq.domain.repository import Repository
from ossiq.service.project.mirrors import confirm_mirrored, with_served_routes
from ossiq.service.project.models import DependencyDescriptor, PrefetchedData
from ossiq.service.project.prefetch import (
    enrich_cves_with_epss_and_fix_age,
    forecast_github_budget,
    prefetch_packages_info,
    prefetch_remote_maintenance,
    prefetch_repository_activity,
    prefetch_repository_commits,
    prefetch_repository_readmes,
    prefetch_repository_source_levels,
    prefetch_source_code_repositories_info,
    prefetch_versions_since,
    update_latest_versions_for_prerelease,
)
from ossiq.service.project.scan.progress import ScanProgress
from ossiq.service.project.stability import RemoteMaintenance
from ossiq.sources.core import AbstractProjectSources
from ossiq.timeutil import parse_iso_datetime

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class RepositorySignals:
    """What the repositories step measured, keyed by repository URL; an absent key is unmeasured."""

    repositories_info: dict[str, Repository]
    commits: dict[str, list[dict]]
    activity: dict[str, dict]
    readmes: dict[str, str]
    source_levels: dict[str, SourceLevel]


def apply_cutoff_date(
    packages_info: dict[str, Package],
    registry: AbstractPackageRegistryApi,
    now: datetime | None,
    *,
    prereleases: Prereleases = NO_PRERELEASES,
) -> None:
    """Override `latest_version` in place to the newest release published on or before `now`.
    Yanked, unpublished and undated releases never count, and a pre-release counts only for a package
    `prereleases` allows. A `now` of None leaves every `latest_version` as the registry reported it.
    """
    if now is None:
        return
    for pkg in packages_info.values():
        eligible = [
            v
            for v in registry.package_versions(pkg.name)
            if not v.is_yanked
            and not v.is_unpublished
            and (prereleases.allowed(pkg.name) or not v.is_prerelease)
            and v.published_date_iso is not None
            and (pdt := parse_iso_datetime(v.published_date_iso)) is not None
            and pdt <= now
        ]
        best = registry.newest_version(iter(eligible))
        if best:
            pkg.latest_version = best.version


def fetch_repositories(
    sources: AbstractProjectSources,
    packages_info: dict[str, Package],
    all_deps: list[DependencyDescriptor],
    private_names: PrivateNames,
    progress: ScanProgress,
) -> SourceFetch[RepositorySignals]:
    """Fetch repository metadata, and where asked the signals measured on it, as one step.
    The GitHub quota forecast goes out first, so a run about to exhaust it can say so before it spends any.
    Source levels, commits, READMEs and activity cover direct dependencies only, since a transitive's
    repository is nobody's decision and asking would only spend quota. Every fetch's status and
    diagnostics combine into the one the step reports.
    """
    # One provider for every fetch below reuses a single session instead of opening one per call.
    provider = sources.get_source_code_provider(RepositoryProvider.PROVIDER_GITHUB)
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

    # A source policy needs the Source column even without the stability signals it rides along with.
    measure_source = sources.settings.stability or sources.policy.min_source is not None
    # changelog IQ serves the other signals, unless the user opted out or a cutoff date needs history it lacks.
    measure_locally = sources.settings.stability and sources.settings.measures_locally()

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
    statuses = [repositories_fetch.status]
    diagnostics = [FetchDiagnostics(budgets=forecast), repositories_fetch.diagnostics]
    commits: dict[str, list[dict]] = {}
    activity: dict[str, dict] = {}
    readmes: dict[str, str] = {}
    source_levels: dict[str, SourceLevel] = {}
    if measure_source:
        source_fetch = prefetch_repository_source_levels(provider, repositories_fetch.data, direct_repo_urls)
        source_levels = source_fetch.data
        statuses.append(source_fetch.status)
        diagnostics.append(source_fetch.diagnostics)
    if measure_locally:
        commits_fetch = prefetch_repository_commits(provider, sources, direct_repo_urls)
        readmes_fetch = prefetch_repository_readmes(provider, direct_repo_urls)
        commits, readmes = commits_fetch.data, readmes_fetch.data
        statuses += [commits_fetch.status, readmes_fetch.status]
        diagnostics += [commits_fetch.diagnostics, readmes_fetch.diagnostics]
        if sources.settings.responsiveness_enabled():
            activity_fetch = prefetch_repository_activity(provider, sources, direct_repo_urls)
            activity = activity_fetch.data
            statuses.append(activity_fetch.status)
            diagnostics.append(activity_fetch.diagnostics)

    return SourceFetch(
        RepositorySignals(repositories_fetch.data, commits, activity, readmes, source_levels),
        combine_statuses(statuses),
        merge_diagnostics(diagnostics),
    )


def fetch_remote_maintenance(
    sources: AbstractProjectSources,
    all_deps: list[DependencyDescriptor],
    packages_info: dict[str, Package],
    private_names: PrivateNames,
) -> SourceFetch[dict[str, RemoteMaintenance]]:
    """Ask changelog IQ for the maintenance verdict of each direct dependency hosted on GitHub.
    That is the scope a local measurement covers, and a package kept private is never asked about.
    """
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
    return prefetch_remote_maintenance(
        ecosystem, asked, sources.settings.changelogiq_api_url, sources.settings.http_pool_size
    )


def prefetch_scan_data(
    sources: AbstractProjectSources,
    all_deps: list[DependencyDescriptor],
    now: datetime | None,
    progress: ScanProgress,
) -> PrefetchedData:
    """Fetch what the scan reads, one step at a time, and report each step's outcome as it ends.
    A package the registry does not return drops out of every later step. Each step's status lands in
    `data_completeness`, so a fetch that failed never reads as a clean result.
    """
    t0 = time.perf_counter()
    completeness: dict[ScanStep, DataSourceStatus] = {}
    diagnostics: dict[ScanStep, FetchDiagnostics] = {}

    def finish(step: ScanStep, fetch: SourceFetch) -> None:
        completeness[step] = fetch.status
        diagnostics[step] = fetch.diagnostics
        progress.on_step_done(step, fetch.status, fetch.diagnostics)

    progress.on_step_start(ScanStep.PACKAGES)
    packages_fetch = prefetch_packages_info(sources.packages_registry, (dep.canonical_name for dep in all_deps))
    packages_info = packages_fetch.data
    finish(ScanStep.PACKAGES, packages_fetch)
    all_deps = [dep for dep in all_deps if dep.canonical_name in packages_info]

    update_latest_versions_for_prerelease(sources.packages_registry, packages_info, prereleases=sources.prereleases)
    apply_cutoff_date(packages_info, sources.packages_registry, now, prereleases=sources.prereleases)

    progress.on_step_start(ScanStep.REPOSITORIES)
    # A private package's repository is never asked about: its URL is its name by another route.
    routed = with_served_routes(sources.private_names, sources.packages_registry, packages_info)
    private_names = confirm_mirrored(routed, all_deps, sources.packages_registry)
    repositories_fetch = fetch_repositories(sources, packages_info, all_deps, private_names, progress)
    finish(ScanStep.REPOSITORIES, repositories_fetch)

    # Its own step, so a changelog IQ outage is not reported as a GitHub one and the warning can name the flag.
    remote_verdicts: dict[str, RemoteMaintenance] | None = None
    if sources.settings.stability and not sources.settings.measures_locally():
        progress.on_step_start(ScanStep.MAINTENANCE)
        maintenance_fetch = fetch_remote_maintenance(sources, all_deps, packages_info, private_names)
        remote_verdicts = maintenance_fetch.data
        finish(ScanStep.MAINTENANCE, maintenance_fetch)

    # One request per package and version, however many places in the graph install it.
    unique_packages = list(
        {
            (packages_info[dep.canonical_name], dep.version)
            for dep in all_deps
            if not private_names.holds_back(EgressService.OSV, dep.canonical_name)
        }
    )
    progress.on_step_start(ScanStep.VULNERABILITIES)
    cve_fetch = sources.cve_database.get_cves_batch(unique_packages)
    finish(ScanStep.VULNERABILITIES, cve_fetch)

    progress.on_step_start(ScanStep.EPSS)
    epss_fetch = enrich_cves_with_epss_and_fix_age(
        cve_fetch.data,
        sources.epss_score_database,
        sources.packages_registry,
        now,
    )
    finish(ScanStep.EPSS, epss_fetch)

    progress.on_step_start(ScanStep.VERSIONS)
    versions_since_map = prefetch_versions_since(
        sources.packages_registry,
        {(packages_info[dep.canonical_name].name, dep.version) for dep in all_deps},
        prereleases=sources.prereleases,
    )

    logger.debug("Pass 1 prefetch: %.2fs — %d packages", time.perf_counter() - t0, len(packages_info))

    signals = repositories_fetch.data
    return PrefetchedData(
        packages_info=packages_info,
        cve_map=epss_fetch.data,
        versions_since_map=versions_since_map,
        repositories_info=signals.repositories_info,
        commits=signals.commits,
        activity=signals.activity,
        readmes=signals.readmes,
        source_levels=signals.source_levels,
        remote_maintenance=remote_verdicts,
        data_completeness=DataCompleteness(by_step=completeness, diagnostics=diagnostics),
        unavailable=dict(packages_fetch.failed),
        private_names=private_names,
    )
