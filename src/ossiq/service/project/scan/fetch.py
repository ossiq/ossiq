"""Fetch the package, repository, vulnerability and version data a scan reads before it solves."""

import logging
import time
from datetime import datetime

from ossiq.adapters.api_interfaces import AbstractPackageRegistryApi
from ossiq.domain.diagnostics import (
    DataCompleteness,
    DataSourceStatus,
    FetchDiagnostics,
    ScanStep,
    SourceFetch,
    combine_statuses,
)
from ossiq.domain.package import Package
from ossiq.domain.prereleases import NO_PRERELEASES, Prereleases
from ossiq.domain.privacy import EgressService, PrivateNames
from ossiq.domain.repository import PackageMeta
from ossiq.service.project.mirrors import confirm_mirrored, with_served_routes
from ossiq.service.project.models import DependencyDescriptor, PrefetchedData
from ossiq.service.project.prefetch import (
    enrich_advisories_with_epss,
    enrich_cves_with_epss_and_fix_age,
    fetch_epss_scores,
    prefetch_package_meta,
    prefetch_packages_info,
    prefetch_remote_maintenance,
    prefetch_versions_since,
    update_latest_versions_for_prerelease,
)
from ossiq.service.project.scan.progress import ScanProgress
from ossiq.service.project.stability import RemoteMaintenance
from ossiq.sources.core import AbstractProjectSources
from ossiq.timeutil import parse_iso_datetime

logger = logging.getLogger(__name__)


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
    sources: AbstractProjectSources, packages_info: dict[str, Package], private_names: PrivateNames
) -> SourceFetch[dict[str, PackageMeta]]:
    """Ask changelog IQ about the source repository of every package in the graph, direct and transitive,
    whatever host it is on. A package kept private is never asked about.
    """
    asked = [name for name in packages_info if not private_names.holds_back(EgressService.CHANGELOG_IQ, name)]
    ecosystem = sources.packages_registry.package_registry.value.lower()
    return prefetch_package_meta(
        ecosystem, asked, sources.settings.changelogiq_api_url, sources.settings.http_pool_size
    )


def fetch_remote_maintenance(
    sources: AbstractProjectSources,
    all_deps: list[DependencyDescriptor],
    private_names: PrivateNames,
) -> SourceFetch[dict[str, RemoteMaintenance]]:
    """Ask changelog IQ for the maintenance verdict of each direct dependency.
    A transitive dependency is nobody's decision, and a package kept private is never asked about.
    """
    ecosystem = sources.packages_registry.package_registry.value.lower()
    asked = sorted(
        {
            dep.canonical_name
            for dep in all_deps
            if dep.dependency_path is None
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

    # A private package is never asked about: its repository is its name by another route.
    routed = with_served_routes(sources.private_names, sources.packages_registry, packages_info)
    private_names = confirm_mirrored(routed, all_deps, sources.packages_registry)

    progress.on_step_start(ScanStep.REPOSITORIES)
    repositories_fetch = fetch_repositories(sources, packages_info, private_names)
    finish(ScanStep.REPOSITORIES, repositories_fetch)

    # None when the step did not run, which is not the same as running and finding nothing.
    # The server holds only the current week's verdicts, so a cutoff-date scan reads none.
    remote_verdicts: dict[str, RemoteMaintenance] | None = None
    if sources.settings.stability and sources.settings.cutoff_date is None:
        progress.on_step_start(ScanStep.MAINTENANCE)
        maintenance_fetch = fetch_remote_maintenance(sources, all_deps, private_names)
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
    # A recommendation is judged by what affects the target, so packages that can move are asked about whole.
    movable = {
        package.name: package
        for package, version in unique_packages
        if package.latest_version and package.latest_version != version
    }
    advisory_fetch = sources.cve_database.get_package_advisories([movable[name] for name in sorted(movable)])
    finish(
        ScanStep.VULNERABILITIES,
        SourceFetch(
            cve_fetch.data,
            # Nothing asked is not an answer: it would turn an unreachable OSV into a partial one.
            combine_statuses([cve_fetch.status, *([advisory_fetch.status] if movable else [])]),
            cve_fetch.diagnostics.merge(advisory_fetch.diagnostics),
        ),
    )

    progress.on_step_start(ScanStep.EPSS)
    epss_fetch = fetch_epss_scores(sources.epss_score_database, cve_fetch.data, advisory_fetch.data)
    cve_map = enrich_cves_with_epss_and_fix_age(cve_fetch.data, epss_fetch.data, sources.packages_registry, now)
    advisories = enrich_advisories_with_epss(advisory_fetch.data, epss_fetch.data)
    finish(ScanStep.EPSS, SourceFetch(cve_map, epss_fetch.status, epss_fetch.diagnostics))

    progress.on_step_start(ScanStep.VERSIONS)
    versions_since_map = prefetch_versions_since(
        sources.packages_registry,
        {(packages_info[dep.canonical_name].name, dep.version) for dep in all_deps},
        prereleases=sources.prereleases,
    )

    logger.debug("Pass 1 prefetch: %.2fs — %d packages", time.perf_counter() - t0, len(packages_info))

    return PrefetchedData(
        packages_info=packages_info,
        cve_map=cve_map,
        advisories=advisories,
        versions_since_map=versions_since_map,
        meta=repositories_fetch.data,
        remote_maintenance=remote_verdicts,
        data_completeness=DataCompleteness(by_step=completeness, diagnostics=diagnostics),
        unavailable=dict(packages_fetch.failed),
        private_names=private_names,
    )
