"""
Building and sorting ScanRecord instances from dependency descriptors and pre-fetched data.
"""

from collections.abc import Mapping, Sequence
from datetime import UTC, datetime

from ossiq.domain.common import EngineContext, build_purl, parse_spdx_expression
from ossiq.domain.compatibility import CompatibilityFacts
from ossiq.domain.cve import CVE
from ossiq.domain.package import Package
from ossiq.domain.privacy import EgressService
from ossiq.domain.project import ConstraintSource, InstalledCopy, PeerRequirement, UnresolvedPeer
from ossiq.domain.repository import Repository
from ossiq.risk.maintenance import DeprecationEvidence, deprecation_evidence
from ossiq.service.common import package_versions
from ossiq.service.project.breaking_changes import (
    compute_latest_compatible_major,
    compute_latest_preserving_module_system,
    module_system_note,
)
from ossiq.service.project.coverage import classify_signal_coverage
from ossiq.service.project.ladder import compute_version_ladder
from ossiq.service.project.models import DependencyDescriptor, PrefetchedData, ScanRecord
from ossiq.service.project.stability import RemoteMaintenance
from ossiq.solver.ports import VersionRules
from ossiq.solver.version_matchers import version_satisfies_constraint


def parse_iso(datetime_str: str | None):
    """
    Parse ISO datetime string to datetime object.
    """
    if datetime_str:
        return datetime.fromisoformat(datetime_str.replace("Z", "+00:00"))

    return None


def calculate_time_lag_in_days(
    versions: list[package_versions.PackageVersion], installed_version: str, latest_version: str | None
) -> int | None:
    """
    Calculates the time difference in days between the installed and latest package versions.
    """
    installed_date = None
    latest_date = None

    if installed_version == latest_version or not latest_version:
        return 0

    for pv in versions:
        if pv.version == installed_version and pv.published_date_iso:
            installed_date = parse_iso(pv.published_date_iso)
        elif pv.version == latest_version and pv.published_date_iso:
            latest_date = parse_iso(pv.published_date_iso)

    if installed_date and latest_date:
        return (latest_date - installed_date).days

    return None


def calculate_version_age_days(
    versions: list[package_versions.PackageVersion],
    installed_version: str,
    *,
    now: datetime | None = None,
) -> int | None:
    """
    Calculates how many days ago the installed version was published.
    """
    for pv in versions:
        if pv.version == installed_version and pv.published_date_iso:
            installed_date = parse_iso(pv.published_date_iso)
            if installed_date:
                reference = (
                    now
                    if now is not None
                    else (
                        datetime.now(tz=UTC) if installed_date.tzinfo else datetime.now()  # noqa: DTZ005
                    )
                )
                return (reference - installed_date).days
    return None


def package_deprecation(
    package: Package,
    repository: Repository | None,
    readme_head: str | None,
    pinned_titles: Sequence[str] | None,
) -> DeprecationEvidence:
    """Collect every deprecation marker for one package into a `DeprecationEvidence`.

    The one place that maps a package, its repository and the repository's README / pinned issues
    onto `deprecation_evidence`, shared by `scan_record` and the changelog IQ server.

    Args:
        package: Registry metadata for the package.
        repository: Its GitHub repository, None when it has none or was not fetched.
        readme_head: The top of the README, already truncated, None when not fetched.
        pinned_titles: Titles of the repository's pinned issues, None when not fetched.

    Returns:
        The signals found and the successor the package names, if any.
    """
    return deprecation_evidence(
        archived=repository.archived if repository else None,
        classifiers=package.classifiers,
        all_releases_yanked=package.all_releases_yanked,
        registry_deprecated=package.is_deprecated,
        deprecation_message=package.deprecation_message,
        repo_description=repository.description if repository else None,
        summary=package.description,
        topics=repository.topics if repository else [],
        readme_head=readme_head,
        pinned_titles=pinned_titles or [],
    )


def scan_record(
    version_rules: VersionRules,
    package_info: Package,
    package_name: str,
    canonical_name: str,
    package_version: str,
    is_optional_dependency: bool,
    prefetched_cves: set[CVE],
    prefetched_versions_since: list[package_versions.PackageVersion],
    constraint_info: ConstraintSource,
    dependency_path: list[str] | None = None,
    version_constraint: str | None = None,
    version_constraint_declared: str | None = None,
    prefetched_repository: Repository | None = None,
    extras: list[str] | None = None,
    all_constraints: list[str] | None = None,
    peer_requirements: list[PeerRequirement] | None = None,
    readme_head: str | None = None,
    pinned_titles: list[str] | None = None,
    *,
    commits_expected: bool = False,
    has_commits: bool = False,
    now: datetime | None = None,
    engine_context: EngineContext | None = None,
    project_declares_esm: bool = False,
    installed_copies: list[InstalledCopy] | None = None,
    unresolved_peers: list[UnresolvedPeer] | None = None,
    remote_deprecation: DeprecationEvidence | None = None,
    is_private: bool = False,
    repository_withheld: bool = False,
) -> ScanRecord:
    """
    Factory to generate ScanRecord instances

    `remote_deprecation` is changelog IQ's evidence for this package; it replaces the local collection,
    which cannot see the README or pinned issues in a scan that never fetched them.
    """
    releases_since_installed = prefetched_versions_since

    # FIXME: here is pretty large opportunity to improve performance, but it is impractical to do it now.
    time_lag_days = calculate_time_lag_in_days(releases_since_installed, package_version, package_info.latest_version)
    version_age_days = calculate_version_age_days(releases_since_installed, package_version, now=now)
    latest_release_age_days = (
        calculate_version_age_days(releases_since_installed, package_info.latest_version, now=now)
        if package_info.latest_version
        else None
    )

    installed_release = next(
        (release for release in releases_since_installed if release.version == package_version), None
    )

    version_diff_index = version_rules.difference_versions(package_version, package_info.latest_version)
    releases_lag = len(releases_since_installed) - 1

    # A release past the package manager's own cap can never be installed, so it sits on no rung.
    cap = constraint_info.constraint_range
    reachable = [
        release
        for release in releases_since_installed
        if cap is None or version_satisfies_constraint(release.version, cap, version_rules.package_registry)
    ]

    # The declaration, not version_constraint's last-writer-wins accumulator: latest_in_range and
    # service.project.strategy.candidates.classify_rung's IN_RANGE verdict must be computed against the same
    # specifier, or the rung that authorizes a manifest write disagrees with the rung the ladder
    # shows. Falls back for transitive-only records, which have no declaration of their own.
    ladder = compute_version_ladder(
        reachable,
        package_version,
        version_constraint_declared or version_constraint,
        version_rules,
        latest_version=package_info.latest_version,
        now=now,
    )

    node_version = engine_context.versions.get("node") if engine_context is not None else None
    installed_module_system = installed_release.module_system if installed_release else None
    latest_compatible_major = compute_latest_compatible_major(
        canonical_name,
        reachable,
        package_version,
        version_rules,
        version_rules.package_registry,
        now=now,
        node_version=node_version,
    )
    latest_preserving_module_system = compute_latest_preserving_module_system(
        reachable,
        package_version,
        installed_module_system,
        version_rules,
        project_declares_esm,
        now=now,
    )
    esm_note = module_system_note(
        releases_since_installed,
        package_version,
        installed_module_system,
        version_rules,
        project_declares_esm,
        now=now,
        node_version=node_version,
    )

    deprecation = remote_deprecation or package_deprecation(
        package_info, prefetched_repository, readme_head, pinned_titles
    )

    return ScanRecord(
        package_name=canonical_name,
        dependency_name=package_name,
        installed_version=package_version,
        latest_version=package_info.latest_version,
        time_lag_days=time_lag_days,
        version_age_days=version_age_days,
        latest_release_age_days=latest_release_age_days,
        releases_lag=releases_lag,
        versions_diff_index=version_diff_index,
        # Kept even when the registry no longer lists the installed release: a vetting registry often
        # blocks a release because of its advisories, and the lockfile still installs it.
        cve=list(prefetched_cves),
        is_optional_dependency=is_optional_dependency,
        dependency_path=dependency_path,
        version_constraint=version_constraint,
        version_constraint_declared=version_constraint_declared,
        # The ladder half of CompatibilityFacts, built once here; the target half
        # (recommended_module_system/breaking_change/engine_*) is written later by
        # service.project.target_facts, once a recommendation exists to describe.
        compatibility=CompatibilityFacts(
            latest_in_range=ladder.latest_in_range,
            latest_in_major=ladder.latest_in_major,
            latest_compatible_major=latest_compatible_major,
            latest_preserving_module_system=latest_preserving_module_system,
            module_system=installed_module_system,
            module_system_note=esm_note,
        ),
        extras=extras,
        constraint_info=constraint_info,
        repo_url=package_info.repo_url,
        repository=prefetched_repository,
        signal_coverage=classify_signal_coverage(
            package_info.repo_url,
            prefetched_repository,
            commits_expected=commits_expected,
            has_commits=has_commits,
            withheld=repository_withheld,
        ),
        deprecation=deprecation,
        homepage_url=package_info.homepage_url,
        package_url=None if is_private else package_info.package_url,
        is_private=is_private,
        license=parse_spdx_expression(
            package_info.license or (prefetched_repository.license if prefetched_repository else None)
        ),
        purl=build_purl(version_rules.package_registry, canonical_name, package_version),
        all_constraints=all_constraints or [],
        installed_copies=list(installed_copies or []),
        peer_requirements=list(peer_requirements or []),
        peer_violations=[
            req
            for req in (peer_requirements or [])
            if not version_satisfies_constraint(package_version, req.spec, version_rules.package_registry)
        ],
        unresolved_peers=list(unresolved_peers or []),
        is_installed_prerelease=installed_release.is_prerelease if installed_release else False,
        is_installed_yanked=(
            installed_release is not None and (installed_release.is_yanked or installed_release.is_unpublished)
        ),
        is_installed_deprecated=(
            (installed_release.is_deprecated if installed_release else False) or package_info.is_deprecated
        ),
        registry_status=package_info.registry_status,
        deprecation_message=package_info.deprecation_message
        or (installed_release.deprecation_message if installed_release and installed_release.is_deprecated else None),
        is_installed_package_unpublished=package_info.is_unpublished,
        runs_code_at_install=installed_release.runs_code_at_install if installed_release else None,
        install_execution_reason=installed_release.install_execution_reason if installed_release else None,
    )


def verdict_deprecation(
    remote: Mapping[str, RemoteMaintenance] | None, canonical_name: str
) -> DeprecationEvidence | None:
    """The deprecation evidence changelog IQ measured for a package, None when it gave none."""
    verdict = (remote or {}).get(canonical_name)
    return verdict.deprecation if verdict is not None else None


def build_records(
    descriptors: list[DependencyDescriptor],
    version_rules: VersionRules,
    prefetched: PrefetchedData,
    *,
    now: datetime | None = None,
    engine_context: EngineContext | None = None,
    project_declares_esm: bool = False,
) -> list[ScanRecord]:
    """Build ScanRecord instances from dependency descriptors and pre-fetched data."""

    def repo_url_of(dep: DependencyDescriptor) -> str:
        return prefetched.packages_info[dep.canonical_name].repo_url or ""

    # Whether the commit channel ran at all this scan, rather than whether it ran for any one
    # package: under --no-stability it is switched off for everyone, and a channel the user
    # turned off is not missing data. Direct dependencies are the only ones it covers. Asking
    # changelog IQ for the verdict is that channel too, even when every answer failed.
    remote = prefetched.remote_maintenance
    commits_ran = bool(prefetched.commits) or remote is not None

    def has_commits_for(dep: DependencyDescriptor) -> bool:
        verdict = (remote or {}).get(dep.canonical_name)
        return bool(prefetched.commits.get(repo_url_of(dep))) or (verdict is not None and verdict.stability is not None)

    return [
        scan_record(
            version_rules,
            prefetched.packages_info[dep.canonical_name],
            dep.name,
            dep.canonical_name,
            dep.version,
            dep.is_optional,
            prefetched.cve_map.get((prefetched.packages_info[dep.canonical_name].name, dep.version), set()),
            prefetched.versions_since_map[(prefetched.packages_info[dep.canonical_name].name, dep.version)],
            dep.constraint_info,
            dep.dependency_path,
            dep.version_constraint,
            dep.version_constraint_declared,
            prefetched.repositories_info.get(repo_url_of(dep)),
            dep.extras,
            dep.all_constraints,
            dep.peer_requirements,
            prefetched.readmes.get(repo_url_of(dep)),
            (prefetched.activity.get(repo_url_of(dep)) or {}).get("pinned_titles"),
            commits_expected=commits_ran and dep.dependency_path is None,
            has_commits=has_commits_for(dep),
            now=now,
            engine_context=engine_context,
            project_declares_esm=project_declares_esm,
            installed_copies=dep.installed_copies,
            unresolved_peers=dep.unresolved_peers,
            remote_deprecation=verdict_deprecation(remote, dep.canonical_name),
            is_private=prefetched.private_names.covers(dep.canonical_name),
            repository_withheld=prefetched.private_names.holds_back(EgressService.GITHUB, dep.canonical_name),
        )
        for dep in descriptors
    ]


def scan_sort_key(pkg: ScanRecord) -> tuple[int, int, int, str]:
    """Sort key for scan tables: drift severity, CVE count, time lag, then name.

    time_lag_days can be None (e.g. the latest version is invisible under --cutoff-date);
    unknown lag ranks lowest so tuple comparison never mixes None with int.
    """
    time_lag = pkg.time_lag_days if pkg.time_lag_days is not None else -1
    return (
        pkg.versions_diff_index.diff_index,
        len(pkg.cve),
        time_lag,
        pkg.package_name,
    )
