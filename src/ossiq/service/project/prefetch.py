"""
Bulk pre-fetch helpers: package info, repository facts, versions-since-installed,
and classification of dependencies that must be excluded from the scan.
"""

import logging
from collections.abc import Callable, Iterable, Mapping
from dataclasses import replace
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit

from packaging.version import InvalidVersion

from ossiq.adapters.api_epss import EpssApiFirstOrg
from ossiq.adapters.api_interfaces import AbstractPackageRegistryApi
from ossiq.adapters.detectors import is_git_hosted_source
from ossiq.clients.client_changelogiq import fetch_meta_batch, fetch_package_batch
from ossiq.clients.common import make_session, nerf_dart
from ossiq.domain.common import ProjectPackagesRegistry
from ossiq.domain.cve import CVE
from ossiq.domain.diagnostics import DataSourceStatus, DegradeReason, FetchDiagnostics, SourceFetch
from ossiq.domain.exceptions import PackageNotOnRegistry, RegistryAuthError, UnableLoadPackage, UnknownPackageVersion
from ossiq.domain.naming import normalize_dist_name
from ossiq.domain.package import Package
from ossiq.domain.prereleases import NO_PRERELEASES, Prereleases
from ossiq.domain.project import Dependency
from ossiq.domain.provenance import SourceLevel
from ossiq.domain.repository import PackageMeta, Repository, RepositoryStatus
from ossiq.domain.version import PackageVersion
from ossiq.messages import (
    HINT_INDEX_NO_LOGIN,
    HINT_REGISTRY_NO_TOKEN,
    HINT_REGISTRY_TOKEN_REFUSED,
    HINT_REGISTRY_TOKEN_UNSET,
    IGNORE_REASON_IGNORE_FLAG,
    IGNORE_REASON_NON_REGISTRY,
    IGNORE_REASON_UNRESOLVED,
)
from ossiq.service.project.models import DependencyDescriptor, IgnoredDependency, ScanRecord
from ossiq.service.project.stability import (
    RemoteMaintenance,
    mapping_of,
    optional_text,
    remote_maintenance,
)
from ossiq.sources.core import AbstractProjectSources
from ossiq.timeutil import age_days_from_iso, parse_iso_datetime

logger = logging.getLogger(__name__)

# The host npm treats as "the default registry" in a lockfile; see `registry_moves`.
NPMJS_HOST = "registry.npmjs.org"


def get_package_versions_since(
    packages_registry: AbstractPackageRegistryApi,
    package_name: str,
    installed_version: str,
    *,
    prereleases: Prereleases = NO_PRERELEASES,
) -> list[PackageVersion]:
    """
    Calculate Package versions lag: delta between
    installed package and the latest one.
    """
    try:
        versions = [
            v
            for v in packages_registry.package_versions(package_name)
            if packages_registry.compare_versions(v.version, installed_version) >= 0
        ]
        if not prereleases.allowed(package_name):
            # Always retain the installed version so installed_release is never None,
            # even when the installed version itself is a prerelease.
            versions = [v for v in versions if not v.is_prerelease or v.version == installed_version]
        return versions
    except UnknownPackageVersion:
        return []


def update_latest_versions_for_prerelease(
    packages_registry: AbstractPackageRegistryApi,
    packages_info: dict[str, Package],
    *,
    prereleases: Prereleases,
) -> None:
    """Update latest_version in-place for packages where prerelease should be considered."""
    for pkg in packages_info.values():
        if not prereleases.allowed(pkg.name):
            continue
        try:
            best = packages_registry.newest_version(packages_registry.package_versions(pkg.name))
            if best:
                pkg.latest_version = best.version
        except UnknownPackageVersion:
            # Best-effort prefetch: skip packages with unknown/invalid version data
            # so one bad package does not block processing of the rest.
            continue


def prefetch_versions_since(
    packages_registry: AbstractPackageRegistryApi,
    unique_pairs: Iterable[tuple[str, str]],
    *,
    prereleases: Prereleases = NO_PRERELEASES,
) -> dict[tuple[str, str], list[PackageVersion]]:
    """Pre-compute versions-since-installed for all unique (package_name, installed_version) pairs."""
    result: dict[tuple[str, str], list[PackageVersion]] = {}
    for name, version in unique_pairs:
        if (name, version) not in result:
            result[(name, version)] = get_package_versions_since(
                packages_registry,
                name,
                version,
                prereleases=prereleases,
            )
    return result


def registry_refusal_hint(registry: AbstractPackageRegistryApi, url: str) -> str:
    """Say what to fix when the registry at *url* refused everything, from where its credential comes from.

    Args:
        registry: The adapter that asked it.
        url: The registry that refused.

    Returns:
        A hint for `RegistryAuthError`.
    """
    credential = registry.registry_credential_for(url)
    if credential is None:
        if registry.package_registry != ProjectPackagesRegistry.NPM:
            return HINT_INDEX_NO_LOGIN
        return HINT_REGISTRY_NO_TOKEN.format(prefix=nerf_dart(url))
    if credential.missing_variable:
        return HINT_REGISTRY_TOKEN_UNSET.format(source=credential.source, variable=credential.missing_variable)
    return HINT_REGISTRY_TOKEN_REFUSED.format(source=credential.source)


def prefetch_packages_info(
    packages_registry: AbstractPackageRegistryApi, canonical_names: Iterable[str]
) -> SourceFetch[dict[str, Package]]:
    """Pre-fetch package info for all unique canonical names in parallel.

    A package the registry does not return is reported in `failed`, not raised, so one private or
    blocked package cannot stop a scan of the rest.

    Raises:
        RegistryAuthError: A registry answered 401 to the packages it was asked about and served
            none, even when another registry (the default one, beside a scoped one) served the rest.
        PackageNotOnRegistry: Every package asked about came back "not found" and none was served.
        UnableLoadPackage: The registries returned none for another reason (unreachable, refused).
    """
    unique = list(dict.fromkeys(canonical_names))
    fetch = packages_registry.packages_info_batch(unique)
    served = {packages_registry.registry_url_for(name) for name in fetch.data}
    causes: dict[str, set[DegradeReason]] = {}
    for name, reason in fetch.failed.items():
        causes.setdefault(packages_registry.registry_url_for(name), set()).add(reason)
    for url, reasons in causes.items():
        # Only a 401 says the login is the cause: a 403 is a refusal of that package alone.
        only_refused = DegradeReason.UNAUTHORIZED in reasons and reasons <= {
            DegradeReason.UNAUTHORIZED,
            DegradeReason.REJECTED,
            DegradeReason.ABORTED,
        }
        if url not in served and only_refused:
            raise RegistryAuthError(urlsplit(url).hostname or url, registry_refusal_hint(packages_registry, url))
    if unique and not fetch.data:
        # Nothing came back: one error beats a report with no packages in it.
        first = next(iter(fetch.failed))
        if all(reason is DegradeReason.NOT_FOUND for reason in fetch.failed.values()):
            raise PackageNotOnRegistry(first)
        raise UnableLoadPackage(first)
    return fetch


def installed_versions_missing(
    deps: Iterable[DependencyDescriptor],
    packages_info: Mapping[str, Package],
    versions_since: Mapping[tuple[str, str], list[PackageVersion]],
) -> list[str]:
    """The installed releases the registry does not list, as `name@version`.

    A registry that vets what it serves (Nexus, Artifactory) drops a blocked release from its
    metadata while the lockfile still pins it. The test is the one `scan_record` uses to find the
    installed release, so the warning and the record cannot disagree.
    """
    return sorted(
        {
            f"{dep.canonical_name}@{dep.version}"
            for dep in deps
            if all(
                release.version != dep.version
                for release in versions_since[(packages_info[dep.canonical_name].name, dep.version)]
            )
        }
    )


def registry_moves(nodes: Iterable[Dependency], route: Callable[[str], str]) -> list[str]:
    """Installed packages whose lockfile URL is on another host than the registry the config now routes them to.

    That is a scope moved to a new registry since the lockfile was written: the versions it holds may
    not exist where the next install goes. `registry.npmjs.org` is skipped because npm rewrites that
    host to the configured registry on install, so a lockfile written against it moves nowhere.

    shortcut: compares hosts only, so two repositories on one Nexus host look the same; compare the
    registry path as well when someone reports a missed move.

    Args:
        nodes: The dependencies of the scan, with their lockfile `source`.
        route: Maps a package name to the registry URL it is asked from now.

    Returns:
        `name (installed from host, now routed to host)`, sorted and unique.
    """
    moves = set()
    for node in nodes:
        installed = urlsplit(node.source or "")
        if installed.scheme not in ("http", "https") or is_git_hosted_source(node.version_defined, node.source):
            continue
        now = urlsplit(route(node.canonical_name)).hostname
        if installed.hostname not in (now, NPMJS_HOST):
            moves.add(f"{node.canonical_name} ({installed.hostname} → {now})")
    return sorted(moves)


def unread_requirement_releases(unread: Iterable[tuple[str, str]], records: Iterable[ScanRecord]) -> list[str]:
    """The releases whose dependencies the index could not give, as `name@version`, among those a report acts on.

    Only the installed release and the recommended one count: the solver asks about many more, and a
    release it never picks costs the user nothing when its dependencies went unread.

    Args:
        unread: (name, version) pairs the registry adapter could not read (`unread_requirements`).
        records: The scan's records, direct and transitive.

    Returns:
        `name@version`, sorted and unique.
    """
    unread_keys = {(normalize_dist_name(name), version) for name, version in unread}
    return sorted(
        {
            f"{record.package_name}@{version}"
            for record in records
            for version in (record.installed_version, record.recommended_version)
            if version is not None and (normalize_dist_name(record.package_name), version) in unread_keys
        }
    )


def nearest_cve_fix_version(
    fix_versions: Iterable[str],
    installed_version: str,
    registry: AbstractPackageRegistryApi,
) -> str | None:
    """Return the smallest comparable fix strictly newer than the installed version."""
    nearest = None
    for candidate in fix_versions:
        try:
            if registry.compare_versions(candidate, installed_version) <= 0:
                continue
            if nearest is None or registry.compare_versions(candidate, nearest) < 0:
                nearest = candidate
        except (InvalidVersion, UnknownPackageVersion):
            # OSV can include non-registry ranges such as git commit hashes.
            continue
    return nearest


def cve_fix_age_days(
    cve: CVE,
    installed_version: str,
    releases: Iterable[PackageVersion],
    registry: AbstractPackageRegistryApi,
    now: datetime | None,
) -> int | None:
    """Return the age of the nearest available fix release, if the registry knows it."""
    selected_fix = nearest_cve_fix_version(cve.fix_versions, installed_version, registry)
    if not selected_fix:
        return None

    for release in releases:
        # Fast path: bypass expensive version parsing if strings match exactly
        if release.version == selected_fix:
            return age_days_from_iso(release.published_date_iso, now=now)

        # Slow path: semantic version equivalence (e.g. "1.0" == "1.0.0")
        try:
            if registry.compare_versions(release.version, selected_fix) == 0:
                return age_days_from_iso(release.published_date_iso, now=now)
        except (InvalidVersion, UnknownPackageVersion):
            continue

    return None


def cve_ids_of(cve: CVE) -> tuple[str, ...]:
    return (cve.id, *cve.cve_ids)


def fetch_epss_scores(
    epss_client: EpssApiFirstOrg, *cve_maps: Mapping[Any, Iterable[CVE]]
) -> SourceFetch[dict[str, float]]:
    """Fetch the scores of every CVE id and alias in *cve_maps*, asking about each once."""
    ids = {i for cve_map in cve_maps for cves in cve_map.values() for cve in cves for i in cve_ids_of(cve)}
    return epss_client.get_epss_batch(ids) if ids else SourceFetch({})


def highest_epss(cve: CVE, scores: Mapping[str, float]) -> float | None:
    """The highest score among the CVE's id and aliases, or None when none is scored."""
    return max((scores[i] for i in cve_ids_of(cve) if i in scores), default=None)


def enrich_cves_with_epss_and_fix_age(
    cve_map: dict[tuple[str, str], set[CVE]],
    scores: Mapping[str, float],
    registry: AbstractPackageRegistryApi,
    now: datetime | None,
) -> dict[tuple[str, str], set[CVE]]:
    """Return a copy of cve_map with EPSS scores and fix-release ages populated."""
    release_cache: dict[str, tuple[PackageVersion, ...]] = {}
    enriched_map: dict[tuple[str, str], set[CVE]] = {}

    for (package_name, installed_version), cves in cve_map.items():
        releases: tuple[PackageVersion, ...] = ()

        if any(cve.fix_versions for cve in cves):
            if package_name not in release_cache:
                try:
                    release_cache[package_name] = tuple(registry.package_versions(package_name))
                except UnknownPackageVersion:
                    release_cache[package_name] = ()
            releases = release_cache[package_name]

        enriched_map[(package_name, installed_version)] = {
            replace(
                cve,
                epss=highest_epss(cve, scores),
                fix_age_days=cve_fix_age_days(cve, installed_version, releases, registry, now),
            )
            for cve in cves
        }

    return enriched_map


def enrich_advisories_with_epss(advisories: dict[str, set[CVE]], scores: Mapping[str, float]) -> dict[str, set[CVE]]:
    """Return a copy of the package advisories with EPSS scores; fix ages belong to installed versions only."""
    return {key: {replace(cve, epss=highest_epss(cve, scores)) for cve in cves} for key, cves in advisories.items()}


def fetch_package_advisories(sources: AbstractProjectSources, package: Package) -> SourceFetch[list[CVE]]:
    """Fetch every advisory of one package, whatever version it affects, each with its EPSS score."""
    fetch = sources.cve_database.get_package_advisories([package])
    scores = fetch_epss_scores(sources.epss_score_database, fetch.data)
    advisories = enrich_advisories_with_epss(fetch.data, scores.data).get(package.name, ())
    return SourceFetch(sorted(advisories, key=lambda cve: cve.id), fetch.status)


def package_meta(payload: object) -> PackageMeta | None:
    """Rebuild the `meta` object of changelog IQ's answer about one package.

    This is the trust boundary for the server's JSON: the repository status and source level must be known
    ones, every fact must have its type, and only an http(s) URL is kept, since it becomes a link in reports.
    A null fact stays unknown. Unknown keys are ignored so a newer server stays readable.

    Args:
        payload: The `meta` object of an `ok` item.

    Returns:
        The facts, or None when anything in them is malformed.
    """
    try:
        facts = mapping_of(mapping_of(payload)["repository"])
        status = RepositoryStatus(facts["status"])
        url = optional_text(facts.get("url"))
        if url is not None and urlsplit(url).scheme not in ("http", "https"):
            url = None
        if status is not RepositoryStatus.FOUND:
            return PackageMeta(status, url)

        archived, pushed_at = facts.get("archived"), optional_text(facts.get("pushed_at"))
        topics, level = facts.get("topics") or [], facts.get("source_level")
        if archived is not None and not isinstance(archived, bool):
            raise TypeError(f"archived is not a flag: {archived!r}")
        if not all(isinstance(topic, str) for topic in topics):
            raise TypeError(f"topics are not all text: {topics!r}")
        pushed = parse_iso_datetime(pushed_at)
        if pushed is not None and pushed.tzinfo is None:
            raise ValueError(f"pushed_at has no time zone: {pushed_at!r}")

        licenses = (optional_text(mapping_of(entry).get("spdx_id")) for entry in facts.get("licenses") or [])
        owner, _, name = urlsplit(url or "").path.strip("/").rpartition("/")
        repository = Repository(
            provider=optional_text(facts.get("provider")) or "unknown",
            name=name,
            owner=owner,
            description=optional_text(facts.get("description")),
            html_url=url,
            license=next((spdx for spdx in licenses if spdx), None),
            archived=archived,
            pushed_at=pushed_at,
            topics=list(topics),
        )
        return PackageMeta(status, url, repository, SourceLevel(level) if level is not None else None)
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        logger.debug("Ignoring a malformed repository answer from changelog IQ: %r", exc)
        return None


def prefetch_package_meta(
    ecosystem: str, names: Iterable[str], base_url: str, pool_size: int
) -> SourceFetch[dict[str, PackageMeta]]:
    """Ask changelog IQ what each package's source repository says about it, in bulk and for any host.

    Args:
        ecosystem: "npm" or "pypi".
        names: Canonical package names; the server normalises them the way the registry does.
        base_url: The changelog IQ API root.
        pool_size: Connections to keep open to changelog IQ; `Settings.http_pool_size`.

    Returns:
        Facts keyed by the name asked for. A name the server does not know is absent but not a failure; an
        answer that fails validation counts as one.
    """
    wanted = list(dict.fromkeys(names))
    if not wanted:
        return SourceFetch({})
    fetch = fetch_meta_batch(make_session(pool_size), ecosystem, wanted, base_url=base_url)
    answers: dict[str, PackageMeta] = {}
    unreadable = 0
    for name, item in fetch.data.items():
        if item.get("status") != "ok":
            continue
        if (meta := package_meta(item.get("meta"))) is None:
            unreadable += 1
        else:
            answers[name] = meta
    if not unreadable:
        return SourceFetch(answers, fetch.status, fetch.diagnostics)
    status = DataSourceStatus.PARTIAL if answers else DataSourceStatus.UNREACHABLE
    diagnostics = fetch.diagnostics.merge(FetchDiagnostics(failures=((DegradeReason.UNKNOWN, unreadable),)))
    return SourceFetch(answers, status, diagnostics)


def prefetch_remote_maintenance(
    ecosystem: str, names: Iterable[str], base_url: str, pool_size: int
) -> SourceFetch[dict[str, RemoteMaintenance]]:
    """Ask changelog IQ for the weekly maintenance verdict of each direct dependency.

    A package the server does not know (404), such as an internal one, is an answer and not a failure. An
    answer that fails validation is one, so the package stays unmeasured and the step reports it, rather
    than the scan trusting a payload it cannot read.

    Args:
        ecosystem: "npm" or "pypi".
        names: Canonical package names; the server normalises them the way the registry does.
        base_url: The changelog IQ API root.
        pool_size: Connections to keep open to changelog IQ; `Settings.http_pool_size`.

    Returns:
        Verdicts keyed by the name asked for; the status says how many names got a usable answer.
    """
    wanted = list(dict.fromkeys(names))
    if not wanted:
        return SourceFetch({})
    fetch = fetch_package_batch(make_session(pool_size), ecosystem, "maintenance", wanted, base_url=base_url)
    verdicts = {name: verdict for name, payload in fetch.data.items() if (verdict := remote_maintenance(payload))}
    unreadable = len(fetch.data) - len(verdicts)
    failures = dict(fetch.diagnostics.failures)
    answered = len(verdicts) + failures.pop(DegradeReason.NOT_FOUND, 0)
    if answered == len(wanted):
        status = DataSourceStatus.OK
    else:
        status = DataSourceStatus.PARTIAL if answered else DataSourceStatus.UNREACHABLE
    diagnostics = replace(fetch.diagnostics, failures=tuple(failures.items()))
    if unreadable:
        diagnostics = diagnostics.merge(FetchDiagnostics(failures=((DegradeReason.UNKNOWN, unreadable),)))
    return SourceFetch(verdicts, status, diagnostics)


def partition_git_hosted(deps: Iterable[Dependency], enabled: bool) -> tuple[list[Dependency], list[Dependency]]:
    """Split deps into (registry-resolvable, git/URL-hosted).

    Git/URL-hosted deps aren't on the registry, so fetching them crashes the scan; they're
    skipped like --ignore and reported at the end. When disabled (non-npm), all deps are
    treated as registry-resolvable.
    """
    registry: list[Dependency] = []
    git_hosted: list[Dependency] = []
    for dep in deps:
        is_git = enabled and is_git_hosted_source(dep.version_defined, dep.source)
        (git_hosted if is_git else registry).append(dep)
    return registry, git_hosted


def build_ignored_packages(
    git_hosted: list[Dependency],
    direct_descriptors: list[DependencyDescriptor],
    ignore_set: frozenset[str],
    unresolved: Iterable[Dependency] = (),
) -> list[IgnoredDependency]:
    """Build the ignored-dependencies report: git/URL-hosted and unresolved deps (auto-skipped) plus
    explicit --ignore deps. Deduplicated by canonical name; the first of these reasons wins on overlap.
    """
    ignored: dict[str, IgnoredDependency] = {}
    for deps, reason in ((git_hosted, IGNORE_REASON_NON_REGISTRY), (unresolved, IGNORE_REASON_UNRESOLVED)):
        for dep in deps:
            ignored.setdefault(
                dep.canonical_name,
                IgnoredDependency(name=dep.name, spec=dep.version_defined or dep.source or "", reason=reason),
            )
    for descriptor in direct_descriptors:
        if descriptor.canonical_name in ignore_set:
            ignored.setdefault(
                descriptor.canonical_name,
                IgnoredDependency(
                    name=descriptor.name,
                    spec=descriptor.version_constraint or "",
                    reason=IGNORE_REASON_IGNORE_FLAG,
                ),
            )
    return list(ignored.values())
