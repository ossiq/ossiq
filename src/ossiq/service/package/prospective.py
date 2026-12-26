"""Deep-dive of a package that is not installed yet: which release `add` or `check` would pick."""

from dataclasses import dataclass
from functools import cmp_to_key

from ossiq.adapters.api_interfaces import AbstractPackageRegistryApi
from ossiq.clients.client_changelogiq import fetch_package_batch
from ossiq.clients.common import make_session
from ossiq.domain.common import ConstraintType
from ossiq.domain.cve import CVE
from ossiq.domain.diagnostics import DataSourceStatus
from ossiq.domain.exceptions import PackageNotOnRegistry, UnknownPackageVersion
from ossiq.domain.naming import normalize_dist_name
from ossiq.domain.package import Package
from ossiq.domain.policy import Policy
from ossiq.domain.privacy import EgressService, PrivateNames
from ossiq.domain.project import ConstraintSource
from ossiq.domain.provenance import SourceLevel
from ossiq.domain.update_plan import RecommendationReason
from ossiq.domain.version import PackageVersion
from ossiq.messages import WARNING_ADVISORIES_NOT_CHECKED, WARNING_PRIVATE_NOT_CHECKED
from ossiq.risk.triage import is_exploitable
from ossiq.service.package.models import PackageDetailResult, PackageWarning
from ossiq.service.package.rules import (
    REGISTRY_LABELS,
    RULE_ADVISORIES_NOT_CHECKED,
    RULE_NOT_FOUND,
    RULE_PRIVATE_NOT_CHECKED,
    build_package_insight,
    evaluate_package_rules,
)
from ossiq.service.project.mirrors import with_served_routes
from ossiq.service.project.models import DependencyDescriptor
from ossiq.service.project.prefetch import (
    enrich_advisories_with_epss,
    fetch_epss_scores,
    prefetch_packages_info,
    prefetch_remote_maintenance,
)
from ossiq.service.project.provenance import compute_version_blocks, fetch_source_level, registry_policy
from ossiq.service.project.records import calculate_version_age_days
from ossiq.settings import Settings
from ossiq.solver import dependencies_solver
from ossiq.solver.version_matchers import cve_affects_version, is_version_range, version_satisfies_constraint
from ossiq.sources import project_sources
from ossiq.sources.core import AbstractProjectSources


def parse_package_spec(spec: str) -> tuple[str, str | None]:
    """Split `name@range` into its name and range, so a scoped `@scope/pkg@^2` keeps its leading `@`.

    Returns:
        The name, and the range, or None when the spec carries none.
    """
    at = spec.rfind("@")
    if at <= 0:
        return spec, None
    return spec[:at], spec[at + 1 :] or None


def newest_in_range(
    package_name: str, versions: list[PackageVersion], version_range: str, registry: AbstractPackageRegistryApi
) -> str:
    """The newest release `version_range` admits.

    Raises:
        UnknownPackageVersion: `version_range` is not a range (`latest` aside), or no release is inside it.
    """
    # Read as a range, a dist-tag such as `next` admits every stable release, so the prerelease it names is lost.
    if version_range != "latest" and not is_version_range(version_range, registry.package_registry):
        raise UnknownPackageVersion(
            f"'{version_range}' is not a version range",
            hint="Give a range such as ^2 or >=2,<3 (==2.31.0 for one PyPI release). Of the dist-tags, only "
            "latest is read.",
        )
    # shortcut: pre-releases never count, even one the range names; admit them when `check pkg@1.0.0-rc.1` is asked.
    admitted = [
        release.version
        for release in versions
        if not (release.is_prerelease or release.is_yanked or release.is_unpublished)
        and version_satisfies_constraint(release.version, version_range, registry.package_registry)
    ]
    if not admitted:
        raise UnknownPackageVersion(
            f"No release of {package_name} satisfies {version_range}",
            hint=f"Run the command with just '{package_name}' to see the latest release, or widen the range.",
        )
    return max(admitted, key=cmp_to_key(registry.compare_versions))


def not_found_detail(package_name: str, sources: AbstractProjectSources) -> PackageDetailResult:
    """The result for a name the registry does not have: one critical warning and nothing else to say."""
    registry = sources.packages_registry.package_registry
    message = (
        f"Not found on {REGISTRY_LABELS[registry]} — check the spelling; a private package needs its registry login"
    )
    return PackageDetailResult(
        records=[],
        transitive_cve_groups=[],
        project_name="",
        packages_registry=registry.value.lower(),
        warnings=[PackageWarning(rule_id=RULE_NOT_FOUND, message=message, severity="critical")],
        is_prospective=True,
        prospective_name=package_name,
    )


def remote_maintenance_state(
    package: Package, name: str, sources: AbstractProjectSources, settings: Settings, private: PrivateNames
) -> str | None:
    """changelog IQ's maintenance state for one package, or None when it is not asked or has no verdict.

    Asked under the scan's conditions: verdicts are on, there is no cutoff date, and the name is not held back
    from changelog IQ. A failed fetch is None too, which `check` reports as `unknown`.
    """
    if (
        not settings.stability
        or settings.cutoff_date is not None
        or private.holds_back(EgressService.CHANGELOG_IQ, name)
    ):
        return None
    ecosystem = sources.packages_registry.package_registry.value.lower()
    fetch = prefetch_remote_maintenance(ecosystem, [name], settings.changelogiq_api_url, settings.http_pool_size)
    verdict = fetch.data.get(name)
    return verdict.maintenance.state if verdict and verdict.maintenance else None


def remote_lookalike(
    name: str, sources: AbstractProjectSources, settings: Settings, private: PrivateNames
) -> str | None:
    """The popular package changelog IQ says `name` is easily mistaken for, or None.

    Not asked for a private name: that is its owner's own, never sent out, and only looks like a popular one
    by coincidence. A failed or malformed answer is None too, so the check is skipped without a notice.
    """
    if private.covers(name):
        return None
    ecosystem = sources.packages_registry.package_registry.value.lower()
    session = make_session(settings.http_pool_size)
    # No wait: an answer is never "being prepared" (an unknown name is `none` at once), so a 429 is a rate
    # limit, and the gate must not hang on a check it skips anyway.
    fetch = fetch_package_batch(
        session, ecosystem, "similar", [name], base_url=settings.changelogiq_api_url, budget=0.0
    )
    answer = fetch.data.get(name, {})
    matches = answer.get("matches")
    if answer.get("verdict") == "none" or not isinstance(matches, list) or not matches:
        return None
    best = matches[0].get("package") if isinstance(matches[0], dict) else None
    return best if isinstance(best, str) else None


@dataclass(frozen=True)
class SolvedRelease:
    """The solver's answer for one package chosen from scratch, and what it was judged against."""

    version: str | None
    """The pick, or None when the range, the installer's cap or a block leaves nothing."""
    constraint: str | None
    """The requested range joined with the installer's cap."""
    blocks: dict[str, tuple[str, ...]]
    """Why each refused release is refused: the supply-chain policy, plus any `extra_blocks`."""
    policy: Policy
    reason: RecommendationReason | None
    advisories: tuple[CVE, ...] = ()
    """Every advisory the package has; empty when it was not asked about."""
    advisories_status: DataSourceStatus = DataSourceStatus.OK


def solve_release(
    package: Package,
    sources: AbstractProjectSources,
    settings: Settings,
    private: PrivateNames,
    version_range: str | None = None,
    extra_blocks: dict[str, tuple[str, ...]] | None = None,
) -> SolvedRelease:
    """Ask the solver for the release of `package` to take, as if nothing of it were installed.

    Args:
        package: The package, already fetched.
        sources: The project's registry and resolution settings.
        settings: Carries the cooldown.
        private: The private names, so the source-level lookup skips what may not be sent out.
        version_range: A range the release must come from.
        extra_blocks: Releases to refuse beyond the policy's, each with why.
    """
    name = package.canonical_name or package.name
    # The user's supply-chain policy, applied to a package that is not installed yet: its releases are
    # judged like an installed package's would be, so the solver skips the ones the policy rules out.
    policy = registry_policy(sources.policy, sources.packages_registry.package_registry)
    source_levels: dict[str, SourceLevel] = {}
    if (
        policy.min_source is not None
        and not private.holds_back(EgressService.CHANGELOG_IQ, name)
        and (level := fetch_source_level(sources, name)) is not None
    ):
        source_levels[name] = level
    version_blocks = compute_version_blocks([name], sources.packages_registry, policy, source_levels)
    blocks = {**version_blocks.get(name, {}), **(extra_blocks or {})}

    # The package manager's own cap is the only constraint a package not yet declared has: past it,
    # `add` would hand the installer a version it refuses. A requested range joins it as one specifier set
    # (not `all_constraints`, which keeps only the specifiers the placeholder "0.0.0" satisfies). Caps exist
    # only for PyPI, where a comma joins specifiers.
    cap = sources.packages_manager.installer_caps().get(normalize_dist_name(name))
    constraint = ",".join(filter(None, (version_range, cap))) or None

    # "0.0.0" as installed version ensures solver always finds a recommendation.
    descriptor = DependencyDescriptor(
        name=name,
        canonical_name=name,
        version="0.0.0",
        is_optional=False,
        dependency_path=None,
        version_constraint=constraint,
        constraint_info=ConstraintSource(type=ConstraintType.DECLARED, source_file="", constraint_range=constraint),
        all_constraints=[],
    )
    advisories: tuple[CVE, ...] = ()
    status = DataSourceStatus.OK
    if not private.holds_back(EgressService.OSV, name):
        fetch = sources.cve_database.get_package_advisories([package])
        scores = fetch_epss_scores(sources.epss_score_database, fetch.data)
        advisories = tuple(enrich_advisories_with_epss(fetch.data, scores.data).get(package.name, ()))
        status = fetch.status

    # A release with no exploitable advisory is preferred; where there is none, only malware stays ruled out.
    exploitable = tuple(cve for cve in advisories if is_exploitable(cve))
    for ruled_out in (exploitable, tuple(cve for cve in advisories if cve.is_malware)):
        solver_output = dependencies_solver.solve_direct(
            [descriptor],
            sources.packages_registry,
            {},
            prereleases=sources.prereleases,
            # Choosing from scratch, a deprecated release is never the answer - unless the registry has
            # retired the whole package, where every release is deprecated and there is no clean one to
            # prefer. The package-level rule stops the add then, and a forced add gets the usual pick.
            allow_deprecated=package.is_deprecated,
            cooldown_period=settings.cooldown_period,
            release_cutoff=sources.release_cutoff,
            version_blocks={name: blocks} if blocks else {},
            cves_by_package={name: ruled_out},
        )
        if solver_output.recommendations:
            break
    version = solver_output.recommendations.get(name)
    # The solver is given "0.0.0" as the installed version, and a release equal to the installed one is
    # never filtered out - a real left-pad@0.0.0 slipped through a block that way. Nothing is installed
    # here, so a pick the policy ruled out means nothing clean was left.
    if version in blocks:
        version = None
    return SolvedRelease(version, constraint, blocks, policy, solver_output.reasons.get(name), advisories, status)


def fetch_prospective_detail(
    package_name: str,
    sources: AbstractProjectSources,
    settings: Settings,
    requested_version: str | None = None,
    version_range: str | None = None,
) -> PackageDetailResult:
    """Fetch health insights for a package not yet installed in the project.

    A name the registry does not have is a result, not an error: a critical `NOT_FOUND` warning on a
    detail with no insight, so every surface that reads the warnings stops on it.

    Args:
        package_name: The package being considered.
        sources: The project's registry, CVE database and resolution settings.
        settings: Cooldown and other scan settings. Pass `sources.settings`, which carries the cooldown the
            project's policy file set.
        requested_version: A release the user named explicitly; judged by the rules alongside the
            package itself.
        version_range: A range the release must come from (`^2`, `>=1,<2`). Its newest release stands in
            for "latest" throughout, so nothing outside the range is judged or recommended.

    Raises:
        UnknownPackageVersion: No release satisfies `version_range`.
    """
    try:
        # Through prefetch, so a 401 names the `.npmrc` line to fix, as a scan does.
        package = prefetch_packages_info(sources.packages_registry, [package_name]).data[package_name]
    except PackageNotOnRegistry:
        return not_found_detail(package_name, sources)
    versions = list(sources.packages_registry.package_versions(package_name))
    if version_range:
        package.latest_version = newest_in_range(package_name, versions, version_range, sources.packages_registry)

    pkg_canonical = package.canonical_name or package.name
    private = with_served_routes(sources.private_names, sources.packages_registry, [package_name])
    if not private.holds_back(EgressService.DOWNLOADS, pkg_canonical):
        # Separate HTTP call — only done for targeted info/add, not the full scan
        package.downloads_recent = sources.packages_registry.fetch_downloads_recent(package_name)
    if private.covers(pkg_canonical):
        package.package_url = None

    solved = solve_release(package, sources, settings, private, version_range)
    version_blocks, policy, constraint = solved.blocks, solved.policy, solved.constraint

    recommended_version = solved.version
    latest = package.latest_version
    in_constraint = constraint is None or (
        latest is not None and version_satisfies_constraint(latest, constraint, package.registry)
    )
    if recommended_version is None and in_constraint:
        recommended_version = latest
    prospective_reason = solved.reason
    recommended_age = calculate_version_age_days(versions, recommended_version) if recommended_version else None

    # With nothing clean left the recommendation falls back to the latest release, which is then the
    # blocked one - so judging it is what turns "the policy ruled everything out" into a stop.
    judged_version = requested_version or recommended_version
    policy_violations = version_blocks.get(judged_version, ()) if judged_version else ()
    cves = [cve for cve in solved.advisories if judged_version and cve_affects_version(cve, judged_version)]

    insight = build_package_insight(
        package=package,
        versions=versions,
        settings=settings,
        recommended_version=recommended_version,
        recommended_version_age_days=recommended_age,
        requested_version=requested_version,
        policy_violations=policy_violations,
        policy=policy,
        maintenance_state=remote_maintenance_state(package, pkg_canonical, sources, settings, private),
        lookalike_of=remote_lookalike(pkg_canonical, sources, settings, private),
        malware=tuple(sorted(cve.id for cve in cves if cve.is_malware)),
        malware_version=judged_version,
    )
    warnings = evaluate_package_rules(insight, settings, name=pkg_canonical, gate=sources.gate)
    if private.holds_back(EgressService.OSV, pkg_canonical):
        # No CVEs here means OSV was never asked, which an agent would otherwise read as clean.
        message = WARNING_PRIVATE_NOT_CHECKED.format(names=pkg_canonical)
        warnings.append(PackageWarning(rule_id=RULE_PRIVATE_NOT_CHECKED, message=message, severity="warning"))
    elif solved.advisories_status != DataSourceStatus.OK:
        message = WARNING_ADVISORIES_NOT_CHECKED
        warnings.append(PackageWarning(rule_id=RULE_ADVISORIES_NOT_CHECKED, message=message, severity="warning"))

    return PackageDetailResult(
        records=[],
        transitive_cve_groups=[],
        project_name="",
        packages_registry=sources.packages_registry.package_registry.value.lower(),
        insight=insight,
        warnings=warnings,
        is_prospective=True,
        prospective_name=pkg_canonical,
        prospective_cves=cves,
        prospective_package=package,
        prospective_reason=prospective_reason,
    )


def check_detail(settings: Settings, spec: str, project_path: str, registry_type: str | None) -> PackageDetailResult:
    """The detail `ossiq check` and the `ossiq_check` tool judge: one package, read without scanning the project.

    Args:
        settings: The run's settings.
        spec: The package as `name` or `name@range`.
        project_path: The project whose registry login, policy and `.ossiq.yaml` apply.
        registry_type: `npm` or `pypi` to pick the registry; None takes the project's.

    Raises:
        UnknownPackageVersion: No release satisfies the range.
    """
    name, version_range = parse_package_spec(spec)
    sources = project_sources.build_project_sources(
        settings,
        project_path,
        production=False,
        allow_prerelease=False,
        allow_prerelease_packages=(),
        registry_type=registry_type,
    )
    with sources:
        return fetch_prospective_detail(name, sources, sources.settings, version_range=version_range)
