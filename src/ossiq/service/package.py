"""
Data models and service functions for the single-package deep-dive (info/add commands).
"""

import json
from dataclasses import dataclass, field
from functools import cache, cmp_to_key
from importlib.resources import files

from ossiq.adapters.api_interfaces import AbstractPackageRegistryApi
from ossiq.adapters.detectors import is_github_url
from ossiq.domain.common import (
    END_OF_LIFE_STATUSES,
    ConstraintType,
    ProjectPackagesRegistry,
    RegistryStatus,
    normalize_dist_name,
)
from ossiq.domain.cve import CVE
from ossiq.domain.exceptions import PackageNotOnRegistry, UnknownPackageVersion
from ossiq.domain.package import Package
from ossiq.domain.policy import Policy, PolicyRule
from ossiq.domain.privacy import EgressService, PrivateNames
from ossiq.domain.project import ConstraintSource
from ossiq.domain.provenance import SourceLevel
from ossiq.domain.update_plan import RecommendationReason
from ossiq.domain.version import PackageVersion
from ossiq.messages import WARNING_PRIVATE_NOT_CHECKED
from ossiq.risk.lookalike import lookalike
from ossiq.risk.maintenance import MaintenanceState
from ossiq.service.project.mirrors import with_served_routes
from ossiq.service.project.models import DependencyDescriptor, ScanRecord, ScanResult
from ossiq.service.project.prefetch import prefetch_packages_info, prefetch_remote_maintenance
from ossiq.service.project.provenance import compute_version_blocks, fetch_source_level, registry_policy
from ossiq.service.project.recommendations import apply_recommendations, clamp_recommendations
from ossiq.service.project.records import calculate_version_age_days
from ossiq.settings import Settings
from ossiq.solver import dependencies_solver
from ossiq.solver.version_matchers import version_satisfies_constraint
from ossiq.sources.core import AbstractProjectSources

RULE_SINGLE_VERSION = "SINGLE_VERSION"
RULE_SINGLE_MAINTAINER = "SINGLE_MAINTAINER"
RULE_COOLDOWN_PERIOD = "COOLDOWN_PERIOD"
RULE_PACKAGE_DEPRECATED = "PACKAGE_DEPRECATED"
RULE_PACKAGE_QUARANTINED = "PACKAGE_QUARANTINED"
RULE_VERSION_DEPRECATED = "VERSION_DEPRECATED"
RULE_POLICY_VIOLATION = "POLICY_VIOLATION"
RULE_PRIVATE_NOT_CHECKED = "PRIVATE_NOT_CHECKED"
RULE_NOT_FOUND = "NOT_FOUND"
RULE_LOOKALIKE = "LOOKALIKE"
RULE_MAINTENANCE_DEPRECATED = "MAINTENANCE_DEPRECATED"
RULE_MAINTENANCE_ABANDONED = "MAINTENANCE_ABANDONED"
RULE_MAINTENANCE_WINDING_DOWN = "MAINTENANCE_WINDING_DOWN"

# changelog IQ's verdict is a probability, so only `deprecated` stops an add: a quiet but stable library
# can read as abandoned.
MAINTENANCE_RULES: dict[str, tuple[str, str, str]] = {
    MaintenanceState.DEPRECATED: (RULE_MAINTENANCE_DEPRECATED, "critical", "its upstream project is deprecated"),
    MaintenanceState.ABANDONED: (RULE_MAINTENANCE_ABANDONED, "warning", "its upstream project looks abandoned"),
    MaintenanceState.WINDING_DOWN: (RULE_MAINTENANCE_WINDING_DOWN, "warning", "its upstream activity is winding down"),
}

REGISTRY_LABELS: dict[ProjectPackagesRegistry, str] = {
    ProjectPackagesRegistry.NPM: "npm",
    ProjectPackagesRegistry.PYPI: "PyPI",
}


def registry_status_note(
    status: RegistryStatus | None,
    registry: ProjectPackagesRegistry | None,
    message: str | None,
) -> str | None:
    """One phrase for a registry's verdict on a package, shared by every surface that states it.

    Args:
        status: The registry's verdict, or None when it gave none.
        registry: Which registry said it; named in the phrase.
        message: The maintainer's note (npm) or the index's reason (PEP 792), quoted when present.

    Returns:
        E.g. `deprecated on npm: "use String.prototype.padStart()"` or `archived on PyPI`. None for
        an active package or no verdict, where there is nothing to state.
    """
    if status is None or status == RegistryStatus.ACTIVE:
        return None
    where = f" on {REGISTRY_LABELS[registry]}" if registry in REGISTRY_LABELS else ""
    note = f"{status.value}{where}"
    return f'{note}: "{message}"' if message else note


@dataclass
class TransitiveCVEGroup:
    name: str
    version: str
    cves: list[CVE]


@dataclass(frozen=True)
class PackageWarning:
    """A warning produced by the package rule evaluator."""

    rule_id: str
    message: str
    severity: str  # "warning" | "critical"


@dataclass
class PackageInsight:
    """Health metrics computed for the info/add command flow."""

    versions_count: int
    maintainers_count: int | None
    downloads_recent: int | None
    latest_version: str | None
    latest_version_age_days: int | None
    recommended_version: str | None
    recommended_version_age_days: int | None
    cooldown_days_remaining: int | None
    # The registry's verdict on the whole package, kept here so the rules stay pure over the insight.
    registry: ProjectPackagesRegistry | None = None
    registry_status: RegistryStatus | None = None
    deprecation_message: str | None = None
    # The release the caller asked for, when it asked for one that exists.
    requested_release: PackageVersion | None = None
    # Why the release being judged (the one asked for, else the recommendation) breaks the supply-chain
    # policy in .ossiq.yaml; empty when it passes or no policy is set.
    policy_violations: tuple[str, ...] = ()
    policy_checked_version: str | None = None
    # changelog IQ's maintenance state (a `MaintenanceState` value) for the package's upstream repository.
    maintenance_state: str | None = None
    # The popular package this name is easily mistaken for.
    lookalike_of: str | None = None


@dataclass
class PackageDetailResult:
    """Result passed to the info/add renderer."""

    records: list[ScanRecord]
    transitive_cve_groups: list[TransitiveCVEGroup]
    project_name: str
    packages_registry: str
    insight: PackageInsight | None = None
    warnings: list[PackageWarning] = field(default_factory=list)
    is_prospective: bool = False
    prospective_name: str | None = None
    prospective_cves: list[CVE] = field(default_factory=list)
    prospective_package: Package | None = None
    prospective_reason: RecommendationReason | None = None


def build_package_insight(
    package: Package,
    versions: list[PackageVersion],
    settings: Settings,
    recommended_version: str | None = None,
    recommended_version_age_days: int | None = None,
    requested_version: str | None = None,
    policy_violations: tuple[str, ...] = (),
    policy: Policy | None = None,
    maintenance_state: str | None = None,
    lookalike_of: str | None = None,
) -> PackageInsight:
    """Compute health metrics from a package's metadata and full version list.

    `requested_version` is the release the user named (`add pkg --version X`); it is looked up so
    the rules can judge that release rather than only the package. `policy_violations` are the
    supply-chain rules the judged release (that one, else the recommendation) breaks.
    """
    non_prerelease = [v for v in versions if not v.is_prerelease]
    versions_count = len(non_prerelease)

    latest_version_age_days = (
        calculate_version_age_days(versions, package.latest_version) if package.latest_version else None
    )

    cooldown_days_remaining = None
    waived = policy is not None and policy.waives(PolicyRule.COOLDOWN, package.name, package.latest_version or "")
    if not waived and latest_version_age_days is not None and latest_version_age_days < settings.cooldown_period:
        cooldown_days_remaining = settings.cooldown_period - latest_version_age_days

    return PackageInsight(
        versions_count=versions_count,
        maintainers_count=package.maintainers_count,
        downloads_recent=package.downloads_recent,
        latest_version=package.latest_version,
        latest_version_age_days=latest_version_age_days,
        recommended_version=recommended_version,
        recommended_version_age_days=recommended_version_age_days,
        cooldown_days_remaining=cooldown_days_remaining,
        registry=package.registry,
        registry_status=package.registry_status,
        deprecation_message=package.deprecation_message,
        requested_release=next((v for v in versions if v.version == requested_version), None)
        if requested_version
        else None,
        policy_violations=policy_violations,
        policy_checked_version=requested_version or recommended_version,
        maintenance_state=maintenance_state,
        lookalike_of=lookalike_of,
    )


def evaluate_package_rules(insight: PackageInsight, settings: Settings) -> list[PackageWarning]:
    """Evaluate package health rules and return a list of warnings."""
    warnings: list[PackageWarning] = []

    # A registry retiring a package is an explicit signal to look elsewhere, so these are critical
    # (they stop `add` unless forced) and come first. The note names which registry said it and why.
    note = registry_status_note(insight.registry_status, insight.registry, insight.deprecation_message)
    package_retired = False
    if note and insight.registry_status in END_OF_LIFE_STATUSES:
        package_retired = True
        warnings.append(
            PackageWarning(
                rule_id=RULE_PACKAGE_DEPRECATED,
                message=f"{note[:1].upper()}{note[1:]} — look for an alternative",
                severity="critical",
            )
        )
    elif note and insight.registry_status == RegistryStatus.QUARANTINED:
        warnings.append(
            PackageWarning(
                rule_id=RULE_PACKAGE_QUARANTINED,
                message=f"{note[:1].upper()}{note[1:]} — the registry flags it as unsafe, do not install it",
                severity="critical",
            )
        )

    # Redundant once the whole package is retired: every release of it is then covered already.
    release = insight.requested_release
    if release is not None and release.is_deprecated and not package_retired:
        where = f" on {REGISTRY_LABELS[insight.registry]}" if insight.registry in REGISTRY_LABELS else ""
        reason = f': "{release.deprecation_message}"' if release.deprecation_message else ""
        use_instead = (
            f" — use {insight.recommended_version} instead"
            if insight.recommended_version and insight.recommended_version != release.version
            else ""
        )
        warnings.append(
            PackageWarning(
                rule_id=RULE_VERSION_DEPRECATED,
                message=f"Version {release.version} is deprecated{where}{reason}{use_instead}",
                severity="critical",
            )
        )

    # The user's own rule, so it stops an add like the registry's verdicts do. One warning however many
    # rules the release breaks, so the rule id appears once in the agent's `warnings` list.
    if insight.policy_violations:
        warnings.append(
            PackageWarning(
                rule_id=RULE_POLICY_VIOLATION,
                message=(
                    f"Version {insight.policy_checked_version} breaks your supply-chain policy: "
                    f"{'; '.join(insight.policy_violations)}"
                ),
                severity="critical",
            )
        )

    # A retired package is already stopped above; its upstream verdict would only repeat that.
    maintenance_rule = MAINTENANCE_RULES.get(insight.maintenance_state or "")
    if maintenance_rule and not package_retired:
        rule_id, severity, reason = maintenance_rule
        warnings.append(
            PackageWarning(rule_id=rule_id, message=f"Maintenance: {reason} (changelog IQ)", severity=severity)
        )

    if insight.lookalike_of:
        warnings.append(
            PackageWarning(
                rule_id=RULE_LOOKALIKE,
                message=f"Name is close to the popular package '{insight.lookalike_of}' — check it is the one you mean",
                severity="warning",
            )
        )

    if insight.versions_count == 1:
        warnings.append(
            PackageWarning(
                rule_id=RULE_SINGLE_VERSION,
                message="Only one version published — possible typosquatting risk",
                severity="critical",
            )
        )

    if insight.maintainers_count is not None and insight.maintainers_count == 1:
        warnings.append(
            PackageWarning(
                rule_id=RULE_SINGLE_MAINTAINER,
                message="Single maintainer — bus factor risk (package depends on one person)",
                severity="warning",
            )
        )

    if insight.cooldown_days_remaining and insight.cooldown_days_remaining > 0:
        remaining = insight.cooldown_days_remaining
        msg = f"Latest version is new — {remaining} days until {settings.cooldown_period}-day cooldown expires"
        warnings.append(PackageWarning(rule_id=RULE_COOLDOWN_PERIOD, message=msg, severity="warning"))

    return warnings


def parse_package_spec(spec: str) -> tuple[str, str | None]:
    """Split `name@range` into its name and range, so a scoped `@scope/pkg@^2` keeps its leading `@`.

    Returns:
        The name, and the range, or None when the spec carries none.
    """
    at = spec.rfind("@")
    if at <= 0:
        return spec, None
    return spec[:at], spec[at + 1 :] or None


@cache
def popular_names(registry: ProjectPackagesRegistry) -> tuple[str, ...]:
    """The most downloaded package names of a registry, most popular first; `qa/refresh_popular.py` rewrites them."""
    text = files("ossiq.data").joinpath(f"popular_{registry.value.lower()}.json").read_text(encoding="utf-8")
    return tuple(json.loads(text))


def newest_in_range(
    package_name: str, versions: list[PackageVersion], version_range: str, registry: AbstractPackageRegistryApi
) -> str:
    """The newest release `version_range` admits.

    Raises:
        UnknownPackageVersion: No release is inside the range.
    """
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

    Asked under the scan's conditions: the API is on, the repository is on GitHub, and the name is not
    held back from changelog IQ. A failed fetch is None too, which `check` reports as `unknown`.
    """
    if (
        not settings.stability
        or settings.measures_locally()
        or not is_github_url(package.repo_url or "")
        or private.holds_back(EgressService.CHANGELOG_IQ, name)
    ):
        return None
    ecosystem = sources.packages_registry.package_registry.value.lower()
    fetch = prefetch_remote_maintenance(ecosystem, [name], settings.changelogiq_api_url, settings.http_pool_size)
    verdict = fetch.data.get(name)
    return verdict.maintenance.state if verdict and verdict.maintenance else None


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

    # The user's supply-chain policy, applied to a package that is not installed yet: its releases are
    # judged like an installed package's would be, so the solver skips the ones the policy rules out.
    policy = registry_policy(sources.policy, sources.packages_registry.package_registry)
    source_levels: dict[str, SourceLevel] = {}
    if (
        policy.min_source is not None
        and not private.holds_back(EgressService.GITHUB, pkg_canonical)
        and (level := fetch_source_level(sources, package.repo_url)) is not None
    ):
        source_levels[pkg_canonical] = level
    version_blocks = compute_version_blocks([pkg_canonical], sources.packages_registry, policy, source_levels)

    cves: list[CVE] = []
    if package.latest_version and not private.holds_back(EgressService.OSV, pkg_canonical):
        cve_map = sources.cve_database.get_cves_batch([(package, package.latest_version)]).data
        cves = list(cve_map.get((package.name, package.latest_version), set()))

    # The package manager's own cap is the only constraint a package not yet declared has: past it,
    # `add` would hand the installer a version it refuses. A requested range joins it as one specifier set
    # (not `all_constraints`, which keeps only the specifiers the placeholder "0.0.0" satisfies). Caps exist
    # only for PyPI, where a comma joins specifiers.
    cap = sources.packages_manager.installer_caps().get(normalize_dist_name(pkg_canonical))
    constraint = ",".join(filter(None, (version_range, cap))) or None

    # Run solver to get proper recommendation + full rationale.
    # "0.0.0" as installed version ensures solver always finds a recommendation.
    descriptor = DependencyDescriptor(
        name=pkg_canonical,
        canonical_name=pkg_canonical,
        version="0.0.0",
        is_optional=False,
        dependency_path=None,
        version_constraint=constraint,
        constraint_info=ConstraintSource(type=ConstraintType.DECLARED, source_file="", constraint_range=constraint),
        all_constraints=[],
    )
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
        version_blocks=version_blocks,
    )
    recommended_version = solver_output.recommendations.get(pkg_canonical)
    # The solver is given "0.0.0" as the installed version, and a release equal to the installed one is
    # never filtered out - a real left-pad@0.0.0 slipped through a block that way. Nothing is installed
    # here, so a pick the policy ruled out means nothing clean was left.
    if recommended_version in version_blocks.get(pkg_canonical, {}):
        recommended_version = None
    latest = package.latest_version
    in_constraint = constraint is None or (
        latest is not None and version_satisfies_constraint(latest, constraint, package.registry)
    )
    if recommended_version is None and in_constraint:
        recommended_version = latest
    prospective_reason = solver_output.reasons.get(pkg_canonical)
    recommended_age = calculate_version_age_days(versions, recommended_version) if recommended_version else None

    # With nothing clean left the recommendation falls back to the latest release, which is then the
    # blocked one - so judging it is what turns "the policy ruled everything out" into a stop.
    judged_version = requested_version or recommended_version
    policy_violations = version_blocks.get(pkg_canonical, {}).get(judged_version, ()) if judged_version else ()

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
        # A private name is its owner's own; it only looks like a popular one by coincidence.
        lookalike_of=None
        if private.covers(pkg_canonical)
        else lookalike(pkg_canonical, popular_names(sources.packages_registry.package_registry)),
    )
    warnings = evaluate_package_rules(insight, settings)
    if private.holds_back(EgressService.OSV, pkg_canonical):
        # No CVEs here means OSV was never asked, which an agent would otherwise read as clean.
        message = WARNING_PRIVATE_NOT_CHECKED.format(names=pkg_canonical)
        warnings.append(PackageWarning(rule_id=RULE_PRIVATE_NOT_CHECKED, message=message, severity="warning"))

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


SEVERITY_ORDER: dict[str, int] = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def matches(record: ScanRecord, package_name: str) -> bool:
    """Case-insensitive exact match on dependency_name or package_name (canonical)."""
    needle = package_name.lower()
    return (
        record.dependency_name is not None and record.dependency_name.lower() == needle
    ) or record.package_name.lower() == needle


def collect_transitive_cve_groups(scan_result: ScanResult, package_name: str) -> list[TransitiveCVEGroup]:
    """
    Find all transitive packages downstream of `package_name`
    (i.e. `package_name` appears in their dependency_path) and have CVEs.
    Group by (name, version), sort by worst CVE severity.
    """
    acc: dict[str, TransitiveCVEGroup] = {}
    needle = package_name.lower()

    for record in scan_result.transitive_packages:
        if not record.cve:
            continue
        path = record.dependency_path or []
        if any(p.lower() == needle for p in path):
            key = f"{record.package_name}@{record.installed_version}"
            if key not in acc:
                acc[key] = TransitiveCVEGroup(
                    name=record.package_name,
                    version=record.installed_version,
                    cves=list(record.cve),
                )

    def worst_severity(group: TransitiveCVEGroup) -> int:
        return min(SEVERITY_ORDER.get(c.severity, 99) for c in group.cves)

    return sorted(acc.values(), key=worst_severity)


def build_installed_detail(
    matched: list[ScanRecord],
    scan_result: ScanResult,
    package_name: str,
    sources: AbstractProjectSources,
    settings: Settings,
    requested_version: str | None = None,
) -> PackageDetailResult:
    """Build a PackageDetailResult for a package already installed in the project.

    Lives here rather than in `commands/info.py` because both front doors need it: the CLI's
    `info`/`update-context` and the MCP server's `ossiq_evaluate_dependency`/
    `ossiq_evaluate_update_context`. A front door importing from another front door is what
    Architecture rule 6 forbids.
    """
    record = matched[0]
    canonical_name = record.package_name

    # Transitive records are solved with skip_current=True during the scan, so an up-to-date one
    # never gets recommended_version set and `info`'s [03]/[07] blocks would render blank. Solving
    # those here fills the display gap; the registry cache is warm, so no extra HTTP calls.
    #
    # Deliberately transitive-only, and deliberately without apply_update_strategy. Every record
    # with no recommendation used to land here, direct ones included - and be re-run through the
    # whole selector with degraded inputs: a versions_since built from unfiltered
    # package_versions() (prereleases and all, unlike prefetch_versions_since), no
    # transitive_by_name, no installed_names, no validator and no engine context. So `ossiq info`
    # could report a different recommendation from `ossiq status` for the same package, and could
    # surface a prerelease, and could resurrect a recommendation the selector had deliberately
    # withheld. The scan's verdict for a direct record is the verdict; this function does not
    # re-decide it. (The strategy is direct-dependencies-only in v1 anyway - see
    # ScanRecord.strategy_selection - so running it over transitive records was out of scope too.)
    transitive_names = {r.package_name for r in scan_result.transitive_packages}
    needs_solve = [
        r
        for r in matched
        if r.recommended_version is None and r.dependency_path is not None and r.package_name in transitive_names
    ]
    if needs_solve:
        solo_output = dependencies_solver.solve_transitive(
            needs_solve,
            sources.packages_registry,
            scan_result.engine_context.versions,
            prereleases=sources.prereleases,
            cooldown_period=settings.cooldown_period,
            release_cutoff=sources.release_cutoff,
        )
        # registry/engine_context/project_declares_esm so the compatibility cluster is written by
        # the same single writer (target_facts.annotate_target_facts) the scan uses, on the same
        # evidence, instead of being left stale.
        apply_recommendations(
            needs_solve,
            solo_output,
            skip_current=False,
            registry=sources.packages_registry,
            project_declares_esm=scan_result.declares_esm,
            engine_context=scan_result.engine_context,
        )
        clamp_recommendations(
            needs_solve,
            sources.packages_registry,
            prereleases=sources.prereleases,
            cooldown_period=settings.cooldown_period,
            release_cutoff=sources.release_cutoff,
        )

    # These fetches hit the already-warm in-process cache — no extra HTTP round-trips.
    package = sources.packages_registry.package_info(canonical_name)
    versions = list(sources.packages_registry.package_versions(canonical_name))
    if not sources.private_names.holds_back(EgressService.DOWNLOADS, canonical_name):
        package.downloads_recent = sources.packages_registry.fetch_downloads_recent(canonical_name)
    if sources.private_names.covers(canonical_name):
        package.package_url = None

    rec_version = record.recommended_version
    rec_age = record.recommended_version_reason.age_days if record.recommended_version_reason else None

    insight = build_package_insight(
        package=package,
        versions=versions,
        settings=settings,
        recommended_version=rec_version,
        recommended_version_age_days=rec_age,
        requested_version=requested_version,
        policy=registry_policy(sources.policy, sources.packages_registry.package_registry),
        # The scan's own verdict, so `info` and `status` agree and nothing is fetched again.
        maintenance_state=record.maintenance.state if record.maintenance else None,
    )
    warnings = evaluate_package_rules(insight, settings)

    return PackageDetailResult(
        records=matched,
        transitive_cve_groups=collect_transitive_cve_groups(scan_result, package_name),
        project_name=scan_result.project_name,
        packages_registry=scan_result.packages_registry,
        insight=insight,
        warnings=warnings,
    )
