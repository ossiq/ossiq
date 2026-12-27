"""Deep-dive of a package the project already has installed."""

from itertools import chain

from ossiq.domain.diagnostics import DataSourceStatus, ScanStep
from ossiq.domain.privacy import EgressService
from ossiq.domain.project import Project
from ossiq.service.package.models import PackageDetailResult, TransitiveCVEGroup
from ossiq.service.package.rules import build_package_insight, evaluate_package_rules, unchecked_advisories
from ossiq.service.project.models import ScanRecord, ScanResult
from ossiq.service.project.prefetch import fetch_package_advisories
from ossiq.service.project.provenance import compute_version_blocks, registry_policy
from ossiq.service.project.recommendations import apply_recommendations, clamp_recommendations
from ossiq.settings import Settings
from ossiq.solver import dependencies_solver
from ossiq.solver.version_matchers import cve_affects_version
from ossiq.sources.core import AbstractProjectSources
from ossiq.tree.walker import DependencyWalker

SEVERITY_ORDER: dict[str, int] = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def matches(record: ScanRecord, package_name: str) -> bool:
    """Case-insensitive exact match on dependency_name or package_name (canonical)."""
    needle = package_name.lower()
    return (
        record.dependency_name is not None and record.dependency_name.lower() == needle
    ) or record.package_name.lower() == needle


def is_installed(project: Project, package_name: str) -> bool:
    """Whether the project's lockfile installs `package_name`, without scanning it.

    Walks the same set `installed_package_names` does (dev and optional roots, enabled extras), so it is
    wider than the scan records: a false answer means the scan could not have matched the name either.

    Args:
        project: The project as its package manager read it.
        package_name: Matched by alias or canonical name, case-insensitively, as `matches` does.
    """
    needle = package_name.lower()
    walker = DependencyWalker(project.dependency_tree)
    roots = walker.direct_dependencies(include_optional_roots=True)
    walked = (node for node, _ in walker.walk_all_paths(include_optional_roots=True, include_enabled_extras=True))
    nodes = chain(roots, walked)
    return any(needle in (node.name.lower(), node.canonical_name.lower()) for node in nodes)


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
    # The scan's verdict, not the config's: only the scan knows which index served a package, and which mirror
    # serves public ones.
    shared_with = sources.private_names.shared_with
    if not record.is_private or EgressService.DOWNLOADS in shared_with:
        package.downloads_recent = sources.packages_registry.fetch_downloads_recent(canonical_name)
    if record.is_private:
        package.package_url = None

    rec_version = record.recommended_version
    rec_age = record.recommended_version_reason.age_days if record.recommended_version_reason else None

    held_back = record.is_private and EgressService.OSV not in shared_with
    answered = scan_result.data_completeness.status_for(ScanStep.VULNERABILITIES) == DataSourceStatus.OK
    # The scan asks for every advisory only where a newer release exists; an asked-for version can be any.
    if requested_version and not record.package_advisories and not held_back:
        fetch = fetch_package_advisories(sources, package)
        record.package_advisories = fetch.data
        answered = answered and fetch.status == DataSourceStatus.OK
    unchecked = unchecked_advisories(canonical_name, held_back=held_back, answered=answered)
    judged_version = requested_version or rec_version or record.installed_version
    malware = sorted(
        cve.id for cve in record.known_advisories if cve.is_malware and cve_affects_version(cve, judged_version)
    )

    policy = registry_policy(sources.policy, sources.packages_registry.package_registry)
    level = record.provenance.source_level if record.provenance else None
    policy_blocks = compute_version_blocks(
        [canonical_name], sources.packages_registry, policy, {canonical_name: level} if level else {}
    ).get(canonical_name, {})

    insight = build_package_insight(
        package=package,
        versions=versions,
        settings=settings,
        recommended_version=rec_version,
        recommended_version_age_days=rec_age,
        requested_version=requested_version,
        policy=policy,
        # Only an asked-for version is judged here: `status` already flags the installed one.
        policy_violations=policy_blocks.get(requested_version, ()) if requested_version else (),
        # The scan's own verdict, so `info` and `status` agree and nothing is fetched again.
        maintenance_state=record.maintenance.state if record.maintenance else None,
        malware=tuple(malware),
        malware_version=judged_version,
    )
    warnings = evaluate_package_rules(insight, settings, name=canonical_name, gate=sources.gate)

    return PackageDetailResult(
        records=matched,
        transitive_cve_groups=collect_transitive_cve_groups(scan_result, package_name),
        project_name=scan_result.project_name,
        packages_registry=scan_result.packages_registry,
        insight=insight,
        warnings=[*warnings, *unchecked],
        policy_blocks=policy_blocks,
        advisories_checked=not unchecked,
    )
