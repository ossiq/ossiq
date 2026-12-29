"""Assemble an UpdatePlan from a solver-enriched scan."""

from __future__ import annotations

import dataclasses
from collections import Counter
from collections.abc import Callable, Mapping
from datetime import datetime
from pathlib import Path

from ossiq.domain.common import CapReach, ProjectPackagesRegistry
from ossiq.domain.naming import normalize_dist_name
from ossiq.domain.policy import Policy
from ossiq.domain.update_plan import UpdatePlan
from ossiq.domain.version import PeerDependency
from ossiq.service.completeness import check_security_data_complete
from ossiq.service.install_passes import assign_install_passes
from ossiq.service.project.models import ScanResult
from ossiq.service.project.provenance import registry_policy
from ossiq.service.project.scan import ScanProgress, scan
from ossiq.service.update.entries import entry_from_record, transitive_entries_for
from ossiq.service.update.holds import (
    hold_for_cooldown,
    hold_for_widening,
    is_held_for_cooldown,
    is_held_for_widening,
    peer_holds,
    policy_holds,
    split_user_override_holds,
)
from ossiq.service.update.models import PlanOptions
from ossiq.service.update.open_cves import open_cves
from ossiq.service.update.overrides import apply_forced_overrides
from ossiq.settings import Settings
from ossiq.sources import project_sources
from ossiq.sources.project_config import load_upgrade_config
from ossiq.sources.project_sources import ProjectSources
from ossiq.strategy.overrides import StrategyPlan
from ossiq.strategy.pyramid import DEFAULT_STRATEGY, UpdateStrategy
from ossiq.timeutil import parse_iso_datetime


def build_update_plan(
    scan_result: ScanResult,
    package_manager_name: str,
    pin_all: bool = False,
    cooldown_period: int = 0,
    strategy: StrategyPlan | None = None,
    forced_overrides: dict[str, str] | None = None,
    rewrite_versions: bool = False,
    peers_of: Callable[[str, str], Mapping[str, PeerDependency]] | None = None,
    enforces_cooldown_on_install: bool = False,
    policy: Policy | None = None,
    past_cutoff: Callable[[str, str], datetime | None] | None = None,
    cap_reach: CapReach = CapReach.LINE,
) -> UpdatePlan:
    """Build an UpdatePlan from the scan's solver recommendations that differ from the installed versions.

    Withheld packages are listed on the plan (held_for_cooldown, held_for_widening,
    held_by_user_overrides, held_by_peers) so it can name what it skipped and why. Which packages carry a
    recommendation was decided upstream by `service.project.strategy.apply.apply_update_strategy`; this
    function filters only by widening authorization and cooldown.

    Args:
        scan_result: The scan, already enriched with solver recommendations.
        package_manager_name: The package manager that will apply the plan.
        pin_all: Carried onto the plan unchanged.
        cooldown_period: Days a target version must age before it is applied. Younger recommendations
            go to held_for_cooldown unless they fix a CVE, and so do direct records that
            `apply_update_strategy` left blank for the same reason (rebuilt by
            cooldown_entry_from_record).
        strategy: The tier in force, plus per-package tiers. Defaults to DEFAULT_STRATEGY.
        forced_overrides: {package: version} from --override. Replaces any solver recommendation for
            that package, bypassing the strategy and the cooldown; packages absent from the dependency
            tree go to unknown_override_packages.
        rewrite_versions: --rewrite-versions; lets `==x.y.z` pins through the widening hold (see
            is_held_for_widening).
        peers_of: npm only. Looks up the peers a published release declares. With it, entries are
            spread over the install passes that keep every peer range satisfiable mid-install (see
            assign_install_passes); without it the plan is one pass.
        enforces_cooldown_on_install: The package manager's capability flag, carried onto the plan for
            the renderers.
        policy: The project's policy, with exception names in the registry's spelling. A release it
            waives the cooldown for is never held for it.
        past_cutoff: Looks up (package, version) and returns its publish instant when the package
            manager's release cutoff refuses it; marks forced entries the package manager must exempt.
        cap_reach: How far a widened range's cap rises; carried onto the plan for the writers.
    """
    plan = strategy or StrategyPlan(default=DEFAULT_STRATEGY)
    direct_records = scan_result.production_packages + scan_result.optional_packages
    all_records = direct_records + scan_result.transitive_packages
    installed_versions = {r.package_name: r.installed_version for r in all_records}
    direct = [
        entry_from_record(r, is_direct=True)
        for r in direct_records
        if r.recommended_version and r.recommended_version != r.installed_version
    ]

    available_at_higher_tier: Counter[UpdateStrategy] = Counter(
        r.strategy_selection.available_at
        for r in direct_records
        if r.strategy_selection is not None and r.strategy_selection.available_at is not None
    )

    forced_names = set(forced_overrides or {})
    unheld, _, _ = split_user_override_holds(scan_result, direct_records, direct, [], forced_names)
    moving = {
        e.identity
        for e in unheld
        if {e.identity, e.package_name} & forced_names
        or not (
            is_held_for_widening(e, plan.for_package(e.package_name), rewrite_versions=rewrite_versions)
            or is_held_for_cooldown(e, cooldown_period, policy)
        )
    }
    transitive = transitive_entries_for(scan_result, direct_records, moving)
    direct, transitive, user_holds = split_user_override_holds(
        scan_result, direct_records, direct, transitive, forced_names
    )
    direct, transitive, unknown_overrides = apply_forced_overrides(
        scan_result, direct_records, direct, transitive, forced_overrides, past_cutoff
    )
    # Widening before cooldown: widening entries never reach the writers, so one must not also be counted
    # as held for cooldown.
    direct, transitive, widening = hold_for_widening(direct, transitive, plan, rewrite_versions)
    direct, transitive, held = hold_for_cooldown(
        direct, transitive, direct_records, forced_names, cooldown_period, policy
    )

    update_plan = UpdatePlan(
        project_name=scan_result.project_name,
        project_path=scan_result.project_path,
        registry_type=scan_result.packages_registry,
        package_manager_name=package_manager_name,
        direct_entries=direct,
        transitive_entries=transitive,
        pin_all=pin_all,
        cap_reach=cap_reach,
        installed_versions=installed_versions,
        held_for_cooldown=held,
        cooldown_period=cooldown_period,
        enforces_cooldown_on_install=enforces_cooldown_on_install,
        unknown_override_packages=tuple(unknown_overrides),
        held_for_widening=widening,
        strategy=plan.default,
        strategy_overrides=dict(plan.overrides),
        available_at_higher_tier=dict(available_at_higher_tier),
        held_by_user_overrides=user_holds,
        held_by_peers=peer_holds(direct_records),
        held_by_policy=policy_holds(direct_records),
        held_by_config=scan_result.holds,
        peer_repairs=list(scan_result.peer_repairs),
        unneeded_overrides=scan_result.unneeded_overrides,
        open_cves=open_cves(all_records, direct + transitive),
        # A package this plan forces is already being exempted; offering it again would repeat the question.
        held_cve_fixes=[
            r.cutoff_held_fix
            for r in all_records
            if r.cutoff_held_fix is not None and not {r.package_name, r.identity_name} & forced_names
        ],
    )
    if peers_of is None:
        return update_plan
    return assign_install_passes(update_plan, peers_of, ProjectPackagesRegistry(scan_result.packages_registry))


def plan_project(
    settings: Settings, options: PlanOptions, progress: ScanProgress | None = None
) -> tuple[ProjectSources, ScanResult, UpdatePlan]:
    """Scan a project and build its update plan: the work `plan`, `apply` and `upgrade` share.

    Args:
        settings: Run settings.
        options: The project and the tier, ignores and overrides to plan with.
        progress: Receives the scan's step callbacks; None runs the scan silently.

    Returns:
        The sources (still holding the registry and package manager the plan needs), the scan, and the plan.

    Raises:
        ApplicationError: The security data is incomplete and `options.allow_partial` is off.
    """
    strategy = StrategyPlan(default=options.update_strategy, overrides=dict(options.strategy_overrides))
    holds = load_upgrade_config(Path(options.project_path)).holds
    sources = project_sources.build_project_sources(
        settings,
        options.project_path,
        options.production,
        options.allow_prerelease,
        options.allow_prerelease_packages,
        options.registry_type,
        strategy=strategy,
        # A held package is left out like an ignored one; the session's options stay clean, so deleting
        # the entry releases it at the next re-plan.
        ignore_packages=options.ignore_packages + tuple(hold.package for hold in holds),
        rewrite_versions=options.rewrite_versions,
    )
    scan_result = scan(sources, progress=progress)
    check_security_data_complete(
        scan_result.data_completeness,
        options.update_strategy,
        allow_partial=options.allow_partial,
    )
    return plan_from_scan(sources, scan_result, options)


def plan_from_scan(
    sources: ProjectSources, scan_result: ScanResult, options: PlanOptions
) -> tuple[ProjectSources, ScanResult, UpdatePlan]:
    """Build the update plan for a scan already made, so new overrides re-plan without scanning again.

    Args:
        sources: The sources the scan was made from; the registry cache is warm.
        scan_result: The scan.
        options: The tier, ignores and overrides to plan with; the scan's own options must match.

    Returns:
        The sources, the scan, and the plan.
    """
    cutoff = sources.release_cutoff

    def past_cutoff(package_name: str, version: str) -> datetime | None:
        if cutoff is None:
            return None
        release = next(
            (pv for pv in sources.packages_registry.package_versions(package_name) if pv.version == version), None
        )
        published = parse_iso_datetime(release.published_date_iso) if release is not None else None
        return published if published is not None and not cutoff.admits(package_name, published, version) else None

    held = {normalize_dist_name(hold.package) for hold in sources.holds}
    plan = build_update_plan(
        scan_result,
        sources.packages_manager.package_manager_type.name,
        pin_all=options.pin_all,
        cooldown_period=sources.settings.cooldown_period,
        strategy=StrategyPlan(default=options.update_strategy, overrides=dict(options.strategy_overrides)),
        # A hold beats an override the session already stored: `skip --hold` can come after `--override`.
        forced_overrides={n: v for n, v in options.overrides if normalize_dist_name(n) not in held},
        rewrite_versions=options.rewrite_versions,
        peers_of=sources.packages_registry.package_version_peers,
        enforces_cooldown_on_install=sources.packages_manager.enforces_cooldown_on_install,
        policy=registry_policy(sources.policy, sources.packages_registry.package_registry),
        past_cutoff=past_cutoff,
        cap_reach=options.raise_caps_to or sources.cap_reach,
    )
    # Asked of the package manager that will write them, so what the plan shows is what a step does.
    changes = dict(sources.packages_manager.range_changes(plan))
    direct = [dataclasses.replace(e, range_changes=changes.pop(e.identity, ())) for e in plan.direct_entries]
    return sources, scan_result, dataclasses.replace(plan, direct_entries=direct, pinned_tags=changes)
