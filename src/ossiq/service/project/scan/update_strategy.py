"""Pick each direct dependency's target version under the update strategy."""

from collections.abc import Callable
from datetime import datetime

from ossiq.domain.common import ConstraintType
from ossiq.domain.policy import Policy
from ossiq.domain.provenance import VersionBlocks
from ossiq.domain.runtime import EngineContext
from ossiq.domain.update_plan import ImpactKind
from ossiq.service.project.models import PrefetchedData, ScanRecord
from ossiq.service.project.scan.descriptors import ScanDescriptors, installed_package_names
from ossiq.service.project.strategy.apply import apply_update_strategy
from ossiq.service.update_impact.simulate import DirectUpdateImpact
from ossiq.sources.core import AbstractProjectSources


def held_transitive_versions(
    transitive: list[ScanRecord], direct_names: set[str]
) -> tuple[dict[str, str], dict[str, str]]:
    """Each transitive package's final and installed version, for the copy direct dependencies see.
    A direct dependency sits at the root, so of a package installed at several versions it resolves the copy
    one of them asks for, else the primary one. The plan moves that copy when the transitive pick targets it,
    or when a family move (an OVERRIDE_BUMP the pick carries) does.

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


def apply_strategy_phase(
    direct_records: list[ScanRecord],
    transitive_packages: list[ScanRecord],
    descriptors: ScanDescriptors,
    sources: AbstractProjectSources,
    prefetched: PrefetchedData,
    engine_context: EngineContext,
    simulate_recommendation: Callable[[str, str], DirectUpdateImpact],
    version_blocks: VersionBlocks,
    policy: Policy,
    now: datetime | None,
    *,
    project_declares_esm: bool,
) -> None:
    """Pick each direct dependency's target version under the update strategy and write the verdict to its record.
    It runs after `populate_stability`, whose maintenance and triage feed the end-of-life motive. An ignored
    package never gets a recommendation, though its installed version and declared range still bind the others.
    """
    transitive_finals, transitive_installed = held_transitive_versions(
        transitive_packages, {r.package_name for r in direct_records}
    )
    ignored_versions = {
        r.package_name: r.installed_version for r in direct_records if r.package_name in descriptors.ignore_set
    }
    apply_update_strategy(
        [r for r in direct_records if r.package_name not in descriptors.ignore_set],
        sources.packages_registry,
        sources.strategy,
        versions_since=prefetched.versions_since_map,
        transitive_by_name={r.package_name: r for r in transitive_packages},
        installed_names=installed_package_names(descriptors),
        prereleases=sources.prereleases,
        now=now,
        validator=simulate_recommendation,
        project_declares_esm=project_declares_esm,
        engine_context=engine_context,
        cooldown_period=sources.settings.cooldown_period,
        release_cutoff=sources.release_cutoff,
        fixed_versions={**transitive_finals, **ignored_versions},
        fixed_installed={**transitive_installed, **ignored_versions},
        version_blocks=version_blocks,
        policy=policy,
        # Ignored packages count, since their ranges still bind; an override replaces every requirement on its package.
        declared_ranges={
            r.package_name: r.version_constraint_declared or r.version_constraint
            for r in direct_records
            if r.constraint_info.type != ConstraintType.OVERRIDE
        },
    )
