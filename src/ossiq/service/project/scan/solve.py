"""Run the solver over the direct and transitive dependencies and apply its picks to their records."""

import logging
import time
from collections.abc import Callable
from datetime import datetime

from ossiq.adapters.api_pypi import PackageRegistryApiPypi
from ossiq.domain.provenance import VersionBlocks
from ossiq.domain.runtime import EngineContext
from ossiq.service.project.models import DependencyDescriptor, PrefetchedData, ScanRecord
from ossiq.service.project.recommendations import (
    apply_conflicts,
    apply_recommendations,
    apply_solver_rejections,
    clamp_recommendations,
)
from ossiq.service.project.records import build_records, scan_sort_key
from ossiq.service.project.scan.descriptors import ScanDescriptors, installed_package_names
from ossiq.service.update_impact.incoming_peers import incoming_peer_edges
from ossiq.service.update_impact.simulate import DirectUpdateImpact, simulate_single, simulate_update_impacts
from ossiq.solver import dependencies_solver
from ossiq.solver.universe import filter_eligible_versions
from ossiq.sources.core import AbstractProjectSources
from ossiq.strategy.pyramid import MINIMAL_DIFF_TIERS

logger = logging.getLogger(__name__)


def warm_pypi_version_requires_cache(
    sources: AbstractProjectSources, solvable_direct_deps: list[DependencyDescriptor], now: datetime | None
) -> None:
    """Warm the PyPI version-requires cache for the top solver candidates before `solve_direct` runs.
    One parallel batch replaces a sequential fetch per call in `post_solve_validator`. It warms the newest-first
    candidates the solver considers, not the oldest-first order PyPI lists releases in. npm needs none of this,
    since its package JSON embeds every version's dependencies.
    """
    if not isinstance(sources.packages_registry, PackageRegistryApiPypi):
        return
    warmup_pairs = [
        (dep.canonical_name, pv.version)
        for dep in solvable_direct_deps
        for pv in filter_eligible_versions(
            list(sources.packages_registry.package_versions(dep.canonical_name)),
            dep.version,
            sources.prereleases,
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
    """Run the solver over the direct dependencies, apply its picks to their records, and simulate each pick's impact.

    Returns:
        The solver output, the production and optional records, and `simulate_recommendation`. The scan reuses
        that function to gate the candidate ladder, and keeps the full impact (not just whether it is
        actionable) so a rejected candidate can be explained.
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
            sources.prereleases,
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
        prereleases=sources.prereleases,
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
            prereleases=sources.prereleases,
            now=now,
            rewrite_pinned=sources.rewrite_versions,
            cooldown_period=sources.settings.cooldown_period,
            release_cutoff=sources.release_cutoff,
            validator=validate_recommendation,
        )

        all_installed_names = installed_package_names(descriptors)

        t2 = time.perf_counter()
        # Transitive records only, as in the validator: a direct requirer's joint move is the solver's call.
        impacts = simulate_update_impacts(
            solver_output.recommendations,
            transitive_packages,
            sources.packages_registry,
            sources.prereleases,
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
    """Run the solver over the transitive dependencies and apply its picks to their records in place.
    A transitive dependency under a minimal-diff tier (security, deprecation) is solved only when it carries a
    CVE. The tier is `for_package`'s: an override binds only the package it names, and the run default governs
    the rest of the tree. This filter is the one place a transitive dependency follows its tier.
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
        # The solver reads what each direct dep requires of a pick: one parallel batch beats a fetch per unchanged dep.
        installed = [(r.package_name, r.installed_version) for r in records_to_solve]
        sources.packages_registry.warmup_version_requires(list(dict.fromkeys([*external_targets.items(), *installed])))
    t3 = time.perf_counter()
    transitive_output = dependencies_solver.solve_transitive(
        records_to_solve,
        sources.packages_registry,
        engine_context.versions,
        prereleases=sources.prereleases,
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
        # The one place a transitive pick is finalized (direct picks get another pass), so derived fields resolve here.
        apply_recommendations(
            transitive_packages,
            transitive_output,
            skip_current=True,
            registry=sources.packages_registry,
            project_declares_esm=project_declares_esm,
            engine_context=engine_context,
        )
