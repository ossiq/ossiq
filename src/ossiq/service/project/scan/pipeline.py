"""The scan pipeline: read the project, fetch, solve, pick targets, and assemble the `ScanResult`."""

from ossiq.domain.diagnostics import DataSourceStatus, ScanStep
from ossiq.domain.exceptions import ProjectPathNotFoundError
from ossiq.domain.naming import normalize_dist_name
from ossiq.service.library_scan import compute_upgrade_paths, resolve_library_constraints
from ossiq.service.project.cutoff_fixes import annotate_cutoff_held_fixes
from ossiq.service.project.epss import populate_epss
from ossiq.service.project.models import ScanResult
from ossiq.service.project.peer_repairs import plan_peer_repairs
from ossiq.service.project.provenance import compute_version_blocks, populate_provenance, registry_policy
from ossiq.service.project.recommendations import settle_transitive_picks
from ossiq.service.project.records import build_records
from ossiq.service.project.runtime_context import (
    detect_engine_context,
    provided_runtime_from_settings,
    runtime_pin_mismatch,
)
from ossiq.service.project.scan.descriptors import (
    build_scan_descriptors,
    installed_package_names,
    leave_out_unavailable,
    requirement_scope_for,
)
from ossiq.service.project.scan.fetch import prefetch_scan_data
from ossiq.service.project.scan.progress import ScanProgress
from ossiq.service.project.scan.solve import (
    solve_direct_phase,
    solve_transitive_phase,
    warm_pypi_version_requires_cache,
)
from ossiq.service.project.scan.source_warnings import collect_source_warnings
from ossiq.service.project.scan.update_strategy import apply_strategy_phase
from ossiq.service.project.stability import populate_stability
from ossiq.sources.core import AbstractProjectSources


def scan(sources: AbstractProjectSources, progress: ScanProgress | None = None) -> ScanResult:
    """Scan the project `sources` describes: fetch from external sources, solve, and return the `ScanResult`.
    Every step of the scan reports to `progress`, and `sources` is entered for the duration of the scan.
    """
    progress = progress or ScanProgress()

    with sources:
        progress.on_step_start(ScanStep.PROJECT)
        project_info = sources.packages_manager.project_info()
        project_info = resolve_library_constraints(project_info, sources.packages_registry)
        # FIXME: catch this issue way before as part of command validation
        if not project_info.project_path:
            raise ProjectPathNotFoundError("Project Path is not Specified")

        sources.packages_registry.use_requirement_scope(requirement_scope_for(project_info))

        descriptors = build_scan_descriptors(project_info, sources)

        now = sources.settings.cutoff_date
        prefetched = prefetch_scan_data(sources, descriptors.all_deps, now, progress)
        descriptors = leave_out_unavailable(descriptors, prefetched.unavailable)
        all_deps = descriptors.all_deps

        # Judged once over each package's whole history, so the solver, the strategy and provenance agree on a release.
        source_levels_by_name = {
            dep.canonical_name: meta.source_level
            for dep in all_deps
            if dep.dependency_path is None and (meta := prefetched.meta.get(dep.canonical_name)) and meta.source_level
        }
        policy = registry_policy(sources.policy, project_info.package_registry)
        version_blocks = compute_version_blocks(
            {dep.canonical_name for dep in all_deps},
            sources.packages_registry,
            policy,
            source_levels_by_name,
        )

        # An ignored package keeps its record, so every surface shows the row, but stays out of the solver.
        solvable_direct_deps = [
            d for d in descriptors.prod_deps + descriptors.opt_deps if d.canonical_name not in descriptors.ignore_set
        ]
        warm_pypi_version_requires_cache(sources, solvable_direct_deps, now)

        # Detected before any record is built: the Node floor decides whether an ESM-only major breaks CommonJS.
        engine_context, package_manager_version = detect_engine_context(
            project_info,
            sources.project_path,
            probe_runtime=sources.settings.probe_runtime,
            provided=provided_runtime_from_settings(sources.settings),
        )
        installed_version_by_name = {
            dep.canonical_name: dep.version for dep in descriptors.prod_deps + descriptors.opt_deps
        }

        # Built first: the validator that gates the direct picks assesses their impact on these.
        transitive_packages = build_records(
            descriptors.trans_deps,
            sources.packages_registry,
            prefetched,
            now=now,
            engine_context=engine_context,
            project_declares_esm=project_info.declares_esm,
        )

        progress.on_step_start(ScanStep.SOLVER)
        solver_output, production_packages, optional_packages, simulate_recommendation = solve_direct_phase(
            solvable_direct_deps,
            descriptors,
            sources,
            prefetched,
            transitive_packages,
            engine_context,
            installed_version_by_name,
            now,
            project_declares_esm=project_info.declares_esm,
            version_blocks=version_blocks,
        )

        solve_transitive_phase(
            transitive_packages,
            descriptors.ignore_set,
            sources,
            engine_context,
            installed_version_by_name,
            solver_output,
            now,
            project_declares_esm=project_info.declares_esm,
            version_blocks=version_blocks,
        )
        settle_transitive_picks(
            transitive_packages,
            sources.packages_registry,
            prereleases=sources.prereleases,
            installed_names=installed_package_names(descriptors),
            now=now,
            release_cutoff=sources.release_cutoff,
            direct_versions=installed_version_by_name,
        )

        direct_records = production_packages + optional_packages
        all_records = direct_records + transitive_packages
        populate_provenance(all_records, prefetched.versions_since_map, version_blocks, source_levels_by_name)
        project_epss = populate_epss(all_records, descriptors.walker)
        vulnerabilities_status = prefetched.data_completeness.status_for(ScanStep.VULNERABILITIES)
        project_stability = populate_stability(
            all_records,
            now,
            cve_data_unavailable=vulnerabilities_status != DataSourceStatus.OK,
            remote=prefetched.remote_maintenance,
        )

        apply_strategy_phase(
            direct_records,
            transitive_packages,
            descriptors,
            sources,
            prefetched,
            engine_context,
            simulate_recommendation,
            version_blocks,
            policy,
            now,
            project_declares_esm=project_info.declares_esm,
        )
        # After every pick is final, so a fix the picks already reach is never offered as an exemption.
        annotate_cutoff_held_fixes(
            [r for r in all_records if r.package_name not in descriptors.ignore_set],
            sources.packages_registry,
            sources.release_cutoff,
            prereleases=sources.prereleases,
            now=now,
            version_blocks=version_blocks,
        )

        peer_repairs = plan_peer_repairs(
            direct_records,
            transitive_packages,
            sources.packages_registry,
            prereleases=sources.prereleases,
            now=now,
            release_cutoff=sources.release_cutoff,
        )

        upgrade_paths = compute_upgrade_paths(project_info, sources.packages_registry, sources.cap_reach)
        source_warnings = collect_source_warnings(sources, project_info, descriptors, prefetched, all_records)
        held_reasons = {normalize_dist_name(hold.package): hold.reason for hold in sources.holds}
        for record in all_records:
            record.held_reason = held_reasons.get(normalize_dist_name(record.package_name))
        scanned_names = {normalize_dist_name(record.package_name) for record in all_records}
        return ScanResult(
            project_name=project_info.name,
            project_path=project_info.project_path,
            packages_registry=project_info.package_registry.value,
            production_packages=production_packages,
            optional_packages=optional_packages,
            transitive_packages=transitive_packages,
            manifest_lock_divergent=list(project_info.manifest_lock_divergent),
            unneeded_overrides=project_info.unneeded_overrides,
            upgrade_paths=upgrade_paths,
            ignored_packages=descriptors.ignored_packages,
            project_epss=project_epss,
            project_stability=project_stability,
            data_completeness=prefetched.data_completeness,
            declares_esm=project_info.declares_esm,
            engine_context=engine_context,
            package_manager=project_info.package_manager_type.cli,
            package_manager_version=package_manager_version,
            runtime_mismatch=runtime_pin_mismatch(sources.project_path, project_info.package_registry, engine_context),
            holds=[hold for hold in sources.holds if normalize_dist_name(hold.package) in scanned_names],
            source_warnings=source_warnings,
            peer_repairs=peer_repairs,
        )
