"""Assembles the export document from a scan result."""

from ossiq.domain.common import ConstraintType, ExportJsonSchemaVersion, ExportProfile
from ossiq.service.project.models import ScanRecord, ScanResult
from ossiq.service.project.next_action import needs_attention
from ossiq.ui.renderers.export.models.direct import PackageMetrics
from ossiq.ui.renderers.export.models.document import (
    ExportData,
    IgnoredPackageExport,
    PeerRepairExport,
    RuntimeContextExport,
    UpgradePathExport,
)
from ossiq.ui.renderers.export.models.metadata import (
    DataCompletenessExport,
    ExportMetadata,
    ProjectInfo,
    ProjectSummary,
)
from ossiq.ui.renderers.export.models.profile import LATEST_SCHEMA_VERSION
from ossiq.ui.renderers.export.models.transitive import TransitivePackageMetrics
from ossiq.ui.renderers.export.models.tree import DependencyTreeRoot, build_dependency_tree

# ── Factory ───────────────────────────────────────────────────────────────────


def build_transitive_data(
    records: list[ScanRecord],
    profile: ExportProfile,
    schema_version: ExportJsonSchemaVersion = LATEST_SCHEMA_VERSION,
    *,
    project_path: str,
    update_strategy: str | None,
) -> tuple[list[TransitivePackageMetrics], list[DependencyTreeRoot], int]:
    """Build the deduplicated transitive list, the dependency tree and the count of distinct transitives.

    The standard profile keeps only the entries `needs_attention` selects, plus (from schema 1.6,
    which can say why) the ones with an unresolved peer, and builds no tree - it has nowhere to put
    one - so its `id`s (full-only) never have to index anything.
    """
    groups: dict[tuple[str, str], list[ScanRecord]] = {}
    first_csf: dict[tuple[str, str], str | None] = {}
    for r in records:
        key = (r.package_name, r.installed_version)
        groups.setdefault(key, []).append(r)
        if key not in first_csf:
            first_csf[key] = None
        if first_csf[key] is None and r.constraint_info and r.constraint_info.type != ConstraintType.DECLARED:
            first_csf[key] = r.constraint_info.source_file

    if profile == ExportProfile.STANDARD:
        reports_peers = schema_version.at_least(ExportJsonSchemaVersion.V1_6)
        reports_provenance = schema_version.at_least(ExportJsonSchemaVersion.V1_7)
        reports_holds = schema_version.at_least(ExportJsonSchemaVersion.V1_8)
        kept = [
            (key, group)
            for key, group in groups.items()
            if needs_attention(group[0])
            or (reports_holds and group[0].held_reason)
            or (reports_peers and group[0].unresolved_peers)
            or (reports_provenance and group[0].provenance is not None and group[0].provenance.violations)
        ]
        transitive = [
            TransitivePackageMetrics.from_domain_group(
                i, group, first_csf[key], schema_version, project_path=project_path, update_strategy=update_strategy
            )
            for i, (key, group) in enumerate(kept)
        ]
        return transitive, [], len(groups)

    pkg_to_idx = {key: i for i, key in enumerate(groups.keys())}
    transitive = [
        TransitivePackageMetrics.from_domain_group(
            i, g, first_csf[key], schema_version, project_path=project_path, update_strategy=update_strategy
        )
        for i, (key, g) in enumerate(groups.items())
    ]
    tree = build_dependency_tree(records, pkg_to_idx)
    return transitive, tree, len(groups)


def build_export_data(
    data: ScanResult,
    schema_version: ExportJsonSchemaVersion,
    update_strategy: str | None = None,
    profile: ExportProfile = ExportProfile.FULL,
) -> ExportData:
    """Create export data from a ScanResult.

    Args:
        data: The finished scan.
        schema_version: The schema the document declares.
        update_strategy: The tier the run targeted, echoed in the metadata.
        profile: Which transitives to keep and whether to build the tree. Fields are dropped at
            dump time, by `export_json`, from the profile recorded in `metadata.profile`.

    Returns:
        The export document, ready for `export_json`.
    """
    all_direct = data.production_packages + data.optional_packages
    total_cves = sum(len(pkg.cve) for pkg in all_direct)
    packages_with_cves = sum(1 for pkg in all_direct if len(pkg.cve) > 0)
    packages_outdated = sum(1 for pkg in all_direct if pkg.versions_diff_index.diff_index > 0)

    metadata = ExportMetadata(
        schema_version=schema_version,
        profile=profile,
        update_strategy=update_strategy,
        data_completeness=DataCompletenessExport.from_domain(data.data_completeness),
        warnings=list(data.source_warnings),
    )
    project = ProjectInfo(
        name=data.project_name,
        path=data.project_path,
        registry=data.packages_registry,
    )
    runtime_context = RuntimeContextExport.from_domain(data)
    transitive, tree, transitive_total = build_transitive_data(
        data.transitive_packages,
        profile,
        schema_version,
        project_path=data.project_path,
        update_strategy=update_strategy,
    )
    summary = ProjectSummary(
        total_packages=len(all_direct),
        production_packages=len(data.production_packages),
        development_packages=len(data.optional_packages),
        transitive_packages=transitive_total,
        packages_with_cves=packages_with_cves,
        total_cves=total_cves,
        packages_outdated=packages_outdated,
        project_epss=data.project_epss.score if data.project_epss else None,
        packages_with_epss=data.project_epss.scored_packages if data.project_epss else 0,
        packages_with_unscored_cves=data.project_epss.unscored_cve_packages if data.project_epss else 0,
        # Stability spans transitives too, so these come from the project aggregate rather than
        # being recounted over all_direct like every other summary figure above.
        packages_with_stability=data.project_stability.scored_packages if data.project_stability else 0,
        packages_unmaintained=data.project_stability.unmaintained_packages if data.project_stability else 0,
        packages_deprecated=data.project_stability.deprecated_packages if data.project_stability else 0,
        packages_stability_unknown=data.project_stability.unknown_packages if data.project_stability else 0,
    )
    production = [
        PackageMetrics.from_domain(pkg, schema_version, project_path=data.project_path, update_strategy=update_strategy)
        for pkg in data.production_packages
    ]
    development = [
        PackageMetrics.from_domain(pkg, schema_version, project_path=data.project_path, update_strategy=update_strategy)
        for pkg in data.optional_packages
    ]

    return ExportData(
        metadata=metadata,
        project=project,
        runtime_context=runtime_context,
        summary=summary,
        production_packages=production,
        development_packages=development,
        transitive_packages=transitive,
        dependency_tree=tree,
        ignored_packages=[IgnoredPackageExport.from_domain(dependency) for dependency in data.ignored_packages],
        upgrade_paths=[UpgradePathExport.from_domain(path) for path in data.upgrade_paths],
        manifest_lock_divergent=list(data.manifest_lock_divergent),
        peer_repairs=[PeerRepairExport.from_domain(repair) for repair in data.peer_repairs],
    )


def export_json(export_data: ExportData) -> str:
    """Serialise an export document for the profile and schema version its metadata names.

    The single place a document becomes JSON, so the file export, stdout and the HTML report can't
    disagree about which fields a profile or a version carries.
    """
    return export_data.model_dump_json(
        context={"profile": export_data.metadata.profile, "schema_version": export_data.metadata.schema_version}
    )
