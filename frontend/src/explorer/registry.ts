import { markRaw } from 'vue'
import type { OSSIQExportSchemaV18, CVEInfo, DependencyTreeNode } from '@/types/report'
import type { ConstraintType, DirectEntry, EdgeData, PackageRegistry, RegistryEntry, Severity } from '@/types/registry'
import { effectiveConstraintType } from '@/explorer/nodeStyle'

const SEVERITY_RANK: Record<string, number> = { LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 }

function maxSeverity(cves: CVEInfo[]): Severity | null {
  if (!cves.length) return null
  return cves.reduce((best, c) =>
    (SEVERITY_RANK[c.severity] ?? 0) > (SEVERITY_RANK[best.severity] ?? 0) ? c : best,
  ).severity as Severity
}

export function buildPackageRegistry(report: OSSIQExportSchemaV18): PackageRegistry {
  const constraintTypeMap = report.constraint_type_map

  // Step 1: Build transitive package lookup by id
  const byId = new Map<number, RegistryEntry>()
  for (const pkg of report.transitive_packages) {
    byId.set(pkg.id, {
      id: pkg.id,
      package_name: pkg.package_name,
      installed_version: pkg.installed_version,
      latest_version: pkg.latest_version ?? null,
      time_lag_days: pkg.time_lag_days ?? null,
      version_age_days: pkg.version_age_days ?? null,
      releases_lag: pkg.releases_lag ?? null,
      cve: pkg.cve ?? [],
      severity: maxSeverity(pkg.cve ?? []),
      constraint_source_file: pkg.constraint_source_file,
      repo_url: pkg.repo_url ?? null,
      homepage_url: pkg.homepage_url ?? null,
      package_url: pkg.package_url ?? null,
      license: pkg.license ?? null,
      purl: pkg.purl ?? null,
      is_yanked: pkg.is_yanked,
      is_prerelease: pkg.is_prerelease,
      is_deprecated: pkg.is_deprecated ?? false,
      is_package_unpublished: pkg.is_package_unpublished ?? false,
      next_action: pkg.next_action ?? null,
      latest_in_range: pkg.latest_in_range ?? null,
      latest_in_major: pkg.latest_in_major ?? null,
      latest_compatible_major: pkg.latest_compatible_major ?? null,
      latest_preserving_module_system: pkg.latest_preserving_module_system ?? null,
      module_system_note: pkg.module_system_note ?? null,
      epss: pkg.epss ?? null,
      maintenance_coverage: pkg.maintenance_coverage ?? null,
      maintenance_risk: pkg.maintenance_risk ?? null,
      maintenance_state: pkg.maintenance_state ?? null,
      flow_trend: pkg.flow_trend ?? null,
      deprecation_signals: pkg.deprecation_signals ?? [],
      deprecation_successor: pkg.deprecation_successor ?? null,
      registry_status: pkg.registry_status ?? null,
      deprecation_message: pkg.deprecation_message ?? null,
      gap_cv: pkg.gap_cv ?? null,
      silence_days: pkg.silence_days ?? null,
      silence_p: pkg.silence_p ?? null,
      commits_sampled: pkg.commits_sampled ?? null,
      archived: pkg.archived ?? null,
      days_since_push: pkg.days_since_push ?? null,
      dependency_health_action: pkg.dependency_health_action ?? null,
      unresolved_peers: pkg.unresolved_peers ?? [],
      build_provenance: pkg.build_provenance ?? null,
      source_level: pkg.source_level ?? null,
      policy_violations: pkg.policy_violations ?? [],
      cutoff_held_fix: pkg.cutoff_held_fix ?? null,
      held: pkg.held ?? null,
      childEdges: new Map(),
    })
  }

  // Precompute highest CVE severity per package name (across all package types)
  const cveMap = new Map<string, Severity>()
  for (const pkg of [...report.production_packages, ...report.development_packages, ...report.transitive_packages]) {
    const cves = pkg.cve ?? []
    if (!cves.length) continue
    const sev = maxSeverity(cves)
    if (!sev) continue
    const existing = cveMap.get(pkg.package_name)
    if (!existing || (SEVERITY_RANK[sev] ?? 0) > (SEVERITY_RANK[existing] ?? 0)) {
      cveMap.set(pkg.package_name, sev)
    }
  }

  // Step 2: Build direct (production) entries
  const directEntries = new Map<string, DirectEntry>()
  for (const pkg of report.production_packages) {
    directEntries.set(pkg.package_name, {
      package_name: pkg.package_name,
      installed_version: pkg.installed_version,
      latest_version: pkg.latest_version ?? null,
      time_lag_days: pkg.time_lag_days ?? null,
      version_age_days: pkg.version_age_days ?? null,
      releases_lag: pkg.releases_lag ?? null,
      cve: pkg.cve ?? [],
      severity: cveMap.get(pkg.package_name) ?? null,
      constraint_type: effectiveConstraintType(
        pkg.constraint_type ?? null,
        pkg.constraint_ossiq_authored,
      ) as ConstraintType | null,
      constraint_source_file: pkg.constraint_source_file ?? null,
      version_constraint: pkg.version_constraint ?? null,
      repo_url: pkg.repo_url ?? null,
      homepage_url: pkg.homepage_url ?? null,
      package_url: pkg.package_url ?? null,
      license: pkg.license ?? null,
      purl: pkg.purl ?? null,
      extras: pkg.extras ?? null,
      is_yanked: pkg.is_yanked,
      is_prerelease: pkg.is_prerelease,
      is_deprecated: pkg.is_deprecated ?? false,
      is_package_unpublished: pkg.is_package_unpublished ?? false,
      next_action: pkg.next_action ?? null,
      requires_constraint_widening: pkg.requires_constraint_widening ?? false,
      recommended_version: pkg.recommended_version ?? null,
      recommended_from_rung: pkg.recommended_from_rung ?? null,
      latest_in_range: pkg.latest_in_range ?? null,
      latest_in_major: pkg.latest_in_major ?? null,
      latest_compatible_major: pkg.latest_compatible_major ?? null,
      latest_preserving_module_system: pkg.latest_preserving_module_system ?? null,
      module_system_note: pkg.module_system_note ?? null,
      version_constraint_declared: pkg.version_constraint_declared ?? null,
      epss: pkg.epss ?? null,
      maintenance_coverage: pkg.maintenance_coverage ?? null,
      maintenance_risk: pkg.maintenance_risk ?? null,
      maintenance_state: pkg.maintenance_state ?? null,
      flow_trend: pkg.flow_trend ?? null,
      deprecation_signals: pkg.deprecation_signals ?? [],
      deprecation_successor: pkg.deprecation_successor ?? null,
      registry_status: pkg.registry_status ?? null,
      deprecation_message: pkg.deprecation_message ?? null,
      gap_cv: pkg.gap_cv ?? null,
      silence_days: pkg.silence_days ?? null,
      silence_p: pkg.silence_p ?? null,
      commits_sampled: pkg.commits_sampled ?? null,
      archived: pkg.archived ?? null,
      days_since_push: pkg.days_since_push ?? null,
      dependency_health_action: pkg.dependency_health_action ?? null,
      unresolved_peers: pkg.unresolved_peers ?? [],
      build_provenance: pkg.build_provenance ?? null,
      source_level: pkg.source_level ?? null,
      policy_violations: pkg.policy_violations ?? [],
      cutoff_held_fix: pkg.cutoff_held_fix ?? null,
      held: pkg.held ?? null,
      childRefs: [],
    })
  }

  // Step 3: Walk dependency_tree to populate childEdges and childRefs
  function walkNode(treeNode: DependencyTreeNode, parentRegistryId: number | null, parentDirectName: string | null) {
    const ct = (constraintTypeMap[treeNode.ct] ?? 'DECLARED') as ConstraintType
    const edgeData: EdgeData = { ct }
    if (treeNode.version_constraint) edgeData.version_constraint = treeNode.version_constraint
    if (treeNode.dependency_name) edgeData.dependency_name = treeNode.dependency_name
    if (treeNode.extras?.length) edgeData.extras = treeNode.extras

    if (parentDirectName !== null) {
      directEntries.get(parentDirectName)?.childRefs.push({ ref: treeNode.ref, edgeData })
    } else if (parentRegistryId !== null) {
      byId.get(parentRegistryId)?.childEdges.set(treeNode.ref, edgeData)
    }

    for (const child of treeNode.children ?? []) {
      walkNode(child, treeNode.ref, null)
    }
  }

  for (const treeRoot of report.dependency_tree ?? []) {
    for (const child of treeRoot.children ?? []) {
      walkNode(child, null, treeRoot.package_name)
    }
  }

  return markRaw({ byId, directEntries, constraintTypeMap })
}
