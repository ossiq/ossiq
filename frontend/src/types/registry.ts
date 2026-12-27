import type { CVEInfo, CutoffHeldFixExport, UnresolvedPeerExport } from './report'

export type ConstraintType = 'DECLARED' | 'NARROWED' | 'PINNED' | 'ADDITIVE' | 'OVERRIDE'
export type Severity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL'

export interface EdgeData {
  ct: ConstraintType
  version_constraint?: string
  dependency_name?: string
  extras?: string[]
}

export interface RegistryEntry {
  id: number
  package_name: string
  installed_version: string
  latest_version: string | null
  time_lag_days: number | null
  version_age_days: number | null
  releases_lag: number | null
  cve: CVEInfo[]
  severity: Severity | null
  constraint_source_file?: string
  repo_url: string | null
  homepage_url: string | null
  package_url: string | null
  license: string[] | null
  purl: string | null
  is_yanked: boolean
  is_prerelease: boolean
  is_deprecated: boolean
  is_package_unpublished: boolean
  // The scan's own verdict, carried through rather than re-derived on the way to the tree view.
  next_action: string | null
  latest_in_range: string | null
  latest_in_major: string | null
  latest_compatible_major: string | null
  latest_preserving_module_system: string | null
  module_system_note: string | null
  epss: number | null
  maintenance_coverage: number | null
  maintenance_risk: number | null
  maintenance_state: string | null
  flow_trend: string | null
  deprecation_signals: string[]
  deprecation_successor: string | null
  registry_status: string | null
  deprecation_message: string | null
  gap_cv: number | null
  silence_days: number | null
  silence_p: number | null
  commits_sampled: number | null
  archived: boolean | null
  days_since_push: number | null
  dependency_health_action: string | null
  unresolved_peers: UnresolvedPeerExport[]
  build_provenance: string | null
  source_level: string | null
  policy_violations: string[]
  cutoff_held_fix: CutoffHeldFixExport | null
  held: string | null
  childEdges: Map<number, EdgeData>
}

export interface DirectEntry {
  package_name: string
  installed_version: string
  latest_version: string | null
  time_lag_days: number | null
  version_age_days: number | null
  releases_lag: number | null
  cve: CVEInfo[]
  severity: Severity | null
  constraint_type: ConstraintType | null
  constraint_source_file: string | null
  version_constraint: string | null
  repo_url: string | null
  homepage_url: string | null
  package_url: string | null
  license: string[] | null
  purl: string | null
  extras: string[] | null
  is_yanked: boolean
  is_prerelease: boolean
  is_deprecated: boolean
  is_package_unpublished: boolean
  // The scan's own verdict, carried through rather than re-derived on the way to the tree view.
  next_action: string | null
  requires_constraint_widening: boolean
  recommended_version: string | null
  recommended_from_rung: string | null
  latest_in_range: string | null
  latest_in_major: string | null
  latest_compatible_major: string | null
  latest_preserving_module_system: string | null
  module_system_note: string | null
  version_constraint_declared: string | null
  epss: number | null
  maintenance_coverage: number | null
  maintenance_risk: number | null
  maintenance_state: string | null
  flow_trend: string | null
  deprecation_signals: string[]
  deprecation_successor: string | null
  registry_status: string | null
  deprecation_message: string | null
  gap_cv: number | null
  silence_days: number | null
  silence_p: number | null
  commits_sampled: number | null
  archived: boolean | null
  days_since_push: number | null
  dependency_health_action: string | null
  unresolved_peers: UnresolvedPeerExport[]
  build_provenance: string | null
  source_level: string | null
  policy_violations: string[]
  cutoff_held_fix: CutoffHeldFixExport | null
  held: string | null
  childRefs: Array<{ ref: number; edgeData: EdgeData }>
}

export interface PackageRegistry {
  byId: Map<number, RegistryEntry>
  directEntries: Map<string, DirectEntry>
  constraintTypeMap: string[]
}

export interface VisibleNode {
  key: string
  registryId: number | null
  directName: string | null
  depth: number
  isFolded: boolean
  hiddenChildCount: number
}

export interface VisibleEdge {
  sourceKey: string
  targetKey: string
  edgeData: EdgeData
  isAggregate: boolean
}

export interface VisibleState {
  nodes: Map<string, VisibleNode>
  edges: VisibleEdge[]
  rootKey: string
  maxDepth: number
  projectName: string
  isNavigated: boolean
  actualProjectName: string
}

/**
 * One entry in the navigation stack. Represents the "root" of a navigated sub-tree view.
 * Exactly one of registryId / directName is non-null, mirroring VisibleNode identity fields.
 */
export interface NavFrame {
  label: string              // package_name — display label for breadcrumb
  registryId: number | null  // non-null when navigated root is a transitive package
  directName: string | null  // non-null when navigated root is a direct production dep
}
