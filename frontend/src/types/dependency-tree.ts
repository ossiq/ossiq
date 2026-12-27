import type { HierarchyPointNode } from 'd3'
import type { CVEInfo, CutoffHeldFixExport, UnresolvedPeerExport } from '@/types/report'

export interface DependencyNode {
  name: string
  version_installed: string
  version_defined?: string
  source?: string | null
  required_engine?: string | null
  latest_version?: string
  severity?: string
  categories?: string[]
  time_lag_days?: number | null
  version_age_days?: number | null
  releases_lag?: number | null
  cve?: CVEInfo[]
  dependency_path?: string[] | null
  repo_url?: string | null
  homepage_url?: string | null
  package_url?: string | null
  license?: string[] | null
  purl?: string | null
  constraint_type?: 'DECLARED' | 'NARROWED' | 'PINNED' | 'ADDITIVE' | 'OVERRIDE' | null
  constraint_source_file?: string | null
  extras?: string[] | null
  is_prerelease?: boolean
  is_yanked?: boolean
  is_deprecated?: boolean
  is_package_unpublished?: boolean
  recommended_version?: string | null
  // The scan's own verdict for this package, copied across rather than re-derived: the ladder
  // rungs it is reachable on, whether taking the recommendation needs the declared range widened,
  // and the one next action every other surface shows.
  next_action?: string | null
  requires_constraint_widening?: boolean
  recommended_from_rung?: string | null
  latest_in_range?: string | null
  latest_in_major?: string | null
  latest_compatible_major?: string | null
  latest_preserving_module_system?: string | null
  module_system_note?: string | null
  version_constraint_declared?: string | null
  epss?: number | null
  maintenance_coverage?: number | null
  maintenance_risk?: number | null
  maintenance_state?: string | null
  flow_trend?: string | null
  deprecation_signals?: string[]
  deprecation_successor?: string | null
  registry_status?: string | null
  deprecation_message?: string | null
  gap_cv?: number | null
  silence_days?: number | null
  silence_p?: number | null
  commits_sampled?: number | null
  archived?: boolean | null
  days_since_push?: number | null
  dependency_health_action?: string | null
  // Peers this package declares that nothing within its reach satisfies (npm only, schema 1.6+).
  unresolved_peers?: UnresolvedPeerExport[]
  // How the installed release was built and how its repository is protected, and why either breaks the
  // user's supply-chain policy (schema 1.7+).
  build_provenance?: string | null
  source_level?: string | null
  policy_violations?: string[]
  // The CVE fix the package manager's release cutoff refuses, and where to exempt it (schema 1.8+).
  cutoff_held_fix?: CutoffHeldFixExport | null
  // Why .ossiq.yaml keeps the package where it is (schema 1.8+).
  held?: string | null
  dependencies?: Record<string, DependencyNode>
  optional_dependencies?: Record<string, DependencyNode>
}

export interface D3NodeData extends DependencyNode {
  children: D3NodeData[] | null
  _key?: string
  _isFolded?: boolean
  _hiddenChildCount?: number
  _hasChildCve?: boolean
  _isAncestorRef?: boolean
}

export interface SelectedNodeDetail {
  name: string
  version_installed: string
  version_defined?: string
  latest_version?: string
  categories?: string[]
  isDuplicate: boolean
  time_lag_days?: number | null
  version_age_days?: number | null
  releases_lag?: number | null
  cve?: CVEInfo[]
  dependency_path?: string[] | null
  repo_url?: string | null
  homepage_url?: string | null
  package_url?: string | null
  license?: string[] | null
  purl?: string | null
  constraint_type?: 'DECLARED' | 'NARROWED' | 'PINNED' | 'ADDITIVE' | 'OVERRIDE' | null
  constraint_source_file?: string | null
  extras?: string[] | null
  is_prerelease?: boolean
  is_yanked?: boolean
  is_deprecated?: boolean
  is_package_unpublished?: boolean
  recommended_version?: string | null
  // The scan's own verdict for this package, copied across rather than re-derived: the ladder
  // rungs it is reachable on, whether taking the recommendation needs the declared range widened,
  // and the one next action every other surface shows.
  next_action?: string | null
  requires_constraint_widening?: boolean
  recommended_from_rung?: string | null
  latest_in_range?: string | null
  latest_in_major?: string | null
  latest_compatible_major?: string | null
  latest_preserving_module_system?: string | null
  module_system_note?: string | null
  version_constraint_declared?: string | null
  epss?: number | null
  maintenance_coverage?: number | null
  maintenance_risk?: number | null
  maintenance_state?: string | null
  flow_trend?: string | null
  deprecation_signals?: string[]
  deprecation_successor?: string | null
  registry_status?: string | null
  deprecation_message?: string | null
  gap_cv?: number | null
  silence_days?: number | null
  silence_p?: number | null
  commits_sampled?: number | null
  archived?: boolean | null
  days_since_push?: number | null
  dependency_health_action?: string | null
  // Peers this package declares that nothing within its reach satisfies (npm only, schema 1.6+).
  unresolved_peers?: UnresolvedPeerExport[]
  // How the installed release was built and how its repository is protected, and why either breaks the
  // user's supply-chain policy (schema 1.7+).
  build_provenance?: string | null
  source_level?: string | null
  policy_violations?: string[]
  // The CVE fix the package manager's release cutoff refuses, and where to exempt it (schema 1.8+).
  cutoff_held_fix?: CutoffHeldFixExport | null
  // Why .ossiq.yaml keeps the package where it is (schema 1.8+).
  held?: string | null
  dependencies?: Record<string, DependencyNode>
  optional_dependencies?: Record<string, DependencyNode>
}

export interface TreeNode extends HierarchyPointNode<D3NodeData> {
  _children?: TreeNode[] | null
  x0?: number
  y0?: number
}

/** Resolved visual style for a single node, computed from node state + highlight state. */
export interface NodeStyle {
  fill: string
  stroke: string
  strokeWidth: number
  strokeDash: string
  opacity: number
  radius: number
}

/** Snapshot of which nodes/links are currently highlighted. Passed into all render functions. */
export interface HighlightState {
  mode: 'none' | 'focus'
  primaryKeys: ReadonlySet<string>             // clicked node (blue)
  secondaryKeys: ReadonlySet<string>           // same-version duplicates (amber)
  ancestorKeys: ReadonlySet<string>            // ancestors of primary/secondary (full opacity)
  treeLinkTargetKeys: ReadonlySet<string>      // tree edge target keys along ancestor paths
  dashedLinkPairs: ReadonlySet<string>         // same-version dashed link pair keys to highlight
  descendantKeys: ReadonlySet<string>          // all descendants of primary+secondary (full opacity)
  descendantLinkTargetKeys: ReadonlySet<string> // tree edge targets going DOWN from focused nodes
}
