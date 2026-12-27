<script setup lang="ts">
import { ref } from 'vue'
import type { ReportRow, SortColumn, SortDirection } from '@/composables/useReportFilters'
import { WHATS_NEXT_CLASS } from '@/composables/useReportFilters'
import { buildBadge, sourceBadge } from '@/composables/provenanceBadges'
import { heldFixReason } from '@/composables/cutoffHeldFix'
import type { PackageMetrics, TransitiveImpactExport } from '@/types/report'
import { constraintCircleClasses, effectiveConstraintType } from '@/explorer/nodeStyle'

defineProps<{
  rows: ReportRow[]
  sortColumn: SortColumn | null
  sortDirection: SortDirection
  registry: string
}>()

const emit = defineEmits<{
  sort: [column: SortColumn]
  selectPackage: [row: ReportRow]
}>()

const expandedImpacts = ref<Set<string>>(new Set())

function toggleImpact(packageName: string): void {
  if (expandedImpacts.value.has(packageName)) expandedImpacts.value.delete(packageName)
  else expandedImpacts.value.add(packageName)
}

function shownConstraintType(pkg: PackageMetrics) {
  return effectiveConstraintType(pkg.constraint_type, pkg.constraint_ossiq_authored)
}

function hasImpacts(row: ReportRow): boolean {
  return (row.pkg.update_transitive_impacts?.length ?? 0) > 0
}

function hasConflict(row: ReportRow): boolean {
  return row.pkg.update_transitive_impacts?.some(i => i.has_conflict) ?? false
}

// The ladder rungs worth naming next to Latest: the ones that sit strictly below it, i.e. the
// versions this package can actually reach from where it is. Nothing is drawn when latest is
// itself reachable. Mirrors the CLI's "↳ <range> caps this below <latest>" sub-row.
function reachableRungs(pkg: PackageMetrics): { label: string; version: string }[] {
  const latest = pkg.latest_version
  if (!latest) return []
  const rungs: { label: string; version: string }[] = []
  if (pkg.latest_in_range && pkg.latest_in_range !== latest) {
    rungs.push({ label: 'in range', version: pkg.latest_in_range })
  }
  if (pkg.latest_in_major && pkg.latest_in_major !== latest && pkg.latest_in_major !== pkg.latest_in_range) {
    rungs.push({ label: 'in major', version: pkg.latest_in_major })
  }
  return rungs
}

function widensConstraint(pkg: PackageMetrics): boolean {
  return pkg.requires_constraint_widening === true
}

function widenTitle(pkg: PackageMetrics): string {
  const declared = pkg.version_constraint_declared
  return declared
    ? `${pkg.recommended_version} is outside the declared range ${declared} — applying it means widening the range first`
    : `${pkg.recommended_version} is outside the declared range — applying it means widening the range first`
}

function impactStatus(impact: TransitiveImpactExport): string {
  if (impact.has_conflict) return '⚠ conflict'
  if (impact.current_version == null) return '+ new dep'
  return '✓ update'
}

function impactRowClass(impact: TransitiveImpactExport): string {
  if (impact.has_conflict) return '[&>td]:text-amber-800 [&>td]:bg-yellow-50'
  if (impact.current_version == null) return '[&>td]:text-blue-700'
  return ''
}

interface ColumnDef {
  id: SortColumn
  label: string
  width?: string
}

const columns: ColumnDef[] = [
  { id: 'name',       label: 'Dependency',   width: '15%' },
  { id: 'cve',        label: 'CVEs',         width: '6%'  },
  { id: 'drift',      label: 'Drift',        width: '9%'  },
  { id: 'installed',  label: 'Installed',    width: '8%'  },
  { id: 'latest',     label: 'Latest',       width: '7%'  },
  { id: 'releases',   label: 'Releases',     width: '5%'  },
  { id: 'timeLag',    label: 'Time Lag',     width: '5%'  },
  { id: 'versionAge', label: 'Version Age',  width: '5%'  },
  { id: 'epss',       label: 'EPSS',         width: '6%'  },
]

function sortIcon(col: SortColumn, currentCol: SortColumn | null, dir: SortDirection): string {
  if (currentCol !== col || dir === 'none') return 'sort_by_alpha'
  return dir === 'asc' ? 'arrow_upward' : 'arrow_downward'
}

function driftIcon(status: string): string {
  switch (status) {
    case 'DIFF_MAJOR': return 'flood'
    case 'DIFF_MINOR': return 'warning'
    case 'DIFF_PATCH': return 'timer'
    case 'LATEST': return 'check'
    default: return 'help'
  }
}

function driftLabel(status: string): string {
  switch (status) {
    case 'DIFF_MAJOR': return 'MAJOR'
    case 'DIFF_MINOR': return 'MINOR'
    case 'DIFF_PATCH': return 'PATCH'
    case 'LATEST': return 'LATEST'
    default: return status
  }
}

function driftClasses(status: string): string {
  switch (status) {
    case 'DIFF_MAJOR': return 'bg-red-700 text-white'
    case 'DIFF_MINOR': return 'bg-yellow-300 text-amber-700'
    case 'DIFF_PATCH': return 'bg-blue-500 text-white'
    case 'LATEST': return 'bg-green-500 text-white'
    default: return 'bg-zinc-200 text-zinc-600'
  }
}

function triageClasses(action?: string | null): string {
  if (action === 'evict') return 'bg-red-700 text-white'
  if (action === 'patch') return 'bg-amber-400 text-amber-900'
  if (action === 'refactor') return 'bg-amber-200 text-amber-900'
  return ''
}

function epssColor(epss?: number | null): string {
  if (epss === null || epss === undefined) return 'text-zinc-400'
  if (epss >= 0.1) return 'text-red-700'
  if (epss >= 0.005) return 'text-amber-600'
  return 'text-green-600'
}

function formatEpss(epss?: number | null): string {
  if (epss === null || epss === undefined) return '—'
  return `${(epss * 100).toFixed(1)}%`
}

function timeLagColor(days: number | null): string {
  if (days === null || days === 0) return 'text-green-600'
  if (days > 730) return 'text-red-700'
  if (days > 365) return 'text-amber-600'
  return ''
}

function osvUrl(packageName: string, ecosystem: string): string {
  const eco = ecosystem === 'npm' ? 'npm' : 'PyPI'
  return `https://osv.dev/list?q=${encodeURIComponent(packageName)}&ecosystem=${eco}`
}

function spdxUrl(spdxId: string): string {
  return `https://spdx.org/licenses/${spdxId}.html`
}
</script>

<template>
  <section class="w-full">
    <!-- Fits a 1280px window: the table needs about 1130px at its narrowest, and a window that wide leaves it about 1210px. Narrower than that it scrolls rather than clips. -->
    <div class="w-full overflow-x-auto bg-white border border-zinc-200 border-b-[3px] border-b-zinc-300">
      <table class="w-full text-left border-collapse">
        <thead class="bg-zinc-50 border-b border-zinc-200">
          <tr>
            <th
              v-for="col in columns"
              :key="col.id"
              :width="col.width"
              class="px-2 py-2.5 text-[9px] font-bold uppercase tracking-wider text-zinc-500"
            >
              <span class="flex items-center gap-0.5">
                <span>{{ col.label }}</span>
                <button
                  class="material-symbols-rounded text-sm w-3.5 text-zinc-400 hover:text-zinc-700 transition"
                  @click="emit('sort', col.id)"
                >
                  {{ sortIcon(col.id, sortColumn, sortDirection) }}
                </button>
              </span>
            </th>
            <th
              class="px-2 py-2.5 text-[9px] font-bold uppercase tracking-wider text-zinc-500"
              width="7%"
              title="How the installed release was built and published (SLSA Build track)"
            >Build</th>
            <th
              class="px-2 py-2.5 text-[9px] font-bold uppercase tracking-wider text-zinc-500"
              width="7%"
              title="How well the source repository protects its history (SLSA Source track)"
            >Source</th>
            <th class="px-2 py-2.5 text-[9px] font-bold uppercase tracking-wider text-zinc-500" width="8%">Rec. Version</th>
            <th class="px-2 py-2.5 text-[9px] font-bold uppercase tracking-wider text-zinc-500" width="10%">What's Next</th>
            <th class="px-2 py-2.5 text-[9px] font-bold uppercase tracking-wider text-zinc-500" width="8%">License</th>
            <th class="px-2 py-2.5 text-[9px] font-bold uppercase tracking-wider text-zinc-500" width="4%">Impact</th>
          </tr>
        </thead>
        <tbody class="divide-y divide-zinc-100">
          <template v-for="row in rows" :key="row.pkg.package_name">
          <tr class="hover:bg-zinc-50 transition-colors">
            <!-- Dependency -->
            <td class="px-2 py-2">
              <div class="flex flex-wrap items-center gap-x-1.5 gap-y-0.5">
                <span
                  class="inline-block w-4 h-4 rounded-full shrink-0"
                  :class="constraintCircleClasses(shownConstraintType(row.pkg))"
                  :title="shownConstraintType(row.pkg) ?? 'DECLARED'"
                ></span>
                <button
                  class="text-[#4800E2] hover:underline font-medium text-xs text-left cursor-pointer truncate max-w-45"
                  @click="emit('selectPackage', row)"
                >{{ row.pkg.package_name }}</button>
                <span
                  v-if="row.pkg.dependency_health_action && row.pkg.dependency_health_action !== 'retain'"
                  class="px-1.5 py-0.5 rounded-full text-[9px] font-bold uppercase tracking-wide shrink-0"
                  :class="triageClasses(row.pkg.dependency_health_action)"
                  :title="`Recommended action from the EPSS x maintenance-state matrix`"
                >{{ row.pkg.dependency_health_action }}</span>
                <span
                  v-if="(row.pkg.policy_violations?.length ?? 0) > 0"
                  class="px-1.5 py-0.5 rounded-full text-[9px] font-bold uppercase tracking-wide shrink-0 bg-red-700 text-white"
                  :title="row.pkg.policy_violations!.join('\n')"
                >policy</span>
                <span
                  v-if="row.pkg.cutoff_held_fix"
                  class="px-1.5 py-0.5 rounded-full text-[9px] font-bold uppercase tracking-wide shrink-0 bg-amber-100 text-amber-800"
                  :title="heldFixReason(row.pkg.cutoff_held_fix)"
                  data-testid="cutoff-held-fix-badge"
                >fix held</span>
                <span
                  v-if="row.pkg.held"
                  class="px-1.5 py-0.5 rounded-full text-[9px] font-bold uppercase tracking-wide shrink-0 bg-slate-200 text-slate-700"
                  :title="`Held in .ossiq.yaml: ${row.pkg.held}`"
                  data-testid="held-badge"
                >held</span>
                <span
                  v-if="row.pkg.is_private"
                  class="px-1.5 py-0.5 rounded-full text-[9px] font-bold uppercase tracking-wide shrink-0 bg-slate-200 text-slate-700"
                  title="Private: its name is kept off public services such as OSV, so its CVE count is not a clean result"
                  data-testid="private-badge"
                >private</span>
                <span
                  v-if="row.hasTransitiveCve"
                  class="text-orange-500 font-black leading-none text-xs"
                  title="Has transitive dependency CVEs"
                >*</span>
                <span
                  v-if="row.isDev"
                  class="material-symbols-rounded text-base text-zinc-400"
                  title="Development dependency"
                >logo_dev</span>
              </div>
            </td>

            <!-- Security -->
            <td class="px-2 py-2 text-center">
              <a
                v-if="row.cveCount > 0"
                :href="osvUrl(row.pkg.package_name, registry)"
                target="_blank"
                class="inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded-full text-[10px] font-semibold text-white bg-[#ff4d00]"
              >
                <span class="material-symbols-rounded text-sm">security</span>
                {{ row.cveCount }}
              </a>
            </td>

            <!-- Drift Status -->
            <td class="px-2 py-2">
              <div class="flex items-center gap-1">
                <span class="material-symbols-rounded text-base text-zinc-400">{{ driftIcon(row.driftStatus) }}</span>
                <span
                  class="px-2 py-0.5 rounded-full text-[10px] font-bold"
                  :class="driftClasses(row.driftStatus)"
                >{{ driftLabel(row.driftStatus) }}</span>
              </div>
            </td>

            <!-- Installed -->
            <td class="px-2 py-2 text-xs text-zinc-800">
              <span class="font-mono">{{ row.pkg.installed_version }}</span>
              <span
                v-if="row.isPackageUnpublished"
                class="ml-1 px-1 py-0.5 text-[8px] font-bold uppercase tracking-wide bg-red-100 text-red-700 border border-red-300 rounded"
              >unpublished</span>
              <span
                v-else-if="row.isYanked"
                class="ml-1 px-1 py-0.5 text-[8px] font-bold uppercase tracking-wide bg-red-100 text-red-700 border border-red-300 rounded"
              >yanked</span>
              <span
                v-else-if="row.registryStatus === 'quarantined'"
                class="ml-1 px-1 py-0.5 text-[8px] font-bold uppercase tracking-wide bg-red-100 text-red-700 border border-red-300 rounded"
              >quarantined</span>
              <span
                v-else-if="row.registryStatus === 'archived'"
                class="ml-1 px-1 py-0.5 text-[8px] font-bold uppercase tracking-wide bg-yellow-100 text-yellow-700 border border-yellow-300 rounded"
              >archived</span>
              <span
                v-else-if="row.isDeprecated"
                class="ml-1 px-1 py-0.5 text-[8px] font-bold uppercase tracking-wide bg-yellow-100 text-yellow-700 border border-yellow-300 rounded"
              >deprecated</span>
              <span
                v-else-if="row.isPrerelease"
                class="ml-1 px-1 py-0.5 text-[8px] font-bold uppercase tracking-wide bg-amber-100 text-amber-700 border border-amber-300 rounded"
              >pre</span>
            </td>

            <!-- Latest, with the ladder rungs that sit below it -->
            <td class="px-2 py-2 text-xs font-mono text-zinc-700">
              <div>{{ row.pkg.latest_version ?? '—' }}</div>
              <div
                v-for="rung in reachableRungs(row.pkg)"
                :key="rung.label"
                class="text-[9px] text-zinc-400"
                :title="`${rung.version} is the newest version reachable ${rung.label}`"
              >{{ rung.label }} {{ rung.version }}</div>
            </td>

            <!-- Releases Distance -->
            <td class="px-2 py-2 text-xs text-zinc-700">{{ row.pkg.releases_lag ?? 0 }}</td>

            <!-- Time Lag -->
            <td class="px-2 py-2">
              <strong
                class="text-xs font-semibold"
                :class="timeLagColor(row.pkg.time_lag_days)"
              >{{ row.timeLagDisplay }}</strong>
            </td>

            <!-- Version Age -->
            <td class="px-2 py-2">
              <strong
                class="text-xs font-semibold"
                :class="timeLagColor(row.pkg.version_age_days)"
              >{{ row.versionAgeDisplay }}</strong>
            </td>

            <!-- EPSS -->
            <td class="px-2 py-2 text-xs text-center">
              <strong
                class="font-semibold"
                :class="epssColor(row.pkg.epss)"
              >{{ formatEpss(row.pkg.epss) }}</strong>
            </td>

            <!-- Build provenance of the installed release -->
            <td class="px-2 py-2 text-center">
              <span
                v-if="buildBadge(row.pkg)"
                class="inline-block whitespace-nowrap"
                :class="buildBadge(row.pkg)!.classes"
                :title="buildBadge(row.pkg)!.title"
              >{{ buildBadge(row.pkg)!.label }}</span>
              <span v-else class="text-zinc-300">—</span>
            </td>

            <!-- Source repository protection -->
            <td class="px-2 py-2 text-center">
              <span
                v-if="sourceBadge(row.pkg)"
                class="inline-block whitespace-nowrap"
                :class="sourceBadge(row.pkg)!.classes"
                :title="sourceBadge(row.pkg)!.title"
              >{{ sourceBadge(row.pkg)!.label }}</span>
              <span v-else class="text-zinc-300">—</span>
            </td>

            <!-- Recommended Version -->
            <td class="px-2 py-2 text-xs">
              <span
                v-if="row.pkg.recommended_version"
                class="font-mono font-semibold text-violet-700"
              >{{ row.pkg.recommended_version }}</span>
              <span v-else class="text-zinc-300">—</span>
              <span
                v-if="widensConstraint(row.pkg)"
                class="ml-1 px-1 py-0.5 text-[8px] font-bold uppercase tracking-wide bg-amber-100 text-amber-700 border border-amber-300 rounded"
                :title="widenTitle(row.pkg)"
              >widen</span>
            </td>

            <!-- What's Next -->
            <td class="px-2 py-2 text-xs">
              <span
                v-if="row.whatsNext"
                class="font-semibold"
                :class="WHATS_NEXT_CLASS[row.whatsNext] ?? ''"
              >{{ row.whatsNext }}</span>
              <span v-else class="text-zinc-300">—</span>
            </td>

            <!-- License -->
            <td class="px-2 py-2">
              <div class="flex flex-wrap gap-0.5">
                <template v-if="row.license.length > 0">
                  <a
                    :href="spdxUrl(row.license[0])"
                    target="_blank"
                    rel="noopener noreferrer"
                    class="inline-flex px-1 py-0.5 rounded text-[9px] font-bold font-mono bg-zinc-100 text-zinc-600 hover:text-[#ff4d00] transition-colors border border-zinc-200"
                  >{{ row.license[0] }}</a>
                  <span v-if="row.license.length > 1" class="text-[9px] text-zinc-400 self-center">+{{ row.license.length - 1 }}</span>
                </template>
                <span v-else class="text-xs text-zinc-300">—</span>
              </div>
            </td>

            <!-- Impact toggle -->
            <td class="px-2 py-2 text-center">
              <button
                v-if="hasImpacts(row)"
                class="inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded-full text-[10px] font-semibold border cursor-pointer transition-colors"
                :class="hasConflict(row)
                  ? 'bg-yellow-100 text-amber-800 border-yellow-300 hover:bg-yellow-200'
                  : 'bg-violet-100 text-violet-800 border-violet-300 hover:bg-violet-200'"
                :title="hasConflict(row) ? 'Transitive conflict — click to expand' : 'Transitive impacts — click to expand'"
                @click.stop="toggleImpact(row.pkg.package_name)"
              >
                <span>{{ hasConflict(row) ? '⚠' : '↳' }}</span>
                <span>{{ row.pkg.update_transitive_impacts!.length }}</span>
              </button>
            </td>
          </tr>

          <!-- Impact sub-row -->
          <tr
            v-if="hasImpacts(row) && expandedImpacts.has(row.pkg.package_name)"
            class="bg-stone-50"
          >
            <td colspan="15" class="px-6 py-3">
              <p v-if="row.pkg.recommended_version" class="text-xs text-zinc-500 mb-2">
                Recommended update:
                <span class="font-mono font-semibold text-zinc-700">{{ row.pkg.installed_version }}</span>
                →
                <span class="font-mono font-semibold text-violet-700">{{ row.pkg.recommended_version }}</span>
              </p>
              <table class="w-full border-collapse text-xs">
                <thead>
                  <tr>
                    <th class="px-2 py-1 text-left text-[9px] font-bold uppercase tracking-widest text-zinc-400 border-b border-zinc-200">Package</th>
                    <th class="px-2 py-1 text-left text-[9px] font-bold uppercase tracking-widest text-zinc-400 border-b border-zinc-200">Current</th>
                    <th class="px-2 py-1 text-left text-[9px] font-bold uppercase tracking-widest text-zinc-400 border-b border-zinc-200">Projected</th>
                    <th class="px-2 py-1 text-left text-[9px] font-bold uppercase tracking-widest text-zinc-400 border-b border-zinc-200">Constraint</th>
                    <th class="px-2 py-1 text-left text-[9px] font-bold uppercase tracking-widest text-zinc-400 border-b border-zinc-200">Status</th>
                  </tr>
                </thead>
                <tbody>
                  <tr
                    v-for="impact in row.pkg.update_transitive_impacts"
                    :key="impact.package_name"
                    :class="impactRowClass(impact)"
                  >
                    <td class="font-mono px-2 py-1 text-zinc-700">{{ impact.package_name }}</td>
                    <td class="font-mono px-2 py-1 text-zinc-700">{{ impact.current_version ?? '(new)' }}</td>
                    <td class="font-mono px-2 py-1 text-zinc-700">{{ impact.projected_version ?? '—' }}</td>
                    <td class="font-mono px-2 py-1 text-zinc-500">{{ impact.new_constraint }}</td>
                    <td class="px-2 py-1 text-zinc-700">{{ impactStatus(impact) }}</td>
                  </tr>
                </tbody>
              </table>
              <p
                v-if="row.pkg.update_transitive_impacts!.some(i => i.has_conflict)"
                class="mt-2 text-xs text-red-600 font-medium"
              >
                ✗ No conflict-free candidate found — this recommendation may not be fully actionable.
              </p>
            </td>
          </tr>
          </template>

          <tr v-if="rows.length === 0">
            <td colspan="15" class="px-6 py-8 text-center text-sm text-zinc-400">
              No dependencies match the current filters.
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </section>
</template>
