import { describe, it, expect } from 'vitest'
import { mount } from '@vue/test-utils'
import DependencyDetailPanel from '../components/DependencyDetailPanel.vue'
import ReportTable from '../components/ReportTable.vue'
import { heldFixReason } from '../composables/cutoffHeldFix'
import type { ReportRow } from '../composables/useReportFilters'
import type { CutoffHeldFixExport, PackageMetrics } from '../types/report'

const FIX: CutoffHeldFixExport = {
  version: '2026.10.18',
  published_at: '2026-10-18T16:21:06+00:00',
  refused_by: 'uv exclude-newer',
  cutoff: '2026-09-18T00:00:00+00:00',
  exception_setting: '[tool.uv] exclude-newer-package',
  fixes: ['GHSA-6q48-6c7w-9gw2'],
  command: 'ossiq upgrade start ./api --update-strategy security --override certifi==2026.10.18',
}

describe('cutoff held fix wording', () => {
  it('names the fix, the advisory, the setting and the cutoff date', () => {
    expect(heldFixReason(FIX)).toBe(
      '2026.10.18 fixes GHSA-6q48-6c7w-9gw2, but uv exclude-newer refuses it (cutoff 2026-09-18)',
    )
  })

  it('leaves the date out when no single cutoff applies', () => {
    expect(heldFixReason({ ...FIX, cutoff: null })).toBe('2026.10.18 fixes GHSA-6q48-6c7w-9gw2, but uv exclude-newer refuses it')
  })
})

describe('DependencyDetailPanel held fix', () => {
  function mountNode(cutoff_held_fix: CutoffHeldFixExport | null) {
    return mount(DependencyDetailPanel, {
      props: { node: { name: 'certifi', version_installed: '2026.7.22', isDuplicate: false, cutoff_held_fix }, isOpen: true },
    })
  }

  it('says why the fix is out, where the exception goes, and shows the command the export wrote', () => {
    const block = mountNode(FIX).find('[data-testid="cutoff-held-fix"]')

    expect(block.exists()).toBe(true)
    expect(block.text()).toContain(heldFixReason(FIX))
    expect(block.text()).toContain('[tool.uv] exclude-newer-package')
    expect(block.text()).toContain(FIX.command)
  })

  it('draws nothing when no fix is held', () => {
    expect(mountNode(null).find('[data-testid="cutoff-held-fix"]').exists()).toBe(false)
  })
})

describe('ReportTable held fix badge', () => {
  function mountRow(over: Partial<PackageMetrics>) {
    const pkg = { package_name: 'certifi', installed_version: '2026.7.22', cve: [], is_optional_dependency: false, ...over } as PackageMetrics
    const row = {
      pkg,
      isDev: false,
      driftStatus: 'LATEST',
      whatsNext: pkg.next_action ?? null,
      timeLagDisplay: '0d',
      versionAgeDisplay: '0d',
      cveCount: 0,
      registryUrl: '',
      license: [],
      hasTransitiveCve: false,
      isPrerelease: false,
      isYanked: false,
      isDeprecated: false,
      registryStatus: null,
      isPackageUnpublished: false,
    } as ReportRow
    return mount(ReportTable, { props: { rows: [row], sortColumn: null, sortDirection: 'none', registry: 'pypi' } })
  }

  it('flags the row, with the reason on hover', () => {
    const badge = mountRow({ cutoff_held_fix: FIX }).find('[data-testid="cutoff-held-fix-badge"]')

    expect(badge.exists()).toBe(true)
    expect(badge.attributes('title')).toBe(heldFixReason(FIX))
  })

  it('shows no badge without a held fix', () => {
    expect(mountRow({}).find('[data-testid="cutoff-held-fix-badge"]').exists()).toBe(false)
  })
})

describe('ReportTable private badge', () => {
  function mountRow(over: Partial<PackageMetrics>) {
    const pkg = { package_name: '@acme/lib', installed_version: '1.0.0', cve: [], is_optional_dependency: false, ...over } as PackageMetrics
    const row = {
      pkg,
      isDev: false,
      driftStatus: 'LATEST',
      whatsNext: null,
      timeLagDisplay: '0d',
      versionAgeDisplay: '0d',
      cveCount: 0,
      registryUrl: '',
      license: [],
      hasTransitiveCve: false,
      isPrerelease: false,
      isYanked: false,
      isDeprecated: false,
      registryStatus: null,
      isPackageUnpublished: false,
    } as ReportRow
    return mount(ReportTable, { props: { rows: [row], sortColumn: null, sortDirection: 'none', registry: 'npm' } })
  }

  it('flags a private package, saying its CVE count is not a clean result', () => {
    const badge = mountRow({ is_private: true }).find('[data-testid="private-badge"]')

    expect(badge.exists()).toBe(true)
    expect(badge.attributes('title')).toContain('not a clean result')
  })

  it('shows no badge for a public package', () => {
    expect(mountRow({}).find('[data-testid="private-badge"]').exists()).toBe(false)
  })
})

describe('held package', () => {
  it('shows the reason in the panel', () => {
    const node = { name: 'certifi', version_installed: '2026.7.22', isDuplicate: false, held: 'breaks our proxy' }
    const panel = mount(DependencyDetailPanel, { props: { node, isOpen: true } })

    expect(panel.find('[data-testid="held-reason"]').text()).toContain('breaks our proxy')
  })
})
