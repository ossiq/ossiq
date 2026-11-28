import type { CutoffHeldFixExport } from '@/types/report'

/** Why the fix is not installed, worded as `ossiq status` words it. */
export function heldFixReason(fix: CutoffHeldFixExport): string {
  const cutoff = fix.cutoff ? ` (cutoff ${fix.cutoff.slice(0, 10)})` : ''
  return `${fix.version} fixes ${fix.fixes.join(', ')}, but ${fix.refused_by} refuses it${cutoff}`
}
