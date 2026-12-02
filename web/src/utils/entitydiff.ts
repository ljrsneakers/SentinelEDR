// Pure per-event entity diff for the attack-chain timeline. Each event carries a
// before/after entity snapshot (Record<string, string>); the timeline renders the
// two snapshots side by side, but an analyst triaging a chain wants to see, per
// step, exactly which entities the step MUTATED — a new file dropped, a uid
// escalated, a marker cleaned up. This classifies every key as added / removed /
// changed / unchanged and summarizes the counts for an at-a-glance badge. It is
// pure and text-only (no DOM) so it is covered by fast unit tests; the timeline
// view is a thin renderer that colors rows by the status this returns.

export type EntityChange = 'added' | 'removed' | 'changed' | 'unchanged'

export interface EntityDiffSummary {
  added: number
  removed: number
  changed: number
  unchanged: number
}

export interface EntityDiff {
  // Status of each key present on the before side: removed | changed | unchanged.
  before: Record<string, EntityChange>
  // Status of each key present on the after side: added | changed | unchanged.
  after: Record<string, EntityChange>
  // Distinct-key counts across the union; a changed key is counted once (after).
  summary: EntityDiffSummary
}

export function diffEntities(
  before?: Record<string, string>,
  after?: Record<string, string>,
): EntityDiff {
  const b = before ?? {}
  const a = after ?? {}
  const beforeStatus: Record<string, EntityChange> = {}
  const afterStatus: Record<string, EntityChange> = {}
  const summary: EntityDiffSummary = { added: 0, removed: 0, changed: 0, unchanged: 0 }

  // Before side: a key absent from `after` was removed; a key whose value differs
  // was changed (counted on the after pass to avoid double counting); else unchanged.
  for (const [k, v] of Object.entries(b)) {
    if (!(k in a)) {
      beforeStatus[k] = 'removed'
      summary.removed++
    } else if (a[k] !== v) {
      beforeStatus[k] = 'changed'
    } else {
      beforeStatus[k] = 'unchanged'
    }
  }
  // After side: a key absent from `before` was added; a differing value is the
  // changed case (counted here, once); an equal value is unchanged (counted here).
  for (const [k, v] of Object.entries(a)) {
    if (!(k in b)) {
      afterStatus[k] = 'added'
      summary.added++
    } else if (b[k] !== v) {
      afterStatus[k] = 'changed'
      summary.changed++
    } else {
      afterStatus[k] = 'unchanged'
      summary.unchanged++
    }
  }

  return { before: beforeStatus, after: afterStatus, summary }
}
