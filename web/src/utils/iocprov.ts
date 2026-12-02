// Provenance for extracted indicators — the inverse of extractIocs. extractIocs
// distills the whole timeline into a deduped indicator list; this maps each
// indicator back to WHERE it came from: the sorted set of event `seq`s whose
// before/after snapshot referenced the value, plus whether it also seeds from the
// chain's source IP. The IOC panel uses it to show "来源 · 步骤 #1 #3" per row,
// closing the timeline↔IOC round-trip so an analyst can jump from an indicator to
// the exact steps that produced it. Pure and text-only (no DOM) — unit-tested.
//
// Indicators are keyed by `${category} ${value}` — the SAME identity extractIocs
// dedupes by — and category routing reuses the exported categoryOf so the two
// modules can never drift apart.

import { categoryOf } from './iocs'

export interface IocProvenance {
  // Event seqs (sorted ascending, unique) whose entity snapshot referenced this
  // indicator. Empty when the indicator only seeds from the source IP.
  seqs: number[]
  // True when the indicator seeds from chain.src_ip (may also appear in seqs).
  fromSource: boolean
}

// Minimal chain shape — ChainDetail/ChainEvent are structurally assignable.
export interface ProvChainInput {
  src_ip?: string
  timeline?: Array<{
    seq?: number
    entity_before?: Record<string, string>
    entity_after?: Record<string, string>
  }>
}

// Join key linking a provenance entry to an extractIocs indicator. Callers build
// it from an IocGroup.category + IocItem.value to look provenance up per row.
export function iocKey(category: string, value: string): string {
  return `${category} ${value}`
}

export function iocProvenance(chain: ProvChainInput): Map<string, IocProvenance> {
  const acc = new Map<string, { seqs: Set<number>; fromSource: boolean }>()

  const touch = (
    rawKey: string,
    rawVal: string | undefined,
    seq: number | undefined,
    fromSource: boolean,
  ): void => {
    const value = rawVal?.trim()
    if (!value) return
    const key = iocKey(categoryOf(rawKey), value)
    const entry = acc.get(key) ?? { seqs: new Set<number>(), fromSource: false }
    if (fromSource) entry.fromSource = true
    // Only record a locatable step; an event without a seq contributes presence
    // (via the key) but no navigable anchor.
    if (typeof seq === 'number') entry.seqs.add(seq)
    acc.set(key, entry)
  }

  // Mirror extractIocs's scan order exactly: seed the source IP (kind 'src_ip'),
  // then each event's before-snapshot then after-snapshot.
  touch('src_ip', chain.src_ip, undefined, true)
  for (const ev of chain.timeline ?? []) {
    for (const [k, v] of Object.entries(ev.entity_before ?? {})) touch(k, v, ev.seq, false)
    for (const [k, v] of Object.entries(ev.entity_after ?? {})) touch(k, v, ev.seq, false)
  }

  const out = new Map<string, IocProvenance>()
  for (const [key, e] of acc) {
    out.set(key, { seqs: [...e.seqs].sort((a, b) => a - b), fromSource: e.fromSource })
  }
  return out
}
