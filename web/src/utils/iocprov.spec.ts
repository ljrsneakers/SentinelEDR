import { describe, it, expect } from 'vitest'
import { iocProvenance, iocKey } from './iocprov'

describe('iocProvenance', () => {
  it('maps each indicator to the event seqs that referenced it', () => {
    const p = iocProvenance({
      src_ip: '45.9.148.99',
      timeline: [
        { seq: 1, entity_before: { pid: '1001' }, entity_after: { file: '/www/shell.php' } },
        {
          seq: 2,
          entity_before: { file: '/www/shell.php' },
          entity_after: { cron: '/etc/cron.d/x' },
        },
        { seq: 3, entity_after: { ip: '45.9.148.99' } }, // dupes the seed src_ip
      ],
    })
    // Seed IP also seen at step 3 → source-flagged AND anchored to seq 3.
    expect(p.get('ip 45.9.148.99')).toEqual({ seqs: [3], fromSource: true })
    // pid routes to the process category (categoryOf), anchored to seq 1.
    expect(p.get('process 1001')).toEqual({ seqs: [1], fromSource: false })
    // File referenced in event 1 (after) and event 2 (before) → both steps, one entry.
    expect(p.get('file /www/shell.php')).toEqual({ seqs: [1, 2], fromSource: false })
    expect(p.get('persistence /etc/cron.d/x')).toEqual({ seqs: [2], fromSource: false })
  })

  it('sorts and dedupes seqs regardless of scan order', () => {
    const p = iocProvenance({
      timeline: [
        // Same value on both sides of one event → a single seq, not two.
        { seq: 5, entity_before: { user: 'root' }, entity_after: { user: 'root' } },
        // A smaller seq scanned later → output must be ascending, not insertion order.
        { seq: 2, entity_after: { user: 'root' } },
      ],
    })
    expect(p.get('account root')).toEqual({ seqs: [2, 5], fromSource: false })
  })

  it('flags a source IP that never recurs in the timeline as source-only (no steps)', () => {
    const p = iocProvenance({
      src_ip: '45.9.148.99',
      timeline: [{ seq: 1, entity_after: { file: '/x' } }],
    })
    expect(p.get('ip 45.9.148.99')).toEqual({ seqs: [], fromSource: true })
  })

  it('keeps the same value under two categories as two provenance entries', () => {
    // Mirrors extractIocs dedupe: `${category} ${value}`, so ip vs network host split.
    const p = iocProvenance({
      timeline: [{ seq: 7, entity_after: { ip: '1.2.3.4', host: '1.2.3.4' } }],
    })
    expect(p.get('ip 1.2.3.4')).toEqual({ seqs: [7], fromSource: false })
    expect(p.get('network 1.2.3.4')).toEqual({ seqs: [7], fromSource: false })
    expect(p.size).toBe(2)
  })

  it('tolerates a missing seq and ignores blank values / blank source', () => {
    const p = iocProvenance({
      src_ip: '  ', // blank → no source entry at all
      timeline: [
        { entity_after: { file: '/tmp/x' } }, // no seq → presence, but no anchor
        { seq: 3, entity_after: { file: '   ' } }, // blank value ignored
      ],
    })
    expect(p.get('file /tmp/x')).toEqual({ seqs: [], fromSource: false })
    // The only key is the one real indicator — no blank-source, no blank-value key.
    expect([...p.keys()]).toEqual(['file /tmp/x'])
  })

  it('iocKey joins category and value the same way extractIocs dedupes', () => {
    expect(iocKey('ip', '45.9.148.99')).toBe('ip 45.9.148.99')
  })
})
