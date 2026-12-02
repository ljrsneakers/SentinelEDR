import { describe, it, expect } from 'vitest'
import { donutArcs, trendGeometry, bucketByDay, buildDag } from './charts'
import type { DagEventInput } from './charts'

describe('donutArcs', () => {
  const opts = { cx: 50, cy: 50, r: 40 }

  it('sums only positive values into the total', () => {
    const { total } = donutArcs(
      [
        { key: 'a', value: 5 },
        { key: 'b', value: 0 },
        { key: 'c', value: 3 },
      ],
      opts,
    )
    expect(total).toBe(8)
  })

  it('emits one arc per input segment in order, fractions summing to 1', () => {
    const { arcs } = donutArcs(
      [
        { key: 'crit', value: 5 },
        { key: 'high', value: 3 },
        { key: 'low', value: 2 },
      ],
      opts,
    )
    expect(arcs.map((a) => a.key)).toEqual(['crit', 'high', 'low'])
    const sum = arcs.reduce((s, a) => s + a.fraction, 0)
    expect(sum).toBeCloseTo(1, 6)
    // each positive slice is a real ring segment (path with an arc command)
    for (const a of arcs) {
      expect(a.full).toBe(false)
      expect(a.path.startsWith('M ')).toBe(true)
      expect(a.path).toContain(' A ')
    }
  })

  it('renders a lone non-zero segment as a full circle (no degenerate 360° arc)', () => {
    const { arcs } = donutArcs(
      [
        { key: 'crit', value: 7 },
        { key: 'high', value: 0 },
      ],
      opts,
    )
    const crit = arcs.find((a) => a.key === 'crit')!
    const high = arcs.find((a) => a.key === 'high')!
    expect(crit.full).toBe(true)
    expect(crit.path).toBe('')
    expect(crit.fraction).toBe(1)
    expect(high.fraction).toBe(0)
    expect(high.path).toBe('')
  })

  it('handles an all-zero (empty) dataset without arcs', () => {
    const { arcs, total } = donutArcs(
      [
        { key: 'a', value: 0 },
        { key: 'b', value: 0 },
      ],
      opts,
    )
    expect(total).toBe(0)
    expect(arcs.every((a) => a.path === '' && !a.full && a.fraction === 0)).toBe(true)
  })
})

describe('trendGeometry', () => {
  const box = { width: 100, height: 40, pad: 2 }

  it('returns empty geometry for an empty series but a safe (>=1) scale', () => {
    const g = trendGeometry([], box)
    expect(g.points).toEqual([])
    expect(g.line).toBe('')
    expect(g.area).toBe('')
    expect(g.max).toBeGreaterThanOrEqual(1)
  })

  it('centers a single value horizontally', () => {
    const g = trendGeometry([3], box)
    expect(g.points).toHaveLength(1)
    expect(g.points[0].x).toBe(50)
  })

  it('spreads points left→right with monotonic x and in-bounds y', () => {
    const g = trendGeometry([1, 4, 2, 8], box)
    expect(g.points).toHaveLength(4)
    for (let i = 1; i < g.points.length; i++) {
      expect(g.points[i].x).toBeGreaterThan(g.points[i - 1].x)
    }
    for (const p of g.points) {
      expect(p.y).toBeGreaterThanOrEqual(box.pad)
      expect(p.y).toBeLessThanOrEqual(box.height - box.pad)
    }
    // peak value maps to the top (smallest y) inside the padding
    expect(g.max).toBe(8)
    expect(Math.min(...g.points.map((p) => p.y))).toBe(box.pad)
    // polyline + closed area
    expect(g.line).toMatch(/^\d/)
    expect(g.line.split(' ')).toHaveLength(4)
    expect(g.area.startsWith('M ')).toBe(true)
    expect(g.area.endsWith(' Z')).toBe(true)
  })

  it('draws an all-zero series flat on the baseline', () => {
    const g = trendGeometry([0, 0, 0], box)
    expect(g.max).toBe(1)
    for (const p of g.points) expect(p.y).toBe(g.baseline)
  })
})

describe('bucketByDay', () => {
  // Fixed local "now": 2026-06-15 12:00. Build sample stamps via the local Date
  // constructor + toISOString so the local-day mapping round-trips regardless of
  // the runner's timezone (same trick as format.spec.ts).
  const nowMs = new Date(2026, 5, 15, 12, 0, 0).getTime()
  const iso = (y: number, mo: number, d: number, h = 9) => new Date(y, mo, d, h).toISOString()

  it('counts stamps into the correct local-day buckets and drops out-of-window/invalid', () => {
    const buckets = bucketByDay(
      [
        iso(2026, 5, 15), // today            → idx 6
        iso(2026, 5, 15, 22), // today again  → idx 6
        iso(2026, 5, 14), // yesterday        → idx 5
        iso(2026, 5, 12), // 3 days ago       → idx 3
        iso(2026, 5, 5), // 10 days ago       → out of window
        iso(2026, 5, 16), // tomorrow         → out of window (future)
        'not-a-date', // invalid              → dropped
        undefined, // absent                  → dropped
      ],
      { days: 7, nowMs },
    )
    expect(buckets).toHaveLength(7)
    expect(buckets.map((b) => b.value)).toEqual([0, 0, 0, 1, 0, 1, 2])
    // window is June 9..15; labels are MM-DD, oldest first
    expect(buckets[0].label).toBe('06-09')
    expect(buckets[6].label).toBe('06-15')
  })

  it('always returns at least one bucket', () => {
    const buckets = bucketByDay([], { days: 0, nowMs })
    expect(buckets.length).toBeGreaterThanOrEqual(1)
    expect(buckets.every((b) => b.value === 0)).toBe(true)
  })
})

describe('buildDag', () => {
  const ev = (
    seq: number,
    before?: Record<string, string>,
    after?: Record<string, string>,
  ): DagEventInput => ({ seq, entity_before: before, entity_after: after })

  // Convenience lookups so assertions read by seq, not array index.
  const bySeq = (dag: ReturnType<typeof buildDag>) => new Map(dag.nodes.map((n) => [n.seq, n]))
  const pairs = (dag: ReturnType<typeof buildDag>) => dag.edges.map((e) => [e.from, e.to])

  it('returns an empty, non-branching layout for no events', () => {
    const dag = buildDag([])
    expect(dag.nodes).toEqual([])
    expect(dag.edges).toEqual([])
    expect(dag.branching).toBe(false)
    expect(dag.width).toBe(0)
    expect(dag.height).toBe(0)
  })

  it('renders a lone event as a single root node with no edges', () => {
    const dag = buildDag([ev(1, {}, { ip: '45.9.148.99' })])
    expect(dag.nodes).toHaveLength(1)
    expect(dag.edges).toHaveLength(0)
    expect(dag.nodes[0]).toMatchObject({ seq: 1, depth: 0, row: 0, inDeg: 0, outDeg: 0 })
    expect(dag.branching).toBe(false)
  })

  it('degenerates a chain with no entity data into a linear backbone (branching:false)', () => {
    // Input given out of seq order to prove it sorts first.
    const dag = buildDag([ev(3), ev(1), ev(2)])
    expect(dag.branching).toBe(false)
    expect(pairs(dag)).toEqual([
      [1, 2],
      [2, 3],
    ])
    expect(dag.edges.every((e) => e.kind === 'flow')).toBe(true)
    const n = bySeq(dag)
    expect([n.get(1)!.depth, n.get(2)!.depth, n.get(3)!.depth]).toEqual([0, 1, 2])
    expect([n.get(1)!.outDeg, n.get(3)!.outDeg]).toEqual([1, 0])
  })

  it('infers fork and join topology from entity provenance', () => {
    // 1 spawns pid 1001; 2 & 3 both act off that pid (FORK at 1); 4 chains off 2;
    // 5 converges cron(from 4) + authorized_keys(from 3) (JOIN at 5).
    const dag = buildDag([
      ev(1, {}, { ip: '45.9.148.99', pid: '1001' }),
      ev(2, { pid: '1001' }, { file: '/www/shell.php' }),
      ev(3, { pid: '1001' }, { akey: '/root/.ssh/authorized_keys' }),
      ev(4, { file: '/www/shell.php' }, { cron: '/etc/cron.d/x' }),
      ev(5, { cron: '/etc/cron.d/x', akey: '/root/.ssh/authorized_keys' }, {}),
    ])
    expect(dag.branching).toBe(true)
    expect(dag.nodes).toHaveLength(5)
    // Edge set (sorted by from,to) and all provenance-derived.
    expect(pairs(dag)).toEqual([
      [1, 2],
      [1, 3],
      [2, 4],
      [3, 5],
      [4, 5],
    ])
    expect(dag.edges.every((e) => e.kind === 'provenance')).toBe(true)
    const n = bySeq(dag)
    // Depths: 1→0, 2/3→1, 4→2, 5→3 (longest path).
    expect([1, 2, 3, 4, 5].map((s) => n.get(s)!.depth)).toEqual([0, 1, 1, 2, 3])
    // Fork at 1 (out 2), join at 5 (in 2).
    expect(n.get(1)!.outDeg).toBe(2)
    expect(n.get(5)!.inDeg).toBe(2)
    // Same-depth siblings stack by seq: 2 above 3.
    expect([n.get(2)!.row, n.get(3)!.row]).toEqual([0, 1])
    // Geometry constants locked (nodeW 190, gap 60, pad 8; nodeH 96, rowGap 22).
    expect(dag.width).toBe(956)
    expect(dag.height).toBe(230)
    for (const e of dag.edges) expect(e.path).toMatch(/^M .* C /)
  })

  it('ignores unchanged passthrough entities, linking a consumer to the real definer', () => {
    // user=root is carried through 2 unchanged, so it is NOT a def there; 3's
    // consumption of user=root must link back to 1 (the true producer), not 2.
    const dag = buildDag([
      ev(1, {}, { user: 'root', pid: '1001' }),
      ev(2, { pid: '1001', user: 'root' }, { pid: '2002', user: 'root' }),
      ev(3, { user: 'root' }, {}),
    ])
    expect(pairs(dag)).toEqual([
      [1, 2],
      [1, 3],
    ])
    // 1 fed both 2 and 3 → fork.
    expect(bySeq(dag).get(1)!.outDeg).toBe(2)
    expect(dag.branching).toBe(true)
  })

  it('links a consumer to the latest producer of a token, mixing flow and provenance', () => {
    // Both 1 and 2 (re)produce file=/tmp/a; 2 consumes nothing of its own, so it
    // hangs off 1 by the seq backbone (a flow edge). 3 consumes file=/tmp/a and
    // must resolve to the LATEST producer (2), not the first (1) — a provenance
    // edge. This exercises the lastProducer overwrite and a mixed-kind graph.
    const dag = buildDag([
      ev(1, {}, { file: '/tmp/a' }),
      ev(2, {}, { file: '/tmp/a' }),
      ev(3, { file: '/tmp/a' }, {}),
    ])
    expect(pairs(dag)).toEqual([
      [1, 2],
      [2, 3],
    ])
    const kindOf = new Map(dag.edges.map((e) => [`${e.from}-${e.to}`, e.kind]))
    expect(kindOf.get('1-2')).toBe('flow') // 2 had nothing to consume → backbone
    expect(kindOf.get('2-3')).toBe('provenance') // latest producer (2) wins over 1
    // Had 3 wrongly linked to 1, node 1 would fork (outDeg 2) → branching true.
    expect(dag.branching).toBe(false)
    const n = bySeq(dag)
    expect([n.get(1)!.depth, n.get(2)!.depth, n.get(3)!.depth]).toEqual([0, 1, 2])
  })
})
