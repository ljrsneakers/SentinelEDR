// Pure geometry helpers for the hand-rolled SVG charts (ChartDonut, ChartTrend)
// and the dashboard's findings-over-time bucketing. No DOM, no Vue imports — so
// every edge case (empty input, single point, all-zero, single full slice) is
// covered by fast pure-function tests (charts.spec.ts) instead of brittle mount
// assertions. The chart components stay thin templates over these results.
//
// We deliberately avoid stroke-dasharray/offset donut tricks (their sign and
// wrap-around semantics are easy to get subtly wrong and impossible to verify in
// jsdom): arcs are emitted as explicit SVG `A` path commands whose coordinates
// are exact and assertable.

// round2 keeps emitted SVG coordinates compact and makes test expectations
// stable without floating-point noise. Two decimals is well within sub-pixel.
function round2(n: number): number {
  return Math.round(n * 100) / 100
}

// ---- donut ----

export interface DonutDatum {
  key: string
  value: number
}

export interface DonutArc {
  key: string
  value: number
  fraction: number // share of the total, 0..1 (0 when total is 0)
  // SVG path `d` for the stroked ring segment; '' when the slice is empty.
  path: string
  // true when this single slice is the whole ring — the component renders a
  // <circle> instead, because a 360° arc degenerates (start point == end point).
  full: boolean
}

export interface DonutGeometry {
  arcs: DonutArc[] // aligned 1:1 with the input segments (stable :key order)
  total: number
}

// polar → cartesian with 0° at 12 o'clock, increasing clockwise (the natural
// reading direction for a progress ring).
function polar(cx: number, cy: number, r: number, angleDeg: number): { x: number; y: number } {
  const a = ((angleDeg - 90) * Math.PI) / 180
  return { x: cx + r * Math.cos(a), y: cy + r * Math.sin(a) }
}

// arcPath returns the `d` for a stroked arc from startAngle to endAngle
// (clockwise). Meant for a <path fill="none" stroke-width=thickness>.
function arcPath(cx: number, cy: number, r: number, startAngle: number, endAngle: number): string {
  const start = polar(cx, cy, r, startAngle)
  const end = polar(cx, cy, r, endAngle)
  const largeArc = endAngle - startAngle > 180 ? 1 : 0
  return `M ${round2(start.x)} ${round2(start.y)} A ${round2(r)} ${round2(r)} 0 ${largeArc} 1 ${round2(end.x)} ${round2(end.y)}`
}

// donutArcs turns category counts into ring-segment geometry. Segments are laid
// out clockwise from 12 o'clock in input order. Zero-value segments produce an
// empty path (fraction 0) but are kept in the output so the component can map
// 1:1 for stable keys. A lone non-zero segment is flagged `full` so the caller
// draws a complete circle (a 360° arc has coincident endpoints and vanishes).
export function donutArcs(
  segments: DonutDatum[],
  opts: { cx: number; cy: number; r: number },
): DonutGeometry {
  const { cx, cy, r } = opts
  let total = 0
  for (const s of segments) total += s.value > 0 ? s.value : 0

  const arcs: DonutArc[] = []
  if (total <= 0) {
    for (const s of segments)
      arcs.push({ key: s.key, value: s.value, fraction: 0, path: '', full: false })
    return { arcs, total: 0 }
  }

  const positive = segments.filter((s) => s.value > 0)
  const onlyOne = positive.length === 1

  let angle = 0 // running start angle in degrees
  for (const s of segments) {
    const v = s.value > 0 ? s.value : 0
    const fraction = v / total
    if (v <= 0) {
      arcs.push({ key: s.key, value: s.value, fraction: 0, path: '', full: false })
      continue
    }
    if (onlyOne) {
      // Whole ring — render as a circle, not a degenerate 360° arc.
      arcs.push({ key: s.key, value: s.value, fraction: 1, path: '', full: true })
      continue
    }
    const sweep = fraction * 360
    arcs.push({
      key: s.key,
      value: s.value,
      fraction,
      path: arcPath(cx, cy, r, angle, angle + sweep),
      full: false,
    })
    angle += sweep
  }
  return { arcs, total }
}

// ---- trend / sparkline ----

export interface TrendPoint {
  x: number
  y: number
}

export interface TrendGeometry {
  points: TrendPoint[] // one per input value, left→right
  line: string // "x,y x,y …" for a <polyline points=…>
  area: string // closed path down to the baseline for a filled <path d=…>
  max: number // scale used for the y-axis (>=1 so an all-zero series is flat)
  baseline: number // y of the zero line (bottom, inside padding)
}

// trendGeometry maps a value series onto an SVG box. The chart is drawn with
// preserveAspectRatio="none" so this fixed-size box stretches to the container;
// the numbers here are the intrinsic viewBox coordinates. Empty series → empty
// strings; a single value is centered as one dot on the baseline-relative curve.
export function trendGeometry(
  values: number[],
  opts: { width: number; height: number; pad?: number },
): TrendGeometry {
  const { width, height } = opts
  const pad = opts.pad ?? 2
  const baseline = round2(height - pad)
  const max = Math.max(1, ...values.map((v) => (Number.isFinite(v) && v > 0 ? v : 0)))

  if (values.length === 0) {
    return { points: [], line: '', area: '', max, baseline }
  }

  const innerW = width - 2 * pad
  const innerH = height - 2 * pad
  const n = values.length
  const points: TrendPoint[] = values.map((v, i) => {
    const clamped = Number.isFinite(v) && v > 0 ? v : 0
    const x = n === 1 ? width / 2 : pad + (innerW * i) / (n - 1)
    const y = height - pad - innerH * (clamped / max)
    return { x: round2(x), y: round2(y) }
  })

  const line = points.map((p) => `${p.x},${p.y}`).join(' ')
  const first = points[0]
  const last = points[points.length - 1]
  const area = `M ${first.x},${baseline} L ${line.replace(/ /g, ' L ')} L ${last.x},${baseline} Z`
  return { points, line, area, max, baseline }
}

// ---- day bucketing (dashboard findings trend) ----

export interface DayBucket {
  label: string // "MM-DD" (local)
  value: number
  dayStartMs: number // local midnight of the bucket
}

// bucketByDay counts timestamps into the last `days` local-day buckets ending
// today. `nowMs` is injected (never Date.now() internally) so the mapping is
// deterministic in tests. Invalid/absent timestamps and anything outside the
// window are ignored — never throws.
//
// Buckets and indexing use pure local-calendar arithmetic — the Date ctor walks
// true local midnights (normalizing out-of-range day-of-month) and stamps map by
// their own "YYYY-MM-DD" key — so nothing divides milliseconds by a fixed 24h.
// That keeps labels and counts on real calendar days even across a DST
// transition (a 23h/25h local day would otherwise shift a fixed-stride bucket).
export function bucketByDay(
  isoTimestamps: Array<string | undefined | null>,
  opts: { days: number; nowMs: number },
): DayBucket[] {
  const days = Math.max(1, Math.floor(opts.days))
  const now = new Date(opts.nowMs)
  const pad = (x: number) => String(x).padStart(2, '0')
  // Local calendar key; unique per day within any realistic window.
  const dayKey = (d: Date) => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`

  const buckets: DayBucket[] = []
  const indexByKey = new Map<string, number>()
  for (let i = 0; i < days; i++) {
    // Offset from today by whole calendar days; the ctor lands on true local
    // midnight regardless of DST and normalizes negative day-of-month.
    const d = new Date(now.getFullYear(), now.getMonth(), now.getDate() - (days - 1) + i)
    buckets.push({
      label: `${pad(d.getMonth() + 1)}-${pad(d.getDate())}`,
      value: 0,
      dayStartMs: d.getTime(),
    })
    indexByKey.set(dayKey(d), i)
  }

  for (const iso of isoTimestamps) {
    if (!iso) continue
    const t = Date.parse(iso)
    if (Number.isNaN(t)) continue
    const idx = indexByKey.get(dayKey(new Date(t)))
    if (idx !== undefined) buckets[idx].value++
  }
  return buckets
}

// ---- attack-chain DAG (branch / join topology inferred from entity provenance) ----
//
// The chain timeline is a flat, seq-ordered list with no explicit parent links —
// but each event carries an entity snapshot before (`entity_before`) and after
// (`entity_after`) it acted. We recover the causal DAG from those snapshots by a
// classic reaching-definition (def-use) analysis over "entity tokens" (`key=val`):
//
//   * An event PRODUCES a token when it appears in entity_after but not with the
//     same value in entity_before — a genuine new/mutated entity, never a
//     passthrough constant (a `user=root` carried through unchanged is not a def).
//   * An event CONSUMES every token in its entity_before.
//   * Edge A → B exists when B consumes a token whose LATEST earlier producer is A
//     (A.seq < B.seq). One producer feeding several consumers is a FORK; several
//     producers converging on one consumer is a JOIN — exactly the structure the
//     linear kill-chain strip cannot show.
//
// A non-root event that shares no entity with anything before it falls back to a
// seq-backbone edge (previous event → this one) so the graph stays connected and
// readable; a chain with no entity data at all degenerates to a single left→right
// path (branching:false), and the caller can then skip the DAG card entirely.
//
// Pure geometry/topology only (no DOM, no Vue, no domain imports): the layout is
// fully determined by the input, so every case — empty, single node, linear,
// fork, join, passthrough — is covered by fast pure-function tests. The component
// supplies node text (action/tactic/time) by looking events up by seq.

// Minimal structural input — ChainEvent is assignable to this without coupling
// this module to the API layer.
export interface DagEventInput {
  seq: number
  entity_before?: Record<string, string>
  entity_after?: Record<string, string>
}

export interface DagNodeLayout {
  seq: number // event seq — stable node id
  depth: number // layer index (longest path from a root), 0-based, left→right
  row: number // position within the layer, 0-based, ordered by seq, top→bottom
  x: number // node top-left x (px)
  y: number // node top-left y (px)
  inDeg: number // incoming edge count (>=2 ⇒ a join)
  outDeg: number // outgoing edge count (>=2 ⇒ a fork)
}

export interface DagEdgeLayout {
  from: number // parent seq
  to: number // child seq
  kind: 'provenance' | 'flow' // 'provenance' = shared entity; 'flow' = seq-backbone fallback
  path: string // SVG cubic-bezier `d`, parent right-anchor → child left-anchor
}

export interface DagLayout {
  nodes: DagNodeLayout[] // ordered by seq
  edges: DagEdgeLayout[] // ordered by (from, to)
  width: number // canvas width (px)
  height: number // canvas height (px)
  branching: boolean // true iff any node has inDeg>=2 or outDeg>=2
  nodeW: number // node box width (px), echoed for the renderer
  nodeH: number // node box height (px)
}

// Layout constants. Fixed node boxes on a (depth × row) grid make the layout
// deterministic and assertable; the column gap leaves room for the edge curves
// and arrowheads.
const DAG_NODE_W = 190
const DAG_NODE_H = 96
const DAG_COL_GAP = 60
const DAG_ROW_GAP = 22
const DAG_PAD = 8

// tokensOf returns the consumer and producer token sets for one event.
function tokensOf(ev: DagEventInput): { consumes: string[]; produces: string[] } {
  const before = ev.entity_before ?? {}
  const after = ev.entity_after ?? {}
  const consumes = Object.entries(before).map(([k, v]) => `${k}=${v}`)
  // A token is produced only when after differs from before for that key — a
  // brand-new key or a changed value. Unchanged passthroughs are not defs.
  const produces = Object.entries(after)
    .filter(([k, v]) => before[k] !== v)
    .map(([k, v]) => `${k}=${v}`)
  return { consumes, produces }
}

export function buildDag(events: DagEventInput[]): DagLayout {
  const shell = { nodeW: DAG_NODE_W, nodeH: DAG_NODE_H }
  // Copy before sorting so the reactive source array is never mutated.
  const evs = [...(events ?? [])].sort((a, b) => a.seq - b.seq)
  if (evs.length === 0) {
    return { nodes: [], edges: [], width: 0, height: 0, branching: false, ...shell }
  }

  // Single left→right reaching-definition pass. Because every edge points from a
  // smaller seq to a larger one, a single ascending sweep sees each consumer's
  // producers before registering that event's own productions.
  const lastProducer = new Map<string, number>() // token → most-recent producing seq
  const parentsOf = new Map<number, Array<{ seq: number; kind: 'provenance' | 'flow' }>>()
  for (let i = 0; i < evs.length; i++) {
    const ev = evs[i]
    const { consumes, produces } = tokensOf(ev)
    const provSeqs = new Set<number>()
    for (const tok of consumes) {
      const p = lastProducer.get(tok)
      if (p !== undefined && p !== ev.seq) provSeqs.add(p)
    }
    const parents: Array<{ seq: number; kind: 'provenance' | 'flow' }> = []
    if (provSeqs.size > 0) {
      for (const p of provSeqs) parents.push({ seq: p, kind: 'provenance' })
    } else if (i > 0) {
      // Backbone fallback keeps the graph connected when provenance is silent.
      parents.push({ seq: evs[i - 1].seq, kind: 'flow' })
    }
    parentsOf.set(ev.seq, parents)
    // Register productions AFTER computing parents so an event can't be its own
    // parent and only strictly-earlier producers are visible.
    for (const tok of produces) lastProducer.set(tok, ev.seq)
  }

  // Longest-path layering: depth = 0 for roots, else max(parent depth)+1. Parents
  // always precede by seq, so an ascending sweep has them ready.
  const depthOf = new Map<number, number>()
  for (const ev of evs) {
    let d = 0
    for (const p of parentsOf.get(ev.seq)!) d = Math.max(d, (depthOf.get(p.seq) ?? 0) + 1)
    depthOf.set(ev.seq, d)
  }

  // Row within a layer: seq order, one column per depth.
  const rowsAtDepth = new Map<number, number>()
  const rowOf = new Map<number, number>()
  for (const ev of evs) {
    const d = depthOf.get(ev.seq)!
    const r = rowsAtDepth.get(d) ?? 0
    rowOf.set(ev.seq, r)
    rowsAtDepth.set(d, r + 1)
  }

  // Out-degree by tallying every edge's parent.
  const outDeg = new Map<number, number>()
  for (const ev of evs) {
    for (const p of parentsOf.get(ev.seq)!) outDeg.set(p.seq, (outDeg.get(p.seq) ?? 0) + 1)
  }

  const xOf = (depth: number) => DAG_PAD + depth * (DAG_NODE_W + DAG_COL_GAP)
  const yOf = (row: number) => DAG_PAD + row * (DAG_NODE_H + DAG_ROW_GAP)

  const nodes: DagNodeLayout[] = evs.map((ev) => {
    const depth = depthOf.get(ev.seq)!
    const row = rowOf.get(ev.seq)!
    return {
      seq: ev.seq,
      depth,
      row,
      x: xOf(depth),
      y: yOf(row),
      inDeg: parentsOf.get(ev.seq)!.length,
      outDeg: outDeg.get(ev.seq) ?? 0,
    }
  })

  const nodeBySeq = new Map<number, DagNodeLayout>(nodes.map((n) => [n.seq, n]))
  const edges: DagEdgeLayout[] = []
  for (const ev of evs) {
    const child = nodeBySeq.get(ev.seq)!
    for (const p of parentsOf.get(ev.seq)!) {
      const parent = nodeBySeq.get(p.seq)!
      // Parent right-anchor → child left-anchor; depth is strictly increasing so
      // x2 > x1 always and the curve reads left→right.
      const x1 = parent.x + DAG_NODE_W
      const y1 = parent.y + DAG_NODE_H / 2
      const x2 = child.x
      const y2 = child.y + DAG_NODE_H / 2
      const dx = Math.max(16, (x2 - x1) / 2)
      const path = `M ${round2(x1)} ${round2(y1)} C ${round2(x1 + dx)} ${round2(y1)}, ${round2(
        x2 - dx,
      )} ${round2(y2)}, ${round2(x2)} ${round2(y2)}`
      edges.push({ from: p.seq, to: ev.seq, kind: p.kind, path })
    }
  }
  edges.sort((a, b) => a.from - b.from || a.to - b.to)

  const maxDepth = Math.max(...nodes.map((n) => n.depth))
  const maxRows = Math.max(...rowsAtDepth.values())
  const width = DAG_PAD * 2 + (maxDepth + 1) * DAG_NODE_W + maxDepth * DAG_COL_GAP
  const height = DAG_PAD * 2 + maxRows * DAG_NODE_H + (maxRows - 1) * DAG_ROW_GAP
  const branching = nodes.some((n) => n.inDeg >= 2 || n.outDeg >= 2)

  return { nodes, edges, width, height, branching, ...shell }
}
