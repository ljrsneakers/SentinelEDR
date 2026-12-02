<script setup lang="ts">
// Hand-rolled SVG donut (ring) chart. Presentational only: the parent supplies
// already-computed category counts; all geometry comes from the pure
// `donutArcs` helper so this component stays a thin template and the arc math is
// unit-tested separately. Slice colors are token-driven via the `data-sev`
// attribute + scoped CSS (same pattern as SeverityBadge), never hard-coded — a
// slice without a severity falls back to the neutral accent stroke.
import { computed } from 'vue'
import type { Severity } from '@/api'
import { donutArcs } from '@/utils/charts'

export interface DonutSegment {
  key: string
  label: string
  value: number
  sev?: Severity
}

const props = withDefaults(
  defineProps<{
    segments: DonutSegment[]
    size?: number
    thickness?: number
    centerValue?: string | number
    centerLabel?: string
    ariaLabel?: string
  }>(),
  { size: 132, thickness: 14 },
)

const cx = computed(() => props.size / 2)
const cy = computed(() => props.size / 2)
// Radius of the ring centre-line, inset by half the stroke so the band stays
// fully inside the viewBox.
const r = computed(() => (props.size - props.thickness) / 2)

const geometry = computed(() =>
  donutArcs(
    props.segments.map((s) => ({ key: s.key, value: s.value })),
    { cx: cx.value, cy: cy.value, r: r.value },
  ),
)

// Enrich arcs with the severity of their originating segment for coloring.
const sevByKey = computed(() => {
  const m: Record<string, Severity | undefined> = {}
  for (const s of props.segments) m[s.key] = s.sev
  return m
})

const rings = computed(() => geometry.value.arcs.map((a) => ({ ...a, sev: sevByKey.value[a.key] })))

const total = computed(() => geometry.value.total)
const displayValue = computed(() =>
  props.centerValue !== undefined ? String(props.centerValue) : String(total.value),
)
const isEmpty = computed(() => total.value <= 0)
</script>

<template>
  <svg
    class="donut"
    :viewBox="`0 0 ${size} ${size}`"
    role="img"
    :aria-label="ariaLabel ?? '分布图'"
  >
    <!-- background track: always a full muted ring so the chart has shape even
         when every category is zero -->
    <circle class="donut-track" :cx="cx" :cy="cy" :r="r" fill="none" :stroke-width="thickness" />
    <template v-for="ring in rings" :key="ring.key">
      <circle
        v-if="ring.full"
        class="donut-arc"
        :data-sev="ring.sev"
        :cx="cx"
        :cy="cy"
        :r="r"
        fill="none"
        :stroke-width="thickness"
      />
      <path
        v-else-if="ring.path"
        class="donut-arc"
        :data-sev="ring.sev"
        :d="ring.path"
        fill="none"
        :stroke-width="thickness"
        stroke-linecap="butt"
      />
    </template>
    <text class="donut-total" :x="cx" :y="cy" text-anchor="middle" dominant-baseline="central">
      {{ isEmpty ? '—' : displayValue }}
    </text>
    <text
      v-if="centerLabel"
      class="donut-cap"
      :x="cx"
      :y="cy + size * 0.16"
      text-anchor="middle"
      dominant-baseline="central"
    >
      {{ centerLabel }}
    </text>
  </svg>
</template>

<style scoped>
.donut {
  display: block;
  width: 100%;
  height: auto;
}
.donut-track {
  stroke: var(--c-surface-2);
}
.donut-arc {
  stroke: var(--c-accent);
}
.donut-arc[data-sev='critical'] {
  stroke: var(--c-critical);
}
.donut-arc[data-sev='high'] {
  stroke: var(--c-high);
}
.donut-arc[data-sev='medium'] {
  stroke: var(--c-medium);
}
.donut-arc[data-sev='low'] {
  stroke: var(--c-low);
}
.donut-arc[data-sev='info'] {
  stroke: var(--c-info);
}
.donut-total {
  fill: var(--c-text);
  font-size: var(--fs-2xl);
  font-weight: 700;
  font-variant-numeric: tabular-nums;
}
.donut-cap {
  fill: var(--c-text-muted);
  font-size: var(--fs-sm);
}
</style>
