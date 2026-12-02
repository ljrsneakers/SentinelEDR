<script setup lang="ts">
// Hand-rolled SVG trend/sparkline (area + line + last-point marker). The parent
// passes a labelled value series (e.g. findings-per-day); geometry comes from
// the pure `trendGeometry` helper. Drawn in an intrinsic viewBox and stretched
// to the container with preserveAspectRatio="none"; strokes use
// vector-effect="non-scaling-stroke" so the line thickness stays uniform under
// the non-uniform x-stretch. Colors are token-driven via scoped CSS.
import { computed } from 'vue'
import { trendGeometry } from '@/utils/charts'

export interface TrendSeriesPoint {
  label: string
  value: number
}

const props = withDefaults(
  defineProps<{
    points: TrendSeriesPoint[]
    height?: number
    ariaLabel?: string
  }>(),
  { height: 56 },
)

// Intrinsic horizontal units; the svg stretches to the container width.
const VIEW_W = 100

const geometry = computed(() =>
  trendGeometry(
    props.points.map((p) => p.value),
    { width: VIEW_W, height: props.height, pad: 3 },
  ),
)

const hasData = computed(() => props.points.length > 0)
const lastPoint = computed(() => {
  const pts = geometry.value.points
  return pts.length ? pts[pts.length - 1] : null
})
// Peak shown in the axis is the true max of the input values, not the geometry
// scale (which floors at 1 so a flat baseline still renders) — an all-zero
// window must read "峰值 0", never a fabricated "峰值 1".
const peak = computed(() => props.points.reduce((m, p) => (p.value > m ? p.value : m), 0))
const firstLabel = computed(() => props.points[0]?.label ?? '')
const lastLabel = computed(() => props.points[props.points.length - 1]?.label ?? '')
</script>

<template>
  <div class="trend-wrap">
    <svg
      v-if="hasData"
      class="trend"
      :viewBox="`0 0 ${VIEW_W} ${height}`"
      preserveAspectRatio="none"
      role="img"
      :aria-label="ariaLabel ?? '趋势图'"
    >
      <path v-if="geometry.area" class="trend-area" :d="geometry.area" />
      <polyline
        v-if="geometry.line"
        class="trend-line"
        :points="geometry.line"
        fill="none"
        vector-effect="non-scaling-stroke"
      />
      <circle
        v-if="lastPoint"
        class="trend-dot"
        :cx="lastPoint.x"
        :cy="lastPoint.y"
        r="2.2"
        vector-effect="non-scaling-stroke"
      />
    </svg>
    <div v-else class="trend-empty muted">无数据</div>

    <div v-if="hasData" class="trend-axis faint">
      <span>{{ firstLabel }}</span>
      <span class="trend-peak">峰值 {{ peak }}</span>
      <span>{{ lastLabel }}</span>
    </div>
  </div>
</template>

<style scoped>
.trend-wrap {
  display: flex;
  flex-direction: column;
  gap: var(--sp-2);
}
.trend {
  display: block;
  width: 100%;
  /* Pin the height so preserveAspectRatio="none" stretches width only; without
     this the SVG height would derive from the viewBox ratio (container-width
     tall) instead of the `height` prop, and mismatch the empty state below. */
  height: v-bind('height + "px"');
}
.trend-area {
  fill: var(--c-accent-soft);
  stroke: none;
}
.trend-line {
  stroke: var(--c-accent);
  stroke-width: 1.5px;
  stroke-linejoin: round;
  stroke-linecap: round;
}
.trend-dot {
  fill: var(--c-accent);
  stroke: var(--c-surface);
  stroke-width: 1.5px;
}
.trend-axis {
  display: flex;
  justify-content: space-between;
  font-size: var(--fs-xs);
}
.trend-peak {
  color: var(--c-text-muted);
}
.trend-empty {
  height: v-bind('height + "px"');
  display: grid;
  place-items: center;
  font-size: var(--fs-md);
}
</style>
