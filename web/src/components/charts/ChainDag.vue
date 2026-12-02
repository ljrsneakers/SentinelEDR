<script setup lang="ts">
// Inferred branch/join DAG for an attack chain. Where ChainFlow shows the linear
// seq order, this surfaces the *topology*: when one compromised entity (a pid, a
// dropped file, an IP) fans out into several follow-on actions — or several
// lineages converge on one — those forks and joins become visible. Edges are
// inferred from entity provenance (an event's entity_after feeding a later
// event's entity_before) by the pure buildDag() helper; this component is a thin
// renderer over that layout: absolutely-positioned HTML node cards over an SVG
// edge underlay. Text is rendered via {{ }} only (never v-html) so
// attacker-controlled action/tactic strings can't inject markup.
import { computed, useId } from 'vue'
import type { ChainEvent } from '@/api'
import { buildDag } from '@/utils/charts'
import { formatDateTime } from '@/utils/format'

const props = defineProps<{ events: ChainEvent[] }>()

// Pure topology/geometry — no text. ChainEvent is structurally assignable to the
// helper's minimal input shape.
const dag = computed(() => buildDag(props.events ?? []))

// Merge layout with per-event text (buildDag carries only seq). Every node's seq
// comes from the same events array, so the lookup is always present.
const cells = computed(() => {
  const byId = new Map<number, ChainEvent>((props.events ?? []).map((e) => [e.seq, e]))
  return dag.value.nodes.map((n) => {
    const e = byId.get(n.seq)
    return {
      ...n,
      tactic: e?.tactic ?? '',
      action: e?.action ?? '',
      occurredAt: e?.occurred_at,
    }
  })
})

// Unique-per-instance marker id so several DAGs on one page never collide.
const arrowId = `dag-arrow-${useId()}`
</script>

<template>
  <div v-if="!dag.nodes.length" class="dag-empty muted">暂无攻击链步骤</div>
  <div v-else-if="!dag.branching" class="dag-linear muted">
    该攻击链为线性推进，未发现分支或汇聚
  </div>
  <div v-else class="dag-scroll">
    <div class="dag-canvas" :style="{ width: dag.width + 'px', height: dag.height + 'px' }">
      <svg
        class="dag-edges"
        :width="dag.width"
        :height="dag.height"
        :viewBox="`0 0 ${dag.width} ${dag.height}`"
        aria-hidden="true"
      >
        <defs>
          <marker
            :id="arrowId"
            markerWidth="9"
            markerHeight="9"
            refX="7.5"
            refY="4.5"
            orient="auto-start-reverse"
          >
            <path class="dag-arrowhead" d="M 0 0 L 9 4.5 L 0 9 z" />
          </marker>
        </defs>
        <path
          v-for="e in dag.edges"
          :key="e.from + '-' + e.to"
          class="dag-edge"
          :data-kind="e.kind"
          :data-from="e.from"
          :data-to="e.to"
          :d="e.path"
          fill="none"
          :marker-end="`url(#${arrowId})`"
        />
      </svg>
      <div
        v-for="c in cells"
        :key="c.seq"
        class="dag-node"
        :class="{ 'is-fork': c.outDeg > 1, 'is-join': c.inDeg > 1 }"
        :data-seq="c.seq"
        :data-depth="c.depth"
        :data-in="c.inDeg"
        :data-out="c.outDeg"
        :style="{
          left: c.x + 'px',
          top: c.y + 'px',
          width: dag.nodeW + 'px',
          height: dag.nodeH + 'px',
        }"
      >
        <div class="dag-top">
          <span class="dag-seq">{{ c.seq }}</span>
          <span v-if="c.tactic" class="pill dag-tactic"
            ><span class="dag-tactic-text">{{ c.tactic }}</span></span
          >
          <span v-else class="dag-tactic-none faint">未分类</span>
          <span v-if="c.outDeg > 1" class="dag-badge dag-fork" title="分支下发"
            >⑂{{ c.outDeg }}</span
          >
          <span v-if="c.inDeg > 1" class="dag-badge dag-join" title="多路汇聚">⑃{{ c.inDeg }}</span>
        </div>
        <div class="dag-action truncate-2" :title="c.action">{{ c.action }}</div>
        <div class="dag-time faint">{{ formatDateTime(c.occurredAt) }}</div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.dag-empty,
.dag-linear {
  padding: var(--sp-5);
  text-align: center;
  font-size: var(--fs-md);
}

/* The canvas is a fixed-size positioned box; scroll when it exceeds the card. */
.dag-scroll {
  overflow: auto;
  padding-bottom: var(--sp-2);
}
.dag-canvas {
  position: relative;
}
.dag-edges {
  position: absolute;
  top: 0;
  left: 0;
  overflow: visible;
  pointer-events: none;
}
.dag-edge {
  stroke: var(--c-border-strong);
  stroke-width: 1.5;
}
.dag-edge[data-kind='flow'] {
  stroke-dasharray: 4 3;
  stroke: var(--c-border);
}
.dag-arrowhead {
  fill: var(--c-border-strong);
}

/* Node cards mirror ChainFlow's visual language. */
.dag-node {
  position: absolute;
  box-sizing: border-box;
  display: flex;
  flex-direction: column;
  gap: var(--sp-2);
  padding: var(--sp-3);
  background: var(--c-surface-2);
  border: 1px solid var(--c-border);
  border-radius: var(--r-md);
  overflow: hidden;
}
.dag-node.is-fork {
  border-color: var(--c-accent);
}
.dag-node.is-join {
  border-color: var(--c-warn);
}
.dag-top {
  display: flex;
  align-items: center;
  gap: var(--sp-2);
  min-width: 0;
}
.dag-seq {
  flex: none;
  width: 20px;
  height: 20px;
  border-radius: var(--r-full);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  font-size: var(--fs-xs);
  font-weight: 700;
  color: var(--c-text-inverse);
  background: var(--c-accent);
  font-variant-numeric: tabular-nums;
}
/* tactic is free text — undo the .pill uppercase/tracking and keep it neutral */
.dag-tactic {
  text-transform: none;
  letter-spacing: 0;
  background: var(--c-surface-3);
  color: var(--c-text-muted);
  border: 1px solid var(--c-border);
  font-weight: 500;
  min-width: 0;
  overflow: hidden;
}
.dag-tactic-text {
  display: block;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.dag-tactic-none {
  font-size: var(--fs-xs);
}
/* fork / join count chips */
.dag-badge {
  flex: none;
  margin-left: auto;
  font-size: var(--fs-xs);
  font-weight: 700;
  font-variant-numeric: tabular-nums;
  padding: 0 var(--sp-1);
  border-radius: var(--r-sm);
}
.dag-fork {
  color: var(--c-accent-strong);
  background: var(--c-accent-soft);
}
.dag-join {
  color: var(--c-warn);
  background: var(--c-medium-soft);
}
.dag-action {
  font-size: var(--fs-sm);
  font-weight: 600;
  line-height: var(--lh-tight);
}
/* clamp long actions to two lines so nodes stay a uniform height */
.truncate-2 {
  display: -webkit-box;
  -webkit-line-clamp: 2;
  line-clamp: 2;
  -webkit-box-orient: vertical;
  overflow: hidden;
}
.dag-time {
  font-size: var(--fs-xs);
  margin-top: auto;
}
</style>
