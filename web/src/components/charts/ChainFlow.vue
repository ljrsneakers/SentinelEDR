<script setup lang="ts">
// Horizontal "kill-chain" strip for an attack chain: one compact node per event
// in seq order, joined left→right by arrows, in a horizontally scrollable rail.
// It complements (does not replace) the detailed vertical timeline — the strip
// shows the *shape* of the attack (how tactics progress) at a glance before the
// analyst scrolls the full timeline. Text is rendered via {{ }} interpolation
// only (never v-html) so attacker-controlled action/tactic strings can't inject
// markup.
import { computed } from 'vue'
import type { ChainEvent } from '@/api'
import { formatDateTime } from '@/utils/format'

const props = defineProps<{ events: ChainEvent[] }>()

// Copy before sorting so we never mutate the reactive source array.
const steps = computed(() => [...(props.events ?? [])].sort((a, b) => a.seq - b.seq))
</script>

<template>
  <div v-if="steps.length" class="flow" role="list" aria-label="攻击链推进">
    <template v-for="(ev, i) in steps" :key="ev.seq">
      <div class="flow-node" role="listitem">
        <div class="flow-top">
          <span class="flow-seq">{{ i + 1 }}</span>
          <span v-if="ev.tactic" class="pill flow-tactic"
            ><span class="flow-tactic-text">{{ ev.tactic }}</span></span
          >
          <span v-else class="flow-tactic-none faint">未分类</span>
        </div>
        <div class="flow-action truncate-2" :title="ev.action">{{ ev.action }}</div>
        <div class="flow-time faint">{{ formatDateTime(ev.occurred_at) }}</div>
      </div>
      <span v-if="i < steps.length - 1" class="flow-arrow" aria-hidden="true">→</span>
    </template>
  </div>
  <div v-else class="flow-empty muted">暂无攻击链步骤</div>
</template>

<style scoped>
.flow {
  display: flex;
  align-items: stretch;
  gap: 0;
  overflow-x: auto;
  padding-bottom: var(--sp-2);
}
.flow-node {
  flex: 0 0 auto;
  width: 176px;
  display: flex;
  flex-direction: column;
  gap: var(--sp-2);
  padding: var(--sp-3);
  background: var(--c-surface-2);
  border: 1px solid var(--c-border);
  border-radius: var(--r-md);
}
.flow-top {
  display: flex;
  align-items: center;
  gap: var(--sp-2);
  min-width: 0;
}
.flow-seq {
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
.flow-tactic {
  text-transform: none;
  letter-spacing: 0;
  background: var(--c-surface-3);
  color: var(--c-text-muted);
  border: 1px solid var(--c-border);
  font-weight: 500;
  min-width: 0;
  overflow: hidden;
}
/* .pill is a flex container, on which text-overflow:ellipsis has no effect, so
   the clamp lives on a block child instead of the pill itself. */
.flow-tactic-text {
  display: block;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.flow-tactic-none {
  font-size: var(--fs-xs);
}
.flow-action {
  font-size: var(--fs-sm);
  font-weight: 600;
  line-height: var(--lh-tight);
}
/* clamp long actions to two lines so nodes stay uniform height */
.truncate-2 {
  display: -webkit-box;
  -webkit-line-clamp: 2;
  line-clamp: 2;
  -webkit-box-orient: vertical;
  overflow: hidden;
}
.flow-time {
  font-size: var(--fs-xs);
}
.flow-arrow {
  flex: 0 0 auto;
  align-self: center;
  padding: 0 var(--sp-2);
  color: var(--c-text-faint);
  font-size: var(--fs-lg);
}
.flow-empty {
  padding: var(--sp-5);
  text-align: center;
  font-size: var(--fs-md);
}
</style>
