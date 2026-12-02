<script setup lang="ts">
// Status pill with a leading dot. Handles the three status enums the console
// shows — agent/server liveness, finding status, chain status — selected via
// the `kind` prop so one component covers every table's status column.
import { computed } from 'vue'
import {
  agentStatusLabels,
  chainStatusLabels,
  commandStatusLabels,
  findingStatusLabels,
  labelOf,
} from '@/utils/labels'

const props = defineProps<{
  status: string
  kind?: 'agent' | 'finding' | 'chain' | 'command'
}>()

const label = computed(() => {
  switch (props.kind) {
    case 'finding':
      return labelOf(findingStatusLabels, props.status)
    case 'chain':
      return labelOf(chainStatusLabels, props.status)
    case 'command':
      return labelOf(commandStatusLabels, props.status)
    case 'agent':
    default:
      return labelOf(agentStatusLabels, props.status)
  }
})

// tone drives the dot + text color: green for healthy/online, red for
// open/critical states, grey for offline/terminal, amber for in-between.
const tone = computed<'good' | 'bad' | 'warn' | 'neutral'>(() => {
  switch (props.status) {
    case 'online':
    case 'resolved':
    case 'contained':
    case 'acked':
      return 'good'
    case 'offline':
    case 'revoked':
    case 'false_positive':
      return 'neutral'
    case 'open':
    case 'failed':
      return 'bad'
    case 'degraded':
    case 'investigating':
    case 'enrolling':
    case 'pending':
    case 'delivered':
      return 'warn'
    default:
      return 'neutral'
  }
})
</script>

<template>
  <span class="pill status" :data-tone="tone">
    <span class="dot" aria-hidden="true"></span>
    {{ label }}
  </span>
</template>

<style scoped>
.status {
  text-transform: none;
  letter-spacing: 0;
  background: var(--c-surface-2);
  color: var(--c-text-muted);
  border: 1px solid var(--c-border);
  font-weight: 500;
}
.dot {
  width: 6px;
  height: 6px;
  border-radius: var(--r-full);
  background: currentColor;
}
.status[data-tone='good'] {
  color: var(--c-online);
  background: var(--c-online-soft);
}
.status[data-tone='bad'] {
  color: var(--c-danger);
  background: var(--c-critical-soft);
}
.status[data-tone='warn'] {
  color: var(--c-warn);
  background: var(--c-high-soft);
}
.status[data-tone='neutral'] {
  color: var(--c-text-muted);
}
</style>
