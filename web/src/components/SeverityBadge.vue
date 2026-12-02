<script setup lang="ts">
// Colored severity pill. Maps a Severity enum value to its ramp color (via the
// --c-<sev> tokens) and zh-CN label. Unknown values render neutrally so a new
// server-side severity never breaks the table.
import { computed } from 'vue'
import type { Severity } from '@/api'
import { labelOf, severityLabels } from '@/utils/labels'

const props = defineProps<{ severity: string }>()

const label = computed(() => labelOf(severityLabels, props.severity))
const known = computed(() => ['critical', 'high', 'medium', 'low', 'info'].includes(props.severity))
// data-sev drives the color via the scoped [data-sev="…"] rules below.
const sev = computed<Severity | 'info'>(() => (known.value ? (props.severity as Severity) : 'info'))
</script>

<template>
  <span class="pill sev" :data-sev="sev">{{ label }}</span>
</template>

<style scoped>
.sev {
  border: 1px solid transparent;
}
.sev[data-sev='critical'] {
  color: var(--c-critical);
  background: var(--c-critical-soft);
  border-color: var(--c-critical);
}
.sev[data-sev='high'] {
  color: var(--c-high);
  background: var(--c-high-soft);
  border-color: var(--c-high);
}
.sev[data-sev='medium'] {
  color: var(--c-medium);
  background: var(--c-medium-soft);
}
.sev[data-sev='low'] {
  color: var(--c-low);
  background: var(--c-low-soft);
}
.sev[data-sev='info'] {
  color: var(--c-info);
  background: var(--c-info-soft);
}
</style>
