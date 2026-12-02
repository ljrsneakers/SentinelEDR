<script setup lang="ts">
// Compact KPI card for the dashboard summary row: a label, a big value, an
// optional accent tone (drives the left rule + value color), and an optional
// sublabel/trend line. Presentational only — parent passes computed numbers.
import { computed } from 'vue'

const props = withDefaults(
  defineProps<{
    label: string
    value: string | number
    tone?: 'default' | 'critical' | 'high' | 'good' | 'accent'
    sub?: string
    loading?: boolean
  }>(),
  { tone: 'default' },
)

const display = computed(() => (props.loading ? '—' : String(props.value)))
</script>

<template>
  <div class="stat card" :data-tone="tone">
    <div class="stat-label">{{ label }}</div>
    <div class="stat-value" :class="{ 'is-loading': loading }">{{ display }}</div>
    <div v-if="sub" class="stat-sub muted">{{ sub }}</div>
  </div>
</template>

<style scoped>
.stat {
  position: relative;
  padding: var(--sp-4) var(--sp-5);
  overflow: hidden;
}
.stat::before {
  content: '';
  position: absolute;
  left: 0;
  top: 0;
  bottom: 0;
  width: 3px;
  background: var(--c-border-strong);
}
.stat[data-tone='critical']::before {
  background: var(--c-critical);
}
.stat[data-tone='high']::before {
  background: var(--c-high);
}
.stat[data-tone='good']::before {
  background: var(--c-online);
}
.stat[data-tone='accent']::before {
  background: var(--c-accent);
}
.stat-label {
  font-size: var(--fs-sm);
  color: var(--c-text-muted);
  font-weight: 500;
}
.stat-value {
  font-size: var(--fs-3xl);
  font-weight: 680;
  line-height: 1.1;
  margin-top: var(--sp-2);
  font-variant-numeric: tabular-nums;
}
.stat[data-tone='critical'] .stat-value {
  color: var(--c-critical);
}
.stat[data-tone='high'] .stat-value {
  color: var(--c-high);
}
.stat[data-tone='good'] .stat-value {
  color: var(--c-online);
}
.stat[data-tone='accent'] .stat-value {
  color: var(--c-accent);
}
.stat-value.is-loading {
  color: var(--c-text-faint);
}
.stat-sub {
  font-size: var(--fs-sm);
  margin-top: var(--sp-2);
}
</style>
