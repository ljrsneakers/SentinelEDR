<script setup lang="ts">
// Temporary scaffold for routes whose full view is implemented in a later
// batch. Renders the page chrome + a "under construction" panel so navigation,
// the auth guard, and the layout are all exercisable before every view exists.
defineProps<{ title: string; hint?: string }>()
</script>

<template>
  <div class="page">
    <div class="page-head">
      <div>
        <div class="page-title">{{ title }}</div>
        <div class="page-subtitle">{{ hint ?? '该模块视图正在建设中' }}</div>
      </div>
    </div>
    <div class="card ph">
      <svg viewBox="0 0 24 24" width="30" height="30" aria-hidden="true">
        <path
          fill="none"
          stroke="currentColor"
          stroke-width="1.6"
          stroke-linecap="round"
          d="M12 8v5M12 16.5v.5M4 6h16v12H4zM4 10h16"
        />
      </svg>
      <p class="muted">此页面即将上线。</p>
    </div>
  </div>
</template>

<style scoped>
.ph {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: var(--sp-3);
  padding: var(--sp-8) var(--sp-4);
  color: var(--c-text-faint);
}
</style>
