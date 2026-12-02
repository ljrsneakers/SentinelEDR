<script setup lang="ts">
// Unified async-state wrapper. Views pass loading/error/empty flags and put the
// happy-path content in the default slot. This keeps every list/detail view
// from re-implementing the same three states, and guarantees consistent
// spinner/empty/error visuals across the console.
//
// Precedence: error > loading > empty > content. The `retry` event lets the
// error state trigger a reload without the view wiring its own button.
withDefaults(
  defineProps<{
    loading?: boolean
    error?: string | null
    empty?: boolean
    emptyText?: string
    loadingText?: string
  }>(),
  {
    loading: false,
    error: null,
    empty: false,
    emptyText: '暂无数据',
    loadingText: '加载中…',
  },
)

defineEmits<{ retry: [] }>()
</script>

<template>
  <div v-if="error" class="state state-error">
    <svg class="state-icon" viewBox="0 0 24 24" width="28" height="28" aria-hidden="true">
      <path
        fill="none"
        stroke="currentColor"
        stroke-width="2"
        stroke-linecap="round"
        d="M12 8v5M12 16.5v.5M10.3 4.2 2.8 17.5A2 2 0 0 0 4.5 20.5h15a2 2 0 0 0 1.7-3L13.7 4.2a2 2 0 0 0-3.4 0Z"
      />
    </svg>
    <p class="state-msg">{{ error }}</p>
    <button class="btn btn-sm" type="button" @click="$emit('retry')">重试</button>
  </div>

  <div v-else-if="loading" class="state state-loading">
    <span class="spinner" aria-hidden="true"></span>
    <p class="state-msg muted">{{ loadingText }}</p>
  </div>

  <div v-else-if="empty" class="state state-empty">
    <svg class="state-icon muted" viewBox="0 0 24 24" width="28" height="28" aria-hidden="true">
      <path fill="none" stroke="currentColor" stroke-width="1.6" d="M4 7h16M4 12h16M4 17h10" />
    </svg>
    <p class="state-msg muted">{{ emptyText }}</p>
  </div>

  <slot v-else />
</template>

<style scoped>
.state {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: var(--sp-3);
  padding: var(--sp-7) var(--sp-4);
  text-align: center;
}
.state-msg {
  font-size: var(--fs-md);
  margin: 0;
}
.state-error .state-icon {
  color: var(--c-danger);
}
.spinner {
  width: 26px;
  height: 26px;
  border-radius: var(--r-full);
  border: 3px solid var(--c-border-strong);
  border-top-color: var(--c-accent);
  animation: spin 0.7s linear infinite;
}
@keyframes spin {
  to {
    transform: rotate(360deg);
  }
}
@media (prefers-reduced-motion: reduce) {
  .spinner {
    animation-duration: 2s;
  }
}
</style>
