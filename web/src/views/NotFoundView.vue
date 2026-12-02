<script setup lang="ts">
// 404 (blank layout). Simple, self-contained, links back home.
</script>

<template>
  <div class="nf">
    <div class="nf-code">404</div>
    <p class="muted">页面未找到</p>
    <RouterLink to="/" class="btn btn-primary btn-sm">返回概览</RouterLink>
  </div>
</template>

<style scoped>
.nf {
  min-height: 100vh;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: var(--sp-4);
  background: var(--c-bg);
}
.nf-code {
  font-size: 72px;
  font-weight: 800;
  color: var(--c-accent);
  line-height: 1;
}
</style>
