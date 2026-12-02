<script setup lang="ts">
// Root component. Picks the shell based on the active route's `layout` meta:
// `blank` routes (login, 404) render bare; everything else is wrapped in the
// authenticated AppLayout. RouterView is keyed by path so detail routes with
// changing params remount cleanly.
import { computed } from 'vue'
import { useRoute } from 'vue-router'
import AppLayout from '@/components/AppLayout.vue'

const route = useRoute()
const blank = computed(() => route.meta.layout === 'blank')
</script>

<template>
  <RouterView v-if="blank" :key="route.path" />
  <AppLayout v-else>
    <RouterView :key="route.path" />
  </AppLayout>
</template>
