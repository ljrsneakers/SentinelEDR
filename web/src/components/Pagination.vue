<script setup lang="ts">
// Offset pager for the offset-paginated lists (servers/agents/chains/recordings).
// Findings, command history, and report metadata use stable composite keysets. It does not
// know the total count (the API doesn't return one), so "next" is enabled
// whenever the last page came back full (count === limit), signalled by
// `hasNext` from the parent.
import { computed } from 'vue'

const props = defineProps<{
  offset: number
  limit: number
  count: number // items on the current page
  hasNext: boolean
}>()

const emit = defineEmits<{ 'update:offset': [value: number] }>()

const from = computed(() => (props.count === 0 ? 0 : props.offset + 1))
const to = computed(() => props.offset + props.count)
const canPrev = computed(() => props.offset > 0)

function prev() {
  if (canPrev.value) emit('update:offset', Math.max(0, props.offset - props.limit))
}
function next() {
  if (props.hasNext) emit('update:offset', props.offset + props.limit)
}
</script>

<template>
  <div class="pager">
    <span class="pager-range muted">{{ from }}–{{ to }}</span>
    <div class="pager-btns">
      <button class="btn btn-sm" type="button" :disabled="!canPrev" @click="prev">上一页</button>
      <button class="btn btn-sm" type="button" :disabled="!hasNext" @click="next">下一页</button>
    </div>
  </div>
</template>

<style scoped>
.pager {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: var(--sp-4);
  padding: var(--sp-3) var(--sp-4);
}
.pager-range {
  font-size: var(--fs-sm);
  font-variant-numeric: tabular-nums;
}
.pager-btns {
  display: flex;
  gap: var(--sp-2);
}
</style>
