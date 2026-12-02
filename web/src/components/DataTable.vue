<script setup lang="ts" generic="T extends object">
// Generic data table. The parent declares columns and rows; per-column custom
// rendering is done via dynamic scoped slots named `cell-<key>` (falling back
// to the raw value). Rows can be made clickable (e.g. navigate to a detail
// view) via the `clickable` prop + `row-click` event.
//
// It renders only the table shell + rows — loading/empty/error belong to the
// surrounding <AsyncState>, so this component stays purely presentational.
import type { Column } from './table'

const props = withDefaults(
  defineProps<{
    columns: Column<T>[]
    rows: T[]
    rowKey: (item: T) => string
    clickable?: boolean
  }>(),
  { clickable: false },
)

const emit = defineEmits<{ 'row-click': [item: T] }>()

function cellValue(item: T, col: Column<T>): unknown {
  return item[col.key as keyof T]
}

function onRowClick(item: T) {
  if (props.clickable) emit('row-click', item)
}
</script>

<template>
  <div class="table-wrap">
    <table class="dt">
      <thead>
        <tr>
          <th
            v-for="col in columns"
            :key="String(col.key)"
            :style="{ width: col.width, textAlign: col.align ?? 'left' }"
          >
            {{ col.label }}
          </th>
        </tr>
      </thead>
      <tbody>
        <tr
          v-for="item in rows"
          :key="rowKey(item)"
          :class="{ clickable }"
          @click="onRowClick(item)"
        >
          <td
            v-for="col in columns"
            :key="String(col.key)"
            :style="{ textAlign: col.align ?? 'left' }"
            :class="{ mono: col.mono }"
          >
            <slot :name="`cell-${String(col.key)}`" :item="item" :value="cellValue(item, col)">
              {{ cellValue(item, col) ?? '—' }}
            </slot>
          </td>
        </tr>
      </tbody>
    </table>
  </div>
</template>

<style scoped>
.table-wrap {
  width: 100%;
  overflow-x: auto;
}
.dt {
  width: 100%;
  border-collapse: collapse;
  font-size: var(--fs-md);
}
.dt thead th {
  position: sticky;
  top: 0;
  z-index: 1;
  background: var(--c-surface-2);
  color: var(--c-text-muted);
  font-weight: 600;
  font-size: var(--fs-sm);
  text-align: left;
  padding: var(--sp-3) var(--sp-4);
  border-bottom: 1px solid var(--c-border);
  white-space: nowrap;
}
.dt tbody td {
  padding: var(--sp-3) var(--sp-4);
  border-bottom: 1px solid var(--c-border);
  color: var(--c-text);
  vertical-align: middle;
}
.dt tbody tr:last-child td {
  border-bottom: none;
}
.dt tbody tr.clickable {
  cursor: pointer;
  transition: background var(--t-fast);
}
.dt tbody tr.clickable:hover {
  background: var(--c-surface-3);
}
.dt td.mono {
  font-family: var(--font-mono);
  font-size: var(--fs-sm);
  color: var(--c-text-muted);
}
</style>
