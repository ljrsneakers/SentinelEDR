<script setup lang="ts">
// 处置记录列表视图（/commands）。
// 职责：以稳定复合游标表格展示 center 下发的防火墙处置指令（封禁/解封 IP），含
// 下发时间、目标探针、动作、目标 IP、执行状态与操作原因，支持按动作、状态过滤。
// 数据来源：center 只读接口 listCommands（GET /api/v1/commands，KeysetList<CommandView>）。
// center 无统计端点，本视图仅做列表呈现，且仅以 {{ }} 文本渲染（不使用 v-html）。
import { onMounted, ref } from 'vue'
import { listCommands } from '@/api'
import type { CommandView, CommandStatus, CommandAction, CommandListParams } from '@/api'
import { toMessage } from '@/composables/useAsync'
import { commandActionLabels, commandStatusLabels, labelOf } from '@/utils/labels'
import { formatDateTime, formatRelative } from '@/utils/format'
import type { Column } from '@/components/table'
import DataTable from '@/components/DataTable.vue'
import StatusBadge from '@/components/StatusBadge.vue'
import AsyncState from '@/components/AsyncState.vue'

const LIMIT = 25
const rows = ref<CommandView[]>([])
const nextBefore = ref<string | undefined>(undefined)
const nextBeforeId = ref<string | undefined>(undefined)
const loading = ref(false)
const loadingMore = ref(false)
const error = ref<string | null>(null)

// 过滤器（'' 表示不过滤，否则作为标量传给接口）。
const action = ref<CommandAction | ''>('')
const status = ref<CommandStatus | ''>('')

// 下拉全量选项（键即枚举值，值为中文标签）。
const actionOptions = Object.entries(commandActionLabels) as [CommandAction, string][]
const statusOptions = Object.entries(commandStatusLabels) as [CommandStatus, string][]

function buildParams(): CommandListParams {
  return {
    action: action.value || undefined,
    status: status.value || undefined,
    limit: LIMIT,
  }
}

async function load(): Promise<void> {
  rows.value = []
  nextBefore.value = undefined
  nextBeforeId.value = undefined
  loading.value = true
  error.value = null
  try {
    const page = await listCommands(buildParams())
    rows.value = page.items
    nextBefore.value = page.next_before
    nextBeforeId.value = page.next_before_id
  } catch (e) {
    error.value = toMessage(e)
  } finally {
    loading.value = false
  }
}

async function loadMore(): Promise<void> {
  if (!nextBefore.value || !nextBeforeId.value) return
  loadingMore.value = true
  error.value = null
  try {
    const page = await listCommands({
      ...buildParams(),
      before: nextBefore.value,
      before_id: nextBeforeId.value,
    })
    rows.value = rows.value.concat(page.items)
    nextBefore.value = page.next_before
    nextBeforeId.value = page.next_before_id
  } catch (e) {
    error.value = toMessage(e)
  } finally {
    loadingMore.value = false
  }
}

onMounted(load)

// 改过滤：清空结果与双游标后重新加载。
function applyFilters() {
  void load()
}

const columns: Column<CommandView>[] = [
  { key: 'created_at', label: '时间' },
  { key: 'agent_id', label: '探针', mono: true },
  { key: 'action', label: '动作' },
  { key: 'ip', label: '目标', mono: true },
  { key: 'status', label: '状态' },
  { key: 'reason', label: '原因' },
]
</script>

<template>
  <div class="page">
    <div class="page-head">
      <div>
        <div class="page-title">处置记录</div>
        <div class="page-subtitle">防火墙封禁/解封指令的下发与执行状态</div>
      </div>
      <button class="btn btn-sm" type="button" :disabled="loading" @click="load">刷新</button>
    </div>

    <div class="filter-bar">
      <label class="label" for="command-action">动作</label>
      <select
        id="command-action"
        v-model="action"
        class="select filter-select"
        @change="applyFilters"
      >
        <option value="">全部</option>
        <option v-for="[value, label] in actionOptions" :key="value" :value="value">
          {{ label }}
        </option>
      </select>

      <label class="label" for="command-status">状态</label>
      <select
        id="command-status"
        v-model="status"
        class="select filter-select"
        @change="applyFilters"
      >
        <option value="">全部</option>
        <option v-for="[value, label] in statusOptions" :key="value" :value="value">
          {{ label }}
        </option>
      </select>
    </div>

    <section class="card">
      <AsyncState
        :loading="loading && !rows.length"
        :error="error"
        :empty="!loading && !rows.length"
        empty-text="暂无处置记录"
        @retry="load"
      >
        <DataTable :columns="columns" :rows="rows" :row-key="(c) => c.id">
          <template #cell-created_at="{ item }">
            <span :title="formatDateTime(item.created_at)">{{
              formatRelative(item.created_at)
            }}</span>
          </template>

          <template #cell-action="{ item }">
            {{ labelOf(commandActionLabels, item.action) }}
          </template>

          <template #cell-ip="{ item }">{{ item.ip || '—' }}</template>

          <template #cell-status="{ item }">
            <StatusBadge :status="item.status" kind="command" />
          </template>

          <template #cell-reason="{ item }">
            <span class="reason truncate" :title="item.reason || ''">{{ item.reason || '—' }}</span>
          </template>
        </DataTable>

        <div v-if="nextBefore && nextBeforeId" class="load-more">
          <button class="btn btn-sm" type="button" :disabled="loadingMore" @click="loadMore">
            {{ loadingMore ? '加载中…' : '加载更多' }}
          </button>
        </div>
      </AsyncState>
    </section>
  </div>
</template>

<style scoped>
/* 过滤下拉不占满整行，仅取内容所需宽度。 */
.filter-select {
  width: auto;
  min-width: 140px;
}

/* 处置原因超长截断，完整值见 title 悬浮。 */
.reason {
  display: block;
  max-width: 320px;
}

.load-more {
  display: flex;
  justify-content: center;
  padding: var(--sp-4);
  border-top: 1px solid var(--c-border);
}
</style>
