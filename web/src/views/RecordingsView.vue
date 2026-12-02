<script setup lang="ts">
// 行为录像列表视图（/recordings）。
// 职责：以稳定复合游标展示会话与命令行为录像的元数据清单，支持按会话类型、
//       服务器 ID、追踪键过滤，点击行进入录像详情进行回放。
// 数据来源：center 只读接口 listRecordings（KeysetList<RecordingMeta>）。
//           无统计端点，仅呈现当前页元数据。
import { onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { listRecordings } from '@/api'
import type { RecordingListParams, RecordingMeta } from '@/api'
import { toMessage } from '@/composables/useAsync'
import { labelOf, sessionKindLabels } from '@/utils/labels'
import { formatDateTime, formatNumber, shortId } from '@/utils/format'
import type { Column } from '@/components/table'
import DataTable from '@/components/DataTable.vue'
import AsyncState from '@/components/AsyncState.vue'

const router = useRouter()

const LIMIT = 25
const rows = ref<RecordingMeta[]>([])
const nextBefore = ref<string | undefined>(undefined)
const nextBeforeId = ref<string | undefined>(undefined)
const loading = ref(false)
const loadingMore = ref(false)
const error = ref<string | null>(null)

// 过滤条件：会话类型为单选枚举字符串；服务器 ID、追踪键为自由文本。
const kind = ref('')
const serverId = ref('')
const traceKey = ref('')

function buildParams(): RecordingListParams {
  return {
    session_kind: kind.value || undefined,
    server_id: serverId.value.trim() || undefined,
    trace_key: traceKey.value.trim() || undefined,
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
    const page = await listRecordings(buildParams())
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
    const page = await listRecordings({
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

// 改过滤时清空累计结果与双游标后重新拉取。
function applyFilters() {
  void load()
}

const rowKey = (r: RecordingMeta) => r.id

const columns: Column<RecordingMeta>[] = [
  { key: 'session_kind', label: '会话类型' },
  { key: 'actor_user', label: '操作者' },
  { key: 'src_ip', label: '来源 IP', mono: true },
  { key: 'server_id', label: '服务器', mono: true },
  { key: 'event_count', label: '事件数', align: 'right' },
  { key: 'started_at', label: '开始时间' },
  { key: 'ended_at', label: '结束时间' },
]

function goRecording(item: RecordingMeta) {
  router.push({ name: 'recording-detail', params: { id: item.id } })
}
</script>

<template>
  <div class="page">
    <div class="page-head">
      <div>
        <div class="page-title">行为录像</div>
        <div class="page-subtitle">会话与命令行为回放</div>
      </div>
      <button class="btn btn-sm" type="button" :disabled="loading" @click="load">刷新</button>
    </div>

    <div class="filter-bar">
      <select v-model="kind" class="select f-select" aria-label="会话类型" @change="applyFilters">
        <option value="">全部会话类型</option>
        <option v-for="(label, key) in sessionKindLabels" :key="key" :value="key">
          {{ label }}
        </option>
      </select>
      <input
        v-model="serverId"
        class="input f-input"
        placeholder="服务器 ID"
        aria-label="服务器 ID"
        @change="applyFilters"
        @keyup.enter="applyFilters"
      />
      <input
        v-model="traceKey"
        class="input f-input"
        placeholder="追踪键"
        aria-label="追踪键"
        @change="applyFilters"
        @keyup.enter="applyFilters"
      />
    </div>

    <section class="card">
      <AsyncState
        :loading="loading && !rows.length"
        :error="error"
        :empty="!loading && !rows.length"
        empty-text="暂无录像"
        @retry="load"
      >
        <DataTable
          :columns="columns"
          :rows="rows"
          :row-key="rowKey"
          clickable
          @row-click="goRecording"
        >
          <template #cell-session_kind="{ item }">
            <span class="kind-pill">{{ labelOf(sessionKindLabels, item.session_kind) }}</span>
          </template>
          <template #cell-server_id="{ item }">
            <span :title="item.server_id">{{ shortId(item.server_id) }}</span>
          </template>
          <template #cell-event_count="{ item }">{{ formatNumber(item.event_count) }}</template>
          <template #cell-started_at="{ item }">{{ formatDateTime(item.started_at) }}</template>
          <template #cell-ended_at="{ item }">
            <span v-if="item.ended_at">{{ formatDateTime(item.ended_at) }}</span>
            <span v-else class="muted">进行中</span>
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
/* 过滤控件在 flex 过滤条中不拉伸，改用固定/自适应宽度。 */
.f-select {
  width: auto;
  min-width: 160px;
  flex: 0 0 auto;
}
.f-input {
  width: 200px;
  flex: 0 0 auto;
}
/* 会话类型标签：中性描边胶囊，色彩全部引用主题变量。 */
.kind-pill {
  display: inline-flex;
  align-items: center;
  height: 22px;
  padding: 0 var(--sp-2);
  border-radius: var(--r-full);
  background: var(--c-surface-2);
  border: 1px solid var(--c-border);
  color: var(--c-text-muted);
  font-size: var(--fs-xs);
  font-weight: 600;
}
</style>
