<script setup lang="ts">
// 服务器资产列表视图（/servers）。
// 职责：以稳定复合游标表格展示 center 纳管的主机清单及其风险评分，支持按服务器状态过滤，
// 点击行进入服务器详情。数据来源：center 只读接口 listServers（GET /api/v1/servers）。
import { onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { listServers } from '@/api'
import type { AssetListParams, Server, ServerStatus } from '@/api'
import { toMessage } from '@/composables/useAsync'
import { agentStatusLabels } from '@/utils/labels'
import { formatRelative } from '@/utils/format'
import type { Column } from '@/components/table'
import DataTable from '@/components/DataTable.vue'
import StatusBadge from '@/components/StatusBadge.vue'
import AsyncState from '@/components/AsyncState.vue'

const router = useRouter()

const LIMIT = 25
const rows = ref<Server[]>([])
const nextBefore = ref<string | undefined>(undefined)
const nextBeforeId = ref<string | undefined>(undefined)
const loading = ref(false)
const loadingMore = ref(false)
const error = ref<string | null>(null)

// 状态过滤（'' 表示全部）；服务器状态是探针状态的子集，复用 agentStatusLabels 中文标签。
const status = ref<ServerStatus | ''>('')
const statusOptions: ServerStatus[] = ['online', 'offline', 'degraded', 'enrolling']

function buildParams(): AssetListParams {
  return {
    status: status.value ? [status.value] : undefined,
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
    const page = await listServers(buildParams())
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
    const page = await listServers({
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

function applyFilters() {
  void load()
}

// 风险评分分段：>=70 高、>=40 中、否则低
function band(score: number): 'high' | 'mid' | 'low' {
  if (score >= 70) return 'high'
  if (score >= 40) return 'mid'
  return 'low'
}

function goDetail(item: Server) {
  router.push({ name: 'server-detail', params: { id: item.id } })
}

const columns: Column<Server>[] = [
  { key: 'hostname', label: '主机名' },
  { key: 'primary_ip', label: 'IP 地址', mono: true },
  { key: 'os', label: '操作系统' },
  { key: 'panel', label: '面板' },
  { key: 'agent_count', label: '探针数', align: 'right' },
  { key: 'risk_score', label: '风险评分', align: 'center', width: '110px' },
  { key: 'status', label: '状态' },
  { key: 'last_seen_at', label: '最后在线' },
]
</script>

<template>
  <div class="page">
    <div class="page-head">
      <div>
        <div class="page-title">服务器资产</div>
        <div class="page-subtitle">纳管主机与风险评分</div>
      </div>
      <button class="btn btn-sm" type="button" :disabled="loading" @click="load">刷新</button>
    </div>

    <div class="filter-bar">
      <label class="label" for="server-status">状态</label>
      <select id="server-status" v-model="status" class="select" @change="applyFilters">
        <option value="">全部</option>
        <option v-for="s in statusOptions" :key="s" :value="s">
          {{ agentStatusLabels[s] }}
        </option>
      </select>
    </div>

    <section class="card">
      <AsyncState
        :loading="loading && !rows.length"
        :error="error"
        :empty="!loading && !rows.length"
        empty-text="暂无服务器资产"
        @retry="load"
      >
        <DataTable
          :columns="columns"
          :rows="rows"
          :row-key="(r) => r.id"
          clickable
          @row-click="goDetail"
        >
          <template #cell-os="{ item }">
            {{ (item.os ?? '—') + ' ' + (item.os_version ?? '') }}
          </template>

          <template #cell-risk_score="{ item }">
            <span class="risk-pill" :data-band="band(item.risk_score)">{{ item.risk_score }}</span>
          </template>

          <template #cell-status="{ item }">
            <StatusBadge :status="item.status" kind="agent" />
          </template>

          <template #cell-last_seen_at="{ item }">
            {{ formatRelative(item.last_seen_at) }}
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
/* 风险评分徽标：分段底色对齐 DashboardView 的 .risk-score 写法 */
.risk-pill {
  display: inline-grid;
  place-items: center;
  min-width: 40px;
  padding: 2px var(--sp-2);
  border-radius: var(--r-md);
  font-weight: 700;
  font-variant-numeric: tabular-nums;
  color: var(--c-text-muted);
  background: var(--c-surface-2);
}
.risk-pill[data-band='high'] {
  color: var(--c-critical);
  background: var(--c-critical-soft);
}
.risk-pill[data-band='mid'] {
  color: var(--c-high);
  background: var(--c-high-soft);
}
.risk-pill[data-band='low'] {
  color: var(--c-text-muted);
}
</style>
