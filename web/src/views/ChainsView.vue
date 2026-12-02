<script setup lang="ts">
// 攻击链溯源列表视图（/chains）。
// 职责：以偏移分页表格展示 center 关联重建的多阶段攻击链，含阶段、来源 IP、
// 事件数与综合评分，支持按严重度、状态过滤；点击行进入攻击链详情。
// 数据来源：center 只读接口 listChains（GET /api/v1/chains，OffsetList<Chain>）。
// center 无统计端点，本视图仅做列表呈现。
import { onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { listChains } from '@/api'
import type { Chain, ChainStatus, Severity } from '@/api'
import { useAsync } from '@/composables/useAsync'
import { chainStatusLabels, severityLabels, severityOrder } from '@/utils/labels'
import { formatDateTime, formatRelative } from '@/utils/format'
import type { Column } from '@/components/table'
import DataTable from '@/components/DataTable.vue'
import SeverityBadge from '@/components/SeverityBadge.vue'
import StatusBadge from '@/components/StatusBadge.vue'
import AsyncState from '@/components/AsyncState.vue'
import Pagination from '@/components/Pagination.vue'

const router = useRouter()

// 偏移分页标准范式
const LIMIT = 25
const offset = ref(0)

// 过滤器（'' 表示不过滤，否则作为单元素数组传给接口）。
const severity = ref<Severity | ''>('')
const status = ref<ChainStatus | ''>('')

// 状态下拉全量选项（键即枚举值，值为中文标签）。
const statusOptions = Object.entries(chainStatusLabels) as [ChainStatus, string][]

const { data, loading, error, reload } = useAsync(() =>
  listChains({
    severity: severity.value ? [severity.value] : undefined,
    status: status.value ? [status.value] : undefined,
    limit: LIMIT,
    offset: offset.value,
  }),
)

onMounted(reload)

// 改过滤：偏移归零后重新加载。
function applyFilters() {
  offset.value = 0
  reload()
}

// 换页：设置新偏移后重新加载。
function onOffset(v: number) {
  offset.value = v
  reload()
}

// 综合评分分段：>=70 高、>=40 中、否则低（对齐 ServersView 的 band 写法）。
function band(score: number): 'high' | 'mid' | 'low' {
  if (score >= 70) return 'high'
  if (score >= 40) return 'mid'
  return 'low'
}

function goDetail(item: Chain) {
  router.push({ name: 'chain-detail', params: { id: item.id } })
}

const columns: Column<Chain>[] = [
  { key: 'severity', label: '严重度' },
  { key: 'title', label: '攻击链' },
  { key: 'stage', label: '阶段' },
  { key: 'src_ip', label: '来源 IP', mono: true },
  { key: 'event_count', label: '事件数', align: 'right' },
  { key: 'total_score', label: '综合评分', align: 'center', width: '110px' },
  { key: 'status', label: '状态' },
  { key: 'last_at', label: '最近活动' },
]
</script>

<template>
  <div class="page">
    <div class="page-head">
      <div>
        <div class="page-title">攻击链溯源</div>
        <div class="page-subtitle">多阶段攻击的关联与评分</div>
      </div>
      <button class="btn btn-sm" type="button" :disabled="loading" @click="reload">刷新</button>
    </div>

    <div class="filter-bar">
      <label class="label" for="chain-severity">严重度</label>
      <select
        id="chain-severity"
        v-model="severity"
        class="select filter-select"
        @change="applyFilters"
      >
        <option value="">全部</option>
        <option v-for="s in severityOrder" :key="s" :value="s">{{ severityLabels[s] }}</option>
      </select>

      <label class="label" for="chain-status">状态</label>
      <select
        id="chain-status"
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
        :loading="loading && !data"
        :error="error"
        :empty="!!data && !data.items.length"
        empty-text="暂无攻击链"
        @retry="reload"
      >
        <DataTable
          :columns="columns"
          :rows="data?.items ?? []"
          :row-key="(c) => c.id"
          clickable
          @row-click="goDetail"
        >
          <template #cell-severity="{ item }">
            <SeverityBadge :severity="item.severity" />
          </template>

          <template #cell-title="{ item }">
            <span class="chain-title truncate" :title="item.title || '未命名攻击链'">
              {{ item.title || '未命名攻击链' }}
            </span>
          </template>

          <template #cell-total_score="{ item }">
            <span class="score-pill" :data-band="band(item.total_score)">{{
              item.total_score
            }}</span>
          </template>

          <template #cell-status="{ item }">
            <StatusBadge :status="item.status" kind="chain" />
          </template>

          <template #cell-last_at="{ item }">
            <span :title="formatDateTime(item.last_at)">{{ formatRelative(item.last_at) }}</span>
          </template>
        </DataTable>

        <Pagination
          :offset="offset"
          :limit="LIMIT"
          :count="data?.items.length ?? 0"
          :has-next="(data?.items.length ?? 0) === LIMIT"
          @update:offset="onOffset"
        />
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

/* 攻击链标题超长截断，完整值见 title 悬浮。 */
.chain-title {
  display: block;
  max-width: 280px;
}

/* 综合评分徽标：分段底色对齐 ServersView / DashboardView 的写法。 */
.score-pill {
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
.score-pill[data-band='high'] {
  color: var(--c-critical);
  background: var(--c-critical-soft);
}
.score-pill[data-band='mid'] {
  color: var(--c-high);
  background: var(--c-high-soft);
}
.score-pill[data-band='low'] {
  color: var(--c-text-muted);
}
</style>
