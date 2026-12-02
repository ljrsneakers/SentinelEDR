<script setup lang="ts">
// 安全报告列表视图（/reports）。
// 职责：以稳定复合游标表格展示 center 已生成的 AI 安全态势报告，支持按种类 / 服务器过滤；
// 顶部提供可折叠的「生成报告」表单，调用 createReport 生成新报告后跳转其详情页。
// 数据来源：center 只读接口 listReports（GET /api/v1/reports）与 createReport（POST /api/v1/reports）。
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { useAuthStore } from '@/stores/auth'
import { ApiError, createReport, listReports } from '@/api'
import type {
  ReportCreateBody,
  ReportFormat,
  ReportLang,
  ReportListParams,
  ReportMeta,
} from '@/api'
import { toMessage } from '@/composables/useAsync'
import { formatDateTime, formatRelative, shortId } from '@/utils/format'
import type { Column } from '@/components/table'
import DataTable from '@/components/DataTable.vue'
import AsyncState from '@/components/AsyncState.vue'

const router = useRouter()
const auth = useAuthStore()

// 服务端对 POST /reports 强制 analyst；前端只同步隐藏无权写面，不能替代 RBAC。
const reportGenerationRoles = new Set(['analyst', 'admin', 'owner'])
const canGenerate = computed(() => reportGenerationRoles.has(auth.role))

// ---- 列表：稳定 (created_at,id) 复合游标 ----
const LIMIT = 25
const rows = ref<ReportMeta[]>([])
const nextBefore = ref<string | undefined>(undefined)
const nextBeforeId = ref<string | undefined>(undefined)
const loading = ref(false)
const loadingMore = ref(false)
const error = ref<string | null>(null)

// center 当前唯一受支持的报告种类（storage.ValidateReportKind）；其余值一律 400。
const REPORT_KINDS = ['security_summary'] as const
type ReportKind = (typeof REPORT_KINDS)[number]

// center 只接受规范小写 UUID 作为 server_id（ValidateOptionalReportServerID），大写会被
// 400 拒绝。这里先 TrimSpace + 小写化，再按 8-4-4-4-12 十六进制校验；空串表示不过滤/全局。
const canonicalUUIDPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/

function normalizeServerID(raw: string): string | null {
  const value = raw.trim().toLowerCase()
  if (!value) return ''
  return canonicalUUIDPattern.test(value) ? value : null
}

// 列表过滤器（'' 表示不过滤）
const filterKind = ref<ReportKind | ''>('')
const filterServerId = ref('')
// 产生当前行与游标的过滤条件。「加载更多」必须复用它，不能混入之后才修改的输入。
const appliedListParams = ref<ReportListParams | null>(null)

function buildListParams(): ReportListParams | null {
  const serverID = normalizeServerID(filterServerId.value)
  if (serverID === null) return null
  return {
    kind: filterKind.value || undefined,
    server_id: serverID || undefined,
    limit: LIMIT,
  }
}

async function load(): Promise<void> {
  rows.value = []
  nextBefore.value = undefined
  nextBeforeId.value = undefined
  appliedListParams.value = null
  error.value = null
  const params = buildListParams()
  if (!params) {
    error.value = '服务器 ID 必须是标准 UUID（8-4-4-4-12 十六进制）'
    return
  }
  loading.value = true
  try {
    const page = await listReports(params)
    appliedListParams.value = params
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
  const applied = appliedListParams.value
  if (!applied || !nextBefore.value || !nextBeforeId.value) return
  loadingMore.value = true
  error.value = null
  try {
    const page = await listReports({
      ...applied,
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

// 应用过滤 / 刷新：清空结果与双游标后重新加载。
function applyFilters() {
  void load()
}

function goDetail(item: ReportMeta) {
  router.push({ name: 'report-detail', params: { id: item.id } })
}

const columns: Column<ReportMeta>[] = [
  { key: 'kind', label: '种类' },
  { key: 'format', label: '格式', width: '110px' },
  { key: 'period_from', label: '起始时间' },
  { key: 'period_to', label: '结束时间' },
  { key: 'server_id', label: '服务器', mono: true },
  { key: 'created_at', label: '生成时间' },
]

// ---- 生成报告表单（默认折叠） ----
const showForm = ref(false)
const submitting = ref(false)
const formErr = ref<string | null>(null)
const pendingRequestID = ref('')
const pendingRequestSignature = ref('')

// 表单字段
const fFrom = ref('') // datetime-local 本地时间字符串
const fTo = ref('')
const fFormat = ref<ReportFormat>('html')
const fLang = ref<ReportLang>('zh')
const fKind = ref<ReportKind>('security_summary')
const fServerId = ref('')

const formatOptions: ReportFormat[] = ['html', 'markdown']
const langOptions: { value: ReportLang; label: string }[] = [
  { value: 'zh', label: '中文' },
  { value: 'en', label: '英文' },
]

async function submit() {
  submitting.value = true
  formErr.value = null
  try {
    // 构造请求体：datetime-local 为本地时间，new Date(字符串) 转 RFC3339；空值不传。
    const body = {
      format: fFormat.value,
      lang: fLang.value,
    } as Omit<ReportCreateBody, 'request_id'>
    const from = fFrom.value.trim()
    const to = fTo.value.trim()
    if (from) body.from = new Date(from).toISOString()
    if (to) body.to = new Date(to).toISOString()
    body.kind = REPORT_KINDS.includes(fKind.value) ? fKind.value : 'security_summary'
    const serverId = normalizeServerID(fServerId.value)
    if (serverId === null) {
      formErr.value = '服务器 ID 必须是标准 UUID（8-4-4-4-12 十六进制），或留空表示全局'
      return
    }
    if (serverId) body.server_id = serverId

    const signature = JSON.stringify(body)
    if (!pendingRequestID.value || pendingRequestSignature.value !== signature) {
      pendingRequestID.value = crypto.randomUUID()
      pendingRequestSignature.value = signature
    }
    const res = await createReport({ ...body, request_id: pendingRequestID.value })
    router.push({ name: 'report-detail', params: { id: res.id } })
  } catch (e) {
    if (e instanceof ApiError && e.status === 429) {
      const wait = e.retryAfterSeconds ?? 60
      formErr.value = `报告生成配额暂时用尽，请约 ${wait} 秒后重试（原参数重试不会重复生成）`
    } else {
      formErr.value = toMessage(e)
    }
  } finally {
    submitting.value = false
  }
}
</script>

<template>
  <div class="page">
    <div class="page-head">
      <div>
        <div class="page-title">安全报告</div>
        <div class="page-subtitle">AI 生成的安全态势报告</div>
      </div>
    </div>

    <!-- 生成报告：可折叠卡（默认折叠） -->
    <section v-if="canGenerate" class="card gen-card">
      <div class="card-header">
        <span class="card-title">生成报告</span>
        <button class="btn btn-sm" type="button" @click="showForm = !showForm">
          {{ showForm ? '收起' : '展开' }}
        </button>
      </div>
      <div v-if="showForm" class="card-pad">
        <div class="grid form-grid">
          <div class="field">
            <label class="label" for="rp-from">起始时间</label>
            <input id="rp-from" v-model="fFrom" class="input" type="datetime-local" />
          </div>
          <div class="field">
            <label class="label" for="rp-to">结束时间</label>
            <input id="rp-to" v-model="fTo" class="input" type="datetime-local" />
          </div>
          <div class="field">
            <label class="label" for="rp-format">格式</label>
            <select id="rp-format" v-model="fFormat" class="select">
              <option v-for="opt in formatOptions" :key="opt" :value="opt">
                {{ opt.toUpperCase() }}
              </option>
            </select>
          </div>
          <div class="field">
            <label class="label" for="rp-lang">语言</label>
            <select id="rp-lang" v-model="fLang" class="select">
              <option v-for="opt in langOptions" :key="opt.value" :value="opt.value">
                {{ opt.label }}
              </option>
            </select>
          </div>
          <div class="field">
            <label class="label" for="rp-kind">种类</label>
            <select id="rp-kind" v-model="fKind" class="select">
              <option v-for="opt in REPORT_KINDS" :key="opt" :value="opt">{{ opt }}</option>
            </select>
          </div>
          <div class="field">
            <label class="label" for="rp-server">服务器 ID（可空）</label>
            <input id="rp-server" v-model="fServerId" class="input" placeholder="留空表示全局" />
          </div>
        </div>

        <div class="form-actions">
          <span v-if="formErr" class="form-err">{{ formErr }}</span>
          <button
            class="btn btn-primary btn-sm"
            type="button"
            :disabled="submitting"
            @click="submit"
          >
            {{ submitting ? '生成中…' : '生成报告' }}
          </button>
        </div>
      </div>
    </section>

    <!-- 列表过滤器 -->
    <div class="filter-bar">
      <select v-model="filterKind" class="select flt" aria-label="报告种类">
        <option value="">全部种类</option>
        <option v-for="opt in REPORT_KINDS" :key="opt" :value="opt">{{ opt }}</option>
      </select>
      <input
        v-model="filterServerId"
        class="input flt"
        placeholder="服务器 ID"
        @keyup.enter="applyFilters"
      />
      <button class="btn btn-sm" type="button" :disabled="loading" @click="applyFilters">
        刷新
      </button>
    </div>

    <!-- 报告列表 -->
    <section class="card">
      <AsyncState
        :loading="loading && !rows.length"
        :error="error"
        :empty="!loading && !rows.length"
        empty-text="暂无报告"
        @retry="load"
      >
        <DataTable
          :columns="columns"
          :rows="rows"
          :row-key="(r) => r.id"
          clickable
          @row-click="goDetail"
        >
          <template #cell-format="{ item }">
            <span class="pill fmt">{{ item.format.toUpperCase() }}</span>
          </template>

          <template #cell-period_from="{ item }">
            {{ formatDateTime(item.period_from) }}
          </template>

          <template #cell-period_to="{ item }">
            {{ formatDateTime(item.period_to) }}
          </template>

          <template #cell-server_id="{ item }">
            <span v-if="item.server_id" class="mono">{{ shortId(item.server_id) }}</span>
            <span v-else class="muted">全局</span>
          </template>

          <template #cell-created_at="{ item }">
            {{ formatRelative(item.created_at) }}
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
.gen-card {
  margin-bottom: var(--sp-4);
}
/* 表单字段网格：自适应两列，窄屏单列 */
.form-grid {
  grid-template-columns: repeat(3, 1fr);
}
@media (max-width: 900px) {
  .form-grid {
    grid-template-columns: 1fr 1fr;
  }
}
@media (max-width: 560px) {
  .form-grid {
    grid-template-columns: 1fr;
  }
}
.field {
  min-width: 0;
}
.form-actions {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: var(--sp-3);
  margin-top: var(--sp-4);
}
.form-err {
  color: var(--c-danger);
  font-size: var(--fs-sm);
}
/* 列表过滤文本框：限定宽度，避免占满整行 */
.flt {
  width: 220px;
}
/* 格式徽标：复用 .pill 中性底色 */
.fmt {
  background: var(--c-surface-2);
  color: var(--c-text-muted);
  border: 1px solid var(--c-border);
}

.load-more {
  display: flex;
  justify-content: center;
  padding: var(--sp-4);
  border-top: 1px solid var(--c-border);
}
</style>
