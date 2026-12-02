<script setup lang="ts">
// 探针管理视图（/agents）。
// 职责：以稳定复合游标列出各主机上的采集探针，展示其心跳、版本与在线状态。
// 数据来源：center 的 listAgents 与 Owner-only revokeAgent。可按探针状态过滤；
// 点击普通单元格进入单探针详情，永久吊销使用独立操作列与精确 UUID 二次确认。
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { ApiError, listAgents, revokeAgent } from '@/api'
import type { Agent, AgentStatus, AssetListParams } from '@/api'
import { useAuthStore } from '@/stores/auth'
import { toMessage } from '@/composables/useAsync'
import { agentStatusLabels } from '@/utils/labels'
import { formatDateTime, formatRelative, shortId } from '@/utils/format'
import type { Column } from '@/components/table'
import DataTable from '@/components/DataTable.vue'
import StatusBadge from '@/components/StatusBadge.vue'
import AsyncState from '@/components/AsyncState.vue'

const router = useRouter()
const auth = useAuthStore()

type AgentRow = Agent & { lifecycle_action?: never }

const LIMIT = 25
const rows = ref<AgentRow[]>([])
const nextBefore = ref<string | undefined>(undefined)
const nextBeforeId = ref<string | undefined>(undefined)
const loading = ref(false)
const loadingMore = ref(false)
const error = ref<string | null>(null)
const revokeError = ref<string | null>(null)
const success = ref<string | null>(null)
const revokeTarget = ref<AgentRow | undefined>(undefined)
const revokeConfirmation = ref('')
const revokingID = ref<string | undefined>(undefined)
// 状态过滤：'' 表示不过滤；否则作为单元素数组传给接口。
const status = ref<AgentStatus | ''>('')

// 状态下拉的全量选项（键即枚举值，值为中文标签）。
const statusOptions = Object.entries(agentStatusLabels) as [AgentStatus, string][]
const canRevoke = computed(() => auth.role === 'owner')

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
  revokeError.value = null
  try {
    const page = await listAgents(buildParams())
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
    const page = await listAgents({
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

function applyFilter() {
  void load()
}

const columns = computed<Column<AgentRow>[]>(() => [
  { key: 'hostname', label: '主机名' },
  { key: 'server_id', label: '服务器', mono: true },
  { key: 'version', label: '版本' },
  { key: 'status', label: '状态' },
  { key: 'last_heartbeat', label: '最近心跳' },
  { key: 'enrolled_at', label: '注册时间' },
  { key: 'lifecycle_version', label: '生命周期', mono: true },
  ...(canRevoke.value
    ? [{ key: 'lifecycle_action' as const, label: '操作', align: 'right' as const }]
    : []),
])

// 点击行 → 进入该探针自己的身份与命令档案。
function goAgent(item: Agent) {
  router.push({ name: 'agent-detail', params: { id: item.id } })
}

function openRevoke(item: AgentRow): void {
  revokeTarget.value = item
  revokeConfirmation.value = ''
  revokeError.value = null
  error.value = null
  success.value = null
}

function closeRevoke(): void {
  revokeTarget.value = undefined
  revokeConfirmation.value = ''
  revokeError.value = null
}

async function submitRevoke(): Promise<void> {
  const target = revokeTarget.value
  if (!target) return
  revokeError.value = null
  success.value = null
  if (revokeConfirmation.value !== target.id) {
    revokeError.value = '请输入完整 Agent UUID 以确认永久吊销'
    return
  }
  revokingID.value = target.id
  try {
    const result = await revokeAgent(target.id, target.lifecycle_version)
    rows.value = rows.value.map((item) =>
      item.id === result.id
        ? {
            ...item,
            status: result.status,
            lifecycle_version: result.lifecycle_version,
            revoked_at: result.revoked_at,
          }
        : item,
    )
    closeRevoke()
    success.value = `Agent ${shortId(target.id)} 已永久吊销；身份、Server 关联与历史证据仍保留。`
  } catch (e) {
    revokeConfirmation.value = ''
    if (e instanceof ApiError && (e.status === 0 || e.status === 409 || e.status === 404)) {
      await load()
      const authoritative = rows.value.find((item) => item.id === target.id)
      if (authoritative?.status === 'revoked') {
        closeRevoke()
        success.value = `Agent ${shortId(target.id)} 已由权威状态确认为永久吊销。`
      } else if (e.status === 0) {
        revokeError.value = '吊销结果未确认，已重新读取权威状态；请核对后安全重试。'
      } else {
        revokeError.value = 'Agent 生命周期已变化或目标不可见，列表已刷新，请重新确认。'
      }
    } else {
      revokeError.value = toMessage(e)
    }
  } finally {
    revokingID.value = undefined
  }
}
</script>

<template>
  <div class="page">
    <div class="page-head">
      <div>
        <div class="page-title">探针管理</div>
        <div class="page-subtitle">各主机上的采集探针状态</div>
      </div>
      <div class="agent-head-actions">
        <button
          v-if="canRevoke"
          class="btn btn-primary btn-sm"
          type="button"
          @click="router.push({ name: 'agent-installers' })"
        >
          安装新探针
        </button>
        <button class="btn btn-sm" type="button" :disabled="loading" @click="load">刷新</button>
      </div>
    </div>

    <div class="filter-bar">
      <select v-model="status" class="select filter-select" @change="applyFilter">
        <option value="">全部状态</option>
        <option v-for="[value, label] in statusOptions" :key="value" :value="value">
          {{ label }}
        </option>
      </select>
    </div>

    <div v-if="success" class="lifecycle-message success" role="status">{{ success }}</div>

    <section class="card">
      <AsyncState
        :loading="loading && !rows.length"
        :error="error"
        :empty="!loading && !rows.length"
        empty-text="暂无探针"
        @retry="load"
      >
        <DataTable
          :columns="columns"
          :rows="rows"
          :row-key="(a) => a.id"
          clickable
          @row-click="goAgent"
        >
          <template #cell-hostname="{ item }">
            {{ item.hostname || shortId(item.id) }}
          </template>
          <template #cell-server_id="{ item }">
            {{ shortId(item.server_id) }}
          </template>
          <template #cell-version="{ item }">
            {{ item.version ?? '—' }}
          </template>
          <template #cell-status="{ item }">
            <StatusBadge :status="item.status" kind="agent" />
          </template>
          <template #cell-last_heartbeat="{ item }">
            <span :title="formatDateTime(item.last_heartbeat)">
              {{ formatRelative(item.last_heartbeat) }}
            </span>
          </template>
          <template #cell-enrolled_at="{ item }">
            {{ formatDateTime(item.enrolled_at) }}
          </template>
          <template #cell-lifecycle_version="{ item }">v{{ item.lifecycle_version }}</template>
          <template #cell-lifecycle_action="{ item }">
            <span v-if="item.status === 'revoked'" class="revoked-proof">
              {{ item.revoked_at ? `已吊销 ${formatRelative(item.revoked_at)}` : '已永久吊销' }}
            </span>
            <button
              v-else
              class="revoke-button"
              type="button"
              :disabled="revokingID === item.id"
              @click.stop="openRevoke(item)"
            >
              {{ revokingID === item.id ? '吊销中…' : '永久吊销' }}
            </button>
          </template>
        </DataTable>

        <form v-if="revokeTarget" class="revoke-panel" @submit.prevent="submitRevoke">
          <div class="revoke-copy">
            <strong>永久吊销 {{ revokeTarget.hostname || shortId(revokeTarget.id) }}</strong>
            <p>
              此 Agent 将立即停止新的批次、心跳和命令接入，且不能恢复原身份。Server、证书指纹、
              已接受的待处理数据和历史证据不会被删除；Redis 退役仍需单独带外执行。
            </p>
          </div>
          <div v-if="revokeError" class="revoke-error" role="alert">{{ revokeError }}</div>
          <label class="revoke-field">
            <span>输入完整 Agent UUID 确认</span>
            <code>{{ revokeTarget.id }}</code>
            <input
              v-model="revokeConfirmation"
              class="input"
              autocomplete="off"
              spellcheck="false"
              :placeholder="revokeTarget.id"
              required
            />
          </label>
          <button class="btn revoke-confirm" :disabled="revokingID === revokeTarget.id">
            {{ revokingID === revokeTarget.id ? '正在永久吊销…' : '确认永久吊销' }}
          </button>
          <button
            class="btn"
            type="button"
            :disabled="revokingID === revokeTarget.id"
            @click="closeRevoke"
          >
            取消
          </button>
        </form>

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
/* 状态下拉不占满整行，仅取内容所需宽度。 */
.filter-select {
  width: auto;
  min-width: 140px;
}

.lifecycle-message {
  padding: var(--sp-3) var(--sp-4);
  border: 1px solid color-mix(in srgb, var(--c-online) 42%, var(--c-border));
  background: color-mix(in srgb, var(--c-online) 7%, var(--c-surface));
  color: var(--c-online);
  font-size: var(--fs-sm);
}

.revoke-button {
  border: 0;
  background: transparent;
  color: var(--c-danger);
  cursor: pointer;
  font-size: var(--fs-xs);
}

.revoke-button:hover {
  text-decoration: underline;
  text-underline-offset: 3px;
}

.revoke-button:disabled {
  cursor: wait;
  opacity: 0.55;
}

.revoked-proof {
  color: var(--c-text-faint);
  font-size: var(--fs-xs);
}

.revoke-panel {
  display: grid;
  grid-template-columns: minmax(280px, 1fr) minmax(320px, 0.9fr) auto auto;
  gap: var(--sp-3);
  align-items: end;
  padding: var(--sp-4);
  border-top: 1px solid color-mix(in srgb, var(--c-danger) 60%, var(--c-border));
  background: color-mix(in srgb, var(--c-danger) 7%, var(--c-surface));
}

.revoke-copy p {
  margin-top: 4px;
  color: var(--c-text-muted);
  font-size: var(--fs-xs);
  line-height: 1.6;
}

.revoke-field {
  display: grid;
  gap: 5px;
  color: var(--c-text-muted);
  font-size: var(--fs-xs);
}

.revoke-error {
  grid-column: 1 / -1;
  color: var(--c-danger);
  font-size: var(--fs-sm);
}

.revoke-field code {
  color: var(--c-text-faint);
  font-size: 10px;
}

.revoke-confirm {
  border-color: color-mix(in srgb, var(--c-danger) 68%, var(--c-border));
  background: color-mix(in srgb, var(--c-danger) 17%, var(--c-surface));
  color: var(--c-danger);
}

.agent-head-actions {
  display: flex;
  align-items: center;
  gap: var(--sp-2);
}

@media (max-width: 960px) {
  .revoke-panel {
    grid-template-columns: 1fr;
    align-items: stretch;
  }
}
</style>
