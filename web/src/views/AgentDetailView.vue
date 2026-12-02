<script setup lang="ts">
// 单探针取证档案（/agents/:id）。身份详情是主失败域，命令历史独立加载；后者故障
// 不得遮蔽当前 Agent 的生命周期事实。Owner 可复用既有版本 CAS 永久吊销端点。
import { computed, onMounted, ref } from 'vue'
import { useRoute } from 'vue-router'
import { ApiError, getAgent, listCommands, revokeAgent } from '@/api'
import type { Agent, CommandView } from '@/api'
import { useAsync, toMessage } from '@/composables/useAsync'
import { useAuthStore } from '@/stores/auth'
import { agentStatusLabels, commandActionLabels, labelOf } from '@/utils/labels'
import { formatDateTime, formatRelative, shortId } from '@/utils/format'
import type { Column } from '@/components/table'
import AsyncState from '@/components/AsyncState.vue'
import DataTable from '@/components/DataTable.vue'
import StatCard from '@/components/StatCard.vue'
import StatusBadge from '@/components/StatusBadge.vue'

const route = useRoute()
const auth = useAuthStore()
const id = route.params.id as string
const COMMAND_LIMIT = 25

const { data: agent, loading, error, reload } = useAsync<Agent>(() => getAgent(id))
const commands = ref<CommandView[]>([])
const commandsLoading = ref(false)
const commandsLoadingMore = ref(false)
const commandsError = ref<string | null>(null)
const nextBefore = ref<string | undefined>(undefined)
const nextBeforeID = ref<string | undefined>(undefined)

const confirmOpen = ref(false)
const confirmation = ref('')
const lifecycleError = ref<string | null>(null)
const lifecycleSuccess = ref<string | null>(null)
const revoking = ref(false)

const canRevoke = computed(() => auth.role === 'owner')
const pendingCommands = computed(
  () =>
    commands.value.filter((item) => item.status === 'pending' || item.status === 'delivered')
      .length,
)
const lifecycleLabel = computed(() => `v${agent.value?.lifecycle_version ?? '—'}`)
const heartbeatLabel = computed(() => formatRelative(agent.value?.last_heartbeat))
const statusLabel = computed(() =>
  agent.value ? labelOf(agentStatusLabels, agent.value.status) : '读取中',
)
const identityTone = computed(() => {
  switch (agent.value?.status) {
    case 'online':
      return 'online'
    case 'revoked':
      return 'revoked'
    case 'degraded':
      return 'degraded'
    default:
      return 'quiet'
  }
})

const commandColumns: Column<CommandView>[] = [
  { key: 'created_at', label: '时间', width: '150px' },
  { key: 'action', label: '动作', width: '110px' },
  { key: 'ip', label: '目标', mono: true },
  { key: 'status', label: '状态', width: '110px' },
  { key: 'reason', label: '原因' },
]

async function loadCommands(reset = true): Promise<void> {
  if (reset) {
    commands.value = []
    nextBefore.value = undefined
    nextBeforeID.value = undefined
    commandsLoading.value = true
  } else {
    if (!nextBefore.value || !nextBeforeID.value) return
    commandsLoadingMore.value = true
  }
  commandsError.value = null
  try {
    const page = await listCommands({
      agent_id: id,
      limit: COMMAND_LIMIT,
      ...(reset ? {} : { before: nextBefore.value, before_id: nextBeforeID.value }),
    })
    commands.value = reset ? page.items : commands.value.concat(page.items)
    nextBefore.value = page.next_before
    nextBeforeID.value = page.next_before_id
  } catch (e) {
    commandsError.value = toMessage(e)
  } finally {
    commandsLoading.value = false
    commandsLoadingMore.value = false
  }
}

function refreshAll(): void {
  void reload()
  void loadCommands()
}

function openConfirmation(): void {
  confirmation.value = ''
  lifecycleError.value = null
  lifecycleSuccess.value = null
  confirmOpen.value = true
}

function closeConfirmation(): void {
  if (revoking.value) return
  confirmation.value = ''
  lifecycleError.value = null
  confirmOpen.value = false
}

async function submitRevoke(): Promise<void> {
  const current = agent.value
  if (!current) return
  lifecycleError.value = null
  lifecycleSuccess.value = null
  if (confirmation.value !== current.id) {
    lifecycleError.value = '请输入完整 Agent UUID 以确认永久吊销'
    return
  }

  revoking.value = true
  try {
    const result = await revokeAgent(current.id, current.lifecycle_version)
    agent.value = {
      ...current,
      status: result.status,
      lifecycle_version: result.lifecycle_version,
      revoked_at: result.revoked_at,
    }
    confirmOpen.value = false
    confirmation.value = ''
    lifecycleSuccess.value = '永久吊销已提交；身份、父 Server 与历史证据继续保留。'
  } catch (e) {
    confirmation.value = ''
    if (e instanceof ApiError && (e.status === 0 || e.status === 404 || e.status === 409)) {
      await reload()
      if (agent.value?.status === 'revoked') {
        confirmOpen.value = false
        lifecycleSuccess.value = '已从权威状态确认该 Agent 永久吊销。'
      } else if (e.status === 0) {
        lifecycleError.value = '吊销结果未确认，已重读权威状态；请核对后安全重试。'
      } else {
        lifecycleError.value = 'Agent 生命周期已变化或目标不可见，请重新确认。'
      }
    } else {
      lifecycleError.value = toMessage(e)
    }
  } finally {
    revoking.value = false
  }
}

onMounted(() => {
  void reload()
  void loadCommands()
})
</script>

<template>
  <div class="page agent-dossier">
    <div class="page-head">
      <div class="head-left">
        <RouterLink to="/agents" class="back-link">← 返回探针管理</RouterLink>
        <div class="title-row">
          <span class="page-title truncate">{{ agent?.hostname || 'Agent 详情' }}</span>
          <StatusBadge v-if="agent" :status="agent.status" kind="agent" />
        </div>
        <div class="page-subtitle">单探针身份、生命周期与处置投递记录</div>
      </div>
      <button class="btn btn-sm" type="button" :disabled="loading" @click="refreshAll">刷新</button>
    </div>

    <AsyncState :loading="loading && !agent" :error="error" @retry="refreshAll">
      <template v-if="agent">
        <section class="identity-card card" :data-tone="identityTone">
          <div class="identity-rail" aria-hidden="true"></div>
          <div class="identity-copy">
            <div class="identity-kicker">NODE IDENTITY / {{ statusLabel }}</div>
            <div class="identity-id mono">{{ agent.id }}</div>
            <div class="identity-host">{{ agent.hostname || shortId(agent.id) }}</div>
          </div>
          <div class="identity-version">
            <span>生命周期</span>
            <strong>{{ lifecycleLabel }}</strong>
          </div>
        </section>

        <div class="grid kpis">
          <StatCard
            label="当前状态"
            :value="statusLabel"
            :tone="agent.status === 'online' ? 'good' : 'default'"
            sub="Center 权威状态"
          />
          <StatCard
            label="最近心跳"
            :value="heartbeatLabel"
            tone="accent"
            :sub="formatDateTime(agent.last_heartbeat)"
          />
          <StatCard
            label="待完成命令"
            :value="pendingCommands"
            :tone="pendingCommands ? 'high' : 'default'"
            sub="已加载窗口内"
          />
          <StatCard label="探针版本" :value="agent.version || '—'" sub="最近心跳上报" />
        </div>

        <section class="card detail-card">
          <div class="card-header">
            <span class="card-title">身份档案</span>
            <span class="faint">不可变身份与当前运行事实</span>
          </div>
          <div class="card-pad detail-grid">
            <div class="detail-item span-two">
              <span class="detail-key">Agent UUID</span>
              <code class="detail-value">{{ agent.id }}</code>
            </div>
            <div class="detail-item span-two">
              <span class="detail-key">父 Server</span>
              <RouterLink class="detail-link mono" :to="`/servers/${agent.server_id}`">
                {{ agent.server_id }} ↗
              </RouterLink>
            </div>
            <div class="detail-item">
              <span class="detail-key">创建时间</span>
              <span class="detail-value">{{ formatDateTime(agent.created_at) }}</span>
            </div>
            <div class="detail-item">
              <span class="detail-key">注册时间</span>
              <span class="detail-value">{{ formatDateTime(agent.enrolled_at) }}</span>
            </div>
            <div class="detail-item">
              <span class="detail-key">最近心跳</span>
              <span class="detail-value">{{ formatDateTime(agent.last_heartbeat) }}</span>
            </div>
            <div class="detail-item">
              <span class="detail-key">吊销时间</span>
              <span class="detail-value">{{ formatDateTime(agent.revoked_at) }}</span>
            </div>
          </div>
        </section>

        <section class="card lifecycle-card">
          <div class="lifecycle-copy">
            <div class="card-title">生命周期控制</div>
            <p v-if="agent.status === 'revoked'">
              该身份已永久吊销。新批次、心跳和命令已被拒绝；父
              Server、证书指纹、历史命令、事件与证据仍保留。
            </p>
            <p v-else>
              永久吊销只建立不可恢复墓碑，不会删除父 Server、历史证据或 Redis
              cursor；重新部署必须使用新的 Agent 身份。
            </p>
            <div v-if="lifecycleSuccess" class="lifecycle-success" role="status">
              {{ lifecycleSuccess }}
            </div>
          </div>
          <button
            v-if="canRevoke && agent.status !== 'revoked' && !confirmOpen"
            class="btn danger-action"
            type="button"
            @click="openConfirmation"
          >
            永久吊销 Agent
          </button>
          <span v-else-if="agent.status === 'revoked'" class="tombstone">TOMBSTONE ACTIVE</span>

          <form v-if="confirmOpen" class="confirm-panel" @submit.prevent="submitRevoke">
            <div class="confirm-warning">不可恢复操作 · 输入完整 UUID</div>
            <code>{{ agent.id }}</code>
            <input
              v-model="confirmation"
              class="input"
              autocomplete="off"
              spellcheck="false"
              :placeholder="agent.id"
              required
            />
            <div v-if="lifecycleError" class="confirm-error" role="alert">{{ lifecycleError }}</div>
            <div class="confirm-actions">
              <button class="btn danger-action" :disabled="revoking">
                {{ revoking ? '正在永久吊销…' : '确认永久吊销' }}
              </button>
              <button class="btn" type="button" :disabled="revoking" @click="closeConfirmation">
                取消
              </button>
            </div>
          </form>
        </section>

        <section class="card command-card">
          <div class="card-header">
            <div>
              <div class="card-title">处置投递记录</div>
              <div class="faint">仅显示目标为当前 Agent 的命令，读取失败不影响上方身份档案</div>
            </div>
            <button
              class="btn btn-sm"
              type="button"
              :disabled="commandsLoading"
              @click="loadCommands()"
            >
              刷新记录
            </button>
          </div>
          <AsyncState
            :loading="commandsLoading && !commands.length"
            :error="commandsError"
            :empty="!commandsLoading && !commands.length"
            empty-text="该 Agent 暂无处置记录"
            @retry="loadCommands()"
          >
            <DataTable :columns="commandColumns" :rows="commands" :row-key="(item) => item.id">
              <template #cell-created_at="{ item }">
                <span :title="formatDateTime(item.created_at)">{{
                  formatRelative(item.created_at)
                }}</span>
              </template>
              <template #cell-action="{ item }">{{
                labelOf(commandActionLabels, item.action)
              }}</template>
              <template #cell-ip="{ item }">{{ item.ip || '—' }}</template>
              <template #cell-status="{ item }"
                ><StatusBadge :status="item.status" kind="command"
              /></template>
              <template #cell-reason="{ item }"
                ><span class="command-reason truncate">{{ item.reason || '—' }}</span></template
              >
            </DataTable>
            <div v-if="nextBefore && nextBeforeID" class="load-more">
              <button
                class="btn btn-sm"
                type="button"
                :disabled="commandsLoadingMore"
                @click="loadCommands(false)"
              >
                {{ commandsLoadingMore ? '加载中…' : '加载更多' }}
              </button>
            </div>
          </AsyncState>
        </section>
      </template>
    </AsyncState>
  </div>
</template>

<style scoped>
.agent-dossier {
  --identity-tone: var(--c-border-strong);
}

.head-left,
.title-row {
  min-width: 0;
}

.title-row {
  display: flex;
  align-items: center;
  gap: var(--sp-3);
}

.back-link,
.detail-link {
  color: var(--c-accent);
  text-decoration: none;
}

.back-link {
  display: inline-block;
  margin-bottom: var(--sp-2);
  font-size: var(--fs-sm);
}

.identity-card {
  display: grid;
  grid-template-columns: 7px minmax(0, 1fr) auto;
  min-height: 156px;
  overflow: hidden;
  background:
    linear-gradient(
      120deg,
      color-mix(in srgb, var(--identity-tone) 12%, transparent),
      transparent 46%
    ),
    repeating-linear-gradient(
      90deg,
      transparent 0 47px,
      color-mix(in srgb, var(--c-border) 35%, transparent) 48px
    ),
    var(--c-surface);
}

.identity-card[data-tone='online'] {
  --identity-tone: var(--c-online);
}
.identity-card[data-tone='revoked'] {
  --identity-tone: var(--c-danger);
}
.identity-card[data-tone='degraded'] {
  --identity-tone: var(--c-high);
}

.identity-rail {
  background: var(--identity-tone);
  box-shadow: 0 0 28px color-mix(in srgb, var(--identity-tone) 48%, transparent);
}

.identity-copy {
  align-self: center;
  min-width: 0;
  padding: var(--sp-5) var(--sp-6);
}

.identity-kicker,
.detail-key,
.identity-version span {
  color: var(--c-text-faint);
  font-size: 10px;
  font-weight: 700;
  letter-spacing: 0.14em;
  text-transform: uppercase;
}

.identity-id {
  margin-top: var(--sp-3);
  overflow: hidden;
  color: var(--c-text-muted);
  font-size: var(--fs-sm);
  text-overflow: ellipsis;
  white-space: nowrap;
}

.identity-host {
  margin-top: 6px;
  font-size: clamp(25px, 4vw, 42px);
  font-weight: 680;
  letter-spacing: -0.035em;
}

.identity-version {
  display: grid;
  align-content: center;
  justify-items: end;
  min-width: 132px;
  padding: var(--sp-5) var(--sp-6);
  border-left: 1px solid var(--c-border);
}

.identity-version strong {
  margin-top: 4px;
  color: var(--identity-tone);
  font-size: var(--fs-3xl);
}

.kpis {
  grid-template-columns: repeat(4, minmax(0, 1fr));
}

.detail-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 1px;
  padding: 1px;
  background: var(--c-border);
}

.detail-item {
  display: grid;
  align-content: start;
  min-height: 86px;
  padding: var(--sp-4);
  background: var(--c-surface);
}

.span-two {
  grid-column: span 2;
}

.detail-value,
.detail-link {
  margin-top: var(--sp-2);
  overflow-wrap: anywhere;
  font-size: var(--fs-sm);
}

.lifecycle-card {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto;
  gap: var(--sp-5);
  align-items: center;
  padding: var(--sp-5);
  border-color: color-mix(in srgb, var(--c-danger) 36%, var(--c-border));
}

.lifecycle-copy p {
  max-width: 880px;
  margin-top: var(--sp-2);
  color: var(--c-text-muted);
  font-size: var(--fs-sm);
  line-height: 1.7;
}

.lifecycle-success {
  margin-top: var(--sp-3);
  color: var(--c-online);
  font-size: var(--fs-sm);
}

.danger-action {
  border-color: color-mix(in srgb, var(--c-danger) 70%, var(--c-border));
  background: color-mix(in srgb, var(--c-danger) 14%, var(--c-surface));
  color: var(--c-danger);
}

.tombstone {
  color: var(--c-danger);
  font-family: var(--font-mono);
  font-size: var(--fs-xs);
  font-weight: 700;
  letter-spacing: 0.12em;
}

.confirm-panel {
  display: grid;
  grid-column: 1 / -1;
  grid-template-columns: minmax(220px, 0.7fr) minmax(300px, 1fr) auto;
  gap: var(--sp-3);
  align-items: end;
  padding-top: var(--sp-4);
  border-top: 1px solid var(--c-border);
}

.confirm-warning,
.confirm-error {
  grid-column: 1 / -1;
  color: var(--c-danger);
  font-size: var(--fs-sm);
}

.confirm-panel code {
  overflow-wrap: anywhere;
  color: var(--c-text-faint);
  font-size: 10px;
}

.confirm-actions {
  display: flex;
  gap: var(--sp-2);
}

.card-header {
  justify-content: space-between;
  gap: var(--sp-4);
}

.command-reason {
  display: block;
  max-width: 340px;
}

.load-more {
  display: flex;
  justify-content: center;
  padding: var(--sp-4);
  border-top: 1px solid var(--c-border);
}

@media (max-width: 980px) {
  .kpis,
  .detail-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  .identity-card {
    grid-template-columns: 6px minmax(0, 1fr);
  }
  .identity-version {
    display: none;
  }
  .lifecycle-card {
    grid-template-columns: 1fr;
  }
  .confirm-panel {
    grid-template-columns: 1fr;
    align-items: stretch;
  }
}

@media (max-width: 620px) {
  .kpis,
  .detail-grid {
    grid-template-columns: 1fr;
  }
  .span-two {
    grid-column: span 1;
  }
  .identity-copy {
    padding: var(--sp-4);
  }
  .identity-host {
    font-size: 28px;
  }
}
</style>
