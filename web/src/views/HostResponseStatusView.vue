<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { approveHostResponse, getHostResponse, prepareHostRestore } from '@/api'
import type { HostResponseStatus, HostResponseView } from '@/api'
import { toMessage } from '@/composables/useAsync'
import { formatDateTime, shortId } from '@/utils/format'

const route = useRoute()
const router = useRouter()
const requestID = route.params.id as string
const job = ref<HostResponseView | null>(null)
const loading = ref(true)
const approving = ref(false)
const preparingRestore = ref(false)
const confirmation = ref('')
const error = ref('')
let pollTimer: number | null = null

const actionLabel = computed(() => {
  if (job.value?.action === 'quarantine_file') return '文件隔离'
  if (job.value?.action === 'restore_file') return '文件恢复'
  return '进程终止'
})
// Event detail is addressed by the full partition identity (id + exact `at`). Only a
// strict RFC3339 time with at most microsecond precision can equal a stored event time;
// anything else falls back to the Server-scoped event list instead of a dead link.
const eventTimePattern = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})$/
const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
const sourceEventAt = computed(() => {
  const current = job.value
  const value = current?.event_created_at
  if (
    !current ||
    !Number.isSafeInteger(current.event_id) ||
    current.event_id <= 0 ||
    typeof value !== 'string' ||
    !eventTimePattern.test(value) ||
    Number.isNaN(Date.parse(value))
  )
    return ''
  return value
})
const backTarget = computed(() => {
  const current = job.value
  if (current?.source_request_id) return `/host-responses/${current.source_request_id}`
  if (current && sourceEventAt.value)
    return { path: `/events/${current.event_id}`, query: { at: sourceEventAt.value } }
  if (current && uuidPattern.test(current.server_id))
    return { path: '/events', query: { server_id: current.server_id } }
  return '/events'
})
const backLabel = computed(() => {
  if (job.value?.source_request_id) return '返回隔离账本'
  return !job.value || sourceEventAt.value ? '返回原始事件' : '返回该主机事件'
})
const isPrepared = computed(() => job.value?.status === 'prepared')
const approvalExpired = computed(() =>
  Boolean(job.value && Date.parse(job.value.approval_expires_at) <= Date.now()),
)
const canApprove = computed(
  () => isPrepared.value && !approvalExpired.value && confirmation.value === job.value?.hostname,
)
const isActive = computed(() =>
  ['approved', 'delivered', 'executing'].includes(job.value?.status ?? ''),
)
const canPrepareRestore = computed(
  () => job.value?.action === 'quarantine_file' && job.value.status === 'succeeded',
)

const statusMeta: Record<HostResponseStatus, { label: string; tone: string; note: string }> = {
  prepared: { label: '等待人工批准', tone: 'waiting', note: '尚未向 Agent 下发任何动作。' },
  approved: { label: '已批准，等待领取', tone: 'active', note: 'Agent 将在下一次心跳领取该请求。' },
  delivered: { label: '已送达', tone: 'active', note: '已送达不等于执行成功，等待 Agent 回执。' },
  executing: { label: '执行中', tone: 'active', note: 'Agent 已确认开始执行。' },
  succeeded: { label: '执行成功', tone: 'success', note: 'Agent 已提交确定成功回执。' },
  failed: { label: '执行失败', tone: 'danger', note: '请求已终止；不会自动重复执行。' },
  stale: { label: '目标已变化', tone: 'danger', note: '冻结身份已失效，Agent 未触碰新的对象。' },
  expired: { label: '批准已过期', tone: 'muted', note: '批准窗口已关闭，不能再领取。' },
  execution_unknown: {
    label: '执行结果不确定',
    tone: 'unknown',
    note: '动作可能已经发生。系统绝不会自动重发，请先在主机侧核验。',
  },
}
const currentMeta = computed(() => (job.value ? statusMeta[job.value.status] : null))

function stopPolling(): void {
  if (pollTimer !== null) window.clearTimeout(pollTimer)
  pollTimer = null
}

async function load(schedule = true): Promise<void> {
  stopPolling()
  try {
    job.value = await getHostResponse(requestID)
    error.value = ''
    if (schedule && ['approved', 'delivered', 'executing'].includes(job.value.status)) {
      pollTimer = window.setTimeout(() => void load(true), 2_000)
    }
  } catch (e) {
    error.value = toMessage(e)
  } finally {
    loading.value = false
  }
}

async function approve(): Promise<void> {
  if (!canApprove.value || approving.value) return
  approving.value = true
  error.value = ''
  try {
    job.value = await approveHostResponse(requestID, { confirm_hostname: confirmation.value })
    confirmation.value = ''
    if (['approved', 'delivered', 'executing'].includes(job.value.status)) {
      pollTimer = window.setTimeout(() => void load(true), 2_000)
    }
  } catch (e) {
    error.value = `${toMessage(e)}。请重新读取账本状态后再判断，系统不会据此重复执行。`
  } finally {
    approving.value = false
  }
}

async function startRestore(): Promise<void> {
  const current = job.value
  if (!current || !canPrepareRestore.value || preparingRestore.value) return
  if (current.restore_request_id) {
    await router.push({ name: 'host-response-status', params: { id: current.restore_request_id } })
    return
  }
  preparingRestore.value = true
  error.value = ''
  const restoreRequestID = crypto.randomUUID()
  try {
    await prepareHostRestore(current.request_id, {
      request_id: restoreRequestID,
      approval_ttl_seconds: 300,
    })
    await router.push({ name: 'host-response-status', params: { id: restoreRequestID } })
  } catch (e) {
    error.value = `${toMessage(e)}。恢复任务只允许从一次已成功隔离创建；请刷新账本核验。`
  } finally {
    preparingRestore.value = false
  }
}

onMounted(() => load(true))
onBeforeUnmount(stopPolling)
</script>

<template>
  <div class="page response-page">
    <header class="page-head">
      <div>
        <RouterLink :to="backTarget" class="back-link">← {{ backLabel }}</RouterLink>
        <p class="eyebrow">HOST RESPONSE LEDGER / MANUAL CONTROL</p>
        <h1 class="page-title">主机处置账本</h1>
        <p class="page-subtitle">两步确认、单任务投递与确定性终态</p>
      </div>
      <button class="btn btn-sm" type="button" :disabled="loading" @click="load(false)">
        刷新状态
      </button>
    </header>

    <div v-if="loading && !job" class="loading-line">正在读取不可逆处置账本…</div>
    <div v-else-if="error && !job" class="ledger-error" role="alert">{{ error }}</div>

    <template v-if="job">
      <section class="status-banner" :data-tone="currentMeta?.tone">
        <div class="status-code">{{ job.status.toUpperCase() }}</div>
        <div>
          <span>当前状态</span>
          <h2>{{ currentMeta?.label }}</h2>
          <p>{{ currentMeta?.note }}</p>
        </div>
        <div v-if="isActive" class="pulse" aria-label="状态自动刷新中"><i></i>每 2 秒核验账本</div>
      </section>

      <section v-if="canPrepareRestore" class="restore-stage">
        <div class="restore-mark" aria-hidden="true">↶</div>
        <div class="restore-copy">
          <span>CONTROLLED RESTORE / LOCAL LEDGER ONLY</span>
          <h2>{{ job.restore_request_id ? '恢复任务已建立' : '从隔离账本准备文件恢复' }}</h2>
          <p>
            Center 只引用本次隔离请求；原路径、文件摘要与本机隔离元数据不会返回浏览器。 Agent
            会在本机验证加密账本、内容与目标空位，任一条件变化都会拒绝恢复。
          </p>
        </div>
        <button
          class="btn restore-button"
          type="button"
          :disabled="preparingRestore"
          @click="startRestore"
        >
          {{
            job.restore_request_id
              ? '查看恢复账本'
              : preparingRestore
                ? '正在准备…'
                : '第一步：准备恢复'
          }}
        </button>
      </section>

      <section class="ledger-grid">
        <div class="ledger-primary">
          <span>REQUEST</span><strong>{{ job.request_id }}</strong>
        </div>
        <div>
          <span>目标主机</span><strong class="hostname">{{ job.hostname }}</strong>
        </div>
        <div>
          <span>固定动作</span><strong>{{ actionLabel }}</strong>
        </div>
        <div>
          <span>Agent</span><strong class="mono">{{ shortId(job.agent_id) }}</strong>
        </div>
        <div>
          <span>来源事件</span><strong class="mono">EVT-{{ job.event_id }}</strong>
        </div>
        <div>
          <span>准备时间</span><strong>{{ formatDateTime(job.created_at) }}</strong>
        </div>
        <div>
          <span>批准窗口</span><strong>{{ formatDateTime(job.approval_expires_at) }}</strong>
        </div>
      </section>

      <section v-if="isPrepared" class="approval-stage" :data-expired="approvalExpired">
        <div class="stage-number">02</div>
        <div class="stage-copy">
          <span>FINAL HUMAN APPROVAL</span>
          <h2>输入完整主机名批准执行</h2>
          <p>
            {{
              actionLabel
            }}会改变主机状态，且可能中断业务。数据库将在批准事务中再次锁定并精确比对主机名。
          </p>
          <code>{{ job.hostname }}</code>
        </div>
        <form class="approval-form" @submit.prevent="approve">
          <label for="hostname-confirm">完整主机名（区分大小写）</label>
          <input
            id="hostname-confirm"
            v-model="confirmation"
            class="input mono"
            autocomplete="off"
            spellcheck="false"
            :disabled="approvalExpired || approving"
            :placeholder="job.hostname"
          />
          <button class="btn approve-button" type="submit" :disabled="!canApprove || approving">
            {{
              approving ? '正在批准…' : approvalExpired ? '批准窗口已关闭' : `批准${actionLabel}`
            }}
          </button>
        </form>
      </section>

      <section class="timeline" aria-label="处置进度">
        <div :data-done="true">
          <i>1</i><span>已准备</span><time>{{ formatDateTime(job.created_at) }}</time>
        </div>
        <div :data-done="Boolean(job.approved_at)">
          <i>2</i><span>已批准</span
          ><time>{{ job.approved_at ? formatDateTime(job.approved_at) : '—' }}</time>
        </div>
        <div :data-done="Boolean(job.delivered_at)">
          <i>3</i><span>已送达</span
          ><time>{{ job.delivered_at ? formatDateTime(job.delivered_at) : '—' }}</time>
        </div>
        <div :data-done="Boolean(job.executing_at)">
          <i>4</i><span>执行中</span
          ><time>{{ job.executing_at ? formatDateTime(job.executing_at) : '—' }}</time>
        </div>
        <div :data-done="Boolean(job.completed_at)">
          <i>5</i><span>终态</span
          ><time>{{ job.completed_at ? formatDateTime(job.completed_at) : '—' }}</time>
        </div>
      </section>
      <div v-if="error" class="ledger-error" role="alert">{{ error }}</div>
    </template>
  </div>
</template>

<style scoped>
.response-page {
  max-width: 1120px;
}
.back-link {
  display: inline-block;
  margin-bottom: 12px;
  font-size: var(--fs-sm);
}
.eyebrow {
  margin: 0 0 5px;
  color: #fb7185;
  font: 650 10px var(--font-mono);
  letter-spacing: 0.14em;
}
.loading-line,
.ledger-error {
  padding: 18px;
  border: 1px solid var(--c-border);
  background: var(--c-surface);
}
.ledger-error {
  margin-top: 16px;
  border-color: rgba(239, 68, 68, 0.45);
  color: #fecdd3;
}
.status-banner {
  display: grid;
  grid-template-columns: 180px 1fr auto;
  gap: 24px;
  align-items: center;
  padding: 24px;
  border: 1px solid var(--c-border-strong);
  border-left: 4px solid var(--c-accent);
  background: var(--c-surface);
}
.status-banner[data-tone='success'] {
  border-left-color: var(--c-success);
}
.status-banner[data-tone='danger'],
.status-banner[data-tone='unknown'] {
  border-left-color: var(--c-danger);
}
.status-banner[data-tone='waiting'] {
  border-left-color: var(--c-warn);
}
.status-code {
  color: var(--c-text-faint);
  font: 750 var(--fs-lg) var(--font-mono);
  letter-spacing: 0.08em;
}
.status-banner span {
  color: var(--c-text-muted);
  font-size: var(--fs-xs);
  text-transform: uppercase;
}
.status-banner h2 {
  margin: 3px 0 4px;
}
.status-banner p {
  margin: 0;
  color: var(--c-text-muted);
}
.pulse {
  display: flex;
  gap: 7px;
  align-items: center;
  color: var(--c-text-muted);
  font-size: var(--fs-xs);
}
.pulse i {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--c-accent);
  box-shadow: 0 0 0 5px var(--c-accent-soft);
}
.ledger-grid {
  display: grid;
  grid-template-columns: repeat(3, 1fr);
  border: 1px solid var(--c-border);
  border-top: 0;
}
.ledger-grid > div {
  min-width: 0;
  padding: 16px 18px;
  border-right: 1px solid var(--c-border);
  border-bottom: 1px solid var(--c-border);
  display: grid;
  gap: 5px;
}
.ledger-grid span {
  color: var(--c-text-faint);
  font: 650 10px var(--font-mono);
  letter-spacing: 0.08em;
  text-transform: uppercase;
}
.ledger-grid strong {
  overflow-wrap: anywhere;
}
.ledger-primary {
  grid-column: span 2;
}
.ledger-primary strong,
.hostname {
  font-family: var(--font-mono);
}
.approval-stage {
  display: grid;
  grid-template-columns: 70px 1fr minmax(270px, 0.8fr);
  gap: 24px;
  margin-top: 24px;
  padding: 24px;
  border: 1px solid rgba(239, 68, 68, 0.55);
  background: linear-gradient(115deg, rgba(159, 18, 57, 0.2), transparent 55%), var(--c-surface);
}
.restore-stage {
  display: grid;
  grid-template-columns: 70px minmax(0, 1fr) auto;
  gap: 24px;
  align-items: center;
  margin-top: 24px;
  padding: 24px;
  border: 1px solid rgba(34, 197, 94, 0.42);
  border-left: 4px solid var(--c-success);
  background: linear-gradient(115deg, rgba(22, 101, 52, 0.18), transparent 58%), var(--c-surface);
}
.restore-mark {
  color: var(--c-success);
  font: 700 42px/1 var(--font-mono);
}
.restore-copy > span {
  color: #4ade80;
  font: 650 10px var(--font-mono);
  letter-spacing: 0.12em;
}
.restore-copy h2 {
  margin: 5px 0 8px;
}
.restore-copy p {
  max-width: 700px;
  margin: 0;
  color: var(--c-text-muted);
}
.restore-button {
  border-color: rgba(74, 222, 128, 0.62);
  background: #166534;
  color: white;
  font-weight: 650;
  white-space: nowrap;
}
.restore-button:hover {
  border-color: #4ade80;
  background: #15803d;
}
.approval-stage[data-expired='true'] {
  opacity: 0.7;
  border-color: var(--c-border-strong);
}
.stage-number {
  color: #fb7185;
  font: 750 40px var(--font-mono);
}
.stage-copy > span {
  color: #fb7185;
  font: 650 10px var(--font-mono);
  letter-spacing: 0.12em;
}
.stage-copy h2 {
  margin: 5px 0 8px;
}
.stage-copy p {
  color: var(--c-text-muted);
  margin: 0 0 12px;
}
.stage-copy code {
  color: #fecdd3;
  overflow-wrap: anywhere;
}
.approval-form {
  display: grid;
  align-content: center;
  gap: 10px;
}
.approval-form label {
  color: var(--c-text-muted);
  font-size: var(--fs-sm);
}
.approve-button {
  background: #9f1239;
  border-color: #e11d48;
  color: white;
  font-weight: 650;
}
.approve-button:hover {
  background: #be123c;
}
.timeline {
  display: grid;
  grid-template-columns: repeat(5, 1fr);
  margin-top: 24px;
  border-top: 1px solid var(--c-border-strong);
}
.timeline > div {
  position: relative;
  display: grid;
  gap: 5px;
  padding: 20px 10px 0 0;
  color: var(--c-text-faint);
}
.timeline i {
  position: absolute;
  top: -12px;
  width: 24px;
  height: 24px;
  display: grid;
  place-items: center;
  border: 1px solid var(--c-border-strong);
  border-radius: 50%;
  background: var(--c-bg);
  font: normal 650 10px var(--font-mono);
}
.timeline div[data-done='true'] {
  color: var(--c-text);
}
.timeline div[data-done='true'] i {
  border-color: var(--c-accent);
  color: var(--c-accent);
}
.timeline span {
  margin-top: 2px;
  font-weight: 600;
}
.timeline time {
  color: var(--c-text-muted);
  font-size: var(--fs-xs);
}
@media (max-width: 800px) {
  .status-banner,
  .approval-stage,
  .restore-stage {
    grid-template-columns: 1fr;
  }
  .ledger-grid {
    grid-template-columns: 1fr;
  }
  .ledger-primary {
    grid-column: span 1;
  }
  .timeline {
    grid-template-columns: 1fr;
    border-top: 0;
    border-left: 1px solid var(--c-border-strong);
    margin-left: 12px;
  }
  .timeline > div {
    padding: 4px 0 18px 22px;
  }
  .timeline i {
    top: 0;
    left: -12px;
  }
}
</style>
