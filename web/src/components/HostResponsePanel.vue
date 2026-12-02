<script setup lang="ts">
import { computed, getCurrentInstance, onMounted, ref } from 'vue'
import type { Pinia } from 'pinia'
import type { Router } from 'vue-router'
import { ApiError, getHostResponseCandidate, prepareHostResponse } from '@/api'
import type { HostResponseCandidate } from '@/api'
import { useAuthStore } from '@/stores/auth'
import { toMessage } from '@/composables/useAsync'
import { formatDateTime, shortId } from '@/utils/format'

const props = defineProps<{ eventId: string }>()
// EventDetail has a large set of isolated rendering tests that intentionally
// mount without the application shell. In that environment there is no Pinia
// and the privileged panel must stay absent rather than altering read-only QA.
const app = getCurrentInstance()?.appContext.config.globalProperties
const pinia = app?.$pinia as Pinia | undefined
const auth = pinia ? useAuthStore(pinia) : null
const router = app?.$router as Router | undefined
const candidate = ref<HostResponseCandidate | null>(null)
const loading = ref(false)
const preparing = ref(false)
const unavailable = ref(false)
const error = ref('')
const escalate = ref(false)

const canManage = computed(() => auth?.role === 'admin' || auth?.role === 'owner')
const actionLabel = computed(() =>
  candidate.value?.action === 'quarantine_file' ? '隔离文件' : '终止进程',
)
const impact = computed(() =>
  candidate.value?.action === 'quarantine_file'
    ? '目标文件将从原位置移走，站点功能可能立即中断。'
    : escalate.value
      ? '先发送 SIGTERM；超时后升级 SIGKILL，进程状态可能无法恢复。'
      : '发送 SIGTERM 终止目标进程，运行中的请求可能中断。',
)

async function loadCandidate(): Promise<void> {
  if (!canManage.value) return
  loading.value = true
  error.value = ''
  try {
    candidate.value = await getHostResponseCandidate(props.eventId)
  } catch (e) {
    if (e instanceof ApiError && e.status === 404) unavailable.value = true
    else error.value = toMessage(e)
  } finally {
    loading.value = false
  }
}

async function prepare(): Promise<void> {
  const current = candidate.value
  if (!current || !router || preparing.value) return
  preparing.value = true
  error.value = ''
  const requestID = crypto.randomUUID()
  try {
    await prepareHostResponse({
      request_id: requestID,
      event_id: current.event_id,
      action: current.action,
      escalate: current.action === 'terminate_process' && escalate.value,
      approval_ttl_seconds: 300,
    })
    await router.push({ name: 'host-response-status', params: { id: requestID } })
  } catch (e) {
    error.value = toMessage(e)
  } finally {
    preparing.value = false
  }
}

onMounted(loadCandidate)
</script>

<template>
  <section
    v-if="canManage && !unavailable"
    class="host-response-panel"
    aria-labelledby="host-response-title"
  >
    <div class="response-rail" aria-hidden="true"><span>01</span><i></i><span>02</span></div>
    <div class="response-body">
      <div class="response-heading">
        <div>
          <span class="response-kicker">MANUAL HOST RESPONSE / ARMED OFFLINE</span>
          <h2 id="host-response-title">人工主机处置</h2>
        </div>
        <span class="response-lock">ADMIN · FULL SESSION</span>
      </div>

      <p v-if="loading" class="response-muted">正在验证该事件是否具备可冻结的处置身份…</p>
      <div v-else-if="candidate" class="candidate-layout">
        <div class="candidate-target">
          <span>确认目标主机</span>
          <strong>{{ candidate.hostname }}</strong>
          <small
            >Agent {{ shortId(candidate.agent_id) }} · 采集于
            {{ formatDateTime(candidate.observed_at) }}</small
          >
        </div>
        <div class="candidate-action">
          <span>固定动作</span>
          <strong>{{ actionLabel }}</strong>
          <small>{{ impact }}</small>
        </div>
        <label v-if="candidate.action === 'terminate_process'" class="escalate-line">
          <input v-model="escalate" type="checkbox" />
          <span>允许在 SIGTERM 宽限期后升级 SIGKILL</span>
        </label>
        <div class="prepare-row">
          <p>此步骤只创建 5 分钟有效的待批准账本，不会向 Agent 下发动作。</p>
          <button class="btn prepare-button" type="button" :disabled="preparing" @click="prepare">
            {{ preparing ? '正在准备…' : '第一步：准备处置' }}
          </button>
        </div>
      </div>
      <div v-if="error" class="response-error" role="alert">
        <span>候选验证失败</span>{{ error }}
        <button class="btn btn-sm" type="button" @click="loadCandidate">重试</button>
      </div>
    </div>
  </section>
</template>

<style scoped>
.host-response-panel {
  display: grid;
  grid-template-columns: 54px minmax(0, 1fr);
  margin: 0 0 var(--sp-5);
  border: 1px solid rgba(239, 68, 68, 0.48);
  border-left: 3px solid var(--c-danger);
  background: linear-gradient(135deg, rgba(239, 68, 68, 0.1), transparent 42%), var(--c-surface);
  box-shadow: inset 0 1px rgba(255, 255, 255, 0.025);
}
.response-rail {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 7px;
  padding: 18px 0;
  border-right: 1px solid rgba(239, 68, 68, 0.25);
  color: var(--c-danger);
  font: 700 var(--fs-xs) var(--font-mono);
}
.response-rail i {
  width: 1px;
  height: 32px;
  background: rgba(239, 68, 68, 0.45);
}
.response-body {
  padding: 18px 20px 20px;
  min-width: 0;
}
.response-heading,
.prepare-row {
  display: flex;
  justify-content: space-between;
  gap: 18px;
  align-items: center;
}
.response-heading h2 {
  margin-top: 3px;
  font-size: var(--fs-xl);
}
.response-kicker,
.response-lock,
.candidate-target > span,
.candidate-action > span {
  color: #fb7185;
  font: 650 10px var(--font-mono);
  letter-spacing: 0.12em;
}
.response-lock {
  padding: 4px 8px;
  border: 1px solid rgba(251, 113, 133, 0.35);
}
.candidate-layout {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 18px 28px;
  margin-top: 18px;
}
.candidate-target,
.candidate-action {
  display: grid;
  gap: 5px;
}
.candidate-target strong {
  font: 650 var(--fs-lg) var(--font-mono);
  overflow-wrap: anywhere;
}
.candidate-action strong {
  font-size: var(--fs-lg);
}
.candidate-target small,
.candidate-action small,
.prepare-row p,
.response-muted {
  color: var(--c-text-muted);
  margin: 0;
}
.escalate-line {
  grid-column: 1 / -1;
  display: flex;
  gap: 9px;
  align-items: center;
  color: var(--c-text-muted);
}
.escalate-line input {
  accent-color: var(--c-danger);
}
.prepare-row {
  grid-column: 1 / -1;
  border-top: 1px solid var(--c-border);
  padding-top: 16px;
}
.prepare-button {
  border-color: #e11d48;
  background: #9f1239;
  color: white;
  font-weight: 650;
}
.prepare-button:hover {
  background: #be123c;
  border-color: #fb7185;
}
.response-error {
  display: flex;
  align-items: center;
  gap: 12px;
  margin-top: 14px;
  color: #fecdd3;
}
.response-error span {
  font-weight: 650;
}
@media (max-width: 760px) {
  .host-response-panel {
    grid-template-columns: 38px minmax(0, 1fr);
  }
  .candidate-layout {
    grid-template-columns: 1fr;
  }
  .escalate-line,
  .prepare-row {
    grid-column: 1;
  }
  .response-heading,
  .prepare-row {
    align-items: flex-start;
    flex-direction: column;
  }
}
</style>
