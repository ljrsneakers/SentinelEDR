<script setup lang="ts">
// 租户级多通道告警路由策略与加密凭据管理。浏览器只提交替换值；服务端响应
// 始终是凭据状态，绝不返回原文或数据库密文。
import { computed, onBeforeUnmount, onMounted, reactive, ref } from 'vue'
import {
  createAlertDeliveryRetry,
  createAlertChannelTest,
  getAlertDeliveryRetry,
  getAlertChannelTest,
  getAlertChannelCredentials,
  listAlertDeliveryHistory,
  listAlertChannelPolicies,
  upsertAlertChannelPolicy,
  updateAlertChannelCredentials,
  type AlertChannelCredentialStatus,
  type AlertChannelKind,
  type AlertChannelPolicy,
  type AlertChannelPolicyInput,
  type AlertChannelTest,
  type AlertDeliveryHistoryItem,
  type AlertDeliveryRetry,
  type Severity,
  ApiError,
} from '@/api'
import { toMessage } from '@/composables/useAsync'
import { useAuthStore } from '@/stores/auth'
import { formatDateTime } from '@/utils/format'
import AsyncState from '@/components/AsyncState.vue'

const auth = useAuthStore()
const policies = ref<Partial<Record<AlertChannelKind, AlertChannelPolicy>>>({})
const selectedKind = ref<AlertChannelKind>('telegram')
const loading = ref(false)
const saving = ref(false)
const loadError = ref<string | null>(null)
const saveError = ref<string | null>(null)
const saved = ref(false)
const credentialStatus = ref<AlertChannelCredentialStatus | null>(null)
const credentialLoading = ref(false)
const credentialSaving = ref(false)
const credentialError = ref<string | null>(null)
const credentialSaved = ref(false)
const clearArmed = ref(false)
let credentialGeneration = 0
const testing = ref(false)
const testError = ref<string | null>(null)
const testResult = ref<AlertChannelTest | null>(null)
const deliveryItems = ref<AlertDeliveryHistoryItem[]>([])
const deliveryLoading = ref(false)
const deliveryError = ref<string | null>(null)
const deliveryNext = ref<{ before: string; id: string } | null>(null)
let testRequest: { kind: AlertChannelKind; version: number; id: string } | null = null
let pollGeneration = 0
let deliveryGeneration = 0
let retryGeneration = 0
const retryTargetID = ref<string | null>(null)
const retrying = ref(false)
const retryResult = ref<AlertDeliveryRetry | null>(null)
const retryError = ref<string | null>(null)
let retryRequest: { sourceID: string; requestID: string } | null = null

const form = reactive<Omit<AlertChannelPolicyInput, 'expected_version'>>({
  name: 'Telegram 值班告警',
  min_severity: 'high',
  enabled: true,
})
const credentialForm = reactive({
  bot_token: '',
  chat_id: '',
  url: '',
  hmac_secret: '',
  smtp_server: '',
  smtp_username: '',
  smtp_password: '',
  from_address: '',
  recipients: '',
})

const channels: Record<
  AlertChannelKind,
  {
    mark: string
    title: string
    defaultName: string
    credentialCopy: string
    channelNumber: string
  }
> = {
  telegram: {
    mark: 'TG',
    title: 'Telegram 值班路由',
    defaultName: 'Telegram 值班告警',
    credentialCopy: 'BOT_TOKEN 与 CHAT_ID',
    channelNumber: '01',
  },
  webhook: {
    mark: 'WH',
    title: '签名 Webhook 路由',
    defaultName: 'SOC Webhook 告警',
    credentialCopy: 'ALERT_WEBHOOK_URL 与 ALERT_WEBHOOK_HMAC_SECRET',
    channelNumber: '02',
  },
  email: {
    mark: 'EM',
    title: 'Email 值班路由',
    defaultName: 'SOC Email 告警',
    credentialCopy: 'SMTP STARTTLS 与收发件地址',
    channelNumber: '03',
  },
}

const severityOptions: Array<{ value: Severity; label: string; note: string }> = [
  { value: 'info', label: '信息', note: '全部判定' },
  { value: 'low', label: '低危', note: '低危及以上' },
  { value: 'medium', label: '中危', note: '中危及以上' },
  { value: 'high', label: '高危', note: '推荐值' },
  { value: 'critical', label: '严重', note: '仅严重事件' },
]

const canEdit = computed(() => auth.role === 'owner' || auth.role === 'admin')
const channel = computed(() => channels[selectedKind.value])
const policy = computed(() => policies.value[selectedKind.value] ?? null)
const configured = computed(() => policy.value !== null)
const dirty = computed(() => {
  if (!policy.value) return true
  return (
    form.name.trim() !== policy.value.name ||
    form.min_severity !== policy.value.min_severity ||
    form.enabled !== policy.value.enabled
  )
})
const credentialDirty = computed(() =>
  Object.values(credentialForm).some((value) => value.length > 0),
)
const credentialModeCopy = computed(() => {
  switch (credentialStatus.value?.mode) {
    case 'database':
      return '数据库密文'
    case 'disabled':
      return '已明确禁用'
    case 'environment':
      return 'Worker 环境变量'
    default:
      return policy.value ? '读取中' : '需先创建策略'
  }
})
const statusLabel = computed(() => {
  if (!configured.value) return '环境默认模式'
  return form.enabled ? '路由已启用' : '路由已停用'
})
const testStatusCopy = computed(() => {
  switch (testResult.value?.status) {
    case 'queued':
      return '测试已排队，等待 Worker 认领'
    case 'running':
      return 'Worker 正在进行一次性投递测试'
    case 'succeeded':
      return '测试消息已由通道接受'
    case 'unavailable':
      return '当前 Worker 未配置此通道凭据'
    case 'stale':
      return '策略版本已变化，本次测试未发送'
    case 'unknown':
      return '投递结果无法确认，系统不会自动重发'
    default:
      return ''
  }
})
const testSucceeded = computed(() => testResult.value?.status === 'succeeded')

function syncForm(next: AlertChannelPolicy | null, kind = selectedKind.value): void {
  form.name = next?.name ?? channels[kind].defaultName
  form.min_severity = next?.min_severity ?? 'high'
  form.enabled = next?.enabled ?? true
}

function selectChannel(kind: AlertChannelKind): void {
  pollGeneration++
  deliveryGeneration++
  credentialGeneration++
  deliveryLoading.value = false
  deliveryItems.value = []
  deliveryNext.value = null
  deliveryError.value = null
  retryGeneration++
  retryTargetID.value = null
  retrying.value = false
  retryResult.value = null
  retryError.value = null
  retryRequest = null
  testing.value = false
  selectedKind.value = kind
  saveError.value = null
  saved.value = false
  testError.value = null
  testResult.value = null
  testRequest = null
  credentialStatus.value = null
  credentialError.value = null
  credentialSaved.value = false
  clearArmed.value = false
  clearCredentialDraft()
  syncForm(policies.value[kind] ?? null, kind)
  void loadCredentials()
  void loadDeliveryHistory(true)
}

function clearCredentialDraft(): void {
  credentialForm.bot_token = ''
  credentialForm.chat_id = ''
  credentialForm.url = ''
  credentialForm.hmac_secret = ''
  credentialForm.smtp_server = ''
  credentialForm.smtp_username = ''
  credentialForm.smtp_password = ''
  credentialForm.from_address = ''
  credentialForm.recipients = ''
}

async function loadCredentials(): Promise<void> {
  if (!canEdit.value || !policy.value) return
  const generation = ++credentialGeneration
  const kind = selectedKind.value
  credentialLoading.value = true
  credentialError.value = null
  try {
    const result = await getAlertChannelCredentials(kind)
    if (generation !== credentialGeneration || kind !== selectedKind.value) return
    credentialStatus.value = result
  } catch (e) {
    if (generation === credentialGeneration) credentialError.value = toMessage(e)
  } finally {
    if (generation === credentialGeneration) credentialLoading.value = false
  }
}

async function saveCredentials(clear = false): Promise<void> {
  const current = policy.value
  const status = credentialStatus.value
  if (!canEdit.value || credentialSaving.value || !current || !status || dirty.value) return
  credentialError.value = null
  credentialSaved.value = false
  if (!clear) {
    if (
      (selectedKind.value === 'telegram' &&
        (!credentialForm.bot_token || !credentialForm.chat_id)) ||
      (selectedKind.value === 'webhook' && (!credentialForm.url || !credentialForm.hmac_secret)) ||
      (selectedKind.value === 'email' &&
        (!credentialForm.smtp_server ||
          !credentialForm.smtp_username ||
          !credentialForm.smtp_password ||
          !credentialForm.from_address ||
          !credentialForm.recipients))
    ) {
      credentialError.value = '请完整填写当前通道的两项凭据'
      return
    }
  }
  credentialSaving.value = true
  try {
    const body = clear
      ? ({ expected_version: status.version, clear: true } as const)
      : selectedKind.value === 'telegram'
        ? ({
            expected_version: status.version,
            clear: false,
            bot_token: credentialForm.bot_token,
            chat_id: credentialForm.chat_id,
          } as const)
        : selectedKind.value === 'webhook'
          ? ({
              expected_version: status.version,
              clear: false,
              url: credentialForm.url,
              hmac_secret: credentialForm.hmac_secret,
            } as const)
          : ({
              expected_version: status.version,
              clear: false,
              smtp_server: credentialForm.smtp_server,
              smtp_username: credentialForm.smtp_username,
              smtp_password: credentialForm.smtp_password,
              from_address: credentialForm.from_address,
              recipients: credentialForm.recipients,
            } as const)
    const next = await updateAlertChannelCredentials(selectedKind.value, body)
    credentialStatus.value = next
    policies.value = {
      ...policies.value,
      [selectedKind.value]: {
        ...current,
        version: next.version,
        updated_at: next.updated_at ?? current.updated_at,
      },
    }
    clearCredentialDraft()
    clearArmed.value = false
    credentialSaved.value = true
    pollGeneration++
    testing.value = false
    testResult.value = null
    testRequest = null
  } catch (e) {
    if (e instanceof ApiError && e.status === 409) {
      await load()
      await loadCredentials()
      credentialError.value = '策略或凭据已被其他管理员修改；已重新载入，请确认后重试'
    } else {
      credentialError.value = toMessage(e)
    }
  } finally {
    credentialSaving.value = false
  }
}

function requestCredentialClear(): void {
  if (!clearArmed.value) {
    clearArmed.value = true
    credentialError.value = '再次点击“确认禁用”才会清除已保存凭据，并停止环境变量回退。'
    return
  }
  void saveCredentials(true)
}

function deliveryStatusCopy(status: AlertDeliveryHistoryItem['status']): string {
  switch (status) {
    case 'accepted':
      return '上游已接受'
    case 'running':
      return '发送处理中'
    case 'unknown':
      return '结果无法确认'
  }
}

async function loadDeliveryHistory(reset: boolean): Promise<void> {
  if (deliveryLoading.value) return
  if (!reset && !deliveryNext.value) return
  const generation = ++deliveryGeneration
  const kind = selectedKind.value
  const cursor = reset ? null : deliveryNext.value
  deliveryLoading.value = true
  deliveryError.value = null
  try {
    const result = await listAlertDeliveryHistory({
      kind,
      limit: 10,
      before: cursor?.before,
      before_id: cursor?.id,
    })
    if (generation !== deliveryGeneration || kind !== selectedKind.value) return
    deliveryItems.value = reset ? result.items : [...deliveryItems.value, ...result.items]
    deliveryNext.value =
      result.next_before && result.next_before_id
        ? { before: result.next_before, id: result.next_before_id }
        : null
  } catch (e) {
    if (generation === deliveryGeneration) deliveryError.value = toMessage(e)
  } finally {
    if (generation === deliveryGeneration) deliveryLoading.value = false
  }
}

function retryStatusCopy(status: AlertDeliveryRetry['status']): string {
  switch (status) {
    case 'queued':
      return '人工重试已排队，尚未调用外部通道'
    case 'materializing':
      return 'Worker 正在准备这一次新尝试'
    case 'running':
      return '已调用外部通道，等待结果收敛'
    case 'accepted':
      return '这一次新尝试已被上游接口接受'
    case 'unknown':
      return '这一次新尝试结果仍无法确认；系统不会自动再发'
    case 'unavailable':
      return '重试载荷或通道当前不可用，未建立可确认的发送结果'
  }
}

function terminalRetry(result: AlertDeliveryRetry): boolean {
  return ['accepted', 'unknown', 'unavailable'].includes(result.status)
}

function armDeliveryRetry(item: AlertDeliveryHistoryItem): void {
  if (!canEdit.value || !item.retry_available || retrying.value) return
  retryTargetID.value = item.id
  retryError.value = null
  retryResult.value = null
}

function cancelDeliveryRetry(): void {
  if (retrying.value) return
  retryTargetID.value = null
  retryError.value = null
}

async function pollDeliveryRetry(requestID: string, generation: number): Promise<void> {
  for (let attempt = 0; attempt < 35; attempt++) {
    await new Promise((resolve) => window.setTimeout(resolve, 1000))
    if (generation !== retryGeneration) return
    try {
      const result = await getAlertDeliveryRetry(requestID)
      if (generation !== retryGeneration) return
      retryResult.value = result
      if (terminalRetry(result)) {
        retrying.value = false
        retryTargetID.value = null
        retryRequest = null
        await loadDeliveryHistory(true)
        return
      }
    } catch (e) {
      if (generation !== retryGeneration) return
      retryError.value = `${toMessage(e)}。可继续查询同一请求；系统不会据此再创建发送。`
      retrying.value = false
      return
    }
  }
  if (generation === retryGeneration) {
    retryError.value = '请求仍在处理中；可继续查询同一请求，系统不会自动新增尝试。'
    retrying.value = false
  }
}

async function confirmDeliveryRetry(item: AlertDeliveryHistoryItem): Promise<void> {
  if (!canEdit.value || retrying.value || retryTargetID.value !== item.id) return
  retryError.value = null
  retrying.value = true
  if (!retryRequest || retryRequest.sourceID !== item.id) {
    retryRequest = { sourceID: item.id, requestID: crypto.randomUUID() }
  }
  const request = retryRequest
  const generation = ++retryGeneration
  try {
    const result = await createAlertDeliveryRetry(request.sourceID, request.requestID)
    if (generation !== retryGeneration) return
    retryResult.value = result
    if (terminalRetry(result)) {
      retrying.value = false
      retryTargetID.value = null
      retryRequest = null
      await loadDeliveryHistory(true)
      return
    }
    await pollDeliveryRetry(request.requestID, generation)
  } catch (e) {
    if (generation !== retryGeneration) return
    retryError.value =
      e instanceof ApiError && [409, 410].includes(e.status)
        ? '该投递已不再具备人工重试条件；已刷新权威状态。'
        : `${toMessage(e)}。再次确认会复用同一请求身份，不会重复排队。`
    retrying.value = false
    if (e instanceof ApiError && [409, 410].includes(e.status)) {
      retryTargetID.value = null
      retryRequest = null
      await loadDeliveryHistory(true)
    }
  }
}

async function resumeDeliveryRetry(): Promise<void> {
  if (!retryRequest || retrying.value) return
  retryError.value = null
  retrying.value = true
  const generation = ++retryGeneration
  await pollDeliveryRetry(retryRequest.requestID, generation)
}

function terminalTest(result: AlertChannelTest): boolean {
  return !['queued', 'running'].includes(result.status)
}

async function pollTest(
  kind: AlertChannelKind,
  requestID: string,
  generation: number,
): Promise<void> {
  for (let attempt = 0; attempt < 35; attempt++) {
    await new Promise((resolve) => window.setTimeout(resolve, 1000))
    if (generation !== pollGeneration) return
    try {
      const result = await getAlertChannelTest(kind, requestID)
      if (generation !== pollGeneration) return
      testResult.value = result
      if (terminalTest(result)) {
        testRequest = null
        testing.value = false
        return
      }
    } catch (e) {
      if (generation !== pollGeneration) return
      testError.value = toMessage(e)
      testing.value = false
      return
    }
  }
  if (generation === pollGeneration) {
    testError.value = '测试仍在处理中，可再次点击继续查询；系统不会自动重复发送。'
    testing.value = false
  }
}

async function testConnection(): Promise<void> {
  const current = policy.value
  if (!canEdit.value || testing.value || !current || dirty.value || credentialDirty.value) return
  testError.value = null
  testResult.value = null
  testing.value = true
  const kind = selectedKind.value
  if (!testRequest || testRequest.kind !== kind || testRequest.version !== current.version) {
    testRequest = { kind, version: current.version, id: crypto.randomUUID() }
  }
  const request = testRequest
  const generation = ++pollGeneration
  try {
    const result = await createAlertChannelTest(kind, {
      request_id: request.id,
      expected_version: request.version,
    })
    if (generation !== pollGeneration) return
    testResult.value = result
    if (terminalTest(result)) {
      testRequest = null
      testing.value = false
      return
    }
    await pollTest(kind, request.id, generation)
  } catch (e) {
    if (generation !== pollGeneration) return
    if (e instanceof ApiError && e.status === 409) {
      await load()
      testError.value = '策略已变化或已有测试正在执行；已重新载入，请稍后重试。'
    } else {
      testError.value = `${toMessage(e)}。再次点击会复用同一请求，不会重复投递。`
    }
    testing.value = false
  }
}

async function load(): Promise<void> {
  loading.value = true
  loadError.value = null
  saved.value = false
  try {
    const result = await listAlertChannelPolicies()
    policies.value = Object.fromEntries(result.items.map((item) => [item.kind, item]))
    syncForm(policy.value)
    await loadCredentials()
  } catch (e) {
    loadError.value = toMessage(e)
  } finally {
    loading.value = false
  }
}

async function save(): Promise<void> {
  if (!canEdit.value || saving.value) return
  saveError.value = null
  saved.value = false
  const name = form.name.trim()
  if (!name) {
    saveError.value = '请输入策略名称'
    return
  }
  saving.value = true
  try {
    const next = await upsertAlertChannelPolicy(selectedKind.value, {
      name,
      min_severity: form.min_severity,
      enabled: form.enabled,
      expected_version: policy.value?.version ?? 0,
    })
    policies.value = { ...policies.value, [selectedKind.value]: next }
    syncForm(next)
    pollGeneration++
    testing.value = false
    testResult.value = null
    testError.value = null
    testRequest = null
    saved.value = true
    await loadCredentials()
  } catch (e) {
    if (e instanceof ApiError && e.status === 409) {
      await load()
      saveError.value = '策略已被其他管理员修改；已重新载入最新版本，请确认后重试'
      return
    }
    saveError.value = toMessage(e)
  } finally {
    saving.value = false
  }
}

onMounted(() => {
  void load()
  void loadDeliveryHistory(true)
})
onBeforeUnmount(() => {
  pollGeneration++
  deliveryGeneration++
  credentialGeneration++
  retryGeneration++
})
</script>

<template>
  <div class="page policy-page">
    <header class="page-head policy-head">
      <div>
        <div class="eyebrow mono">ALERT ROUTING / TENANT POLICY</div>
        <div class="page-title">告警策略</div>
        <div class="page-subtitle">
          在当前组织内统一管理 Telegram、签名 Webhook 与 Email 路由及加密凭据
        </div>
      </div>
      <div class="policy-state" :data-enabled="configured && form.enabled">
        <span class="state-led" aria-hidden="true"></span>
        <span>{{ statusLabel }}</span>
      </div>
    </header>

    <AsyncState :loading="loading" :error="loadError" loading-text="读取告警策略…" @retry="load">
      <nav class="channel-selector" aria-label="告警通道">
        <button
          v-for="(item, kind) in channels"
          :key="kind"
          class="channel-tab"
          type="button"
          :data-kind="kind"
          :data-selected="selectedKind === kind"
          @click="selectChannel(kind)"
        >
          <span class="channel-tab-mark mono">{{ item.mark }}</span>
          <span>
            <strong>{{ item.title }}</strong>
            <small>{{
              policies[kind]?.enabled
                ? '租户路由已启用'
                : policies[kind]
                  ? '租户路由已停用'
                  : '环境默认模式'
            }}</small>
          </span>
        </button>
      </nav>
      <div class="policy-grid">
        <section class="route-console" aria-labelledby="route-title">
          <div class="route-console-head">
            <div>
              <div class="route-kicker mono">CHANNEL {{ channel.channelNumber }}</div>
              <h2 id="route-title">{{ channel.title }}</h2>
            </div>
            <span class="channel-mark mono">{{ channel.mark }}</span>
          </div>

          <div class="route-signal" :data-enabled="configured && form.enabled">
            <span class="signal-node" aria-hidden="true"></span>
            <span class="signal-line" aria-hidden="true"></span>
            <span class="signal-copy">
              <strong>{{
                configured ? (form.enabled ? 'ACTIVE' : 'PAUSED') : 'ENV DEFAULT'
              }}</strong>
              <small>
                {{
                  configured
                    ? `最低 ${severityOptions.find((x) => x.value === form.min_severity)?.label}`
                    : '尚未创建租户覆盖策略'
                }}
              </small>
            </span>
          </div>

          <dl class="route-facts">
            <div>
              <dt>凭据来源</dt>
              <dd class="mono">{{ credentialModeCopy }}</dd>
            </div>
            <div>
              <dt>生效方式</dt>
              <dd>保存后即时</dd>
            </div>
            <div>
              <dt>最后更新</dt>
              <dd class="mono">{{ policy ? formatDateTime(policy.updated_at) : '—' }}</dd>
            </div>
          </dl>

          <div class="boundary-note" :data-managed="credentialStatus?.mode === 'database'">
            <svg viewBox="0 0 24 24" width="18" height="18" aria-hidden="true">
              <path d="M7 10V7a5 5 0 0 1 10 0v3M5 10h14v11H5zM12 14v3" />
            </svg>
            <div>
              <strong>密钥只写不读</strong>
              <p>
                {{ channel.credentialCopy }} 仅在保存时提交，服务端以 AES-256-GCM 加密；页面、API
                响应、日志和审计均不会回显。
              </p>
            </div>
          </div>

          <div class="connection-test" aria-live="polite">
            <div>
              <strong>通道连接测试</strong>
              <p>Worker 使用当前已保存版本发送固定测试消息；失败或超时不会自动重发。</p>
            </div>
            <button
              class="btn btn-secondary"
              type="button"
              :disabled="!canEdit || !policy || dirty || credentialDirty || testing"
              @click="testConnection"
            >
              {{ testing ? '测试中…' : '发送测试' }}
            </button>
          </div>
          <div v-if="testResult" class="test-result" :data-success="testSucceeded" role="status">
            <strong>{{ testStatusCopy }}</strong>
            <span class="mono">{{ testResult.status.toUpperCase() }}</span>
          </div>
          <div v-if="testError" class="save-message save-error" role="alert">{{ testError }}</div>
        </section>

        <form class="policy-form card" @submit.prevent="save">
          <div class="card-header form-head">
            <div>
              <div class="card-title">路由控制</div>
              <div class="form-caption">作用域：当前组织</div>
            </div>
            <label class="switch-row">
              <span>{{ form.enabled ? '启用' : '停用' }}</span>
              <input v-model="form.enabled" type="checkbox" :disabled="!canEdit || saving" />
              <span class="switch" aria-hidden="true"><span></span></span>
            </label>
          </div>

          <div class="card-pad form-body">
            <div class="field">
              <label class="label" for="policy-name">策略名称</label>
              <input
                id="policy-name"
                v-model="form.name"
                class="input"
                type="text"
                maxlength="80"
                autocomplete="off"
                :disabled="!canEdit || saving"
              />
            </div>

            <fieldset class="severity-field" :disabled="!canEdit || saving">
              <legend class="label">最低告警严重度</legend>
              <div class="severity-rail">
                <label
                  v-for="option in severityOptions"
                  :key="option.value"
                  class="severity-option"
                  :data-severity="option.value"
                  :data-selected="form.min_severity === option.value"
                >
                  <input v-model="form.min_severity" type="radio" :value="option.value" />
                  <span class="severity-dot" aria-hidden="true"></span>
                  <strong>{{ option.label }}</strong>
                  <small>{{ option.note }}</small>
                </label>
              </div>
              <p class="field-help">
                租户阈值只会在全局 AI_ALERT_MIN_RISK 基础上进一步收紧，不会放宽全局基线。
              </p>
            </fieldset>

            <div v-if="!canEdit" class="permission-note" role="note">
              当前角色为只读。仅组织所有者或管理员可以修改告警策略。
            </div>
            <div v-if="saveError" class="save-message save-error" role="alert">{{ saveError }}</div>
            <div v-if="saved" class="save-message save-ok" role="status">
              策略已保存，Worker 将在下一次告警判定时采用。
            </div>

            <div class="form-actions">
              <span class="faint">{{
                configured ? `策略 ID ${policy?.id.slice(0, 8)}` : '首次保存将创建租户策略'
              }}</span>
              <button
                class="btn btn-primary"
                type="submit"
                :disabled="!canEdit || saving || !dirty"
              >
                {{ saving ? '保存中…' : '保存策略' }}
              </button>
            </div>
          </div>
        </form>
      </div>

      <section class="credential-vault card" aria-labelledby="credential-title">
        <div class="card-header credential-head">
          <div>
            <div class="credential-kicker mono">ENCRYPTED CHANNEL CREDENTIALS</div>
            <div id="credential-title" class="card-title">安全凭据</div>
            <div class="form-caption">
              {{ channel.title }} · {{ credentialModeCopy }} · 保存后输入框立即清空
            </div>
          </div>
          <span class="credential-badge" :data-mode="credentialStatus?.mode">
            {{ credentialLoading ? '读取中' : credentialModeCopy }}
          </span>
        </div>
        <div class="card-pad credential-layout">
          <div v-if="!policy" class="credential-placeholder">
            先保存上方路由策略，再配置该通道凭据。
          </div>
          <template v-else>
            <div class="credential-fields">
              <template v-if="selectedKind === 'telegram'">
                <div class="field">
                  <label class="label" for="telegram-token">Bot Token</label>
                  <input
                    id="telegram-token"
                    v-model="credentialForm.bot_token"
                    class="input mono"
                    type="password"
                    maxlength="4096"
                    autocomplete="new-password"
                    placeholder="输入新的 Bot Token"
                    :disabled="!canEdit || credentialSaving"
                  />
                </div>
                <div class="field">
                  <label class="label" for="telegram-chat-id">Chat ID</label>
                  <input
                    id="telegram-chat-id"
                    v-model="credentialForm.chat_id"
                    class="input mono"
                    type="password"
                    maxlength="256"
                    autocomplete="new-password"
                    placeholder="输入目标 Chat ID"
                    :disabled="!canEdit || credentialSaving"
                  />
                </div>
              </template>
              <template v-else-if="selectedKind === 'webhook'">
                <div class="field">
                  <label class="label" for="webhook-url">HTTPS Endpoint</label>
                  <input
                    id="webhook-url"
                    v-model="credentialForm.url"
                    class="input mono"
                    type="password"
                    maxlength="2048"
                    autocomplete="new-password"
                    placeholder="https://soc.example.com/hooks/..."
                    :disabled="!canEdit || credentialSaving"
                  />
                </div>
                <div class="field">
                  <label class="label" for="webhook-secret">HMAC Secret</label>
                  <input
                    id="webhook-secret"
                    v-model="credentialForm.hmac_secret"
                    class="input mono"
                    type="password"
                    maxlength="4096"
                    autocomplete="new-password"
                    placeholder="至少 32 字节"
                    :disabled="!canEdit || credentialSaving"
                  />
                </div>
              </template>
              <template v-else>
                <div class="field">
                  <label class="label" for="smtp-server">SMTP Server</label>
                  <input
                    id="smtp-server"
                    v-model="credentialForm.smtp_server"
                    class="input mono"
                    type="password"
                    maxlength="512"
                    autocomplete="new-password"
                    placeholder="smtp.example.com:587"
                    :disabled="!canEdit || credentialSaving"
                  />
                </div>
                <div class="field">
                  <label class="label" for="smtp-username">SMTP Username</label>
                  <input
                    id="smtp-username"
                    v-model="credentialForm.smtp_username"
                    class="input mono"
                    type="password"
                    maxlength="320"
                    autocomplete="new-password"
                    placeholder="alerts@example.com"
                    :disabled="!canEdit || credentialSaving"
                  />
                </div>
                <div class="field">
                  <label class="label" for="smtp-password">SMTP Password</label>
                  <input
                    id="smtp-password"
                    v-model="credentialForm.smtp_password"
                    class="input mono"
                    type="password"
                    maxlength="4096"
                    autocomplete="new-password"
                    placeholder="输入新的 SMTP 口令"
                    :disabled="!canEdit || credentialSaving"
                  />
                </div>
                <div class="field">
                  <label class="label" for="email-from">From Address</label>
                  <input
                    id="email-from"
                    v-model="credentialForm.from_address"
                    class="input mono"
                    type="password"
                    maxlength="320"
                    autocomplete="new-password"
                    placeholder="alerts@example.com"
                    :disabled="!canEdit || credentialSaving"
                  />
                </div>
                <div class="field credential-field-wide">
                  <label class="label" for="email-recipients">Recipients</label>
                  <input
                    id="email-recipients"
                    v-model="credentialForm.recipients"
                    class="input mono"
                    type="password"
                    maxlength="4096"
                    autocomplete="new-password"
                    placeholder="soc@example.com,oncall@example.com"
                    :disabled="!canEdit || credentialSaving"
                  />
                  <p class="field-help">最多 50 个地址，以英文逗号分隔；SMTP 必须支持 STARTTLS。</p>
                </div>
              </template>
            </div>
            <aside class="credential-contract">
              <span class="vault-icon mono" aria-hidden="true">••••</span>
              <strong>{{
                credentialStatus?.has_saved_credentials ? '凭据已封存' : '当前无数据库凭据'
              }}</strong>
              <p>替换必须一次提交完整凭据组。Webhook 仅接受 HTTPS；Email 强制 STARTTLS。</p>
              <p class="mono">VERSION {{ credentialStatus?.version ?? policy.version }}</p>
            </aside>
          </template>
        </div>
        <div v-if="credentialError" class="credential-message save-error" role="alert">
          {{ credentialError }}
        </div>
        <div v-if="credentialSaved" class="credential-message save-ok" role="status">
          凭据状态已更新；Worker 下一次投递即时采用新版本。
        </div>
        <div v-if="policy" class="credential-actions">
          <button
            class="btn btn-danger-soft"
            type="button"
            :disabled="!canEdit || credentialSaving || credentialLoading || dirty"
            @click="requestCredentialClear"
          >
            {{ clearArmed ? '确认禁用' : '清除并禁用' }}
          </button>
          <span class="faint">不会显示或预填已保存值</span>
          <button
            class="btn btn-primary"
            type="button"
            :disabled="
              !canEdit || credentialSaving || credentialLoading || dirty || !credentialDirty
            "
            @click="saveCredentials(false)"
          >
            {{ credentialSaving ? '加密保存中…' : '替换凭据' }}
          </button>
        </div>
      </section>
    </AsyncState>

    <section class="delivery-history card" aria-labelledby="delivery-history-title">
      <div class="card-header delivery-history-head">
        <div>
          <div id="delivery-history-title" class="card-title">生产投递历史</div>
          <div class="form-caption">{{ channel.title }} · 只记录固定结果，不保存正文或错误详情</div>
        </div>
        <button
          class="btn btn-secondary"
          type="button"
          :disabled="deliveryLoading"
          @click="loadDeliveryHistory(true)"
        >
          {{ deliveryLoading ? '读取中…' : '刷新' }}
        </button>
      </div>
      <div v-if="deliveryError" class="delivery-empty save-error" role="alert">
        {{ deliveryError }}
      </div>
      <div v-else-if="!deliveryLoading && deliveryItems.length === 0" class="delivery-empty">
        当前通道还没有生产告警投递记录。
      </div>
      <div v-else class="delivery-list">
        <div v-for="item in deliveryItems" :key="item.id" class="delivery-entry">
          <div class="delivery-line">
            <a class="delivery-row" :href="`/findings/${encodeURIComponent(item.finding_id)}`">
              <span class="delivery-status" :data-status="item.status">{{
                deliveryStatusCopy(item.status)
              }}</span>
              <span>
                <strong class="mono">{{ item.finding_id.slice(0, 8) }}</strong>
                <small>
                  {{ formatDateTime(item.attempted_at) }}
                  <template v-if="item.retry_of_id"> · 人工新尝试</template>
                </small>
              </span>
              <span class="mono delivery-kind">{{ item.kind.toUpperCase() }}</span>
            </a>
            <button
              v-if="canEdit && item.retry_available && retryTargetID !== item.id"
              class="btn btn-secondary delivery-retry-button"
              type="button"
              :disabled="retrying"
              @click="armDeliveryRetry(item)"
            >
              人工重试
            </button>
          </div>
          <div v-if="retryTargetID === item.id" class="delivery-retry-confirm" role="alert">
            <div>
              <strong>可能造成重复告警</strong>
              <p>原发送可能已经成功。确认后只创建一次新的投递尝试，系统不会自动重发。</p>
            </div>
            <div class="delivery-retry-actions">
              <button
                class="btn btn-secondary"
                type="button"
                :disabled="retrying"
                @click="cancelDeliveryRetry"
              >
                取消
              </button>
              <button
                class="btn btn-danger-soft"
                type="button"
                :disabled="retrying"
                @click="confirmDeliveryRetry(item)"
              >
                {{ retrying ? '正在提交…' : '确认风险并重试一次' }}
              </button>
            </div>
          </div>
        </div>
      </div>
      <div v-if="retryResult" class="delivery-retry-result" role="status">
        <span>{{ retryStatusCopy(retryResult.status) }}</span>
        <button
          v-if="retryRequest && !retrying && !terminalRetry(retryResult)"
          class="btn btn-secondary"
          type="button"
          @click="resumeDeliveryRetry"
        >
          继续查询
        </button>
      </div>
      <div v-if="retryError" class="delivery-empty save-error" role="alert">{{ retryError }}</div>
      <div class="delivery-contract" aria-label="投递完成语义">
        <span><small>接受证据</small><strong>仅上游接口响应</strong></span>
        <span><small>送达 / 已读回执</small><strong>当前通道不支持</strong></span>
        <span><small>完成未知</small><strong>绝不自动重试</strong></span>
      </div>
      <div v-if="deliveryNext" class="delivery-more">
        <button
          class="btn btn-secondary"
          type="button"
          :disabled="deliveryLoading"
          @click="loadDeliveryHistory(false)"
        >
          加载更早记录
        </button>
      </div>
      <p class="delivery-disclaimer">
        “上游已接受”不代表收件人已收到或已读；“结果无法确认”表示发送可能已完成，系统不会据此自动重发。历史存储故障也不会阻断生产告警。
      </p>
    </section>
  </div>
</template>

<style scoped>
.policy-page {
  max-width: 1180px;
}
.policy-head {
  align-items: center;
  padding-bottom: var(--sp-4);
  border-bottom: 1px solid var(--c-border);
}
.eyebrow,
.route-kicker {
  color: var(--c-accent);
  font-size: var(--fs-xs);
  letter-spacing: 0.12em;
  margin-bottom: var(--sp-2);
}
.policy-state {
  display: inline-flex;
  align-items: center;
  gap: var(--sp-2);
  color: var(--c-text-muted);
  font-size: var(--fs-sm);
  padding: var(--sp-2) var(--sp-3);
  border: 1px solid var(--c-border);
  border-radius: var(--r-full);
  background: var(--c-surface);
}
.state-led {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: var(--c-offline);
  box-shadow: 0 0 0 3px var(--c-offline-soft);
}
.policy-state[data-enabled='true'] .state-led {
  background: var(--c-online);
  box-shadow: 0 0 0 3px var(--c-online-soft);
}
.policy-grid {
  display: grid;
  grid-template-columns: minmax(300px, 0.82fr) minmax(440px, 1.18fr);
  gap: var(--sp-5);
  align-items: start;
}
.policy-grid > * {
  min-width: 0;
}
.channel-selector {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: var(--sp-3);
  margin-bottom: var(--sp-4);
}
.channel-tab {
  display: flex;
  align-items: center;
  gap: var(--sp-3);
  padding: var(--sp-3) var(--sp-4);
  color: var(--c-text-muted);
  text-align: left;
  border: 1px solid var(--c-border);
  border-radius: var(--r-md);
  background: var(--c-surface);
  cursor: pointer;
}
.channel-tab:hover {
  border-color: var(--c-border-strong);
  color: var(--c-text);
}
.channel-tab[data-selected='true'] {
  color: var(--c-text);
  border-color: var(--c-accent);
  box-shadow: inset 0 -2px 0 var(--c-accent);
}
.channel-tab-mark {
  display: grid;
  place-items: center;
  width: 34px;
  height: 34px;
  flex: 0 0 auto;
  color: var(--c-accent);
  border: 1px solid var(--c-border-strong);
  border-radius: 50%;
  background: var(--c-accent-soft);
}
.channel-tab strong,
.channel-tab small {
  display: block;
}
.channel-tab strong {
  font-size: var(--fs-sm);
}
.channel-tab small {
  margin-top: 2px;
  color: var(--c-text-faint);
  font-size: var(--fs-xs);
}
.route-console {
  min-height: 520px;
  padding: var(--sp-5);
  border: 1px solid var(--c-border-strong);
  border-radius: var(--r-lg);
  background-color: var(--c-surface);
  box-shadow: inset 0 0 0 1px color-mix(in srgb, var(--c-accent) 5%, transparent);
}
.route-console-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: var(--sp-4);
  padding-bottom: var(--sp-5);
  border-bottom: 1px solid var(--c-border-strong);
}
.route-console h2 {
  font-size: var(--fs-xl);
}
.channel-mark {
  display: grid;
  place-items: center;
  width: 42px;
  height: 42px;
  border: 1px solid var(--c-accent);
  border-radius: 50%;
  color: var(--c-accent);
  background: var(--c-accent-soft);
  font-weight: 700;
}
.route-signal {
  display: grid;
  grid-template-columns: 18px 1fr auto;
  align-items: center;
  margin: var(--sp-7) 0;
}
.signal-node {
  width: 14px;
  height: 14px;
  border: 3px solid var(--c-surface);
  border-radius: 50%;
  background: var(--c-offline);
  box-shadow: 0 0 0 1px var(--c-border-strong);
}
.signal-line {
  height: 1px;
  background: var(--c-border-strong);
}
.signal-copy {
  display: flex;
  flex-direction: column;
  align-items: flex-end;
  gap: 2px;
}
.signal-copy strong {
  color: var(--c-text-muted);
  font-family: var(--font-mono);
  font-size: var(--fs-sm);
  letter-spacing: 0.08em;
}
.signal-copy small {
  color: var(--c-text-faint);
}
.route-signal[data-enabled='true'] .signal-node {
  background: var(--c-online);
  box-shadow:
    0 0 0 1px var(--c-online),
    0 0 16px var(--c-online);
}
.route-signal[data-enabled='true'] .signal-line {
  background: var(--c-online);
}
.route-signal[data-enabled='true'] .signal-copy strong {
  color: var(--c-online);
}
.route-facts {
  display: grid;
  gap: 0;
  margin: 0;
  border-top: 1px solid var(--c-border);
}
.route-facts > div {
  display: flex;
  justify-content: space-between;
  gap: var(--sp-4);
  padding: var(--sp-3) 0;
  border-bottom: 1px solid var(--c-border);
}
.route-facts dt {
  color: var(--c-text-muted);
}
.route-facts dd {
  margin: 0;
  text-align: right;
}
.boundary-note {
  display: flex;
  gap: var(--sp-3);
  margin-top: var(--sp-5);
  padding: var(--sp-4);
  border-left: 2px solid var(--c-accent);
  background: color-mix(in srgb, var(--c-surface-2) 88%, transparent);
}
.boundary-note svg {
  flex: 0 0 auto;
  fill: none;
  stroke: var(--c-accent);
  stroke-width: 1.7;
  stroke-linecap: round;
  stroke-linejoin: round;
}
.boundary-note strong {
  display: block;
  margin-bottom: var(--sp-1);
  font-size: var(--fs-sm);
}
.boundary-note p {
  margin: 0;
  color: var(--c-text-muted);
  font-size: var(--fs-sm);
}
.connection-test {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--sp-4);
  margin-top: var(--sp-4);
  padding-top: var(--sp-4);
  border-top: 1px solid var(--c-border);
}
.connection-test strong,
.test-result strong {
  display: block;
  font-size: var(--fs-sm);
}
.connection-test p {
  margin: var(--sp-1) 0 0;
  color: var(--c-text-faint);
  font-size: var(--fs-xs);
}
.test-result {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--sp-3);
  margin-top: var(--sp-3);
  padding: var(--sp-3);
  color: var(--c-text-muted);
  border: 1px solid var(--c-border);
  background: var(--c-surface-2);
}
.test-result[data-success='true'] {
  color: var(--c-success);
  border-color: color-mix(in srgb, var(--c-success) 45%, var(--c-border));
  background: var(--c-online-soft);
}
.form-head {
  align-items: flex-start;
}
.form-caption {
  color: var(--c-text-faint);
  font-size: var(--fs-sm);
  margin-top: var(--sp-1);
}
.form-body {
  display: flex;
  flex-direction: column;
  gap: var(--sp-5);
}
.field {
  max-width: 420px;
}
.severity-field {
  padding: 0;
  margin: 0;
  border: 0;
}
.severity-field legend {
  padding: 0;
}
.severity-rail {
  display: grid;
  grid-template-columns: repeat(5, 1fr);
  border: 1px solid var(--c-border);
  border-radius: var(--r-md);
  overflow: hidden;
}
.severity-option {
  position: relative;
  min-width: 0;
  padding: var(--sp-3) var(--sp-2);
  text-align: center;
  cursor: pointer;
  background: var(--c-surface-2);
  border-right: 1px solid var(--c-border);
}
.severity-option:last-child {
  border-right: 0;
}
.severity-option input {
  position: absolute;
  opacity: 0;
  pointer-events: none;
}
.severity-option strong,
.severity-option small {
  display: block;
}
.severity-option strong {
  font-size: var(--fs-sm);
  margin: var(--sp-2) 0 2px;
}
.severity-option small {
  color: var(--c-text-faint);
  font-size: 10px;
  white-space: nowrap;
}
.severity-dot {
  display: block;
  width: 8px;
  height: 8px;
  margin: 0 auto;
  border-radius: 50%;
  background: var(--c-info);
}
.severity-option[data-severity='low'] .severity-dot {
  background: var(--c-low);
}
.severity-option[data-severity='medium'] .severity-dot {
  background: var(--c-medium);
}
.severity-option[data-severity='high'] .severity-dot {
  background: var(--c-high);
}
.severity-option[data-severity='critical'] .severity-dot {
  background: var(--c-critical);
}
.severity-option[data-selected='true'] {
  background: var(--c-surface-3);
  box-shadow: inset 0 -2px 0 var(--c-accent);
}
.severity-field:disabled .severity-option {
  cursor: not-allowed;
  opacity: 0.65;
}
.field-help {
  margin: var(--sp-2) 0 0;
  color: var(--c-text-faint);
  font-size: var(--fs-sm);
}
.switch-row {
  display: flex;
  align-items: center;
  gap: var(--sp-2);
  color: var(--c-text-muted);
  cursor: pointer;
}
.switch-row input {
  position: absolute;
  opacity: 0;
}
.switch {
  width: 38px;
  height: 22px;
  padding: 3px;
  border-radius: var(--r-full);
  background: var(--c-offline);
  transition: background var(--t-fast);
}
.switch span {
  display: block;
  width: 16px;
  height: 16px;
  border-radius: 50%;
  background: white;
  transition: transform var(--t-fast);
}
.switch-row input:checked + .switch {
  background: var(--c-online);
}
.switch-row input:checked + .switch span {
  transform: translateX(16px);
}
.switch-row input:focus-visible + .switch {
  outline: 2px solid var(--c-focus);
  outline-offset: 2px;
}
.switch-row:has(input:disabled) {
  cursor: not-allowed;
  opacity: 0.65;
}
.permission-note,
.save-message {
  padding: var(--sp-3) var(--sp-4);
  border: 1px solid var(--c-border);
  border-radius: var(--r-md);
  font-size: var(--fs-sm);
}
.permission-note {
  color: var(--c-text-muted);
  background: var(--c-surface-2);
}
.save-error {
  color: var(--c-danger);
  border-color: color-mix(in srgb, var(--c-danger) 45%, var(--c-border));
  background: var(--c-critical-soft);
}
.save-ok {
  color: var(--c-success);
  border-color: color-mix(in srgb, var(--c-success) 45%, var(--c-border));
  background: var(--c-online-soft);
}
.form-actions {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--sp-4);
  padding-top: var(--sp-4);
  border-top: 1px solid var(--c-border);
}
.credential-vault {
  margin-top: var(--sp-5);
  overflow: hidden;
  border-color: color-mix(in srgb, var(--c-accent) 30%, var(--c-border));
  background-image:
    linear-gradient(
      90deg,
      color-mix(in srgb, var(--c-accent) 5%, transparent) 1px,
      transparent 1px
    ),
    linear-gradient(color-mix(in srgb, var(--c-accent) 5%, transparent) 1px, transparent 1px);
  background-size: 28px 28px;
}
.credential-head {
  align-items: flex-start;
  background: color-mix(in srgb, var(--c-surface) 92%, transparent);
}
.credential-kicker {
  margin-bottom: var(--sp-1);
  color: var(--c-accent);
  font-size: 10px;
  letter-spacing: 0.13em;
}
.credential-badge {
  padding: 6px 10px;
  color: var(--c-text-muted);
  font-family: var(--font-mono);
  font-size: var(--fs-xs);
  border: 1px solid var(--c-border-strong);
  border-radius: var(--r-full);
  background: var(--c-surface-2);
}
.credential-badge[data-mode='database'] {
  color: var(--c-success);
  border-color: color-mix(in srgb, var(--c-success) 45%, var(--c-border));
}
.credential-badge[data-mode='disabled'] {
  color: var(--c-danger);
}
.credential-layout {
  display: grid;
  grid-template-columns: minmax(0, 1.5fr) minmax(240px, 0.5fr);
  gap: var(--sp-6);
  background: color-mix(in srgb, var(--c-surface) 94%, transparent);
}
.credential-fields {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: var(--sp-4);
}
.credential-fields .field {
  max-width: none;
}
.credential-field-wide {
  grid-column: 1 / -1;
}
.credential-contract {
  padding-left: var(--sp-5);
  border-left: 1px solid var(--c-border-strong);
}
.credential-contract strong,
.credential-contract p {
  display: block;
  margin: var(--sp-2) 0 0;
}
.credential-contract p {
  color: var(--c-text-faint);
  font-size: var(--fs-xs);
}
.vault-icon {
  display: grid;
  place-items: center;
  width: 46px;
  height: 34px;
  color: var(--c-accent);
  letter-spacing: 0.12em;
  border: 1px solid var(--c-accent);
  border-radius: var(--r-sm);
  background: var(--c-accent-soft);
}
.credential-placeholder,
.credential-message {
  padding: var(--sp-4) var(--sp-5);
  color: var(--c-text-muted);
  border-top: 1px solid var(--c-border);
}
.credential-message {
  margin: 0 var(--sp-5) var(--sp-4);
  border: 1px solid var(--c-border);
  border-radius: var(--r-md);
}
.credential-actions {
  display: grid;
  grid-template-columns: auto 1fr auto;
  align-items: center;
  gap: var(--sp-4);
  padding: var(--sp-4) var(--sp-5);
  border-top: 1px solid var(--c-border);
  background: color-mix(in srgb, var(--c-surface) 94%, transparent);
}
.btn-danger-soft {
  color: var(--c-danger);
  border-color: color-mix(in srgb, var(--c-danger) 45%, var(--c-border));
  background: var(--c-critical-soft);
}
.btn-danger-soft:hover:not(:disabled) {
  border-color: var(--c-danger);
}
.delivery-history {
  margin-top: var(--sp-5);
}
.delivery-history-head {
  align-items: flex-start;
}
.delivery-list {
  display: grid;
}
.delivery-entry {
  border-top: 1px solid var(--c-border);
}
.delivery-line {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto;
  align-items: center;
}
.delivery-row {
  display: grid;
  grid-template-columns: minmax(112px, 0.7fr) minmax(180px, 1fr) auto;
  align-items: center;
  gap: var(--sp-4);
  padding: var(--sp-3) var(--sp-5);
  color: var(--c-text);
  text-decoration: none;
}
.delivery-row:hover {
  background: var(--c-surface-2);
}
.delivery-row small {
  display: block;
  margin-top: 2px;
  color: var(--c-text-faint);
}
.delivery-status {
  color: var(--c-warning);
  font-size: var(--fs-sm);
}
.delivery-status[data-status='accepted'] {
  color: var(--c-success);
}
.delivery-status[data-status='unknown'] {
  color: var(--c-danger);
}
.delivery-kind {
  color: var(--c-text-muted);
  font-size: var(--fs-xs);
}
.delivery-retry-button {
  margin-right: var(--sp-5);
  white-space: nowrap;
}
.delivery-retry-confirm,
.delivery-retry-result {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--sp-4);
  padding: var(--sp-4) var(--sp-5);
  border-top: 1px solid color-mix(in srgb, var(--c-danger) 45%, var(--c-border));
  background: color-mix(in srgb, var(--c-critical-soft) 72%, var(--c-surface));
}
.delivery-retry-confirm strong {
  color: var(--c-danger);
  font-size: var(--fs-sm);
}
.delivery-retry-confirm p {
  margin: 3px 0 0;
  color: var(--c-text-muted);
  font-size: var(--fs-xs);
}
.delivery-retry-actions {
  display: flex;
  gap: var(--sp-2);
  flex: 0 0 auto;
}
.delivery-retry-result {
  color: var(--c-text-muted);
  border-color: var(--c-border);
  background: var(--c-surface-2);
  font-size: var(--fs-sm);
}
.delivery-empty,
.delivery-disclaimer,
.delivery-more {
  margin: 0;
  padding: var(--sp-4) var(--sp-5);
  color: var(--c-text-muted);
  font-size: var(--fs-sm);
  border-top: 1px solid var(--c-border);
}
.delivery-more {
  text-align: center;
}
.delivery-contract {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: var(--sp-3);
  padding: var(--sp-4) var(--sp-5);
  border-top: 1px solid var(--c-border);
  background: var(--c-surface-2);
}
.delivery-contract span {
  display: grid;
  gap: 3px;
}
.delivery-contract small {
  color: var(--c-text-faint);
  font-size: var(--fs-xs);
}
.delivery-contract strong {
  color: var(--c-text-muted);
  font-size: var(--fs-sm);
  font-weight: 600;
}
.delivery-disclaimer {
  color: var(--c-text-faint);
}
@media (max-width: 1120px) {
  .policy-grid {
    grid-template-columns: 1fr;
  }
  .route-console {
    min-height: auto;
  }
}
@media (max-width: 620px) {
  .credential-layout,
  .credential-fields {
    grid-template-columns: 1fr;
  }
  .credential-field-wide {
    grid-column: auto;
  }
  .credential-contract {
    padding-left: 0;
    padding-top: var(--sp-4);
    border-left: 0;
    border-top: 1px solid var(--c-border);
  }
  .credential-actions {
    grid-template-columns: 1fr;
  }
  .delivery-contract {
    grid-template-columns: 1fr;
  }
  .delivery-line {
    grid-template-columns: 1fr;
  }
  .delivery-retry-button {
    margin: 0 var(--sp-5) var(--sp-3);
  }
  .delivery-retry-confirm,
  .delivery-retry-result {
    align-items: stretch;
    flex-direction: column;
  }
  .channel-selector {
    grid-template-columns: 1fr;
  }
  .severity-rail {
    grid-template-columns: 1fr;
  }
  .severity-option {
    display: grid;
    grid-template-columns: 10px 1fr auto;
    align-items: center;
    gap: var(--sp-2);
    text-align: left;
    border-right: 0;
    border-bottom: 1px solid var(--c-border);
  }
  .severity-option:last-child {
    border-bottom: 0;
  }
  .severity-option strong {
    margin: 0;
  }
  .severity-dot {
    margin: 0;
  }
  .delivery-row {
    grid-template-columns: 1fr auto;
    gap: var(--sp-2);
  }
  .delivery-status {
    grid-column: 1 / -1;
  }
}
</style>
