<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'
import {
  changeOwnPassword,
  revokeOwnSessions,
  setupMFA as apiSetupMFA,
  cancelMFASetup as apiCancelMFASetup,
  confirmMFA as apiConfirmMFA,
  disableMFA as apiDisableMFA,
  regenerateMFARecoveryCodes as apiRegenerateMFARecoveryCodes,
  getAccount,
  listOwnLoginHistory,
  listOwnSessions,
  setCurrentSessionDisplayName,
  revokeOwnSession,
  revokeOtherOwnSessions,
  getAISettings,
  getMFAKeyRotationStatus,
  testAIConnection as apiTestAIConnection,
  updateAISettings,
  type AIProviderKind,
  type AISettings,
  type MFAKeyRotationStatus,
  type AccountProfile,
  type LoginHistoryItem,
  type AccountSessionItem,
  ApiError,
  isCurrentCredentialRejection,
} from '@/api'
import { toMessage } from '@/composables/useAsync'
import { useCopy } from '@/composables/useCopy'
import { useAuthStore } from '@/stores/auth'
import { useRouter } from 'vue-router'
import { formatDateTime } from '@/utils/format'
import { isValidMFAEnrollment } from '@/utils/mfaEnrollment'
import MFAEnrollmentQRCode from '@/components/MFAEnrollmentQRCode.vue'

const auth = useAuthStore()
const router = useRouter()
const canManageAI = computed(() => auth.role === 'owner' || auth.role === 'admin')

const profile = ref<AccountProfile | null>(null)
const accountLoading = ref(true)
const accountSaving = ref(false)
const sessionsRevoking = ref(false)
const accountError = ref<string | null>(null)
const accountForm = reactive({ current: '', next: '', confirm: '' })
const sessionPassword = ref('')
const mfaBusy = ref(false)
const mfaError = ref<string | null>(null)
const mfaSetupPassword = ref('')
const mfaEnrollment = ref<{ secret: string; otpauth_uri: string } | null>(null)
const mfaConfirmCode = ref('')
const mfaDisablePassword = ref('')
const mfaDisableCode = ref('')
const mfaRecoveryPassword = ref('')
const mfaRecoveryCode = ref('')
const recoveryCodes = ref<string[]>([])
const recoveryCopyError = ref<string | null>(null)
const { copiedKey, copy } = useCopy()
const recoveryCodeCopyText = computed(() => {
  if (recoveryCodes.value.length !== 8) return ''
  const seen = new Set<string>()
  for (const code of recoveryCodes.value) {
    if (!/^[A-Z2-7]{4}(?:-[A-Z2-7]{4}){3}$/.test(code) || seen.has(code)) return ''
    seen.add(code)
  }
  return recoveryCodes.value.join('\n')
})
const loginHistory = ref<LoginHistoryItem[]>([])
const loginHistoryLoading = ref(false)
const loginHistoryError = ref<string | null>(null)
const loginHistoryNext = ref<string | null>(null)
const activeSessions = ref<AccountSessionItem[]>([])
const activeSessionsLoading = ref(false)
const activeSessionsError = ref<string | null>(null)
const revokingSessionID = ref('')
const revokingOtherSessions = ref(false)
const currentSessionName = ref('')
const sessionNameSaving = ref(false)
const hasOtherSessions = computed(() => activeSessions.value.some((item) => !item.current))

const aiSettings = ref<AISettings | null>(null)
const aiLoading = ref(false)
const aiSaving = ref(false)
const aiTesting = ref(false)
const aiError = ref<string | null>(null)
const aiSaved = ref(false)
const aiTestStatus = ref<'idle' | 'success' | 'error'>('idle')
const aiTestMessage = ref('')
let aiTestAbort: AbortController | null = null
const aiForm = reactive({
  enabled: false,
  // '' means "no supported provider selected": the saved value is an environment
  // alias (claude/ollama/vllm/openai-compatible/…) that Center accepts at runtime but
  // refuses to persist, so the operator must pick a supported kind explicitly.
  provider: 'deepseek' as AIProviderKind | '',
  model: '',
  endpoint: '',
  apiKey: '',
  clearAPIKey: false,
})
// Raw provider text from an environment fallback that is not one of the persisted
// kinds. Rendered only as escaped text; never submitted back to Center.
const aiProviderAlias = ref('')

const mfaRotation = ref<MFAKeyRotationStatus | null>(null)
const mfaRotationLoading = ref(false)
const mfaRotationError = ref<string | null>(null)
const mfaRotationPhaseLabel = computed(() => {
  if (mfaRotation.value?.phase === 'active_previous') return '迁移进行中'
  if (mfaRotation.value?.phase === 'prepared') return '等待激活新密钥'
  return '单密钥稳定状态'
})

const providers: Array<{ value: AIProviderKind; label: string; note: string }> = [
  { value: 'deepseek', label: 'DeepSeek', note: '托管 OpenAI 兼容接口' },
  { value: 'anthropic', label: 'Anthropic', note: 'Claude 官方接口' },
  { value: 'local', label: '本地模型', note: 'Ollama / vLLM / LocalAI' },
  { value: 'none', label: '关闭', note: '仅使用本地规则结果' },
]
const supportedProviderKinds = new Set<string>(providers.map((item) => item.value))
// Mirrors the runtime aliases accepted by center ai.NewProvider; only used to hint
// which persisted option corresponds, never to preselect or submit the alias.
const providerAliasHints: Record<string, string> = {
  claude: 'Anthropic',
  'openai-compatible': '本地模型',
  vllm: '本地模型',
  ollama: '本地模型',
}
const aiProviderAliasHint = computed(() =>
  Object.prototype.hasOwnProperty.call(providerAliasHints, aiProviderAlias.value)
    ? providerAliasHints[aiProviderAlias.value]
    : '',
)

function isAIProviderKind(value: string): value is AIProviderKind {
  return supportedProviderKinds.has(value)
}

// A new key and "clear saved key" are mutually exclusive on the wire (Center
// rejects both together with 400). Typing a key always resets the clear flag.
watch(
  () => aiForm.apiKey,
  (value) => {
    if (value) aiForm.clearAPIKey = false
  },
)

const aiFormMatchesSaved = computed(() => {
  const saved = aiSettings.value
  if (!saved) return false
  return (
    aiForm.enabled === saved.enabled &&
    aiForm.provider === saved.provider &&
    aiForm.model.trim() === saved.model &&
    aiForm.endpoint.trim() === saved.endpoint &&
    aiForm.apiKey === '' &&
    !aiForm.clearAPIKey
  )
})

const canTestSavedAI = computed(() => {
  const saved = aiSettings.value
  return Boolean(
    saved &&
    saved.source === 'database' &&
    saved.version > 0 &&
    saved.enabled &&
    saved.provider !== 'none' &&
    aiFormMatchesSaved.value &&
    !aiLoading.value &&
    !aiSaving.value &&
    !aiTesting.value,
  )
})

function applyAI(value: AISettings): void {
  aiSettings.value = value
  aiForm.enabled = value.enabled
  if (isAIProviderKind(value.provider)) {
    aiForm.provider = value.provider
    aiProviderAlias.value = ''
  } else {
    aiForm.provider = ''
    aiProviderAlias.value = typeof value.provider === 'string' ? value.provider : ''
  }
  aiForm.model = value.model
  aiForm.endpoint = value.endpoint
  aiForm.apiKey = ''
  aiForm.clearAPIKey = false
  aiTestStatus.value = 'idle'
  aiTestMessage.value = ''
}

async function loadAccount(): Promise<void> {
  accountLoading.value = true
  accountError.value = null
  try {
    profile.value = await getAccount()
  } catch (e) {
    accountError.value = toMessage(e)
  } finally {
    accountLoading.value = false
  }
}

function loginMethodLabel(item: Pick<LoginHistoryItem, 'method'>): string {
  if (item.method === 'password_totp') return '密码 + 身份验证器'
  if (item.method === 'password_recovery') return '密码 + 恢复码'
  return '密码'
}

function loginSessionLabel(item: Pick<LoginHistoryItem, 'session_kind'>): string {
  return item.session_kind === 'password_change' ? '临时改密会话' : '完整会话'
}

async function loadLoginHistory(append = false): Promise<void> {
  if (loginHistoryLoading.value) return
  loginHistoryLoading.value = true
  loginHistoryError.value = null
  try {
    const page = await listOwnLoginHistory({
      limit: 20,
      ...(append && loginHistoryNext.value ? { before_generation: loginHistoryNext.value } : {}),
    })
    loginHistory.value = append ? [...loginHistory.value, ...page.items] : [...page.items]
    loginHistoryNext.value = page.next_before_generation ?? null
  } catch (e) {
    loginHistoryError.value = toMessage(e)
  } finally {
    loginHistoryLoading.value = false
  }
}

async function loadActiveSessions(): Promise<void> {
  activeSessionsLoading.value = true
  activeSessionsError.value = null
  try {
    const response = await listOwnSessions()
    activeSessions.value = [...response.items]
    currentSessionName.value = response.items.find((item) => item.current)?.display_name ?? ''
  } catch (e) {
    activeSessionsError.value = toMessage(e)
  } finally {
    activeSessionsLoading.value = false
  }
}

function accessSessionLabel(item: AccountSessionItem): string {
  return item.display_name || (item.current ? '当前浏览器' : '其它访问会话')
}

function accessSessionAuthMethodLabel(item: AccountSessionItem): string {
  if (item.auth_method === 'unknown') return '旧会话：登录方式未知'
  return `建立时验证：${loginMethodLabel({ method: item.auth_method })}`
}

async function saveCurrentSessionName(): Promise<void> {
  if (sessionNameSaving.value) return
  const name = currentSessionName.value.trim()
  if (new TextEncoder().encode(name).length > 64) {
    activeSessionsError.value = '会话显示名称不能超过 64 个 UTF-8 字节'
    return
  }
  sessionNameSaving.value = true
  activeSessionsError.value = null
  try {
    await setCurrentSessionDisplayName({ display_name: name })
    currentSessionName.value = name
    activeSessions.value = activeSessions.value.map((item) =>
      item.current ? { ...item, display_name: name } : item,
    )
  } catch (e) {
    activeSessionsError.value = toMessage(e)
  } finally {
    sessionNameSaving.value = false
  }
}

async function revokeSession(item: AccountSessionItem): Promise<void> {
  if (revokingSessionID.value) return
  revokingSessionID.value = item.id
  activeSessionsError.value = null
  try {
    await revokeOwnSession(item.id)
    if (item.current) {
      auth.logout()
      await router.push({ name: 'login', query: { session_revoked: '1' } })
      return
    }
    activeSessions.value = activeSessions.value.filter((value) => value.id !== item.id)
  } catch (e) {
    if (item.current) {
      auth.logout()
      await router.push({ name: 'login', query: { sessions_unknown: '1' } })
    } else {
      activeSessionsError.value = toMessage(e)
    }
  } finally {
    revokingSessionID.value = ''
  }
}

async function revokeOtherSessions(): Promise<void> {
  if (revokingOtherSessions.value || revokingSessionID.value) return
  revokingOtherSessions.value = true
  activeSessionsError.value = null
  try {
    await revokeOtherOwnSessions()
    activeSessions.value = activeSessions.value.filter((item) => item.current)
  } catch {
    // 该操作幂等且明确保留当前sid。完成未知时保留本地凭据并重读权威列表，
    // 不能像“撤销全部会话”那样把当前浏览器保守登出。
    await loadActiveSessions()
    activeSessionsError.value = '撤销结果未确认；已重新读取会话列表，可安全重试'
  } finally {
    revokingOtherSessions.value = false
  }
}

async function loadAI(): Promise<void> {
  if (!canManageAI.value) return
  aiLoading.value = true
  aiError.value = null
  try {
    applyAI(await getAISettings())
  } catch (e) {
    aiError.value = toMessage(e)
  } finally {
    aiLoading.value = false
  }
}

async function loadMFAKeyRotation(): Promise<void> {
  if (!canManageAI.value || mfaRotationLoading.value) return
  mfaRotationLoading.value = true
  mfaRotationError.value = null
  try {
    mfaRotation.value = await getMFAKeyRotationStatus()
  } catch (e) {
    mfaRotationError.value = toMessage(e)
  } finally {
    mfaRotationLoading.value = false
  }
}

async function savePassword(): Promise<void> {
  accountError.value = null
  if (accountForm.next.length < 8) {
    accountError.value = '新密码至少需要 8 个字符'
    return
  }
  if (accountForm.next !== accountForm.confirm) {
    accountError.value = '两次输入的新密码不一致'
    return
  }
  if (accountForm.current === accountForm.next) {
    accountError.value = '新密码不能与当前密码相同'
    return
  }
  accountSaving.value = true
  try {
    await changeOwnPassword({
      current_password: accountForm.current,
      new_password: accountForm.next,
    })
    accountForm.current = ''
    accountForm.next = ''
    accountForm.confirm = ''
    auth.logout()
    await router.push({ name: 'login', query: { changed: '1' } })
  } catch (e) {
    // 422 只表示当前密码证明失败；会话仍有效，不刷新、不登出（D-44①）。
    accountError.value = isCurrentCredentialRejection(e) ? '当前密码错误' : toMessage(e)
  } finally {
    accountSaving.value = false
  }
}

async function revokeSessions(): Promise<void> {
  accountError.value = null
  if (sessionPassword.value.length < 8) {
    accountError.value = '请输入当前密码确认撤销全部会话'
    return
  }
  sessionsRevoking.value = true
  try {
    await revokeOwnSessions({ current_password: sessionPassword.value })
    sessionPassword.value = ''
    auth.logout()
    await router.push({ name: 'login', query: { sessions_revoked: '1' } })
  } catch (e) {
    sessionPassword.value = ''
    // #244：完成不明（网络失败 status 0、408 超时、409、5xx）时必须清除本地令牌。
    if (!(e instanceof ApiError) || e.status === 0 || e.status === 408 || e.status === 409 || e.status >= 500) {
      auth.logout()
      await router.push({ name: 'login', query: { sessions_unknown: '1' } })
    } else {
      // 422：当前密码错误，Center 未推进任何会话代次，保留本地会话（D-44①）。
      accountError.value = isCurrentCredentialRejection(e) ? '当前密码错误' : toMessage(e)
    }
  } finally {
    sessionsRevoking.value = false
  }
}

async function beginMFASetup(): Promise<void> {
  mfaError.value = null
  if (mfaSetupPassword.value.length < 8) {
    mfaError.value = '请输入当前密码确认启用双重验证'
    return
  }
  mfaBusy.value = true
  try {
    const enrollment = await apiSetupMFA({ current_password: mfaSetupPassword.value })
    mfaSetupPassword.value = ''
    if (!isValidMFAEnrollment(enrollment)) {
      mfaError.value = '身份验证器设置数据无效，请稍后重试'
      return
    }
    mfaEnrollment.value = enrollment
  } catch (e) {
    mfaError.value = toMessage(e)
  } finally {
    mfaBusy.value = false
  }
}

async function cancelMFAEnrollment(): Promise<void> {
  if (mfaBusy.value) return
  mfaBusy.value = true
  mfaError.value = null
  try {
    await apiCancelMFASetup()
  } catch {
    // 完成未知时也必须清除浏览器里的secret；禁止回显传输或服务端错误正文。
    mfaError.value = '取消结果未确认；重新开始设置会覆盖旧的待确认密钥'
  } finally {
    mfaEnrollment.value = null
    mfaConfirmCode.value = ''
    mfaBusy.value = false
  }
}

async function confirmMFAEnrollment(): Promise<void> {
  mfaError.value = null
  if (!mfaConfirmCode.value.trim()) {
    mfaError.value = '请输入身份验证器生成的 6 位验证码'
    return
  }
  mfaBusy.value = true
  try {
    const result = await apiConfirmMFA({ code: mfaConfirmCode.value.trim() })
    recoveryCodes.value = [...result.recovery_codes]
    mfaConfirmCode.value = ''
    mfaEnrollment.value = null
    if (profile.value) {
      profile.value.mfa_enabled = true
      profile.value.mfa_recovery_codes_remaining = 8
    }
    // 启用 MFA 会推进 auth_version；清除本地旧 JWT，但保留当前页面供用户抄录恢复码。
    auth.logout()
  } catch (e) {
    if (e instanceof ApiError && e.status === 409) {
      mfaEnrollment.value = null
      mfaConfirmCode.value = ''
      mfaError.value = '设置已过期或已变化，请重新开始'
    } else if (e instanceof ApiError && (e.status === 0 || e.status >= 500)) {
      // Center may have committed the enrollment before the response was lost (it
      // answers 500 when encoding the one-time recovery codes fails after commit).
      // Never claim "expired" here: re-read the authoritative profile instead.
      await resolveUnknownMFAConfirmation()
    } else {
      mfaError.value = toMessage(e)
    }
  } finally {
    mfaBusy.value = false
  }
}

// resolveUnknownMFAConfirmation settles a confirmation whose outcome is unknown.
// A successful confirmation advances auth_version, which invalidates this JWT and
// its refresh family; so a still-valid profile read proves either "not enabled"
// (the pending secret stays usable) or, defensively, "enabled" (codes lost).
async function resolveUnknownMFAConfirmation(): Promise<void> {
  mfaConfirmCode.value = ''
  let current: AccountProfile
  try {
    current = await getAccount()
  } catch (readError) {
    mfaEnrollment.value = null
    if (readError instanceof ApiError && readError.status === 401) {
      // The client already dropped the session (logout is idempotent). Land on login
      // with guidance; the most likely cause is a committed confirmation that rotated
      // auth_version.
      auth.logout()
      await router.push({ name: 'login', query: { mfa_unknown: '1' } })
      return
    }
    // Still unknown: drop local credentials like the recovery-code regeneration path.
    auth.logout()
    mfaError.value =
      '确认结果未确认，且暂时无法读取账户状态；本地会话已清除。请重新登录：若登录要求验证码，说明双重验证已启用但恢复码未送达，请登录后立即用身份验证器重新生成恢复码；否则请重新开始设置。'
    return
  }
  profile.value = current
  if (current.mfa_enabled) {
    mfaEnrollment.value = null
    auth.logout()
    mfaError.value =
      '双重验证已启用，但本次一次性恢复码未能送达且无法找回；请使用身份验证器重新登录，然后立即在本页重新生成恢复码。'
    return
  }
  mfaError.value =
    '确认结果未确认；服务端显示双重验证尚未启用，待确认设置仍保留。请等待身份验证器生成新的验证码后重试确认。'
}

async function disableMFAEnrollment(): Promise<void> {
  mfaError.value = null
  if (mfaDisablePassword.value.length < 8 || !mfaDisableCode.value.trim()) {
    mfaError.value = '请输入当前密码以及验证码或恢复码'
    return
  }
  mfaBusy.value = true
  try {
    await apiDisableMFA({
      current_password: mfaDisablePassword.value,
      code: mfaDisableCode.value.trim(),
    })
    mfaDisablePassword.value = ''
    mfaDisableCode.value = ''
    auth.logout()
    await router.push({ name: 'login' })
  } catch (e) {
    mfaError.value = toMessage(e)
  } finally {
    mfaBusy.value = false
  }
}

async function regenerateMFARecoveryCodes(): Promise<void> {
  mfaError.value = null
  const code = mfaRecoveryCode.value.trim()
  if (mfaRecoveryPassword.value.length < 8 || !/^\d{6}$/.test(code)) {
    mfaError.value = '请输入当前密码以及身份验证器的6位实时验证码'
    return
  }
  mfaBusy.value = true
  try {
    const result = await apiRegenerateMFARecoveryCodes({
      current_password: mfaRecoveryPassword.value,
      code,
    })
    recoveryCodes.value = [...result.recovery_codes]
    if (profile.value) profile.value.mfa_recovery_codes_remaining = 8
    // 替换恢复凭据会推进授权版本；保留当前页面只为一次性抄录新码。
    auth.logout()
  } catch (e) {
    if (e instanceof ApiError && (e.status === 0 || e.status >= 500)) {
      // 提交后响应丢失时无法从摘要恢复明文新码，故清除旧会话并只给固定提示。
      auth.logout()
      mfaError.value = '生成结果未确认；旧恢复码可能已失效，请用身份验证器重新登录后再生成'
    } else {
      mfaError.value = toMessage(e)
    }
  } finally {
    mfaRecoveryPassword.value = ''
    mfaRecoveryCode.value = ''
    mfaBusy.value = false
  }
}

async function finishRecoveryCodeDisplay(): Promise<void> {
  recoveryCodes.value = []
  recoveryCopyError.value = null
  await router.push({ name: 'login' })
}

async function copyRecoveryCodes(): Promise<void> {
  recoveryCopyError.value = null
  if (!recoveryCodeCopyText.value || !(await copy(recoveryCodeCopyText.value, 'mfa-recovery'))) {
    recoveryCopyError.value = '无法访问剪贴板；恢复码仍保留在页面上，请手工安全保存'
  }
}

onBeforeUnmount(() => {
  if (aiTestAbort) {
    aiTestAbort.abort()
    aiTestAbort = null
  }
  mfaEnrollment.value = null
  mfaConfirmCode.value = ''
  recoveryCodes.value = []
  recoveryCopyError.value = null
  mfaRecoveryPassword.value = ''
  mfaRecoveryCode.value = ''
})

async function saveAI(): Promise<void> {
  if (!canManageAI.value || aiSaving.value || aiTesting.value) return
  aiError.value = null
  aiSaved.value = false
  aiTestStatus.value = 'idle'
  aiTestMessage.value = ''
  const provider = aiForm.provider
  if (!isAIProviderKind(provider)) {
    aiError.value = '请先显式选择一个受支持的 Provider；运行环境中的别名不能原样保存'
    return
  }
  aiSaving.value = true
  try {
    const body = {
      enabled: provider !== 'none' && aiForm.enabled,
      provider,
      model: aiForm.model.trim(),
      endpoint: aiForm.endpoint.trim(),
      expected_version: aiSettings.value?.version ?? 0,
      // A new key always wins; clear_api_key is only sent without one, so the
      // body can never carry both fields.
      ...(aiForm.apiKey
        ? { api_key: aiForm.apiKey }
        : aiForm.clearAPIKey
          ? { clear_api_key: true }
          : {}),
    }
    applyAI(await updateAISettings(body))
    aiSaved.value = true
  } catch (e) {
    if (e instanceof ApiError && e.status === 409) {
      await loadAI()
      aiError.value = 'AI 设置已被其他管理员修改；已重新载入最新版本，请确认后重试'
      return
    }
    aiError.value = toMessage(e)
  } finally {
    aiSaving.value = false
  }
}

async function testSavedAI(): Promise<void> {
  const saved = aiSettings.value
  if (!canManageAI.value || !canTestSavedAI.value || !saved) return
  aiError.value = null
  aiSaved.value = false
  aiTestStatus.value = 'idle'
  aiTestMessage.value = ''
  aiTesting.value = true
  aiTestAbort = new AbortController()
  try {
    const result = await apiTestAIConnection(saved.version, aiTestAbort.signal)
    if (
      result.status !== 'ok' ||
      !Number.isSafeInteger(result.tested_version) ||
      result.tested_version !== saved.version
    ) {
      throw new ApiError(0, 'invalid AI connection test response', result)
    }
    aiTestStatus.value = 'success'
    aiTestMessage.value = 'AI 连接测试成功；已保存配置返回了有效的固定探测响应。'
  } catch (e) {
    if (e instanceof ApiError && e.status === 409) {
      await loadAI()
      aiTestStatus.value = 'error'
      aiTestMessage.value = '已保存的 AI 设置发生变化或当前不可测试；已重新载入，请确认后重试。'
    } else if (e instanceof ApiError && e.status === 429) {
      aiTestStatus.value = 'error'
      aiTestMessage.value = '连接测试过于频繁；请等待 60 秒后重试。'
    } else {
      aiTestStatus.value = 'error'
      aiTestMessage.value = 'AI 连接测试失败；请检查已保存配置与模型服务状态。'
    }
  } finally {
    aiTestAbort = null
    aiTesting.value = false
  }
}

onMounted(() => {
  void loadAccount()
  void loadLoginHistory()
  void loadActiveSessions()
  void loadAI()
  void loadMFAKeyRotation()
})
</script>

<template>
  <div class="page settings-page">
    <header class="page-head settings-head">
      <div>
        <div class="eyebrow mono">CONTROL PLANE / SECURE SETTINGS</div>
        <div class="page-title">系统设置</div>
        <div class="page-subtitle">管理模型接入与当前账户凭据；密钥不会回显到浏览器</div>
      </div>
      <div class="trust-chip"><span></span>组织隔离配置</div>
    </header>

    <section v-if="canManageAI" id="ai" class="settings-section">
      <div class="section-label mono">01 / AI PROVIDER</div>
      <div class="settings-grid">
        <aside class="signal-panel">
          <div class="signal-top">
            <span
              class="signal-orbit"
              :data-on="aiForm.enabled && aiForm.provider !== 'none'"
            ></span>
            <div>
              <strong>{{
                aiForm.enabled && aiForm.provider !== 'none' ? 'AI ONLINE' : 'AI STANDBY'
              }}</strong>
              <small>{{
                aiSettings?.source === 'database' ? '组织数据库配置' : '运行环境兼容配置'
              }}</small>
            </div>
          </div>
          <dl>
            <div>
              <dt>Provider</dt>
              <dd class="mono">{{ aiForm.provider || aiProviderAlias || 'none' }}</dd>
            </div>
            <div>
              <dt>API Key</dt>
              <dd>{{ aiSettings?.has_api_key ? '已安全保存' : '未配置' }}</dd>
            </div>
            <div>
              <dt>配置版本</dt>
              <dd class="mono">v{{ aiSettings?.version ?? 0 }}</dd>
            </div>
            <div>
              <dt>生效延迟</dt>
              <dd>最长约 5 秒</dd>
            </div>
          </dl>
          <p>密钥使用独立主密钥加密后存储。页面只显示配置状态，无法读取已有密钥。</p>
        </aside>

        <form class="card settings-form" @submit.prevent="saveAI">
          <div class="card-header">
            <div>
              <div class="card-title">模型接入</div>
              <div class="faint">作用域：当前组织</div>
            </div>
            <label class="toggle-line">
              <span>{{ aiForm.enabled ? '启用' : '停用' }}</span>
              <input
                v-model="aiForm.enabled"
                type="checkbox"
                :disabled="aiForm.provider === 'none'"
              />
            </label>
          </div>
          <div class="card-pad form-stack">
            <div class="provider-grid">
              <label
                v-for="item in providers"
                :key="item.value"
                class="provider-option"
                :data-selected="aiForm.provider === item.value"
              >
                <input v-model="aiForm.provider" type="radio" :value="item.value" />
                <strong>{{ item.label }}</strong
                ><small>{{ item.note }}</small>
              </label>
            </div>
            <div
              v-if="aiProviderAlias && !aiForm.provider"
              class="message error provider-alias"
              role="status"
            >
              运行环境配置的 Provider「{{ aiProviderAlias }}」是兼容别名，不能原样保存{{
                aiProviderAliasHint ? `（通常对应「${aiProviderAliasHint}」）` : ''
              }}；请在上方显式选择一个受支持的 Provider 后再保存。
            </div>
            <label class="field"
              ><span class="label">模型名称</span
              ><input
                v-model="aiForm.model"
                class="input mono"
                maxlength="128"
                placeholder="留空使用 Provider 默认模型"
            /></label>
            <label class="field"
              ><span class="label">Endpoint</span
              ><input
                v-model="aiForm.endpoint"
                class="input mono"
                maxlength="2048"
                placeholder="本地模型必须填写，例如 http://ollama:11434/v1"
            /></label>
            <label class="field"
              ><span class="label">API Key</span
              ><input
                v-model="aiForm.apiKey"
                class="input mono"
                type="password"
                maxlength="4096"
                autocomplete="new-password"
                :placeholder="
                  aiSettings?.has_api_key ? '已配置；留空保持不变' : '输入新的 API Key'
                "
            /></label>
            <label v-if="aiSettings?.has_api_key" class="clear-line"
              ><input
                v-model="aiForm.clearAPIKey"
                type="checkbox"
                :disabled="Boolean(aiForm.apiKey)"
              />
              清除已保存的密钥</label
            >
            <div v-if="aiError" class="message error" role="alert">{{ aiError }}</div>
            <div v-if="aiSaved" class="message ok" role="status">
              AI 设置已保存，API 与 Worker 将自动采用。
            </div>
            <div
              v-if="aiTestStatus !== 'idle' && (aiTestStatus === 'error' || aiFormMatchesSaved)"
              class="message"
              :class="aiTestStatus === 'success' ? 'ok' : 'error'"
              :role="aiTestStatus === 'success' ? 'status' : 'alert'"
            >
              {{ aiTestMessage }}
            </div>
            <div v-if="aiSettings && !aiFormMatchesSaved" class="faint">
              连接测试只使用数据库中已保存的版本；请先保存当前更改。
            </div>
            <div class="actions">
              <span class="faint">{{ aiLoading ? '读取中…' : '密钥永不回显' }}</span
              ><button type="button" class="btn" :disabled="!canTestSavedAI" @click="testSavedAI">
                {{ aiTesting ? '测试中…' : '测试已保存配置' }}</button
              ><button class="btn btn-primary" :disabled="aiLoading || aiSaving || aiTesting">
                {{ aiSaving ? '保存中…' : '保存 AI 设置' }}
              </button>
            </div>
          </div>
        </form>
      </div>
    </section>

    <section v-if="canManageAI" id="mfa-key-rotation" class="settings-section">
      <div class="section-label mono">02 / MFA KEY ROTATION</div>
      <div class="card rotation-card">
        <div class="rotation-head">
          <div>
            <div class="card-title">MFA 主密钥轮换</div>
            <p class="faint">仅显示当前组织的依赖数量；不回显密钥身份、用户或密文。</p>
          </div>
          <span class="mfa-state" :data-enabled="mfaRotation?.phase === 'single_key'">
            {{ mfaRotationLoading ? '读取中…' : mfaRotationPhaseLabel }}
          </span>
        </div>
        <div v-if="mfaRotation" class="rotation-metrics">
          <div>
            <span>旧密钥 TOTP 密文</span>
            <strong class="mono">{{ mfaRotation.previous_totp_remaining }}</strong>
            <small>{{
              mfaRotation.automation_enabled ? '自动换封已启用' : '自动换封已关闭'
            }}</small>
          </div>
          <div>
            <span>旧密钥恢复码集合</span>
            <strong class="mono">{{ mfaRotation.previous_recovery_sets_remaining }}</strong>
            <small>不可逆 HMAC，不能自动迁移</small>
          </div>
        </div>
        <p v-if="mfaRotation?.previous_recovery_sets_remaining" class="rotation-warning">
          旧恢复码依赖必须通过使用恢复码、重新生成恢复码、停用 MFA 或管理员重置来归零。
        </p>
        <div v-if="mfaRotationError" class="message error" role="alert">
          {{ mfaRotationError }}
        </div>
        <div class="actions">
          <span class="faint">该组织归零不代表全局已可退役旧密钥。</span>
          <button
            class="btn"
            type="button"
            :disabled="mfaRotationLoading"
            @click="loadMFAKeyRotation"
          >
            刷新状态
          </button>
        </div>
      </div>
    </section>

    <section id="account" class="settings-section">
      <div class="section-label mono">{{ canManageAI ? '03' : '01' }} / ACCOUNT SECURITY</div>
      <div class="account-card card">
        <div class="account-ident">
          <span class="account-avatar">{{
            (profile?.username || auth.username || '?').slice(0, 1).toUpperCase()
          }}</span>
          <div>
            <strong>{{ profile?.username || auth.username }}</strong
            ><small>{{ profile?.role || auth.role }} · 当前登录账户</small>
          </div>
        </div>

        <section class="mfa-panel" aria-labelledby="mfa-heading">
          <div class="mfa-panel-head">
            <div>
              <strong id="mfa-heading">身份验证器双重验证</strong>
              <p class="faint">登录时要求 TOTP 验证码；恢复码每个只能使用一次。</p>
            </div>
            <span class="mfa-state" :data-enabled="profile?.mfa_enabled === true">
              {{ profile?.mfa_enabled ? '已启用' : '未启用' }}
            </span>
          </div>

          <div v-if="recoveryCodes.length" class="recovery-panel" role="status">
            <strong>请立即保存恢复码</strong>
            <p>这些恢复码不会再次显示。每个只能使用一次，请离线保存在安全位置。</p>
            <ul class="recovery-grid mono">
              <li v-for="code in recoveryCodes" :key="code">{{ code }}</li>
            </ul>
            <div class="recovery-actions">
              <button
                class="btn"
                type="button"
                :disabled="!recoveryCodeCopyText"
                @click="copyRecoveryCodes"
              >
                {{ copiedKey === 'mfa-recovery' ? '已复制 8 枚恢复码' : '复制全部恢复码' }}
              </button>
              <button class="btn btn-primary" type="button" @click="finishRecoveryCodeDisplay">
                我已安全保存，重新登录
              </button>
            </div>
            <p v-if="recoveryCopyError" class="message error" role="alert">
              {{ recoveryCopyError }}
            </p>
            <p v-else-if="copiedKey === 'mfa-recovery'" class="copy-confirmation" role="status">
              已复制。剪贴板可能保留历史，请粘贴到可信的离线位置。
            </p>
          </div>

          <form
            v-else-if="profile && !profile.mfa_enabled && !mfaEnrollment"
            class="mfa-form"
            @submit.prevent="beginMFASetup"
          >
            <label class="field"
              ><span class="label">当前密码</span
              ><input
                v-model="mfaSetupPassword"
                class="input"
                type="password"
                minlength="8"
                maxlength="4096"
                autocomplete="current-password"
                required
            /></label>
            <button class="btn" :disabled="mfaBusy">{{ mfaBusy ? '准备中…' : '开始设置' }}</button>
          </form>

          <form
            v-else-if="mfaEnrollment"
            class="mfa-enrollment"
            @submit.prevent="confirmMFAEnrollment"
          >
            <MFAEnrollmentQRCode :value="mfaEnrollment.otpauth_uri" />
            <p class="faint">请在 10 分钟内完成确认；超时后必须重新开始设置。</p>
            <p>无法扫描时，可手工添加以下密钥或打开兼容的 TOTP 链接：</p>
            <code class="mfa-secret mono">{{ mfaEnrollment.secret }}</code>
            <a class="mfa-link" :href="mfaEnrollment.otpauth_uri">在身份验证器中打开</a>
            <label class="field"
              ><span class="label">6 位验证码</span
              ><input
                v-model="mfaConfirmCode"
                class="input mono"
                type="text"
                inputmode="numeric"
                autocomplete="one-time-code"
                maxlength="6"
                required
            /></label>
            <div class="mfa-actions">
              <button class="btn btn-primary" :disabled="mfaBusy">
                {{ mfaBusy ? '确认中…' : '确认并启用' }}
              </button>
              <button class="btn" type="button" :disabled="mfaBusy" @click="cancelMFAEnrollment">
                取消设置
              </button>
            </div>
          </form>

          <div v-else-if="profile?.mfa_enabled" class="mfa-enabled-actions">
            <div
              class="mfa-recovery-status"
              :data-empty="profile.mfa_recovery_codes_remaining === 0"
            >
              <strong v-if="profile.mfa_recovery_codes_remaining > 0">
                恢复码剩余 {{ profile.mfa_recovery_codes_remaining }} / 8 枚
              </strong>
              <template v-else>
                <strong>恢复码已用尽</strong>
                <p>身份验证器仍可正常使用；请用实时 TOTP 重新生成恢复码。</p>
              </template>
            </div>
            <form class="mfa-recovery-form" @submit.prevent="regenerateMFARecoveryCodes">
              <div class="mfa-action-copy">
                <strong>重新生成恢复码</strong>
                <p class="faint">
                  新的8枚恢复码只显示一次，旧码将全部失效。必须使用实时TOTP，不接受恢复码换新码。
                </p>
              </div>
              <label class="field"
                ><span class="label">当前密码</span
                ><input
                  v-model="mfaRecoveryPassword"
                  class="input"
                  type="password"
                  minlength="8"
                  maxlength="4096"
                  autocomplete="current-password"
                  required
              /></label>
              <label class="field"
                ><span class="label">6 位实时验证码</span
                ><input
                  v-model="mfaRecoveryCode"
                  class="input mono"
                  type="text"
                  inputmode="numeric"
                  autocomplete="one-time-code"
                  maxlength="6"
                  required
              /></label>
              <button class="btn" :disabled="mfaBusy">
                {{ mfaBusy ? '生成中…' : '替换全部恢复码' }}
              </button>
            </form>
            <form class="mfa-disable-form" @submit.prevent="disableMFAEnrollment">
              <label class="field"
                ><span class="label">当前密码</span
                ><input
                  v-model="mfaDisablePassword"
                  class="input"
                  type="password"
                  minlength="8"
                  maxlength="4096"
                  autocomplete="current-password"
                  required
              /></label>
              <label class="field"
                ><span class="label">验证码或恢复码</span
                ><input
                  v-model="mfaDisableCode"
                  class="input mono"
                  type="text"
                  autocomplete="one-time-code"
                  maxlength="64"
                  required
              /></label>
              <button class="btn" :disabled="mfaBusy">
                {{ mfaBusy ? '停用中…' : '停用双重验证' }}
              </button>
            </form>
          </div>
          <div v-if="mfaError" class="message error" role="alert">{{ mfaError }}</div>
        </section>

        <form class="password-form" @submit.prevent="savePassword">
          <label class="field"
            ><span class="label">当前密码</span
            ><input
              v-model="accountForm.current"
              class="input"
              type="password"
              autocomplete="current-password"
              required
          /></label>
          <label class="field"
            ><span class="label">新密码</span
            ><input
              v-model="accountForm.next"
              class="input"
              type="password"
              minlength="8"
              maxlength="4096"
              autocomplete="new-password"
              required
          /></label>
          <label class="field"
            ><span class="label">确认新密码</span
            ><input
              v-model="accountForm.confirm"
              class="input"
              type="password"
              minlength="8"
              maxlength="4096"
              autocomplete="new-password"
              required
          /></label>
          <div v-if="accountError" class="message error" role="alert">{{ accountError }}</div>
          <div class="actions">
            <span class="faint">修改成功后会退出当前浏览器会话</span
            ><button class="btn btn-primary" :disabled="accountLoading || accountSaving">
              {{ accountSaving ? '修改中…' : '修改密码' }}
            </button>
          </div>
        </form>
        <form class="password-form session-revoke-form" @submit.prevent="revokeSessions">
          <div>
            <strong>撤销全部登录会话</strong>
            <p class="faint">
              推进账号授权版本，使包括当前浏览器在内的全部既有 JWT 立即失效。密码和角色不会改变。
            </p>
          </div>
          <label class="field"
            ><span class="label">当前密码</span
            ><input
              v-model="sessionPassword"
              class="input"
              type="password"
              minlength="8"
              maxlength="4096"
              autocomplete="current-password"
              required
          /></label>
          <div class="actions">
            <span class="faint">完成后将退出当前浏览器</span>
            <button class="btn" :disabled="accountLoading || sessionsRevoking">
              {{ sessionsRevoking ? '撤销中…' : '撤销全部会话' }}
            </button>
          </div>
        </form>

        <section class="login-history" aria-labelledby="active-sessions-heading">
          <div class="login-history-head">
            <div>
              <strong id="active-sessions-heading">当前访问会话</strong>
              <p class="faint">
                服务端最多保留 16 个未过期访问会话；显示名称只是你的备注，不是设备识别， 仍不采集
                IP、浏览器信息或指纹。
              </p>
            </div>
            <button
              v-if="hasOtherSessions"
              class="btn"
              type="button"
              :disabled="revokingOtherSessions || Boolean(revokingSessionID)"
              @click="revokeOtherSessions"
            >
              {{ revokingOtherSessions ? '撤销中…' : '撤销其它会话' }}
            </button>
          </div>
          <div v-if="activeSessionsError" class="message error" role="alert">
            {{ activeSessionsError }}
          </div>
          <div v-else-if="activeSessionsLoading" class="faint" role="status">读取会话中…</div>
          <ol v-else class="login-history-list">
            <li v-for="item in activeSessions" :key="item.id">
              <span class="history-method">{{ accessSessionLabel(item) }}</span>
              <span class="history-session">{{ loginSessionLabel(item) }}</span>
              <span class="history-session">{{ accessSessionAuthMethodLabel(item) }}</span>
              <time class="mono" :datetime="item.created_at">{{
                formatDateTime(item.created_at)
              }}</time>
              <button
                class="btn"
                type="button"
                :disabled="Boolean(revokingSessionID) || revokingOtherSessions"
                @click="revokeSession(item)"
              >
                {{ revokingSessionID === item.id ? '撤销中…' : '撤销' }}
              </button>
              <form
                v-if="item.current"
                class="session-name-form"
                @submit.prevent="saveCurrentSessionName"
              >
                <label class="sr-only" for="current-session-name">当前会话显示名称</label>
                <input
                  id="current-session-name"
                  v-model="currentSessionName"
                  class="input"
                  maxlength="64"
                  placeholder="例如：办公室值班终端"
                  autocomplete="off"
                />
                <button class="btn" type="submit" :disabled="sessionNameSaving">
                  {{ sessionNameSaving ? '保存中…' : '保存名称' }}
                </button>
              </form>
            </li>
          </ol>
        </section>

        <section class="login-history" aria-labelledby="login-history-heading">
          <div class="login-history-head">
            <div>
              <strong id="login-history-heading">最近成功登录</strong>
              <p class="faint">仅记录成功签发凭据的时间与验证方式，最多保留当前账户最近 100 次。</p>
            </div>
            <span class="privacy-note">不采集来源 IP 或设备信息</span>
          </div>
          <div v-if="loginHistoryError" class="message error" role="alert">
            {{ loginHistoryError }}
          </div>
          <div
            v-else-if="!loginHistoryLoading && loginHistory.length === 0"
            class="history-empty faint"
          >
            暂无成功登录记录
          </div>
          <ol v-else class="login-history-list">
            <li v-for="item in loginHistory" :key="item.generation">
              <span class="history-method">{{ loginMethodLabel(item) }}</span>
              <span class="history-session">{{ loginSessionLabel(item) }}</span>
              <time class="mono" :datetime="item.occurred_at">{{
                formatDateTime(item.occurred_at)
              }}</time>
            </li>
          </ol>
          <div v-if="loginHistoryLoading" class="faint" role="status">读取登录历史中…</div>
          <button
            v-if="loginHistoryNext"
            class="btn history-more"
            type="button"
            :disabled="loginHistoryLoading"
            @click="loadLoginHistory(true)"
          >
            加载更早记录
          </button>
        </section>
      </div>
    </section>
  </div>
</template>

<style scoped>
.settings-page {
  max-width: 1180px;
}
.settings-head {
  align-items: center;
  border-bottom: 1px solid var(--c-border);
  padding-bottom: var(--sp-4);
}
.eyebrow,
.section-label {
  color: var(--c-accent);
  font-size: var(--fs-xs);
  letter-spacing: 0.12em;
}
.trust-chip {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 8px 12px;
  border: 1px solid var(--c-border);
  border-radius: 999px;
  color: var(--c-text-muted);
}
.trust-chip span {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: var(--c-online);
  box-shadow: 0 0 10px var(--c-online);
}
.settings-section {
  margin-top: var(--sp-6);
  scroll-margin-top: calc(var(--topbar-h) + 16px);
}
.section-label {
  margin-bottom: var(--sp-3);
}
.settings-grid {
  display: grid;
  grid-template-columns: minmax(280px, 0.72fr) minmax(480px, 1.28fr);
  gap: var(--sp-5);
  align-items: start;
}
.signal-panel {
  padding: var(--sp-5);
  min-height: 360px;
  border: 1px solid var(--c-border-strong);
  border-radius: var(--r-lg);
  background: linear-gradient(145deg, var(--c-surface), var(--c-surface-2));
}
.signal-top {
  display: flex;
  align-items: center;
  gap: var(--sp-4);
  padding-bottom: var(--sp-5);
  border-bottom: 1px solid var(--c-border);
}
.signal-top strong,
.signal-top small {
  display: block;
}
.signal-top strong {
  font-family: var(--font-mono);
  letter-spacing: 0.08em;
}
.signal-top small {
  color: var(--c-text-faint);
  margin-top: 4px;
}
.signal-orbit {
  width: 38px;
  height: 38px;
  border: 1px solid var(--c-border-strong);
  border-radius: 50%;
  box-shadow: inset 0 0 0 10px var(--c-surface-3);
}
.signal-orbit[data-on='true'] {
  border-color: var(--c-online);
  box-shadow:
    inset 0 0 0 10px var(--c-online-soft),
    0 0 18px var(--c-online-soft);
}
.signal-panel dl {
  margin: var(--sp-5) 0;
}
.signal-panel dl div {
  display: flex;
  justify-content: space-between;
  padding: var(--sp-3) 0;
  border-bottom: 1px solid var(--c-border);
}
.signal-panel dt {
  color: var(--c-text-muted);
}
.signal-panel dd {
  margin: 0;
}
.signal-panel p {
  color: var(--c-text-muted);
  font-size: var(--fs-sm);
  line-height: 1.7;
}
.settings-form {
  overflow: hidden;
}
.form-stack,
.password-form {
  display: flex;
  flex-direction: column;
  gap: var(--sp-4);
}
.provider-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: var(--sp-2);
}
.provider-option {
  position: relative;
  padding: var(--sp-3);
  border: 1px solid var(--c-border);
  border-radius: var(--r-md);
  cursor: pointer;
  background: var(--c-surface-2);
}
.provider-option[data-selected='true'] {
  border-color: var(--c-accent);
  box-shadow: inset 0 -2px 0 var(--c-accent);
}
.provider-option input {
  position: absolute;
  opacity: 0;
}
.provider-option strong,
.provider-option small {
  display: block;
}
.provider-option small {
  color: var(--c-text-faint);
  margin-top: 3px;
}
.field {
  display: block;
}
.field .label {
  display: block;
  margin-bottom: var(--sp-2);
}
.toggle-line,
.clear-line {
  display: flex;
  align-items: center;
  gap: var(--sp-2);
  color: var(--c-text-muted);
}
.message {
  padding: var(--sp-3);
  border: 1px solid var(--c-border);
  border-radius: var(--r-md);
}
.message.error {
  color: var(--c-danger);
  background: var(--c-critical-soft);
}
.message.ok {
  color: var(--c-success);
  background: var(--c-online-soft);
}
.actions {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: var(--sp-4);
  padding-top: var(--sp-4);
  border-top: 1px solid var(--c-border);
}
.account-card {
  display: grid;
  grid-template-columns: minmax(220px, 0.55fr) repeat(2, minmax(320px, 1fr));
  gap: var(--sp-6);
  padding: var(--sp-5);
}
.session-revoke-form {
  border-left: 1px solid var(--c-border);
  padding-left: var(--sp-5);
}
.login-history {
  grid-column: 1 / -1;
  padding-top: var(--sp-5);
  border-top: 1px solid var(--c-border);
}
.login-history-head,
.login-history-list li {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--sp-3);
}
.rotation-card {
  padding: var(--sp-5);
}
.rotation-head,
.rotation-metrics,
.rotation-metrics > div {
  display: flex;
}
.rotation-head {
  align-items: flex-start;
  justify-content: space-between;
  gap: var(--sp-4);
}
.rotation-head p {
  margin: 4px 0 0;
}
.rotation-metrics {
  gap: var(--sp-3);
  margin-top: var(--sp-4);
}
.rotation-metrics > div {
  flex: 1;
  min-width: 0;
  flex-direction: column;
  gap: 4px;
  padding: var(--sp-4);
  border: 1px solid var(--c-border);
  border-radius: var(--r-md);
  background: var(--c-surface-2);
}
.rotation-metrics strong {
  color: var(--c-accent);
  font-size: var(--fs-2xl);
}
.rotation-metrics small,
.rotation-warning {
  color: var(--c-text-muted);
}
.rotation-warning {
  margin: var(--sp-3) 0 0;
  padding: var(--sp-3);
  border-left: 2px solid var(--c-warning);
  background: color-mix(in srgb, var(--c-warning) 7%, transparent);
}
.login-history-head p {
  margin: 4px 0 0;
}
.privacy-note {
  color: var(--c-text-muted);
  font-size: var(--fs-xs);
}
.login-history-list {
  display: grid;
  gap: 0;
  margin: var(--sp-4) 0;
  padding: 0;
  border: 1px solid var(--c-border);
  border-radius: var(--r-md);
  list-style: none;
  overflow: hidden;
}
.login-history-list li {
  padding: var(--sp-3) var(--sp-4);
  background: var(--c-surface-2);
  flex-wrap: wrap;
}
.login-history-list li + li {
  border-top: 1px solid var(--c-border);
}
.history-method {
  flex: 1 1 220px;
}
.history-session,
.login-history-list time {
  color: var(--c-text-muted);
}
.history-session {
  flex: 0 0 140px;
}

.session-name-form {
  display: flex;
  flex: 1 0 100%;
  gap: var(--sp-2);
  align-items: center;
}

.session-name-form .input {
  flex: 1;
  min-width: 0;
}
.history-empty {
  margin-top: var(--sp-4);
  padding: var(--sp-4);
  border: 1px dashed var(--c-border);
  border-radius: var(--r-md);
}
.history-more {
  margin-top: var(--sp-2);
}
.account-ident {
  display: flex;
  align-items: flex-start;
  gap: var(--sp-3);
  grid-row: 1 / span 2;
}
.mfa-panel {
  grid-column: 2 / -1;
  padding: var(--sp-4);
  border: 1px solid var(--c-border);
  border-radius: var(--r-md);
  background: var(--c-surface-2);
}
.mfa-panel-head,
.mfa-form,
.mfa-recovery-form,
.mfa-disable-form,
.mfa-enrollment {
  display: flex;
  align-items: flex-end;
  gap: var(--sp-3);
}
.mfa-panel-head {
  align-items: flex-start;
  justify-content: space-between;
}
.mfa-panel-head p,
.mfa-enrollment p,
.recovery-panel p {
  margin: 4px 0 0;
}
.mfa-state {
  flex: 0 0 auto;
  padding: 4px 9px;
  border: 1px solid var(--c-border);
  border-radius: 999px;
  color: var(--c-text-muted);
  font-size: var(--fs-xs);
}
.mfa-state[data-enabled='true'] {
  color: var(--c-success);
  border-color: var(--c-online);
  background: var(--c-online-soft);
}
.mfa-form,
.mfa-recovery-form,
.mfa-disable-form,
.mfa-enrollment,
.recovery-panel {
  margin-top: var(--sp-4);
}
.mfa-form .field,
.mfa-recovery-form .field,
.mfa-disable-form .field,
.mfa-enrollment .field {
  flex: 1 1 220px;
}
.mfa-enrollment {
  align-items: stretch;
  flex-direction: column;
}
.mfa-recovery-form {
  align-items: flex-end;
}
.mfa-recovery-status {
  margin-top: var(--sp-4);
  padding: var(--sp-3);
  border: 1px solid var(--c-border);
  border-radius: var(--r-md);
  color: var(--c-text-muted);
  background: var(--c-surface);
}
.mfa-recovery-status[data-empty='true'] {
  border-color: var(--c-warning);
  color: var(--c-warning);
  background: color-mix(in srgb, var(--c-warning) 8%, var(--c-surface));
}
.mfa-recovery-status p {
  margin: 4px 0 0;
}
.mfa-action-copy {
  flex: 1 1 260px;
}
.mfa-action-copy p {
  margin: 4px 0 0;
}
.mfa-enabled-actions .mfa-disable-form {
  padding-top: var(--sp-4);
  border-top: 1px solid var(--c-border);
}
.mfa-secret {
  display: block;
  overflow-wrap: anywhere;
  padding: var(--sp-3);
  border: 1px dashed var(--c-border-strong);
  border-radius: var(--r-md);
  color: var(--c-accent);
  background: var(--c-surface);
}
.mfa-link {
  color: var(--c-accent);
}
.mfa-actions {
  display: flex;
  flex-wrap: wrap;
  gap: var(--sp-2);
}
.recovery-panel {
  padding: var(--sp-4);
  border: 1px solid var(--c-warning);
  border-radius: var(--r-md);
  background: color-mix(in srgb, var(--c-warning) 8%, var(--c-surface));
}
.recovery-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: var(--sp-2);
  padding: 0;
  list-style: none;
}
.recovery-grid li {
  padding: var(--sp-2);
  border: 1px solid var(--c-border);
  border-radius: var(--r-sm);
  background: var(--c-surface);
  text-align: center;
}
.recovery-actions {
  display: flex;
  flex-wrap: wrap;
  gap: var(--sp-2);
}
.copy-confirmation {
  color: var(--c-success);
}
.account-avatar {
  width: 48px;
  height: 48px;
  display: grid;
  place-items: center;
  border-radius: 50%;
  background: var(--c-accent);
  color: var(--c-text-inverse);
  font-weight: 800;
  font-size: var(--fs-xl);
}
.account-ident strong,
.account-ident small {
  display: block;
}
.account-ident small {
  color: var(--c-text-faint);
  margin-top: 4px;
}
@media (max-width: 900px) {
  .settings-grid,
  .account-card {
    grid-template-columns: 1fr;
  }
  .account-ident,
  .mfa-panel {
    grid-column: 1;
    grid-row: auto;
  }
  .mfa-panel-head,
  .mfa-form,
  .mfa-recovery-form,
  .mfa-disable-form {
    align-items: stretch;
    flex-direction: column;
  }
  .session-revoke-form {
    border-left: 0;
    border-top: 1px solid var(--c-border);
    padding-left: 0;
    padding-top: var(--sp-5);
  }
  .login-history-head,
  .login-history-list li {
    align-items: flex-start;
    flex-direction: column;
  }
}
@media (max-width: 600px) {
  .provider-grid {
    grid-template-columns: 1fr;
  }
  .actions {
    align-items: stretch;
    flex-direction: column;
  }
  .actions .btn {
    width: 100%;
  }
  .rotation-head,
  .rotation-metrics {
    flex-direction: column;
  }
  .rotation-metrics > div {
    width: 100%;
  }
}
</style>
