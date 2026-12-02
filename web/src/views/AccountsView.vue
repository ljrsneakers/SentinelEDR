<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import {
  createManagedAccount,
  listManagedAccounts,
  updateManagedAccount,
  resetManagedAccountPassword,
  deleteManagedAccount,
  listDeletedManagedAccounts,
  restoreManagedAccount,
  revokeManagedAccountSessions,
  resetManagedAccountMFA,
  ApiError,
  type AccountRole,
  type ManagedAccount,
  type ManagedDeletedAccount,
} from '@/api'
import { toMessage } from '@/composables/useAsync'
import { formatDateTime } from '@/utils/format'

const LIMIT = 50
const accounts = ref<ManagedAccount[]>([])
const deletedAccounts = ref<ManagedDeletedAccount[]>([])
const loading = ref(false)
const loadingDeleted = ref(false)
const loadingMore = ref(false)
const creating = ref(false)
const updatingID = ref<string>()
const resettingID = ref<string>()
const deletingID = ref<string>()
const restoringID = ref<string>()
const revokingSessionsID = ref<string>()
const resettingMFAID = ref<string>()
const resetTarget = ref<ManagedAccount>()
const resetPassword = ref('')
const resetConfirm = ref('')
const deleteTarget = ref<ManagedAccount>()
const deleteConfirmation = ref('')
const restoreTarget = ref<ManagedDeletedAccount>()
const restoreConfirmation = ref('')
const restorePassword = ref('')
const restoreConfirm = ref('')
const error = ref<string | null>(null)
const deletedError = ref<string | null>(null)
const success = ref<string | null>(null)
const nextBefore = ref<string>()
const nextBeforeID = ref<string>()
const nextDeletedBefore = ref<string>()
const nextDeletedBeforeID = ref<string>()
const revealPassword = ref(false)
const form = reactive({ username: '', password: '', confirm: '', role: 'viewer' as AccountRole })
const draftRoles = reactive<Record<string, AccountRole>>({})

const activeCount = computed(() => accounts.value.filter((account) => account.is_active).length)
const ownerCount = computed(
  () => accounts.value.filter((account) => account.role === 'owner').length,
)
const roles: Array<{ value: AccountRole; label: string; note: string }> = [
  { value: 'viewer', label: '只读', note: '查看资产、告警和报告' },
  { value: 'analyst', label: '分析师', note: '可处置告警并下发命令' },
  { value: 'admin', label: '管理员', note: '可管理规则、告警与 AI 设置' },
  { value: 'owner', label: '组织所有者', note: '拥有账号创建权限' },
]
const roleLabels: Record<AccountRole, string> = {
  owner: '组织所有者',
  admin: '管理员',
  analyst: '分析师',
  viewer: '只读',
}

function acceptAccounts(items: ManagedAccount[]): void {
  for (const account of items) draftRoles[account.id] = account.role
}

async function load(): Promise<void> {
  loading.value = true
  error.value = null
  try {
    const page = await listManagedAccounts({ limit: LIMIT })
    accounts.value = page.items
    acceptAccounts(page.items)
    nextBefore.value = page.next_before
    nextBeforeID.value = page.next_before_id
  } catch (e) {
    error.value = toMessage(e)
  } finally {
    loading.value = false
  }
}

async function loadMore(): Promise<void> {
  if (!nextBefore.value || !nextBeforeID.value) return
  loadingMore.value = true
  error.value = null
  try {
    const page = await listManagedAccounts({
      limit: LIMIT,
      before: nextBefore.value,
      before_id: nextBeforeID.value,
    })
    accounts.value = accounts.value.concat(page.items)
    acceptAccounts(page.items)
    nextBefore.value = page.next_before
    nextBeforeID.value = page.next_before_id
  } catch (e) {
    error.value = toMessage(e)
  } finally {
    loadingMore.value = false
  }
}

async function loadDeleted(): Promise<void> {
  loadingDeleted.value = true
  deletedError.value = null
  try {
    const page = await listDeletedManagedAccounts({ limit: LIMIT })
    deletedAccounts.value = page.items
    nextDeletedBefore.value = page.next_before
    nextDeletedBeforeID.value = page.next_before_id
  } catch (e) {
    deletedError.value = toMessage(e)
  } finally {
    loadingDeleted.value = false
  }
}

async function loadMoreDeleted(): Promise<void> {
  if (!nextDeletedBefore.value || !nextDeletedBeforeID.value) return
  loadingDeleted.value = true
  deletedError.value = null
  try {
    const page = await listDeletedManagedAccounts({
      limit: LIMIT,
      before: nextDeletedBefore.value,
      before_id: nextDeletedBeforeID.value,
    })
    deletedAccounts.value = deletedAccounts.value.concat(page.items)
    nextDeletedBefore.value = page.next_before
    nextDeletedBeforeID.value = page.next_before_id
  } catch (e) {
    deletedError.value = toMessage(e)
  } finally {
    loadingDeleted.value = false
  }
}

async function create(): Promise<void> {
  error.value = null
  success.value = null
  if (!form.username.trim() || form.username !== form.username.trim()) {
    error.value = '用户名不能为空，也不能包含首尾空格'
    return
  }
  if (form.password.length < 8) {
    error.value = '初始密码至少需要 8 个字符'
    return
  }
  if (form.password !== form.confirm) {
    error.value = '两次输入的初始密码不一致'
    return
  }
  creating.value = true
  try {
    const account = await createManagedAccount({
      username: form.username,
      password: form.password,
      role: form.role,
    })
    accounts.value = [account, ...accounts.value.filter((item) => item.id !== account.id)]
    draftRoles[account.id] = account.role
    success.value = `账号 ${account.username} 已创建。请通过安全渠道把初始密码交给本人。`
    form.username = ''
    form.password = ''
    form.confirm = ''
    form.role = 'viewer'
  } catch (e) {
    error.value =
      e instanceof ApiError && e.status === 409 ? '该用户名已经存在，请更换用户名' : toMessage(e)
  } finally {
    creating.value = false
  }
}

async function updateAccount(
  account: ManagedAccount,
  change: { role?: AccountRole; is_active?: boolean },
): Promise<void> {
  updatingID.value = account.id
  error.value = null
  success.value = null
  try {
    const updated = await updateManagedAccount(account.id, {
      expected_auth_version: account.auth_version,
      ...change,
    })
    accounts.value = accounts.value.map((item) => (item.id === updated.id ? updated : item))
    draftRoles[updated.id] = updated.role
    success.value = `账号 ${updated.username} 的授权状态已更新；该账号的旧登录令牌已失效。`
  } catch (e) {
    if (e instanceof ApiError && e.status === 409) {
      await load()
      error.value = '账号已被其他操作修改，或该操作会移除最后一个有效所有者。目录已刷新。'
    } else {
      error.value = toMessage(e)
    }
  } finally {
    updatingID.value = undefined
  }
}

async function revokeSessions(account: ManagedAccount): Promise<void> {
  if (!window.confirm(`确认撤销 ${account.username} 的全部登录会话？密码和角色不会改变。`)) return
  revokingSessionsID.value = account.id
  error.value = null
  success.value = null
  try {
    const updated = await revokeManagedAccountSessions(account.id, {
      expected_auth_version: account.auth_version,
    })
    accounts.value = accounts.value.map((item) => (item.id === updated.id ? updated : item))
    draftRoles[updated.id] = updated.role
    success.value = `账号 ${updated.username} 的全部既有登录令牌已撤销。密码、角色和启停状态未改变。`
  } catch (e) {
    if (e instanceof ApiError && e.status === 409) {
      await load()
      error.value = '账号已被其他操作修改，目录已刷新，请重新确认。'
    } else {
      error.value = toMessage(e)
    }
  } finally {
    revokingSessionsID.value = undefined
  }
}

async function resetMFA(account: ManagedAccount): Promise<void> {
  if (
    !window.confirm(`确认重置 ${account.username} 的多因素认证？原TOTP设备和全部恢复码将立即失效。`)
  )
    return
  resettingMFAID.value = account.id
  error.value = null
  success.value = null
  try {
    const updated = await resetManagedAccountMFA(account.id, {
      expected_auth_version: account.auth_version,
    })
    accounts.value = accounts.value.map((item) => (item.id === updated.id ? updated : item))
    draftRoles[updated.id] = updated.role
    success.value = `账号 ${updated.username} 的多因素认证已重置，旧TOTP、恢复码和登录会话均已失效。本人下次登录后可重新配置。`
  } catch (e) {
    if (e instanceof ApiError && e.status === 409) {
      await load()
      error.value = '账号已被其他操作修改，或当前未启用多因素认证。目录已刷新。'
    } else if (e instanceof ApiError && e.status === 400) {
      error.value = '当前登录账号必须在个人设置中自行停用多因素认证。'
    } else {
      error.value = toMessage(e)
    }
  } finally {
    resettingMFAID.value = undefined
  }
}

function openReset(account: ManagedAccount): void {
  resetTarget.value = account
  resetPassword.value = ''
  resetConfirm.value = ''
  error.value = null
  success.value = null
}

function closeReset(): void {
  resetTarget.value = undefined
  resetPassword.value = ''
  resetConfirm.value = ''
}

async function submitReset(): Promise<void> {
  const target = resetTarget.value
  if (!target) return
  error.value = null
  success.value = null
  if (resetPassword.value.length < 8) {
    error.value = '临时密码至少需要 8 个字符'
    return
  }
  if (resetPassword.value !== resetConfirm.value) {
    error.value = '两次输入的临时密码不一致'
    return
  }
  resettingID.value = target.id
  try {
    const updated = await resetManagedAccountPassword(target.id, {
      expected_auth_version: target.auth_version,
      temporary_password: resetPassword.value,
    })
    resetPassword.value = ''
    resetConfirm.value = ''
    resetTarget.value = undefined
    accounts.value = accounts.value.map((item) => (item.id === updated.id ? updated : item))
    success.value = `账号 ${updated.username} 的临时密码已设置，旧令牌已失效。请仅通过安全的带外渠道交付；系统不会再次显示该密码。`
  } catch (e) {
    resetPassword.value = ''
    resetConfirm.value = ''
    if (e instanceof ApiError && e.status === 409) {
      await load()
      error.value = '账号已被其他操作修改，目录已刷新，请重新发起重置。'
    } else {
      error.value = toMessage(e)
    }
  } finally {
    resettingID.value = undefined
  }
}

function openDelete(account: ManagedAccount): void {
  deleteTarget.value = account
  deleteConfirmation.value = ''
  error.value = null
  success.value = null
}

function closeDelete(): void {
  deleteTarget.value = undefined
  deleteConfirmation.value = ''
}

async function submitDelete(): Promise<void> {
  const target = deleteTarget.value
  if (!target) return
  error.value = null
  success.value = null
  if (deleteConfirmation.value !== target.username) {
    error.value = '请输入完整用户名以确认删除'
    return
  }
  deletingID.value = target.id
  try {
    await deleteManagedAccount(target.id, { expected_auth_version: target.auth_version })
    accounts.value = accounts.value.filter((item) => item.id !== target.id)
    delete draftRoles[target.id]
    deleteConfirmation.value = ''
    deleteTarget.value = undefined
    success.value = `账号 ${target.username} 已安全删除，旧登录令牌立即失效；历史审计和协作记录仍保留。`
    await loadDeleted()
  } catch (e) {
    deleteConfirmation.value = ''
    if (e instanceof ApiError && e.status === 409) {
      await load()
      error.value = '账号已被其他操作修改，或该操作会删除最后一个有效所有者。目录已刷新。'
    } else if (e instanceof ApiError && e.status === 400) {
      error.value = '不能删除当前登录账号，请由组织中的另一位所有者执行。'
    } else {
      error.value = toMessage(e)
    }
  } finally {
    deletingID.value = undefined
  }
}

function openRestore(account: ManagedDeletedAccount): void {
  restoreTarget.value = account
  restoreConfirmation.value = ''
  restorePassword.value = ''
  restoreConfirm.value = ''
  error.value = null
  success.value = null
}

function closeRestore(): void {
  restoreTarget.value = undefined
  restoreConfirmation.value = ''
  restorePassword.value = ''
  restoreConfirm.value = ''
}

async function submitRestore(): Promise<void> {
  const target = restoreTarget.value
  if (!target) return
  error.value = null
  success.value = null
  if (restoreConfirmation.value !== target.username) {
    error.value = '请输入完整用户名以确认恢复原身份'
    return
  }
  if (restorePassword.value.length < 8) {
    error.value = '临时密码至少需要 8 个字符'
    return
  }
  if (restorePassword.value !== restoreConfirm.value) {
    error.value = '两次输入的临时密码不一致'
    return
  }
  restoringID.value = target.id
  try {
    const restored = await restoreManagedAccount(target.id, {
      expected_auth_version: target.auth_version,
      temporary_password: restorePassword.value,
    })
    closeRestore()
    deletedAccounts.value = deletedAccounts.value.filter((item) => item.id !== target.id)
    accounts.value = [restored, ...accounts.value.filter((item) => item.id !== restored.id)]
    draftRoles[restored.id] = restored.role
    success.value = `账号 ${restored.username} 已恢复为原 UUID，但仍保持停用。请通过安全渠道交付临时密码，并在确认本人后单独启用。`
  } catch (e) {
    restorePassword.value = ''
    restoreConfirm.value = ''
    if (e instanceof ApiError && e.status === 409) {
      await Promise.all([load(), loadDeleted()])
      error.value = '账号版本已变化，或用户名已被新的身份占用。目录已刷新，系统不会合并两个 UUID。'
    } else {
      error.value = toMessage(e)
    }
  } finally {
    restoringID.value = undefined
  }
}

onMounted(() => {
  void load()
  void loadDeleted()
})
</script>

<template>
  <div class="page accounts-page">
    <header class="page-head accounts-head">
      <div>
        <div class="eyebrow">IDENTITY CONTROL PLANE</div>
        <h1 class="page-title">账号管理</h1>
        <p class="page-subtitle">创建、分级与停启组织身份；每次授权变化都会立即撤销旧登录令牌</p>
      </div>
      <div class="identity-meter" aria-label="当前已加载账户统计">
        <span
          ><strong>{{ accounts.length }}</strong
          >已加载</span
        >
        <span
          ><strong>{{ activeCount }}</strong
          >有效</span
        >
        <span
          ><strong>{{ ownerCount }}</strong
          >所有者</span
        >
      </div>
    </header>

    <div class="accounts-grid">
      <section class="card directory-panel">
        <div class="panel-heading">
          <div>
            <span class="section-index mono">01</span>
            <h2>组织身份目录</h2>
          </div>
          <button class="btn btn-sm" type="button" :disabled="loading" @click="load">刷新</button>
        </div>
        <div v-if="error" class="message error" role="alert">{{ error }}</div>
        <div v-if="loading && !accounts.length" class="loading-state">正在读取账户目录…</div>
        <div v-else-if="!accounts.length" class="empty-state">当前组织暂无可显示账户</div>
        <ol v-else class="account-list" aria-label="组织账户">
          <li v-for="account in accounts" :key="account.id" class="account-row">
            <span class="identity-mark">{{ account.username.slice(0, 1).toUpperCase() }}</span>
            <div class="identity-copy">
              <strong>{{ account.username }}</strong>
              <code>{{ account.id }}</code>
            </div>
            <div class="authorization-control">
              <label :for="`role-${account.id}`">角色</label>
              <select
                :id="`role-${account.id}`"
                v-model="draftRoles[account.id]"
                class="input compact"
              >
                <option v-for="role in roles" :key="role.value" :value="role.value">
                  {{ roleLabels[role.value] }}
                </option>
              </select>
              <button
                class="btn btn-sm apply-role"
                type="button"
                :disabled="updatingID === account.id || draftRoles[account.id] === account.role"
                @click="updateAccount(account, { role: draftRoles[account.id] })"
              >
                应用
              </button>
            </div>
            <div class="account-actions">
              <button
                class="state-button"
                :class="{ inactive: !account.is_active }"
                type="button"
                :disabled="updatingID === account.id"
                @click="updateAccount(account, { is_active: !account.is_active })"
              >
                {{ account.is_active ? '停用' : '启用' }}
              </button>
              <button class="reset-button" type="button" @click="openReset(account)">
                重置密码
              </button>
              <button
                class="reset-button session-button"
                type="button"
                :disabled="revokingSessionsID === account.id"
                @click="revokeSessions(account)"
              >
                {{ revokingSessionsID === account.id ? '撤销中…' : '撤销会话' }}
              </button>
              <button
                v-if="account.mfa_enabled"
                class="reset-button session-button"
                type="button"
                :disabled="resettingMFAID === account.id"
                @click="resetMFA(account)"
              >
                {{ resettingMFAID === account.id ? '重置中…' : '重置 MFA' }}
              </button>
              <button class="delete-button" type="button" @click="openDelete(account)">
                删除账号
              </button>
            </div>
            <div class="account-meta">
              <span class="mono">AUTH v{{ account.auth_version }}</span>
              <span v-if="account.must_change_password" class="must-change">待首次改密</span>
              <span v-if="account.mfa_enabled" class="must-change">MFA 已启用</span>
              <time :datetime="account.created_at" :title="formatDateTime(account.created_at)">
                {{ formatDateTime(account.created_at) }}
              </time>
            </div>
          </li>
        </ol>
        <div v-if="nextBefore && nextBeforeID" class="load-more">
          <button class="btn btn-sm" type="button" :disabled="loadingMore" @click="loadMore">
            {{ loadingMore ? '加载中…' : '加载更早账户' }}
          </button>
        </div>
        <form v-if="resetTarget" class="reset-panel" @submit.prevent="submitReset">
          <div>
            <strong>重置 {{ resetTarget.username }} 的密码</strong>
            <p>请自行设置临时密码，并通过安全的带外渠道交付。账号下次登录只能先修改密码。</p>
          </div>
          <input
            v-model="resetPassword"
            class="input"
            type="password"
            autocomplete="new-password"
            minlength="8"
            maxlength="4096"
            placeholder="临时密码"
            required
          />
          <input
            v-model="resetConfirm"
            class="input"
            type="password"
            autocomplete="new-password"
            minlength="8"
            maxlength="4096"
            placeholder="再次输入临时密码"
            required
          />
          <button class="btn btn-primary" :disabled="resettingID === resetTarget.id">
            确认重置
          </button>
          <button class="btn" type="button" @click="closeReset">取消</button>
        </form>
        <form v-if="deleteTarget" class="delete-panel" @submit.prevent="submitDelete">
          <div>
            <strong>删除 {{ deleteTarget.username }}</strong>
            <p>
              账号将立即无法登录，但历史审计、评论、负责人和通知身份会按 UUID
              保留。此操作不会物理删除证据。
            </p>
          </div>
          <label class="field">
            <span class="label">输入用户名 {{ deleteTarget.username }} 确认</span>
            <input
              v-model="deleteConfirmation"
              class="input"
              autocomplete="off"
              :placeholder="deleteTarget.username"
              required
            />
          </label>
          <button class="btn danger-button" :disabled="deletingID === deleteTarget.id">
            {{ deletingID === deleteTarget.id ? '删除中…' : '确认删除账号' }}
          </button>
          <button class="btn" type="button" @click="closeDelete">取消</button>
        </form>

        <section class="deleted-directory" aria-labelledby="deleted-accounts-title">
          <div class="panel-heading compact">
            <div>
              <span class="section-index mono">RECOVERY</span>
              <h3 id="deleted-accounts-title">已删除身份</h3>
            </div>
            <button
              class="btn btn-sm"
              type="button"
              :disabled="loadingDeleted"
              @click="loadDeleted"
            >
              刷新
            </button>
          </div>
          <p class="guard-note">
            恢复会重新启用原 UUID 的历史关联，但账号仍保持停用，并强制使用新临时密码首次改密。
          </p>
          <div v-if="deletedError" class="message error" role="alert">{{ deletedError }}</div>
          <div v-if="loadingDeleted && !deletedAccounts.length" class="loading-state">
            正在读取已删除身份…
          </div>
          <div v-else-if="!deletedAccounts.length" class="empty-state">没有可恢复的已删除身份</div>
          <ol v-else class="deleted-account-list" aria-label="已删除组织账户">
            <li v-for="account in deletedAccounts" :key="account.id" class="deleted-account-row">
              <div class="identity-copy">
                <strong>{{ account.username }}</strong>
                <code>{{ account.id }}</code>
              </div>
              <span>{{ roleLabels[account.role] }}</span>
              <span class="mono">AUTH v{{ account.auth_version }}</span>
              <time :datetime="account.deleted_at"
                >删除于 {{ formatDateTime(account.deleted_at) }}</time
              >
              <button class="btn btn-sm" type="button" @click="openRestore(account)">
                恢复原身份
              </button>
            </li>
          </ol>
          <div v-if="nextDeletedBefore && nextDeletedBeforeID" class="load-more">
            <button
              class="btn btn-sm"
              type="button"
              :disabled="loadingDeleted"
              @click="loadMoreDeleted"
            >
              {{ loadingDeleted ? '加载中…' : '加载更早删除记录' }}
            </button>
          </div>
        </section>

        <form v-if="restoreTarget" class="restore-panel" @submit.prevent="submitRestore">
          <div>
            <strong>恢复 {{ restoreTarget.username }} 的原身份</strong>
            <p>
              输入完整用户名并设置临时密码。恢复后账号仍为停用状态；请先安全交付密码，再单独启用。
            </p>
          </div>
          <label class="field">
            <span class="label">输入用户名 {{ restoreTarget.username }} 确认</span>
            <input
              v-model="restoreConfirmation"
              class="input"
              autocomplete="off"
              :placeholder="restoreTarget.username"
              required
            />
          </label>
          <input
            v-model="restorePassword"
            class="input"
            type="password"
            autocomplete="new-password"
            minlength="8"
            maxlength="4096"
            placeholder="新临时密码"
            required
          />
          <input
            v-model="restoreConfirm"
            class="input"
            type="password"
            autocomplete="new-password"
            minlength="8"
            maxlength="4096"
            placeholder="再次输入新临时密码"
            required
          />
          <button class="btn btn-primary" :disabled="restoringID === restoreTarget.id">
            {{ restoringID === restoreTarget.id ? '恢复中…' : '恢复为停用账号' }}
          </button>
          <button class="btn" type="button" @click="closeRestore">取消</button>
        </form>
      </section>

      <aside class="card create-panel">
        <div class="panel-heading compact">
          <div>
            <span class="section-index mono">02</span>
            <h2>创建新账号</h2>
          </div>
        </div>
        <p class="guard-note">
          新建账号的初始密码是一次性临时凭据；本人首次登录后必须设置正式密码。
        </p>
        <form class="create-form" @submit.prevent="create">
          <label class="field"
            ><span class="label">用户名</span
            ><input
              v-model="form.username"
              class="input"
              maxlength="4096"
              autocomplete="off"
              required
          /></label>
          <label class="field"
            ><span class="label">初始密码</span>
            <div class="password-input">
              <input
                v-model="form.password"
                class="input"
                :type="revealPassword ? 'text' : 'password'"
                minlength="8"
                maxlength="4096"
                autocomplete="new-password"
                required
              /><button type="button" @click="revealPassword = !revealPassword">
                {{ revealPassword ? '隐藏' : '显示' }}
              </button>
            </div></label
          >
          <label class="field"
            ><span class="label">确认初始密码</span
            ><input
              v-model="form.confirm"
              class="input"
              type="password"
              minlength="8"
              maxlength="4096"
              autocomplete="new-password"
              required
          /></label>
          <fieldset class="role-fieldset">
            <legend class="label">账户角色</legend>
            <label
              v-for="role in roles"
              :key="role.value"
              class="role-option"
              :data-selected="form.role === role.value"
            >
              <input v-model="form.role" type="radio" :value="role.value" />
              <span
                ><strong>{{ role.label }}</strong
                ><small>{{ role.note }}</small></span
              >
            </label>
          </fieldset>
          <div v-if="success" class="message ok" role="status">{{ success }}</div>
          <button class="btn btn-primary create-button" :disabled="creating">
            {{ creating ? '创建中…' : '创建账号' }}
          </button>
        </form>
      </aside>
    </div>
  </div>
</template>

<style scoped>
.accounts-page {
  max-width: 1320px;
}
.accounts-head {
  align-items: end;
  border-bottom: 1px solid var(--c-border);
  padding-bottom: var(--sp-4);
}
.eyebrow {
  color: var(--c-accent);
  font-family: var(--font-mono);
  font-size: var(--fs-xs);
  letter-spacing: 0.14em;
  margin-bottom: var(--sp-1);
}
.identity-meter {
  display: grid;
  grid-template-columns: repeat(3, minmax(72px, 1fr));
  border: 1px solid var(--c-border);
  background: var(--c-surface);
}
.identity-meter span {
  padding: 10px 14px;
  color: var(--c-text-faint);
  font-size: var(--fs-xs);
  border-left: 1px solid var(--c-border);
}
.identity-meter span:first-child {
  border-left: 0;
}
.identity-meter strong {
  display: block;
  color: var(--c-text);
  font: 700 20px/1 var(--font-mono);
  margin-bottom: 4px;
}
.accounts-grid {
  display: grid;
  grid-template-columns: minmax(0, 1.55fr) minmax(340px, 0.65fr);
  gap: var(--sp-5);
  margin-top: var(--sp-5);
  align-items: start;
}
.directory-panel,
.create-panel {
  overflow: hidden;
}
.panel-heading {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: var(--sp-4);
  border-bottom: 1px solid var(--c-border);
  background: linear-gradient(90deg, var(--c-surface-2), transparent);
}
.panel-heading.compact {
  justify-content: flex-start;
}
.panel-heading > div {
  display: flex;
  gap: var(--sp-3);
  align-items: baseline;
}
.panel-heading h2 {
  font-size: var(--fs-lg);
}
.section-index {
  color: var(--c-accent);
}
.account-list {
  list-style: none;
  margin: 0;
  padding: 0;
}
.account-row {
  display: grid;
  grid-template-columns: 38px minmax(155px, 1fr) minmax(230px, 0.9fr) 96px 142px;
  gap: var(--sp-3);
  align-items: center;
  padding: 14px var(--sp-4);
  border-bottom: 1px solid var(--c-border);
}
.account-row:hover {
  background: var(--c-surface-2);
}
.identity-mark {
  width: 34px;
  height: 34px;
  display: grid;
  place-items: center;
  border: 1px solid var(--c-border-strong);
  background: var(--c-accent-soft);
  color: var(--c-accent);
  font-weight: 800;
}
.identity-copy strong,
.identity-copy code {
  display: block;
}
.identity-copy code {
  color: var(--c-text-faint);
  font-size: 10px;
  margin-top: 4px;
}
.authorization-control {
  display: grid;
  grid-template-columns: auto minmax(112px, 1fr) auto;
  gap: 6px;
  align-items: center;
}
.authorization-control label {
  color: var(--c-text-faint);
  font-size: 10px;
  text-transform: uppercase;
}
.input.compact {
  min-height: 32px;
  padding: 5px 8px;
}
.apply-role {
  min-height: 32px;
}
.state-button {
  min-height: 32px;
  border: 1px solid color-mix(in srgb, var(--c-danger) 55%, var(--c-border));
  background: color-mix(in srgb, var(--c-danger) 8%, transparent);
  color: var(--c-danger);
  cursor: pointer;
  font-size: var(--fs-xs);
}
.state-button.inactive {
  border-color: color-mix(in srgb, var(--c-online) 55%, var(--c-border));
  background: color-mix(in srgb, var(--c-online) 8%, transparent);
  color: var(--c-online);
}
.state-button:disabled {
  cursor: wait;
  opacity: 0.55;
}
.account-actions {
  display: grid;
  gap: 5px;
}
.reset-button {
  border: 0;
  background: transparent;
  color: var(--c-accent);
  cursor: pointer;
  font-size: 10px;
}
.delete-button {
  border: 0;
  background: transparent;
  color: var(--c-danger);
  cursor: pointer;
  font-size: 10px;
}
.must-change {
  color: var(--c-warning) !important;
}
.reset-panel {
  display: grid;
  grid-template-columns: minmax(220px, 1fr) minmax(150px, 0.7fr) minmax(150px, 0.7fr) auto auto;
  gap: var(--sp-2);
  align-items: center;
  padding: var(--sp-4);
  border-top: 1px solid var(--c-border);
  background: color-mix(in srgb, var(--c-accent) 6%, var(--c-surface));
}
.reset-panel p {
  margin-top: 4px;
  color: var(--c-text-muted);
  font-size: var(--fs-xs);
}
.delete-panel {
  display: grid;
  grid-template-columns: minmax(260px, 1fr) minmax(210px, 0.7fr) auto auto;
  gap: var(--sp-3);
  align-items: end;
  padding: var(--sp-4);
  border-top: 1px solid color-mix(in srgb, var(--c-danger) 55%, var(--c-border));
  background: color-mix(in srgb, var(--c-danger) 7%, var(--c-surface));
}
.delete-panel p {
  margin-top: 4px;
  color: var(--c-text-muted);
  font-size: var(--fs-xs);
  line-height: 1.55;
}
.deleted-directory {
  border-top: 1px solid var(--c-border);
  padding-top: var(--sp-4);
}
.deleted-directory .panel-heading,
.deleted-directory .guard-note {
  padding-inline: var(--sp-5);
}
.deleted-directory h3 {
  font-size: var(--fs-md);
}
.deleted-account-list {
  list-style: none;
  margin: 0;
  padding: 0;
}
.deleted-account-row {
  display: grid;
  grid-template-columns: minmax(220px, 1.4fr) minmax(100px, 0.5fr) auto minmax(190px, 0.8fr) auto;
  gap: var(--sp-3);
  align-items: center;
  padding: var(--sp-3) var(--sp-5);
  border-top: 1px solid color-mix(in srgb, var(--c-border) 70%, transparent);
  color: var(--c-text-muted);
  font-size: var(--fs-xs);
}
.restore-panel {
  display: grid;
  grid-template-columns:
    minmax(260px, 1fr) minmax(180px, 0.7fr) minmax(150px, 0.6fr) minmax(150px, 0.6fr)
    auto auto;
  gap: var(--sp-3);
  align-items: end;
  padding: var(--sp-4);
  border-top: 1px solid color-mix(in srgb, var(--c-warning) 55%, var(--c-border));
  background: color-mix(in srgb, var(--c-warning) 6%, var(--c-surface));
}
.restore-panel p {
  margin-top: 4px;
  color: var(--c-text-muted);
  font-size: var(--fs-xs);
  line-height: 1.55;
}
.danger-button {
  border-color: color-mix(in srgb, var(--c-danger) 65%, var(--c-border));
  background: color-mix(in srgb, var(--c-danger) 16%, var(--c-surface));
  color: var(--c-danger);
}
.account-meta span,
.account-meta time {
  display: block;
  color: var(--c-text-faint);
  font-size: 10px;
}
.account-meta time {
  margin-top: 4px;
}
.guard-note {
  margin: var(--sp-4);
  padding: var(--sp-3);
  border-left: 2px solid var(--c-warning);
  background: color-mix(in srgb, var(--c-warning) 8%, transparent);
  color: var(--c-text-muted);
  line-height: 1.6;
  font-size: var(--fs-sm);
}
.create-form {
  display: grid;
  gap: var(--sp-4);
  padding: 0 var(--sp-4) var(--sp-4);
}
.field .label,
.role-fieldset .label {
  display: block;
  margin-bottom: var(--sp-2);
}
.password-input {
  position: relative;
}
.password-input .input {
  padding-right: 56px;
}
.password-input button {
  position: absolute;
  right: 10px;
  top: 50%;
  transform: translateY(-50%);
  border: 0;
  background: transparent;
  color: var(--c-accent);
  cursor: pointer;
}
.role-fieldset {
  border: 0;
  padding: 0;
  margin: 0;
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: var(--sp-2);
}
.role-fieldset legend {
  grid-column: 1/-1;
}
.role-option {
  display: flex;
  gap: var(--sp-2);
  padding: 10px;
  border: 1px solid var(--c-border);
  background: var(--c-surface-2);
  cursor: pointer;
}
.role-option[data-selected='true'] {
  border-color: var(--c-accent);
  box-shadow: inset 0 -2px var(--c-accent);
}
.role-option input {
  margin-top: 3px;
  accent-color: var(--c-accent);
}
.role-option strong,
.role-option small {
  display: block;
}
.role-option small {
  color: var(--c-text-faint);
  font-size: 10px;
  margin-top: 3px;
  line-height: 1.35;
}
.message {
  padding: var(--sp-3);
  border: 1px solid var(--c-border);
}
.message.error {
  color: var(--c-danger);
  background: var(--c-critical-soft);
}
.message.ok {
  color: var(--c-success);
  background: var(--c-online-soft);
}
.create-button {
  width: 100%;
}
.loading-state,
.empty-state,
.load-more {
  padding: var(--sp-5);
  text-align: center;
  color: var(--c-text-faint);
}
@media (max-width: 1050px) {
  .accounts-grid {
    grid-template-columns: 1fr;
  }
  .reset-panel,
  .delete-panel,
  .restore-panel,
  .deleted-account-row {
    grid-template-columns: 1fr;
    align-items: stretch;
  }
}
@media (max-width: 720px) {
  .accounts-head {
    align-items: stretch;
    flex-direction: column;
  }
  .account-row {
    grid-template-columns: 38px 1fr auto;
  }
  .account-row .state-button,
  .account-meta {
    display: none;
  }
  .identity-meter {
    width: 100%;
  }
}
@media (max-width: 480px) {
  .role-fieldset {
    grid-template-columns: 1fr;
  }
  .identity-copy code {
    display: none;
  }
}
</style>
