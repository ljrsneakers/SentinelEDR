<script setup lang="ts">
// Login screen (blank layout). Posts credentials via the auth store, then
// redirects to the originally-requested route (?redirect=) or the dashboard.
// All auth failures surface as the server's unified "invalid credentials"
// message — the UI never distinguishes unknown-user from bad-password.
import { computed, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useAuthStore } from '@/stores/auth'
import { ApiError } from '@/api'

const route = useRoute()
const router = useRouter()
const auth = useAuthStore()

const username = ref('')
const password = ref('')
const org = ref('')
const mfaCode = ref('')
const mfaRequired = ref(false)
const showOrg = ref(false)
const error = ref<string | null>(null)
const submitting = ref(false)
const passwordChanged = computed(() => route.query.changed === '1')
const sessionsRevoked = computed(() => route.query.sessions_revoked === '1')
const sessionsUnknown = computed(() => route.query.sessions_unknown === '1')
const sessionRevoked = computed(() => route.query.session_revoked === '1')
const mfaUnknown = computed(() => route.query.mfa_unknown === '1')
// A hard refresh whose cookie-based restore failed only transiently keeps the CSRF
// proof; offer an explicit retry instead of silently forcing a new sign-in.
const restoreUnavailable = computed(() => auth.restoreUnavailable === true)
const restoring = ref(false)

// Only honor same-origin absolute paths. A single leading slash is required,
// but "//host" (protocol-relative) and "/\host" (backslash-tricked, browsers
// treat "\" as "/") both resolve to a foreign origin, so reject them too —
// startsWith('/') alone would let an attacker craft an open redirect.
function redirectTarget(): string {
  const redirect = route.query.redirect
  return typeof redirect === 'string' &&
    redirect.startsWith('/') &&
    !redirect.startsWith('//') &&
    !redirect.startsWith('/\\')
    ? redirect
    : '/'
}

async function retryRestore(): Promise<void> {
  if (restoring.value) return
  restoring.value = true
  error.value = null
  try {
    if (await auth.ensureRestored()) {
      await router.replace(auth.mustChangePassword ? { name: 'change-password' } : redirectTarget())
    } else if (!auth.restoreUnavailable) {
      error.value = '登录会话已失效，请重新登录'
    }
  } finally {
    restoring.value = false
  }
}

async function submit() {
  error.value = null
  if (!username.value.trim() || !password.value) {
    error.value = '请输入用户名与密码'
    return
  }
  submitting.value = true
  try {
    await auth.login({
      username: username.value.trim(),
      password: password.value,
      org: org.value.trim() || undefined,
      mfa_code: mfaCode.value.trim() || undefined,
    })
    if (auth.mustChangePassword) {
      await router.replace({ name: 'change-password' })
      return
    }
    await router.replace(redirectTarget())
  } catch (e) {
    if (e instanceof ApiError && e.status === 428) {
      mfaRequired.value = true
      error.value = '请输入身份验证器验证码或一次性恢复码'
    } else if (e instanceof ApiError && e.status === 401) {
      error.value = mfaRequired.value ? '验证码或恢复码错误' : '用户名或密码错误'
    } else if (e instanceof ApiError) {
      error.value = e.message
    } else {
      error.value = '无法连接到服务端,请稍后重试'
    }
  } finally {
    submitting.value = false
  }
}
</script>

<template>
  <div class="login">
    <form class="login-card card" @submit.prevent="submit">
      <div class="login-brand">
        <span class="login-mark" aria-hidden="true">
          <svg viewBox="0 0 24 24" width="30" height="30">
            <path
              fill="none"
              stroke="currentColor"
              stroke-width="2"
              stroke-linejoin="round"
              d="M12 2 4 5v6c0 5 3.4 8.9 8 10 4.6-1.1 8-5 8-10V5l-8-3Z"
            />
            <path fill="none" stroke="currentColor" stroke-width="2" d="m8.5 12 2.5 2.5 4.5-5" />
          </svg>
        </span>
        <div>
          <div class="login-title">SentinelEDR</div>
          <div class="login-sub faint">服务器安全监测控制台</div>
        </div>
      </div>

      <p v-if="passwordChanged" class="login-success" role="status">
        密码已修改，请使用新密码重新登录
      </p>
      <p v-else-if="sessionsRevoked" class="login-success" role="status">
        全部既有登录会话已撤销，请重新登录
      </p>
      <p v-else-if="sessionsUnknown" class="login-success" role="status">
        撤销请求结果未知，本地会话已安全清除；请重新登录确认
      </p>
      <p v-else-if="sessionRevoked" class="login-success" role="status">
        当前访问会话已撤销，请重新登录
      </p>
      <p v-else-if="mfaUnknown" class="login-notice" role="status">
        双重验证确认结果未确认，当前会话已失效。请重新登录：若登录要求验证码，说明双重验证已启用但本次恢复码未送达，请登录后立即在设置页用身份验证器重新生成恢复码；否则请重新开始设置。
      </p>

      <div v-if="restoreUnavailable" class="login-notice restore-notice" role="status">
        <span
          >暂时无法恢复登录会话（服务端不可用或网络中断）。会话凭据已保留，可稍后重试恢复，或直接重新登录。</span
        >
        <button
          class="btn btn-sm"
          type="button"
          :disabled="restoring || submitting"
          @click="retryRestore"
        >
          {{ restoring ? '恢复中…' : '重试恢复会话' }}
        </button>
      </div>

      <div class="field">
        <label class="label" for="username">用户名</label>
        <input
          id="username"
          v-model="username"
          class="input"
          type="text"
          autocomplete="username"
          placeholder="admin"
          :disabled="submitting"
        />
      </div>

      <div v-if="mfaRequired || mfaCode" class="field">
        <label class="label" for="mfa-code">双重验证</label>
        <input
          id="mfa-code"
          v-model="mfaCode"
          class="input mono"
          type="text"
          autocomplete="one-time-code"
          maxlength="64"
          placeholder="6 位验证码或恢复码"
          :disabled="submitting"
        />
        <span class="faint mfa-hint">恢复码每个只能使用一次</span>
      </div>

      <div class="field">
        <label class="label" for="password">密码</label>
        <input
          id="password"
          v-model="password"
          class="input"
          type="password"
          autocomplete="current-password"
          placeholder="••••••••"
          :disabled="submitting"
        />
      </div>

      <div v-if="showOrg" class="field">
        <label class="label" for="org">组织 ID（可选）</label>
        <input
          id="org"
          v-model="org"
          class="input mono"
          type="text"
          placeholder="留空使用默认组织"
          :disabled="submitting"
        />
      </div>

      <p v-if="error" class="login-error" role="alert">{{ error }}</p>

      <button class="btn btn-primary login-submit" type="submit" :disabled="submitting">
        {{ submitting ? '登录中…' : '登录' }}
      </button>

      <button
        class="btn btn-ghost btn-sm login-org-toggle"
        type="button"
        @click="showOrg = !showOrg"
      >
        {{ showOrg ? '隐藏组织选项' : '指定组织登录' }}
      </button>
    </form>

    <p class="login-foot faint">仅授权用户访问 · 所有操作均被审计</p>
  </div>
</template>

<style scoped>
.login {
  min-height: 100vh;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: var(--sp-4);
  padding: var(--sp-5);
  background:
    radial-gradient(1200px 600px at 50% -10%, rgba(56, 189, 248, 0.08), transparent 60%),
    var(--c-bg);
}
.login-card {
  width: 100%;
  max-width: 380px;
  padding: var(--sp-6);
  display: flex;
  flex-direction: column;
  gap: var(--sp-4);
  box-shadow: var(--shadow-lg);
}
.login-brand {
  display: flex;
  align-items: center;
  gap: var(--sp-3);
  margin-bottom: var(--sp-2);
  color: var(--c-accent);
}
.login-title {
  font-size: var(--fs-xl);
  font-weight: 700;
  color: var(--c-text);
}
.login-sub {
  font-size: var(--fs-sm);
}
.field {
  display: flex;
  flex-direction: column;
}
.login-error {
  margin: 0;
  color: var(--c-danger);
  font-size: var(--fs-sm);
  background: var(--c-critical-soft);
  border: 1px solid var(--c-critical);
  border-radius: var(--r-md);
  padding: var(--sp-2) var(--sp-3);
}
.login-success {
  margin: 0;
  color: var(--c-success);
  font-size: var(--fs-sm);
  background: var(--c-online-soft);
  border: 1px solid var(--c-online);
  border-radius: var(--r-md);
  padding: var(--sp-2) var(--sp-3);
}
.login-notice {
  margin: 0;
  color: var(--c-text);
  font-size: var(--fs-sm);
  line-height: 1.6;
  background: var(--c-high-soft);
  border: 1px solid var(--c-high);
  border-radius: var(--r-md);
  padding: var(--sp-2) var(--sp-3);
}
.restore-notice {
  display: grid;
  gap: var(--sp-2);
  justify-items: start;
}
.login-submit {
  margin-top: var(--sp-2);
  height: 38px;
}
.login-org-toggle {
  align-self: center;
}
.login-foot {
  font-size: var(--fs-xs);
}
.mfa-hint {
  margin-top: 6px;
  font-size: var(--fs-xs);
}
</style>
