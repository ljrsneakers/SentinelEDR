<script setup lang="ts">
import { ref } from 'vue'
import { useRouter } from 'vue-router'
import { ApiError, changeOwnPassword, isCurrentCredentialRejection } from '@/api'
import { useAuthStore } from '@/stores/auth'

const auth = useAuthStore()
const router = useRouter()
const currentPassword = ref('')
const newPassword = ref('')
const confirmPassword = ref('')
const submitting = ref(false)
const error = ref<string | null>(null)

async function submit(): Promise<void> {
  error.value = null
  if (currentPassword.value.length < 8 || newPassword.value.length < 8) {
    error.value = '临时密码和新密码都至少需要 8 个字符'
    return
  }
  if (newPassword.value !== confirmPassword.value) {
    error.value = '两次输入的新密码不一致'
    return
  }
  if (newPassword.value === currentPassword.value) {
    error.value = '新密码不能与临时密码相同'
    return
  }
  submitting.value = true
  try {
    await changeOwnPassword({
      current_password: currentPassword.value,
      new_password: newPassword.value,
    })
    currentPassword.value = ''
    newPassword.value = ''
    confirmPassword.value = ''
    auth.logout()
    await router.replace({ name: 'login', query: { changed: '1' } })
  } catch (cause) {
    // 422 means the temporary password was wrong while this purpose-limited session is
    // still valid: show it in the form without refreshing or dropping the session.
    if (isCurrentCredentialRejection(cause)) error.value = '临时密码错误'
    else error.value = cause instanceof ApiError ? cause.message : '密码修改失败，请稍后重试'
  } finally {
    submitting.value = false
  }
}
</script>

<template>
  <main class="password-gate">
    <form class="password-card card" @submit.prevent="submit">
      <div class="gate-label mono">FIRST SIGN-IN CONTROL</div>
      <h1>设置你的正式密码</h1>
      <p>当前会话只能完成这一步。临时密码验证成功后会立即失效，随后请使用新密码重新登录。</p>
      <label class="field">
        <span class="label">临时密码</span>
        <input
          v-model="currentPassword"
          class="input"
          type="password"
          autocomplete="current-password"
          maxlength="4096"
          :disabled="submitting"
          required
        />
      </label>
      <label class="field">
        <span class="label">新密码</span>
        <input
          v-model="newPassword"
          class="input"
          type="password"
          autocomplete="new-password"
          minlength="8"
          maxlength="4096"
          :disabled="submitting"
          required
        />
      </label>
      <label class="field">
        <span class="label">确认新密码</span>
        <input
          v-model="confirmPassword"
          class="input"
          type="password"
          autocomplete="new-password"
          minlength="8"
          maxlength="4096"
          :disabled="submitting"
          required
        />
      </label>
      <div v-if="error" class="gate-error" role="alert">{{ error }}</div>
      <button class="btn btn-primary" :disabled="submitting">
        {{ submitting ? '正在更新…' : '更新密码并重新登录' }}
      </button>
    </form>
  </main>
</template>

<style scoped>
.password-gate {
  min-height: 100vh;
  display: grid;
  place-items: center;
  padding: var(--sp-5);
  background:
    linear-gradient(135deg, color-mix(in srgb, var(--c-accent) 8%, transparent), transparent 55%),
    var(--c-bg);
}
.password-card {
  width: min(460px, 100%);
  display: grid;
  gap: var(--sp-4);
  padding: clamp(24px, 5vw, 42px);
  border-top: 3px solid var(--c-accent);
}
.password-card h1 {
  font-size: clamp(26px, 5vw, 38px);
  line-height: 1.1;
}
.password-card p {
  color: var(--c-text-muted);
  line-height: 1.7;
}
.gate-label {
  color: var(--c-accent);
  font-size: var(--fs-xs);
  letter-spacing: 0.14em;
}
.gate-error {
  padding: var(--sp-3);
  border: 1px solid color-mix(in srgb, var(--c-danger) 50%, var(--c-border));
  background: var(--c-critical-soft);
  color: var(--c-danger);
}
</style>
