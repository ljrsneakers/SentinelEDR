import { describe, it, expect, vi, beforeEach } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import LoginView from './LoginView.vue'
import { ApiError } from '@/api'

// The view drives the auth store's login action and the router; both are mocked.
// ApiError stays the real class so the view's `e instanceof ApiError` branch is
// exercised for real (the spec throws genuine ApiError instances).
const { loginMock, replaceMock, ensureRestoredMock, authStore } = vi.hoisted(() => {
  const loginMock = vi.fn()
  const ensureRestoredMock = vi.fn()
  return {
    loginMock,
    replaceMock: vi.fn(),
    ensureRestoredMock,
    authStore: {
      login: loginMock,
      ensureRestored: ensureRestoredMock,
      restoreUnavailable: false,
      mustChangePassword: false,
    },
  }
})

let routeQuery: Record<string, unknown> = {}
vi.mock('vue-router', async (importOriginal) => {
  const actual = await importOriginal<typeof import('vue-router')>()
  return {
    ...actual,
    useRoute: () => ({ query: routeQuery }),
    useRouter: () => ({ replace: replaceMock }),
  }
})
vi.mock('@/stores/auth', () => ({ useAuthStore: () => authStore }))

function mountLogin() {
  return mount(LoginView)
}

async function fill(
  w: ReturnType<typeof mountLogin>,
  username: string,
  password: string,
): Promise<void> {
  await w.find('#username').setValue(username)
  await w.find('#password').setValue(password)
}

async function submitForm(w: ReturnType<typeof mountLogin>): Promise<void> {
  await w.find('form').trigger('submit')
  await flushPromises()
}

describe('LoginView', () => {
  beforeEach(() => {
    routeQuery = {}
    loginMock.mockReset()
    loginMock.mockResolvedValue(undefined)
    ensureRestoredMock.mockReset()
    authStore.restoreUnavailable = false
    authStore.mustChangePassword = false
    replaceMock.mockReset()
  })

  it('空输入校验：用户名去空白后为空或密码为空时不触达后端', async () => {
    const w = mountLogin()

    // Whitespace-only username → trimmed empty → blocked.
    await fill(w, '   ', '')
    await submitForm(w)
    expect(w.find('.login-error').text()).toBe('请输入用户名与密码')
    expect(loginMock).not.toHaveBeenCalled()
    expect(replaceMock).not.toHaveBeenCalled()

    // Username present but empty password → still blocked.
    await fill(w, 'admin', '')
    await submitForm(w)
    expect(w.find('.login-error').text()).toBe('请输入用户名与密码')
    expect(loginMock).not.toHaveBeenCalled()
  })

  it('成功登录：去空白后提交凭据，空组织传 undefined，默认跳转 /', async () => {
    const w = mountLogin()
    await fill(w, '  admin  ', 'pw')
    await submitForm(w)

    // Username trimmed; org left blank → omitted (undefined), not an empty string.
    expect(loginMock).toHaveBeenCalledWith({
      username: 'admin',
      password: 'pw',
      org: undefined,
      mfa_code: undefined,
    })
    expect(replaceMock).toHaveBeenCalledWith('/')
  })

  it('改密回跳显示明确成功提示', () => {
    routeQuery = { changed: '1' }
    const w = mountLogin()
    expect(w.get('.login-success').text()).toContain('密码已修改')
  })

  it('会话撤销回跳区分完成与完成未知，并始终要求重新登录', () => {
    routeQuery = { sessions_revoked: '1' }
    let w = mountLogin()
    expect(w.get('.login-success').text()).toContain('全部既有登录会话已撤销')
    w.unmount()

    routeQuery = { sessions_unknown: '1' }
    w = mountLogin()
    expect(w.get('.login-success').text()).toContain('结果未知')
  })

  it('指定组织登录：展开组织字段并去空白透传 org', async () => {
    const w = mountLogin()
    // Org field is hidden until the toggle reveals it.
    await w.find('.login-org-toggle').trigger('click')
    await fill(w, 'admin', 'pw')
    await w.find('#org').setValue('  org-9  ')
    await submitForm(w)

    expect(loginMock).toHaveBeenCalledWith({
      username: 'admin',
      password: 'pw',
      org: 'org-9',
      mfa_code: undefined,
    })
  })

  it('回跳合法内部路径：?redirect=/servers/abc 登录后 replace 到该路径', async () => {
    routeQuery = { redirect: '/servers/abc' }
    const w = mountLogin()
    await fill(w, 'admin', 'pw')
    await submitForm(w)

    expect(replaceMock).toHaveBeenCalledWith('/servers/abc')
  })

  it('回跳防开放重定向：非 / 开头的外部地址回退到 /', async () => {
    // Only same-app absolute paths (startsWith '/') are honored; an external URL
    // is rejected in favor of the dashboard.
    routeQuery = { redirect: 'https://evil.example/steal' }
    const w = mountLogin()
    await fill(w, 'admin', 'pw')
    await submitForm(w)

    expect(replaceMock).toHaveBeenCalledWith('/')
  })

  it('回跳防开放重定向：协议相对地址 //host 回退到 /', async () => {
    // "//evil.example" is a protocol-relative URL the browser resolves to a
    // foreign origin; the single-leading-slash guard must reject it, not only
    // fully-qualified http(s):// URLs.
    routeQuery = { redirect: '//evil.example/steal' }
    const w = mountLogin()
    await fill(w, 'admin', 'pw')
    await submitForm(w)

    expect(replaceMock).toHaveBeenCalledWith('/')
  })

  it('回跳防开放重定向：反斜杠诱骗地址 /\\host 回退到 /', async () => {
    // Browsers normalize "\" to "/" in URLs, so "/\evil.example" is protocol-
    // relative in effect and must also fall back to the dashboard.
    routeQuery = { redirect: '/\\evil.example/steal' }
    const w = mountLogin()
    await fill(w, 'admin', 'pw')
    await submitForm(w)

    expect(replaceMock).toHaveBeenCalledWith('/')
  })

  it('回跳非字符串(数组)时回退到 /', async () => {
    // Repeated query params arrive as string[]; typeof !== 'string' → fallback.
    routeQuery = { redirect: ['/a', '/b'] }
    const w = mountLogin()
    await fill(w, 'admin', 'pw')
    await submitForm(w)

    expect(replaceMock).toHaveBeenCalledWith('/')
  })

  it('401：统一错误文案，不区分未知用户/错误密码，不跳转', async () => {
    // The server returns a generic message; the UI shows its own unified copy so
    // no user-enumeration signal leaks either way.
    loginMock.mockRejectedValue(new ApiError(401, 'invalid credentials', null))
    const w = mountLogin()
    await fill(w, 'admin', 'wrong')
    await submitForm(w)

    expect(w.find('.login-error').text()).toBe('用户名或密码错误')
    expect(replaceMock).not.toHaveBeenCalled()
  })

  it('428：保留口令并提示输入第二因子，随后一并提交', async () => {
    loginMock.mockRejectedValueOnce(new ApiError(428, 'multi-factor authentication required', null))
    const w = mountLogin()
    await fill(w, 'admin', 'pw')
    await submitForm(w)
    expect(w.find('#mfa-code').exists()).toBe(true)
    expect(w.get('.login-error').text()).toContain('身份验证器')
    expect(w.get<HTMLInputElement>('#password').element.value).toBe('pw')

    loginMock.mockResolvedValueOnce(undefined)
    await w.get('#mfa-code').setValue('123456')
    await submitForm(w)
    expect(loginMock).toHaveBeenLastCalledWith({
      username: 'admin',
      password: 'pw',
      org: undefined,
      mfa_code: '123456',
    })
  })

  it('非 401 的 ApiError：原样透出服务端文案', async () => {
    loginMock.mockRejectedValue(new ApiError(429, '请求过于频繁,请稍后再试', null))
    const w = mountLogin()
    await fill(w, 'admin', 'pw')
    await submitForm(w)

    expect(w.find('.login-error').text()).toBe('请求过于频繁,请稍后再试')
  })

  it('非 ApiError(网络失败)：兜底连接错误文案', async () => {
    loginMock.mockRejectedValue(new Error('network down'))
    const w = mountLogin()
    await fill(w, 'admin', 'pw')
    await submitForm(w)

    expect(w.find('.login-error').text()).toContain('无法连接到服务端')
  })

  it('提交中：按钮显示登录中并禁用输入，结束后复位', async () => {
    // Hold the login promise open to observe the in-flight state.
    let resolveLogin!: () => void
    loginMock.mockReturnValue(
      new Promise<void>((res) => {
        resolveLogin = () => res()
      }),
    )
    const w = mountLogin()
    await fill(w, 'admin', 'pw')
    await w.find('form').trigger('submit')
    await w.vm.$nextTick()

    // Mid-flight: button relabeled + disabled, inputs disabled.
    const btn = w.find('.login-submit')
    expect(btn.text()).toBe('登录中…')
    expect(btn.attributes('disabled')).toBeDefined()
    expect(w.find('#username').attributes('disabled')).toBeDefined()

    resolveLogin()
    await flushPromises()

    // Settled: control restored.
    expect(w.find('.login-submit').text()).toBe('登录')
    expect(w.find('#username').attributes('disabled')).toBeUndefined()
  })

  it('组织选项开关：切换显隐并同步按钮文案', async () => {
    const w = mountLogin()
    expect(w.find('#org').exists()).toBe(false)

    const toggle = w.find('.login-org-toggle')
    await toggle.trigger('click')
    expect(w.find('#org').exists()).toBe(true)
    expect(toggle.text()).toBe('隐藏组织选项')

    await toggle.trigger('click')
    expect(w.find('#org').exists()).toBe(false)
    expect(toggle.text()).toBe('指定组织登录')
  })

  // ---- M4.508a D-44 ②⑤ ----

  it('M4.508a② 会话恢复暂时失败:提示已保留凭据并可重试恢复到原目标', async () => {
    authStore.restoreUnavailable = true
    routeQuery = { redirect: '/findings' }
    ensureRestoredMock.mockImplementationOnce(async () => {
      authStore.restoreUnavailable = false
      return true
    })
    const w = mountLogin()
    expect(w.text()).toContain('暂时无法恢复登录会话')
    await w.find('.restore-notice button').trigger('click')
    await flushPromises()
    expect(ensureRestoredMock).toHaveBeenCalledTimes(1)
    expect(replaceMock).toHaveBeenCalledWith('/findings')
    expect(loginMock).not.toHaveBeenCalled()
  })

  it('M4.508a② 重试恢复仍暂时失败时保持提示且不跳转', async () => {
    authStore.restoreUnavailable = true
    ensureRestoredMock.mockResolvedValueOnce(false)
    const w = mountLogin()
    await w.find('.restore-notice button').trigger('click')
    await flushPromises()
    expect(replaceMock).not.toHaveBeenCalled()
    expect(w.find('.restore-notice').exists()).toBe(true)
  })

  it('M4.508a⑤ MFA 确认结果未知时在登录页给出明确指引', () => {
    routeQuery = { mfa_unknown: '1' }
    const w = mountLogin()
    expect(w.text()).toContain('双重验证确认结果未确认')
    expect(w.text()).toContain('重新生成恢复码')
  })

  it('当前访问会话撤销后显示对应提示', () => {
    routeQuery = { session_revoked: '1' }
    const w = mountLogin()
    expect(w.text()).toContain('当前访问会话已撤销')
  })
})
