import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { setActivePinia, createPinia } from 'pinia'
import { useAuthStore, wireAuthClient } from './auth'
import {
  ApiError,
  login,
  configureClient,
  logoutBrowserSession,
  refreshBrowserSession,
  TOKEN_KEY,
} from '@/api'
import type { LoginResponse } from '@/api'

// Partial-mock the API barrel: stub the network login and the client-wiring hook,
// keep TOKEN_KEY real ('sedr.token') so the persistence keys match production.
vi.mock('@/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/api')>()
  return {
    ...actual,
    login: vi.fn(),
    configureClient: vi.fn(),
    refreshBrowserSession: vi.fn(),
    logoutBrowserSession: vi.fn(),
  }
})

const loginMock = vi.mocked(login)
const configureClientMock = vi.mocked(configureClient)
const refreshMock = vi.mocked(refreshBrowserSession)
const logoutMock = vi.mocked(logoutBrowserSession)

// The store's persistence sibling key (private in the module; mirrored here so
// tests can seed/inspect a cold-load restore).
const SESSION_KEY = 'sedr.session'
const CSRF_KEY = 'sedr.csrf'

function resp(over: Partial<LoginResponse> = {}): LoginResponse {
  return {
    token: 'jwt-abc',
    expires_at: '2999-01-01T00:00:00Z',
    role: 'analyst',
    must_change_password: false,
    session_id: '33333333-3333-4333-8333-333333333333',
    csrf_token: 'csrf-proof',
    ...over,
  }
}

describe('auth store', () => {
  beforeEach(() => {
    // Fresh pinia + clean storage per test. loadSession() reads localStorage at
    // store-creation time, so restore tests must seed BEFORE useAuthStore().
    setActivePinia(createPinia())
    localStorage.clear()
    loginMock.mockReset()
    configureClientMock.mockReset()
    refreshMock.mockReset()
    logoutMock.mockReset()
  })

  afterEach(() => {
    vi.restoreAllMocks()
  })

  // ---- cold-load restore (loadSession) ----

  it('冷启动无持久化会话:状态清空且未认证', () => {
    const s = useAuthStore()
    expect(s.token).toBeNull()
    expect(s.role).toBe('')
    expect(s.username).toBe('')
    expect(s.expiresAt).toBeNull()
    expect(s.isAuthenticated).toBe(false)
  })

  it('冷启动删除旧版持久 token，仅恢复非敏感会话元信息', () => {
    localStorage.setItem(TOKEN_KEY, 'jwt-restored')
    localStorage.setItem(
      SESSION_KEY,
      JSON.stringify({ role: 'admin', username: 'alice', expiresAt: '2999-01-01T00:00:00Z' }),
    )
    const s = useAuthStore()

    expect(s.token).toBeNull()
    expect(localStorage.getItem(TOKEN_KEY)).toBeNull()
    expect(s.role).toBe('admin')
    expect(s.username).toBe('alice')
    expect(s.expiresAt).toBe('2999-01-01T00:00:00Z')
    expect(s.isAuthenticated).toBe(false)
  })

  it('冷启动元信息损坏:删除旧 token 且角色/用户名安全回退为空,不抛错', () => {
    // A corrupt SESSION_KEY must not brick the boot: JSON.parse throws → meta null
    // → empty defaults, while the raw token still restores.
    localStorage.setItem(TOKEN_KEY, 'jwt-restored')
    localStorage.setItem(SESSION_KEY, '{not valid json')
    const s = useAuthStore()

    expect(s.token).toBeNull()
    expect(s.role).toBe('')
    expect(s.username).toBe('')
    expect(s.expiresAt).toBeNull()
  })

  // ---- isAuthenticated getter (token presence + best-effort expiry) ----

  it('isAuthenticated:无 token 恒为 false', () => {
    const s = useAuthStore()
    s.token = null
    s.expiresAt = '2999-01-01T00:00:00Z' // future expiry is irrelevant without a token
    expect(s.isAuthenticated).toBe(false)
  })

  it('isAuthenticated:持 token 但无到期时间视为有效', () => {
    const s = useAuthStore()
    s.token = 'jwt'
    s.expiresAt = null
    expect(s.isAuthenticated).toBe(true)
  })

  it('isAuthenticated:未来到期有效、过去到期失效', () => {
    const s = useAuthStore()
    s.token = 'jwt'
    s.expiresAt = '2999-01-01T00:00:00Z'
    expect(s.isAuthenticated).toBe(true)
    s.expiresAt = '2000-01-01T00:00:00Z'
    expect(s.isAuthenticated).toBe(false)
  })

  it('isAuthenticated:到期时间无法解析时不误锁,交由服务端裁决', () => {
    // Number.isNaN(exp) branch: an unparseable expiry is treated as still-valid
    // client-side (the server 401s if it is actually expired). It must NOT lock
    // the user out on a malformed timestamp.
    const s = useAuthStore()
    s.token = 'jwt'
    s.expiresAt = 'not-a-real-date'
    expect(s.isAuthenticated).toBe(true)
  })

  // ---- login / logout / persist ----

  it('login:access token仅驻内存，持久化元信息与CSRF证明', async () => {
    loginMock.mockResolvedValue(resp({ token: 'jwt-new', role: 'viewer' }))
    const s = useAuthStore()
    await s.login({ username: 'bob', password: 'pw', org: 'org-1' })

    // Credentials forwarded verbatim to the network call.
    expect(loginMock).toHaveBeenCalledWith({ username: 'bob', password: 'pw', org: 'org-1' })
    // State: token/role/expiry come from the response; username from the CREDENTIALS
    // (the response carries no username).
    expect(s.token).toBe('jwt-new')
    expect(s.role).toBe('viewer')
    expect(s.username).toBe('bob')
    expect(s.expiresAt).toBe('2999-01-01T00:00:00Z')
    expect(localStorage.getItem(TOKEN_KEY)).toBeNull()
    expect(localStorage.getItem(CSRF_KEY)).toBe('csrf-proof')
    expect(JSON.parse(localStorage.getItem(SESSION_KEY) as string)).toEqual({
      role: 'viewer',
      username: 'bob',
      expiresAt: '2999-01-01T00:00:00Z',
      mustChangePassword: false,
      sessionId: '33333333-3333-4333-8333-333333333333',
    })
  })

  it('login 失败:异常上抛,状态与存储保持登出态', async () => {
    loginMock.mockRejectedValue(new Error('bad creds'))
    const s = useAuthStore()
    await expect(s.login({ username: 'bob', password: 'x' })).rejects.toThrow('bad creds')

    expect(s.token).toBeNull()
    expect(localStorage.getItem(TOKEN_KEY)).toBeNull()
    expect(localStorage.getItem(SESSION_KEY)).toBeNull()
  })

  it('logout:清空内存与两处持久化,且幂等可重复调用', async () => {
    loginMock.mockResolvedValue(resp())
    const s = useAuthStore()
    await s.login({ username: 'alice', password: 'pw' })
    expect(localStorage.getItem(TOKEN_KEY)).toBeNull()

    s.logout()
    expect(s.token).toBeNull()
    expect(s.role).toBe('')
    expect(s.username).toBe('')
    expect(s.expiresAt).toBeNull()
    expect(localStorage.getItem(TOKEN_KEY)).toBeNull()
    expect(localStorage.getItem(SESSION_KEY)).toBeNull()
    expect(localStorage.getItem(CSRF_KEY)).toBeNull()

    // Idempotent: a second logout (e.g. concurrent 401 handler) must not throw.
    expect(() => s.logout()).not.toThrow()
  })

  it('persist:无 token 时为空操作,不写任何键', () => {
    const s = useAuthStore()
    s.token = null
    s.persist()
    expect(localStorage.getItem(TOKEN_KEY)).toBeNull()
    expect(localStorage.getItem(SESSION_KEY)).toBeNull()
  })

  it('persist:到期时间为 null 时以空串落盘', () => {
    const s = useAuthStore()
    s.token = 'jwt'
    s.role = 'analyst'
    s.username = 'carol'
    s.expiresAt = null
    s.persist()
    expect(JSON.parse(localStorage.getItem(SESSION_KEY) as string)).toEqual({
      role: 'analyst',
      username: 'carol',
      expiresAt: '',
      mustChangePassword: false,
      sessionId: '',
    })
  })

  // ---- wireAuthClient (client ↔ store bridge) ----

  it('wireAuthClient:注入取 token 钩子,401 时登出并跳转登录', () => {
    const redirect = vi.fn()
    const s = useAuthStore()
    s.token = 'jwt-live'
    s.expiresAt = '2999-01-01T00:00:00Z'
    localStorage.setItem(TOKEN_KEY, 'jwt-live')

    wireAuthClient(redirect)
    expect(configureClientMock).toHaveBeenCalledTimes(1)
    const opts = configureClientMock.mock.calls[0][0]

    // getToken reflects the live store token.
    expect(opts.getToken?.()).toBe('jwt-live')
    expect(opts.refreshToken).toBeTypeOf('function')

    // onUnauthorized drops the session AND fires the redirect.
    opts.onUnauthorized?.()
    expect(s.token).toBeNull()
    expect(localStorage.getItem(TOKEN_KEY)).toBeNull()
    expect(redirect).toHaveBeenCalledTimes(1)
  })

  it('冷启动用HttpOnly cookie与CSRF恢复access token', async () => {
    localStorage.setItem(CSRF_KEY, 'csrf-proof')
    refreshMock.mockResolvedValue(resp({ token: 'jwt-restored' }))
    const s = useAuthStore()

    await expect(s.ensureRestored()).resolves.toBe(true)
    expect(refreshMock).toHaveBeenCalledWith('csrf-proof')
    expect(s.token).toBe('jwt-restored')
    expect(localStorage.getItem(TOKEN_KEY)).toBeNull()
  })

  // ---- M4.508a D-44 ②: only an explicit Center rejection drops the refresh family ----

  it.each([
    ['503', new ApiError(503, 'authentication temporarily unavailable', null)],
    ['网络失败 status 0', new ApiError(0, 'Failed to fetch', null)],
  ])('M4.508a② refresh 遇 %s 时保留 CSRF 与会话元信息并抛出', async (_label, failure) => {
    loginMock.mockResolvedValue(resp())
    const s = useAuthStore()
    await s.login({ username: 'alice', password: 'pw' })
    refreshMock.mockRejectedValueOnce(failure)

    await expect(s.refresh()).rejects.toBe(failure)
    expect(s.csrfToken).toBe('csrf-proof')
    expect(s.username).toBe('alice')
    expect(s.restoreUnavailable).toBe(true)
    expect(localStorage.getItem(CSRF_KEY)).toBe('csrf-proof')
    expect(localStorage.getItem(SESSION_KEY)).not.toBeNull()
  })

  it('M4.508a② refresh 被 Center 明确拒绝(401)时才登出并清除 CSRF', async () => {
    loginMock.mockResolvedValue(resp())
    const s = useAuthStore()
    await s.login({ username: 'alice', password: 'pw' })
    refreshMock.mockRejectedValueOnce(new ApiError(401, 'invalid refresh session', null))

    await expect(s.refresh()).resolves.toBeNull()
    expect(s.token).toBeNull()
    expect(s.csrfToken).toBe('')
    expect(s.restoreUnavailable).toBe(false)
    expect(localStorage.getItem(CSRF_KEY)).toBeNull()
    expect(localStorage.getItem(SESSION_KEY)).toBeNull()
  })

  it('M4.508a② 硬刷新恢复遇暂时故障:返回未认证但保留 CSRF,恢复后可重试成功', async () => {
    localStorage.setItem(CSRF_KEY, 'csrf-proof')
    localStorage.setItem(
      SESSION_KEY,
      JSON.stringify({ role: 'admin', username: 'alice', expiresAt: '2000-01-01T00:00:00Z' }),
    )
    refreshMock.mockRejectedValueOnce(new ApiError(502, 'bad gateway', null))
    const s = useAuthStore()

    await expect(s.ensureRestored()).resolves.toBe(false)
    expect(s.restored).toBe(true)
    expect(s.restoreUnavailable).toBe(true)
    expect(s.csrfToken).toBe('csrf-proof')
    expect(localStorage.getItem(CSRF_KEY)).toBe('csrf-proof')

    refreshMock.mockResolvedValueOnce(resp({ token: 'jwt-restored' }))
    await expect(s.ensureRestored()).resolves.toBe(true)
    expect(s.token).toBe('jwt-restored')
    expect(s.restoreUnavailable).toBe(false)
    expect(refreshMock).toHaveBeenNthCalledWith(2, 'csrf-proof')
  })

  it('signOut无论服务端完成是否可知都清除本地凭据', async () => {
    loginMock.mockResolvedValue(resp())
    logoutMock.mockRejectedValue(new Error('response lost'))
    const s = useAuthStore()
    await s.login({ username: 'alice', password: 'pw' })

    await expect(s.signOut()).resolves.toBeUndefined()
    expect(logoutMock).toHaveBeenCalledWith('csrf-proof')
    expect(s.token).toBeNull()
    expect(localStorage.getItem(CSRF_KEY)).toBeNull()
  })
})
