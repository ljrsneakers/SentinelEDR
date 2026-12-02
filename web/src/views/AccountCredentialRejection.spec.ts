// M4.516a: end-to-end test debt for M4.514a D-44① and #244. Unlike the per-view specs,
// nothing in the request path is mocked here: the real API client, the real resource
// bindings, the real Pinia auth store and wireAuthClient are wired together, and only
// the browser `fetch` is stubbed. This proves that a 422 "current credentials are
// invalid" re-proof failure never reaches the refresh/onUnauthorized path and leaves the
// in-memory access token, the session-bound CSRF proof and the current route intact,
// while a completion-unknown revoke-all still clears the local credentials.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { createMemoryHistory, createRouter, type Router } from 'vue-router'
import SettingsView from './SettingsView.vue'
import PasswordChangeView from './PasswordChangeView.vue'
import { useAuthStore, wireAuthClient } from '@/stores/auth'

const CSRF_KEY = 'sedr.csrf'
const SESSION_KEY = 'sedr.session'
const ACCESS_TOKEN = 'access-token-m4516a'
const CSRF_PROOF = 'csrf-proof-m4516a'

type Handler = (init: RequestInit) => Response | Promise<Response>

function json(status: number, body: unknown): Response {
  return new Response(body === undefined ? '' : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

const credentialRejection = () => json(422, { error: 'current credentials are invalid' })

let overrides: Map<string, Handler>
const fetchMock = vi.fn(async (input: RequestInfo | URL, init: RequestInit = {}) => {
  const url = new URL(String(input), 'http://console.test')
  const key = `${init.method ?? 'GET'} ${url.pathname}`
  const handler = overrides.get(key)
  if (handler) return handler(init)
  switch (key) {
    case 'GET /api/v1/account':
      return json(200, {
        id: '20000000-0000-4000-8000-000000000001',
        org_id: '10000000-0000-4000-8000-000000000001',
        username: 'analyst1',
        role: 'analyst',
        must_change_password: false,
        mfa_enabled: false,
        mfa_recovery_codes_remaining: 0,
      })
    case 'GET /api/v1/account/login-history':
      return json(200, { items: [], count: 0, limit: 20 })
    case 'GET /api/v1/account/sessions':
      return json(200, { items: [], count: 0 })
    default:
      return json(404, { error: 'not found' })
  }
})

function callsTo(method: string, path: string): RequestInit[] {
  return fetchMock.mock.calls
    .filter(([input, init]) => {
      const url = new URL(String(input), 'http://console.test')
      return (init?.method ?? 'GET') === method && url.pathname === path
    })
    .map(([, init]) => init ?? {})
}

function bearerOf(init: RequestInit): string | undefined {
  return (init.headers as Record<string, string> | undefined)?.Authorization
}

const redirectToLogin = vi.fn()

async function mountAt(path: '/settings' | '/password-change'): Promise<{
  router: Router
  wrapper: ReturnType<typeof mount>
}> {
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/settings', name: 'settings', component: SettingsView },
      { path: '/password-change', name: 'password-change', component: PasswordChangeView },
      { path: '/login', name: 'login', component: { template: '<div />' } },
    ],
  })
  await router.push(path)
  await router.isReady()
  const component = path === '/settings' ? SettingsView : PasswordChangeView
  const wrapper = mount(component, { global: { plugins: [router] } })
  await flushPromises()
  return { router, wrapper }
}

async function submitSettingsPasswordChange(wrapper: ReturnType<typeof mount>): Promise<void> {
  const inputs = wrapper.findAll('.password-form input[type="password"]')
  await inputs[0].setValue('WrongCurrent123!')
  await inputs[1].setValue('NextPassword456!')
  await inputs[2].setValue('NextPassword456!')
  await wrapper.get('.password-form').trigger('submit')
  await flushPromises()
}

async function submitSettingsRevokeAll(wrapper: ReturnType<typeof mount>): Promise<void> {
  await wrapper.get('.session-revoke-form input[type="password"]').setValue('WrongCurrent123!')
  await wrapper.get('.session-revoke-form').trigger('submit')
  await flushPromises()
}

function expectSessionKept(router: Router, path: string): void {
  const auth = useAuthStore()
  expect(auth.token).toBe(ACCESS_TOKEN)
  expect(auth.csrfToken).toBe(CSRF_PROOF)
  expect(auth.isAuthenticated).toBe(true)
  expect(localStorage.getItem(CSRF_KEY)).toBe(CSRF_PROOF)
  expect(localStorage.getItem(SESSION_KEY)).not.toBeNull()
  expect(callsTo('POST', '/api/v1/auth/refresh')).toHaveLength(0)
  expect(callsTo('POST', '/api/v1/auth/logout')).toHaveLength(0)
  expect(redirectToLogin).not.toHaveBeenCalled()
  expect(router.currentRoute.value.path).toBe(path)
}

describe('M4.516a current-credential rejection through the real client and auth store', () => {
  beforeEach(() => {
    overrides = new Map()
    fetchMock.mockClear()
    redirectToLogin.mockReset()
    vi.stubGlobal('fetch', fetchMock)
    localStorage.clear()
    setActivePinia(createPinia())
    const auth = useAuthStore()
    auth.applyResponse({
      token: ACCESS_TOKEN,
      expires_at: '2999-01-01T00:00:00Z',
      role: 'analyst',
      must_change_password: false,
      session_id: '30000000-0000-4000-8000-000000000001',
      csrf_token: CSRF_PROOF,
    })
    auth.username = 'analyst1'
    auth.persist()
    wireAuthClient(redirectToLogin)
  })

  afterEach(() => {
    vi.unstubAllGlobals()
    localStorage.clear()
  })

  it('M4.516a settings password change 422 shows 当前密码错误 without refresh or logout', async () => {
    overrides.set('PUT /api/v1/account/password', credentialRejection)
    const { router, wrapper } = await mountAt('/settings')
    await submitSettingsPasswordChange(wrapper)

    const puts = callsTo('PUT', '/api/v1/account/password')
    expect(puts).toHaveLength(1)
    expect(bearerOf(puts[0])).toBe(`Bearer ${ACCESS_TOKEN}`)
    expect(wrapper.get('.password-form [role="alert"]').text()).toBe('当前密码错误')
    expectSessionKept(router, '/settings')
  })

  it('M4.516a settings revoke-all 422 shows 当前密码错误 without refresh or logout', async () => {
    overrides.set('POST /api/v1/account/sessions/revoke', credentialRejection)
    const { router, wrapper } = await mountAt('/settings')
    await submitSettingsRevokeAll(wrapper)

    const posts = callsTo('POST', '/api/v1/account/sessions/revoke')
    expect(posts).toHaveLength(1)
    expect(bearerOf(posts[0])).toBe(`Bearer ${ACCESS_TOKEN}`)
    expect(wrapper.get('.password-form [role="alert"]').text()).toBe('当前密码错误')
    expectSessionKept(router, '/settings')
  })

  it('M4.516a first-sign-in password change 422 shows 临时密码错误 and stays on the page', async () => {
    overrides.set('PUT /api/v1/account/password', credentialRejection)
    const { router, wrapper } = await mountAt('/password-change')
    const inputs = wrapper.findAll('input')
    await inputs[0].setValue('WrongTemporary123!')
    await inputs[1].setValue('Permanent456!')
    await inputs[2].setValue('Permanent456!')
    await wrapper.get('form').trigger('submit')
    await flushPromises()

    expect(callsTo('PUT', '/api/v1/account/password')).toHaveLength(1)
    expect(wrapper.get('[role="alert"]').text()).toBe('临时密码错误')
    expectSessionKept(router, '/password-change')
  })

  it('M4.516a control: a 401 on the same endpoint still drives refresh and drops the session', async () => {
    // Positive control for the harness above: if the 422 path were folded into the 401
    // path, this is what it would look like (refresh attempted, then logout + redirect).
    overrides.set('PUT /api/v1/account/password', () => json(401, { error: 'unauthorized' }))
    overrides.set('POST /api/v1/auth/refresh', () =>
      json(401, { error: 'invalid refresh session' }),
    )
    const { wrapper } = await mountAt('/settings')
    await submitSettingsPasswordChange(wrapper)

    expect(callsTo('POST', '/api/v1/auth/refresh')).toHaveLength(1)
    expect(redirectToLogin).toHaveBeenCalled()
    const auth = useAuthStore()
    expect(auth.token).toBeNull()
    expect(localStorage.getItem(CSRF_KEY)).toBeNull()
    expect(wrapper.text()).not.toContain('当前密码错误')
  })

  it('M4.516a revoke-all network failure (status 0) clears local tokens (#244)', async () => {
    overrides.set('POST /api/v1/account/sessions/revoke', () => {
      throw new TypeError('Failed to fetch')
    })
    const { router, wrapper } = await mountAt('/settings')
    await submitSettingsRevokeAll(wrapper)

    const auth = useAuthStore()
    expect(auth.token).toBeNull()
    expect(auth.csrfToken).toBe('')
    expect(localStorage.getItem(CSRF_KEY)).toBeNull()
    expect(localStorage.getItem(SESSION_KEY)).toBeNull()
    expect(router.currentRoute.value.name).toBe('login')
    expect(router.currentRoute.value.query).toEqual({ sessions_unknown: '1' })
    // The client wraps the transport failure; the view itself drops the session, no refresh.
    expect(callsTo('POST', '/api/v1/auth/refresh')).toHaveLength(0)
  })

  it('M4.516a revoke-all 408 timeout clears local tokens (#244)', async () => {
    overrides.set('POST /api/v1/account/sessions/revoke', () =>
      json(408, { error: 'request timeout' }),
    )
    const { router, wrapper } = await mountAt('/settings')
    await submitSettingsRevokeAll(wrapper)

    const auth = useAuthStore()
    expect(auth.token).toBeNull()
    expect(localStorage.getItem(CSRF_KEY)).toBeNull()
    expect(router.currentRoute.value.query).toEqual({ sessions_unknown: '1' })
  })
})
