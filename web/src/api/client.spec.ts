import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import {
  api,
  ApiError,
  configureClient,
  isCurrentCredentialRejection,
  parseRetryAfter,
} from './client'
import { toMessage } from '../composables/useAsync'

// Helper: build a fetch mock returning a JSON body with a given status.
function jsonResponse(status: number, body: unknown): Response {
  return new Response(body === undefined ? '' : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

describe('api client', () => {
  const fetchMock = vi.fn()

  beforeEach(() => {
    vi.stubGlobal('fetch', fetchMock)
    // Reset injected hooks to a known state each test.
    configureClient({
      getToken: () => null,
      onUnauthorized: () => {},
      refreshToken: async () => null,
    })
  })

  afterEach(() => {
    vi.unstubAllGlobals()
    fetchMock.mockReset()
  })

  it('serializes array query params as repeated keys and drops empties', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(200, { items: [] }))
    await api.get('/api/v1/findings', {
      query: { severity: ['high', 'critical'], server_id: '', limit: 50, before: undefined },
    })
    const url = fetchMock.mock.calls[0][0] as string
    expect(url).toContain('severity=high')
    expect(url).toContain('severity=critical')
    expect(url).toContain('limit=50')
    expect(url).not.toContain('server_id=')
    expect(url).not.toContain('before=')
  })

  it('injects the Bearer token when present', async () => {
    configureClient({ getToken: () => 'tok123' })
    fetchMock.mockResolvedValueOnce(jsonResponse(200, {}))
    await api.get('/api/v1/servers')
    const init = fetchMock.mock.calls[0][1] as RequestInit
    expect((init.headers as Record<string, string>).Authorization).toBe('Bearer tok123')
  })

  it('omits Authorization when there is no token', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(200, {}))
    await api.get('/api/v1/servers')
    const init = fetchMock.mock.calls[0][1] as RequestInit
    expect((init.headers as Record<string, string>).Authorization).toBeUndefined()
  })

  it('parses a JSON body on success', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(200, { count: 3 }))
    const data = await api.get<{ count: number }>('/api/v1/findings')
    expect(data.count).toBe(3)
  })

  it('throws ApiError carrying the server error message on non-2xx', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(400, { error: 'invalid severity' }))
    await expect(api.get('/api/v1/findings')).rejects.toMatchObject({
      name: 'ApiError',
      status: 400,
      message: 'invalid severity',
    })
  })

  it('wraps a fetch transport failure as ApiError(status 0)', async () => {
    // fetch() rejects (backend down, DNS/TLS/CORS) with a TypeError, not a
    // Response. The client must translate that into ApiError(0) so callers see a
    // typed error and toMessage renders the localized connection failure.
    fetchMock.mockRejectedValueOnce(new TypeError('Failed to fetch'))
    const err = await api.get('/api/v1/servers').catch((e: unknown) => e)
    expect(err).toBeInstanceOf(ApiError)
    expect((err as ApiError).status).toBe(0)
    // The raw browser message is preserved on the error object…
    expect((err as ApiError).message).toBe('Failed to fetch')
    // …but toMessage renders the localized fallback for status 0, not the leak.
    expect(toMessage(err)).toBe('无法连接到服务端')
  })

  it('routes 401 through onUnauthorized and still throws', async () => {
    const onUnauthorized = vi.fn()
    configureClient({ onUnauthorized })
    fetchMock.mockResolvedValueOnce(jsonResponse(401, { error: 'nope' }))
    await expect(api.get('/api/v1/servers')).rejects.toBeInstanceOf(ApiError)
    expect(onUnauthorized).toHaveBeenCalledOnce()
  })

  it('refreshes one time on 401 and retries with the new in-memory token', async () => {
    let token: string | null = 'expired'
    const refreshToken = vi.fn(async () => {
      token = 'fresh'
      return token
    })
    const onUnauthorized = vi.fn()
    configureClient({ getToken: () => token, refreshToken, onUnauthorized })
    fetchMock
      .mockResolvedValueOnce(jsonResponse(401, { error: 'expired' }))
      .mockResolvedValueOnce(jsonResponse(200, { ok: true }))

    await expect(api.get('/api/v1/servers')).resolves.toEqual({ ok: true })
    expect(refreshToken).toHaveBeenCalledOnce()
    expect(onUnauthorized).not.toHaveBeenCalled()
    const retry = fetchMock.mock.calls[1][1] as RequestInit
    expect((retry.headers as Record<string, string>).Authorization).toBe('Bearer fresh')
  })

  // ---- M4.508a D-44 ②: transient refresh failures must not drop the session ----

  it('M4.508a② a 503 refresh surfaces a localized error and never runs onUnauthorized', async () => {
    const onUnauthorized = vi.fn()
    const refreshToken = vi.fn(async () => {
      throw new ApiError(503, 'authentication temporarily unavailable', null)
    })
    configureClient({ getToken: () => 'expired', refreshToken, onUnauthorized })
    fetchMock.mockResolvedValueOnce(jsonResponse(401, { error: 'expired' }))

    const err = await api.get('/api/v1/servers').catch((e: unknown) => e)
    expect(err).toBeInstanceOf(ApiError)
    expect((err as ApiError).status).toBe(503)
    expect((err as ApiError).message).toBe('登录会话续期暂时不可用，请稍后重试')
    expect(onUnauthorized).not.toHaveBeenCalled()
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })

  it('M4.508a② a network-failed refresh keeps status 0 and never runs onUnauthorized', async () => {
    const onUnauthorized = vi.fn()
    configureClient({
      getToken: () => 'expired',
      refreshToken: async () => {
        throw new ApiError(0, 'Failed to fetch', null)
      },
      onUnauthorized,
    })
    fetchMock.mockResolvedValueOnce(jsonResponse(401, { error: 'expired' }))

    const err = await api.get('/api/v1/servers').catch((e: unknown) => e)
    expect((err as ApiError).status).toBe(0)
    expect(toMessage(err)).toBe('无法连接到服务端')
    expect(onUnauthorized).not.toHaveBeenCalled()
  })

  it('M4.508a② an explicit refresh rejection still runs onUnauthorized', async () => {
    const onUnauthorized = vi.fn()
    configureClient({
      getToken: () => 'expired',
      refreshToken: async () => {
        throw new ApiError(401, 'invalid refresh session', null)
      },
      onUnauthorized,
    })
    fetchMock.mockResolvedValueOnce(jsonResponse(401, { error: 'expired' }))

    await expect(api.get('/api/v1/servers')).rejects.toMatchObject({ status: 401 })
    expect(onUnauthorized).toHaveBeenCalledOnce()
  })

  it('M4.508a② the same transient guard covers bounded binary downloads', async () => {
    const onUnauthorized = vi.fn()
    configureClient({
      getToken: () => 'expired',
      refreshToken: async () => {
        throw new ApiError(502, 'bad gateway', null)
      },
      onUnauthorized,
    })
    fetchMock.mockResolvedValueOnce(jsonResponse(401, { error: 'expired' }))

    await expect(
      api.getBlob('/api/v1/reports/r/pdf', { mediaType: 'application/pdf', maxBytes: 16 }),
    ).rejects.toMatchObject({ status: 502 })
    expect(onUnauthorized).not.toHaveBeenCalled()
  })

  it('M4.508a⑫ exposes a bounded delta-seconds Retry-After on API errors', async () => {
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ error: 'PDF renderer busy' }), {
        status: 429,
        headers: { 'Content-Type': 'application/json', 'Retry-After': '7' },
      }),
    )
    await expect(
      api.getBlob('/api/v1/reports/r/pdf', { mediaType: 'application/pdf', maxBytes: 16 }),
    ).rejects.toMatchObject({ status: 429, retryAfterSeconds: 7 })

    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ error: 'busy' }), {
        status: 429,
        headers: { 'Retry-After': 'Wed, 21 Oct 2015 07:28:00 GMT' },
      }),
    )
    const err = await api.get('/api/v1/reports').catch((e: unknown) => e)
    expect((err as ApiError).retryAfterSeconds).toBeUndefined()
    expect(parseRetryAfter(new Headers({ 'Retry-After': '86401' }))).toBeUndefined()
    expect(parseRetryAfter(new Headers({ 'Retry-After': ' 60 ' }))).toBe(60)
  })

  // ---- M4.516a (test debt for M4.514a D-44①): wrong current password is 422, not 401 ----

  it('M4.516a isCurrentCredentialRejection accepts the 422 current-credential rejection', () => {
    expect(
      isCurrentCredentialRejection(new ApiError(422, 'current credentials are invalid', null)),
    ).toBe(true)
    expect(
      isCurrentCredentialRejection(
        new ApiError(422, 'current credentials are invalid', {
          error: 'current credentials are invalid',
        }),
      ),
    ).toBe(true)
  })

  it.each([401, 403, 409, 400, 429, 500, 0])(
    'M4.516a isCurrentCredentialRejection rejects ApiError status %i even with the same message',
    (status) => {
      expect(
        isCurrentCredentialRejection(new ApiError(status, 'current credentials are invalid', null)),
      ).toBe(false)
    },
  )

  it('M4.516a isCurrentCredentialRejection rejects anything that is not an ApiError', () => {
    const lookalikeError = Object.assign(new Error('current credentials are invalid'), {
      status: 422,
    })
    const lookalikeObject = {
      name: 'ApiError',
      status: 422,
      message: 'current credentials are invalid',
    }
    expect(isCurrentCredentialRejection(lookalikeError)).toBe(false)
    expect(isCurrentCredentialRejection(lookalikeObject)).toBe(false)
    expect(isCurrentCredentialRejection(new TypeError('Failed to fetch'))).toBe(false)
    expect(isCurrentCredentialRejection('current credentials are invalid')).toBe(false)
    expect(isCurrentCredentialRejection(422)).toBe(false)
    expect(isCurrentCredentialRejection(null)).toBe(false)
    expect(isCurrentCredentialRejection(undefined)).toBe(false)
  })

  it('M4.516a a 422 re-proof failure never refreshes nor runs onUnauthorized', async () => {
    const onUnauthorized = vi.fn()
    const refreshToken = vi.fn(async () => 'fresh')
    configureClient({ getToken: () => 'live-session', refreshToken, onUnauthorized })
    fetchMock.mockResolvedValueOnce(jsonResponse(422, { error: 'current credentials are invalid' }))

    const err = await api
      .put('/api/v1/account/password', { current_password: 'wrong-pass', new_password: 'Next456!' })
      .catch((e: unknown) => e)

    expect(err).toBeInstanceOf(ApiError)
    expect((err as ApiError).status).toBe(422)
    expect((err as ApiError).message).toBe('current credentials are invalid')
    expect(isCurrentCredentialRejection(err)).toBe(true)
    expect(refreshToken).not.toHaveBeenCalled()
    expect(onUnauthorized).not.toHaveBeenCalled()
    expect(fetchMock).toHaveBeenCalledTimes(1)
    const init = fetchMock.mock.calls[0][1] as RequestInit
    expect((init.headers as Record<string, string>).Authorization).toBe('Bearer live-session')
  })

  it('sends a JSON body and content-type on post', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(200, { token: 't' }))
    await api.post('/api/v1/auth/login', { username: 'a', password: 'b' })
    const init = fetchMock.mock.calls[0][1] as RequestInit
    expect(init.method).toBe('POST')
    expect((init.headers as Record<string, string>)['Content-Type']).toBe('application/json')
    expect(JSON.parse(init.body as string)).toEqual({ username: 'a', password: 'b' })
  })

  it('creates a bounded one-shot binary with POST and preserves receipt headers', async () => {
    fetchMock.mockResolvedValueOnce(
      new Response(new Uint8Array([1, 2, 3]), {
        status: 201,
        headers: {
          'Content-Type': 'application/vnd.sentineledr.agent-installer',
          'Content-Length': '3',
          'X-SentinelEDR-SHA256': 'a'.repeat(64),
        },
      }),
    )
    const result = await api.postBlob(
      '/api/v1/agent-installers',
      { hostname: 'web-01.example' },
      { mediaType: 'application/vnd.sentineledr.agent-installer', maxBytes: 64 },
    )
    expect(result.blob.size).toBe(3)
    expect(result.headers.get('X-SentinelEDR-SHA256')).toBe('a'.repeat(64))
    const init = fetchMock.mock.calls[0][1] as RequestInit
    expect(init.method).toBe('POST')
    expect(JSON.parse(init.body as string)).toEqual({ hostname: 'web-01.example' })
  })

  it('sends a JSON body with PUT for configuration updates', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(200, { id: 'policy-1' }))
    await api.put('/api/v1/alert-channels/telegram', {
      name: '值班群',
      min_severity: 'high',
      enabled: true,
    })
    const init = fetchMock.mock.calls[0][1] as RequestInit
    expect(init.method).toBe('PUT')
    expect((init.headers as Record<string, string>)['Content-Type']).toBe('application/json')
    expect(JSON.parse(init.body as string)).toEqual({
      name: '值班群',
      min_severity: 'high',
      enabled: true,
    })
  })

  it('fetches a bounded authenticated PDF blob', async () => {
    configureClient({ getToken: () => 'pdf-token' })
    const pdf = new TextEncoder().encode('%PDF-1.7\n%%EOF\n')
    fetchMock.mockResolvedValueOnce(
      new Response(pdf, {
        status: 200,
        headers: { 'Content-Type': 'application/pdf', 'Content-Length': String(pdf.byteLength) },
      }),
    )
    const blob = await api.getBlob('/api/v1/reports/r1/pdf', {
      mediaType: 'application/pdf',
      maxBytes: 1024,
    })
    const init = fetchMock.mock.calls[0][1] as RequestInit
    expect((init.headers as Record<string, string>).Authorization).toBe('Bearer pdf-token')
    expect((init.headers as Record<string, string>).Accept).toBe('application/pdf')
    expect(blob.type).toBe('application/pdf')
    expect(blob.size).toBe(pdf.byteLength)
  })

  it('rejects bad PDF media type, dishonest length, and oversized stream', async () => {
    fetchMock.mockResolvedValueOnce(
      new Response('x', { status: 200, headers: { 'Content-Type': 'text/plain' } }),
    )
    await expect(
      api.getBlob('/pdf', { mediaType: 'application/pdf', maxBytes: 8 }),
    ).rejects.toMatchObject({ status: 0, message: 'invalid binary media type' })

    fetchMock.mockResolvedValueOnce(
      new Response('abc', {
        status: 200,
        headers: { 'Content-Type': 'application/pdf', 'Content-Length': '4' },
      }),
    )
    await expect(
      api.getBlob('/pdf', { mediaType: 'application/pdf', maxBytes: 8 }),
    ).rejects.toMatchObject({ status: 0, message: 'invalid binary response' })

    fetchMock.mockResolvedValueOnce(
      new Response('123456789', { status: 200, headers: { 'Content-Type': 'application/pdf' } }),
    )
    await expect(
      api.getBlob('/pdf', { mediaType: 'application/pdf', maxBytes: 8 }),
    ).rejects.toMatchObject({ status: 0, message: 'binary response too large' })
  })
})
