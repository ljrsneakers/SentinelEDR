// Typed fetch wrapper for the center REST API.
//
// Responsibilities kept in one place so every call site stays a one-liner:
//   - prefix requests with the API base (VITE_API_BASE, default same-origin)
//   - inject the Bearer token when present
//   - serialize query params (arrays → repeated keys, undefined dropped)
//   - parse JSON and surface a typed ApiError on non-2xx
//   - route 401s through a single onUnauthorized hook so the app can drop the
//     session and bounce to /login without every view handling it (401 means the
//     session itself is invalid; a wrong current password re-proved inside a valid
//     session is 422 and stays a plain ApiError for the calling form)
//
// The token and the unauthorized handler are injected (not imported from the
// auth store) to avoid an import cycle: client ← store ← client. The store
// registers them at startup via configureClient().

// Legacy localStorage key retained only so the auth store can delete access
// tokens written by pre-refresh releases. New access JWTs stay in memory.
export const TOKEN_KEY = 'sedr.token'

// ApiError carries the HTTP status plus the server's `{error}` message so views
// can branch on `.status` (e.g. 404 → not-found panel) or show `.message`.
// retryAfterSeconds is the bounded delta-seconds form of a Retry-After response
// header (Center emits it on 429 back-pressure); undefined when absent/invalid.
export class ApiError extends Error {
  readonly status: number
  readonly body: unknown
  readonly retryAfterSeconds?: number
  constructor(status: number, message: string, body: unknown, retryAfterSeconds?: number) {
    super(message)
    this.name = 'ApiError'
    this.status = status
    this.body = body
    this.retryAfterSeconds = retryAfterSeconds
  }
}

// Retry-After is only honoured in its delta-seconds form and capped at one day, so a
// hostile or broken intermediary cannot freeze a control indefinitely. HTTP-date
// values are ignored (Center never emits them).
const maxRetryAfterSeconds = 86_400

export function parseRetryAfter(headers: Headers | undefined | null): number | undefined {
  const raw = headers?.get('Retry-After')?.trim()
  if (!raw || !/^[0-9]{1,6}$/.test(raw)) return undefined
  const seconds = Number(raw)
  return seconds <= maxRetryAfterSeconds ? seconds : undefined
}

// isTransientAuthFailure reports whether a refresh/logout failure is only a
// transport or availability problem (no HTTP response, request timeout, back-pressure
// or 5xx). Such failures do not prove that Center revoked the refresh family, so the
// session-bound CSRF proof must survive for a later retry. Every other HTTP status
// (401/403/400…) is an explicit Center rejection.
export function isTransientAuthFailure(e: unknown): e is ApiError {
  return (
    e instanceof ApiError &&
    (e.status === 0 || e.status === 408 || e.status === 429 || e.status >= 500)
  )
}

// isCurrentCredentialRejection reports whether Center rejected the current password
// (or MFA factor) re-proved inside an already authenticated session. Center answers
// 422 "current credentials are invalid" for this, never 401, so the request path below
// neither refreshes nor drops the session: only the caller's form shows the error.
export function isCurrentCredentialRejection(e: unknown): e is ApiError {
  return e instanceof ApiError && e.status === 422
}

const refreshUnavailableMessage = '登录会话续期暂时不可用，请稍后重试'

type TokenProvider = () => string | null
type UnauthorizedHandler = () => void
type RefreshHandler = () => Promise<string | null>

let tokenProvider: TokenProvider = () => null
let onUnauthorized: UnauthorizedHandler = () => {}
let refreshHandler: RefreshHandler = async () => null
let refreshInFlight: Promise<string | null> | null = null

// configureClient lets the auth store supply the live token getter and the
// 401 handler once Pinia and the router exist.
export function configureClient(opts: {
  getToken?: TokenProvider
  onUnauthorized?: UnauthorizedHandler
  refreshToken?: RefreshHandler
}): void {
  if (opts.getToken) tokenProvider = opts.getToken
  if (opts.onUnauthorized) onUnauthorized = opts.onUnauthorized
  if (opts.refreshToken) refreshHandler = opts.refreshToken
}

function refreshOnce(): Promise<string | null> {
  if (!refreshInFlight) {
    refreshInFlight = refreshHandler()
      .catch((e: unknown) => {
        // A transient refresh failure must reach the caller as an error instead of
        // collapsing into "no token", otherwise the 401 path below would drop the
        // still-valid refresh family. Anything else stays a definitive failure.
        if (isTransientAuthFailure(e)) throw e
        return null
      })
      .finally(() => {
        refreshInFlight = null
      })
  }
  return refreshInFlight
}

// refreshAfterUnauthorized resolves to the refreshed access token, or null when the
// refresh definitively failed (the caller then runs onUnauthorized). A transient
// refresh failure rejects with a localized ApiError carrying the original status and
// deliberately skips onUnauthorized: the session is kept so the next request or
// navigation can retry once Center is reachable again.
async function refreshAfterUnauthorized(): Promise<string | null> {
  try {
    return await refreshOnce()
  } catch (e) {
    // refreshOnce only rejects with transient failures. Status 0 keeps its own
    // localized rendering in toMessage; HTTP statuses get a fixed message so the
    // refresh endpoint's English body never surfaces in views.
    if (isTransientAuthFailure(e) && e.status !== 0) {
      throw new ApiError(e.status, refreshUnavailableMessage, null, e.retryAfterSeconds)
    }
    throw e
  }
}

// API base: empty string means "same origin" (dev proxy / nginx reverse proxy
// both serve /api on the current host). A non-empty base must not end in '/'.
const API_BASE = (import.meta.env.VITE_API_BASE ?? '').replace(/\/$/, '')

// QueryValue covers the param shapes callers pass; arrays become repeated keys.
export type QueryValue = string | number | boolean | undefined | null | Array<string | number>

export interface RequestOptions {
  query?: Record<string, QueryValue>
  signal?: AbortSignal
}

export interface BinaryRequestOptions extends RequestOptions {
  mediaType: string
  maxBytes: number
}

export interface BinaryResponse {
  blob: Blob
  headers: Headers
}

function buildUrl(path: string, query?: Record<string, QueryValue>): string {
  const url = API_BASE + path
  if (!query) return url
  const params = new URLSearchParams()
  for (const [key, value] of Object.entries(query)) {
    if (value === undefined || value === null || value === '') continue
    if (Array.isArray(value)) {
      for (const v of value) params.append(key, String(v))
    } else {
      params.append(key, String(value))
    }
  }
  const qs = params.toString()
  return qs ? `${url}?${qs}` : url
}

async function request<T>(
  method: string,
  path: string,
  opts: RequestOptions & { body?: unknown } = {},
  allowRefresh = true,
): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json' }
  const token = tokenProvider()
  if (token) headers.Authorization = `Bearer ${token}`

  let bodyInit: BodyInit | undefined
  if (opts.body !== undefined) {
    headers['Content-Type'] = 'application/json'
    bodyInit = JSON.stringify(opts.body)
  }

  let resp: Response
  try {
    resp = await fetch(buildUrl(path, opts.query), {
      method,
      headers,
      body: bodyInit,
      signal: opts.signal,
      credentials: 'same-origin',
    })
  } catch (e) {
    // Transport-level failure (backend unreachable, DNS/TLS/CORS, or an aborted
    // request): fetch() rejects with a TypeError/DOMException, not an HTTP
    // status. Wrap it as ApiError(status 0) so toMessage() renders the localized
    // '无法连接到服务端' instead of leaking the raw browser string ('Failed to fetch').
    throw new ApiError(0, e instanceof Error ? e.message : 'network error', e)
  }

  if (resp.status === 401) {
    if (allowRefresh && path !== '/api/v1/auth/login') {
      const refreshed = await refreshAfterUnauthorized()
      if (refreshed) return request<T>(method, path, opts, false)
    }
    onUnauthorized()
    throw new ApiError(401, 'unauthorized', null)
  }

  // 204/empty body: return undefined as T (callers that expect a body won't
  // hit this path). Parse JSON otherwise.
  const text = await resp.text()
  const data = text ? safeParse(text) : undefined

  if (!resp.ok) {
    const message =
      (data && typeof data === 'object' && 'error' in data
        ? String((data as { error: unknown }).error)
        : undefined) || `HTTP ${resp.status}`
    throw new ApiError(resp.status, message, data, parseRetryAfter(resp.headers))
  }

  return data as T
}

function safeParse(text: string): unknown {
  try {
    return JSON.parse(text)
  } catch {
    return text
  }
}

// Raw text fetch for endpoints that return non-JSON bodies (e.g. report /raw
// HTML or Markdown). Applies the same auth + 401 handling.
export async function getText(
  path: string,
  opts: RequestOptions = {},
  allowRefresh = true,
): Promise<string> {
  const headers: Record<string, string> = {}
  const token = tokenProvider()
  if (token) headers.Authorization = `Bearer ${token}`
  let resp: Response
  try {
    resp = await fetch(buildUrl(path, opts.query), {
      method: 'GET',
      headers,
      signal: opts.signal,
      credentials: 'same-origin',
    })
  } catch (e) {
    // Same transport-failure wrapping as request(): surface ApiError(0) so the
    // localized connection error shows instead of the raw browser message.
    throw new ApiError(0, e instanceof Error ? e.message : 'network error', e)
  }
  if (resp.status === 401) {
    if (allowRefresh && (await refreshAfterUnauthorized())) return getText(path, opts, false)
    onUnauthorized()
    throw new ApiError(401, 'unauthorized', null)
  }
  const text = await resp.text()
  if (!resp.ok) {
    throw new ApiError(resp.status, `HTTP ${resp.status}`, text, parseRetryAfter(resp.headers))
  }
  return text
}

async function readBoundedBytes(resp: Response, maxBytes: number): Promise<Uint8Array> {
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1)
    throw new ApiError(0, 'invalid binary budget', null)
  const declared = resp.headers.get('Content-Length')
  let declaredLength: number | undefined
  if (declared !== null) {
    if (!/^(0|[1-9][0-9]*)$/.test(declared)) throw new ApiError(0, 'invalid binary response', null)
    declaredLength = Number(declared)
    if (!Number.isSafeInteger(declaredLength) || declaredLength > maxBytes) {
      throw new ApiError(0, 'binary response too large', null)
    }
  }
  if (!resp.body) {
    const bytes = new Uint8Array(await resp.arrayBuffer())
    if (
      bytes.byteLength > maxBytes ||
      (declaredLength !== undefined && bytes.byteLength !== declaredLength)
    ) {
      throw new ApiError(0, 'invalid binary response', null)
    }
    return bytes
  }
  const reader = resp.body.getReader()
  const chunks: Uint8Array[] = []
  let total = 0
  try {
    for (;;) {
      const { done, value } = await reader.read()
      if (done) break
      if (!value) continue
      total += value.byteLength
      if (total > maxBytes) {
        await reader.cancel()
        throw new ApiError(0, 'binary response too large', null)
      }
      chunks.push(value)
    }
  } finally {
    reader.releaseLock()
  }
  if (declaredLength !== undefined && total !== declaredLength) {
    throw new ApiError(0, 'invalid binary response', null)
  }
  const result = new Uint8Array(total)
  let offset = 0
  for (const chunk of chunks) {
    result.set(chunk, offset)
    offset += chunk.byteLength
  }
  return result
}

// Authenticated, bounded binary fetch for generated artifacts such as PDF. The response is read
// incrementally so a missing or dishonest Content-Length cannot allocate an unbounded ArrayBuffer.
export async function getBlob(
  path: string,
  opts: BinaryRequestOptions,
  allowRefresh = true,
): Promise<Blob> {
  const headers: Record<string, string> = { Accept: opts.mediaType }
  const token = tokenProvider()
  if (token) headers.Authorization = `Bearer ${token}`
  let resp: Response
  try {
    resp = await fetch(buildUrl(path, opts.query), {
      method: 'GET',
      headers,
      signal: opts.signal,
      credentials: 'same-origin',
    })
  } catch (e) {
    throw new ApiError(0, e instanceof Error ? e.message : 'network error', e)
  }
  if (resp.status === 401) {
    if (allowRefresh && (await refreshAfterUnauthorized())) return getBlob(path, opts, false)
    onUnauthorized()
    throw new ApiError(401, 'unauthorized', null)
  }
  if (!resp.ok) {
    const body = await readBoundedBytes(resp, 64 << 10).catch(() => new Uint8Array())
    const text = new TextDecoder().decode(body)
    const data = text ? safeParse(text) : undefined
    const message =
      (data && typeof data === 'object' && 'error' in data
        ? String((data as { error: unknown }).error)
        : undefined) || `HTTP ${resp.status}`
    throw new ApiError(resp.status, message, data, parseRetryAfter(resp.headers))
  }
  const contentType = (resp.headers.get('Content-Type') ?? '').split(';', 1)[0].trim().toLowerCase()
  if (contentType !== opts.mediaType.toLowerCase()) {
    throw new ApiError(0, 'invalid binary media type', null)
  }
  const bytes = await readBoundedBytes(resp, opts.maxBytes)
  return new Blob([bytes], { type: opts.mediaType })
}

// Authenticated one-shot binary creation. Unlike getBlob, this deliberately
// uses POST and returns response headers so callers can freeze the server-issued
// identity and digest next to the downloaded artifact.
export async function postBlob(
  path: string,
  body: unknown,
  opts: BinaryRequestOptions,
  allowRefresh = true,
): Promise<BinaryResponse> {
  const headers: Record<string, string> = {
    Accept: opts.mediaType,
    'Content-Type': 'application/json',
  }
  const token = tokenProvider()
  if (token) headers.Authorization = `Bearer ${token}`
  let resp: Response
  try {
    resp = await fetch(buildUrl(path, opts.query), {
      method: 'POST',
      headers,
      body: JSON.stringify(body),
      signal: opts.signal,
      credentials: 'same-origin',
    })
  } catch (e) {
    throw new ApiError(0, e instanceof Error ? e.message : 'network error', e)
  }
  if (resp.status === 401) {
    if (allowRefresh && (await refreshAfterUnauthorized())) return postBlob(path, body, opts, false)
    onUnauthorized()
    throw new ApiError(401, 'unauthorized', null)
  }
  if (!resp.ok) {
    const errorBody = await readBoundedBytes(resp, 64 << 10).catch(() => new Uint8Array())
    const text = new TextDecoder().decode(errorBody)
    const data = text ? safeParse(text) : undefined
    const message =
      (data && typeof data === 'object' && 'error' in data
        ? String((data as { error: unknown }).error)
        : undefined) || `HTTP ${resp.status}`
    throw new ApiError(resp.status, message, data, parseRetryAfter(resp.headers))
  }
  const contentType = (resp.headers.get('Content-Type') ?? '').split(';', 1)[0].trim().toLowerCase()
  if (contentType !== opts.mediaType.toLowerCase()) {
    throw new ApiError(0, 'invalid binary media type', null)
  }
  const bytes = await readBoundedBytes(resp, opts.maxBytes)
  return { blob: new Blob([bytes], { type: opts.mediaType }), headers: resp.headers }
}

// Refresh/logout deliberately bypass the ordinary 401 hook and retry path:
// they are the authority used by that path. The browser supplies the HttpOnly
// cookie; JavaScript contributes only the session-bound CSRF proof.
export async function refreshBrowserSession<T>(csrfToken: string): Promise<T> {
  return authCookieRequest<T>('/api/v1/auth/refresh', csrfToken)
}

export async function logoutBrowserSession(csrfToken: string): Promise<void> {
  await authCookieRequest<void>('/api/v1/auth/logout', csrfToken)
}

async function authCookieRequest<T>(path: string, csrfToken: string): Promise<T> {
  let resp: Response
  try {
    resp = await fetch(API_BASE + path, {
      method: 'POST',
      headers: { Accept: 'application/json', 'X-SentinelEDR-CSRF': csrfToken },
      credentials: 'same-origin',
    })
  } catch (e) {
    throw new ApiError(0, e instanceof Error ? e.message : 'network error', e)
  }
  const text = await resp.text()
  const data = text ? safeParse(text) : undefined
  if (!resp.ok) {
    const message =
      (data && typeof data === 'object' && 'error' in data
        ? String((data as { error: unknown }).error)
        : undefined) || `HTTP ${resp.status}`
    throw new ApiError(resp.status, message, data, parseRetryAfter(resp.headers))
  }
  return data as T
}

export const api = {
  get: <T>(path: string, opts?: RequestOptions) => request<T>('GET', path, opts),
  post: <T>(path: string, body?: unknown, opts?: RequestOptions) =>
    request<T>('POST', path, { ...opts, body }),
  put: <T>(path: string, body?: unknown, opts?: RequestOptions) =>
    request<T>('PUT', path, { ...opts, body }),
  patch: <T>(path: string, body?: unknown, opts?: RequestOptions) =>
    request<T>('PATCH', path, { ...opts, body }),
  delete: <T>(path: string, body?: unknown, opts?: RequestOptions) =>
    request<T>('DELETE', path, { ...opts, body }),
  getText,
  getBlob,
  postBlob,
}
