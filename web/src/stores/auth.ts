// Auth store: holds the in-memory access JWT and the non-secret session metadata.
// It wires the API client at creation so every request carries
// the Bearer token and every 401 drops the session.
//
// Persistence: raw access JWTs never enter browser storage. A hard refresh uses
// the HttpOnly refresh cookie plus a session-bound CSRF proof to restore memory.

import { defineStore } from 'pinia'
import {
  configureClient,
  isTransientAuthFailure,
  login as apiLogin,
  logoutBrowserSession,
  refreshBrowserSession,
  TOKEN_KEY,
} from '@/api'
import type { LoginRequest, LoginResponse } from '@/api'

const SESSION_KEY = 'sedr.session'
const CSRF_KEY = 'sedr.csrf'

interface SessionMeta {
  role: string
  username: string
  expiresAt: string // RFC3339
  mustChangePassword: boolean
  sessionId: string
}

interface AuthState {
  token: string | null
  role: string
  username: string
  expiresAt: string | null
  mustChangePassword: boolean
  sessionId: string
  csrfToken: string
  restored: boolean
  // restoreUnavailable is true after a refresh failed only transiently (network,
  // timeout, 429 or 5xx). The CSRF proof and session metadata are deliberately kept
  // so the login page can offer a retry instead of forcing a fresh sign-in.
  restoreUnavailable: boolean
}

function loadSession(): AuthState {
  // Remove access tokens persisted by older releases before reading metadata.
  localStorage.removeItem(TOKEN_KEY)
  const rawMeta = localStorage.getItem(SESSION_KEY)
  let meta: SessionMeta | null = null
  if (rawMeta) {
    try {
      meta = JSON.parse(rawMeta) as SessionMeta
    } catch {
      meta = null
    }
  }
  return {
    token: null,
    role: meta?.role ?? '',
    username: meta?.username ?? '',
    expiresAt: meta?.expiresAt ?? null,
    mustChangePassword: meta?.mustChangePassword === true,
    sessionId: meta?.sessionId ?? '',
    csrfToken: localStorage.getItem(CSRF_KEY) ?? '',
    restored: false,
    restoreUnavailable: false,
  }
}

let restoreInFlight: Promise<boolean> | null = null

export const useAuthStore = defineStore('auth', {
  state: (): AuthState => loadSession(),

  getters: {
    // A session is usable when we hold a token that has not expired. The expiry
    // check is best-effort client-side; the server is the real authority (it
    // 401s an expired token, which the client turns into a logout).
    isAuthenticated(state): boolean {
      if (!state.token) return false
      if (!state.expiresAt) return true
      const exp = Date.parse(state.expiresAt)
      return Number.isNaN(exp) || exp > Date.now()
    },
  },

  actions: {
    async login(credentials: LoginRequest): Promise<void> {
      const resp = await apiLogin(credentials)
      this.applyResponse(resp)
      this.username = credentials.username
      this.persist()
    },

    applyResponse(resp: LoginResponse): void {
      this.token = resp.token
      this.role = resp.role
      this.expiresAt = resp.expires_at
      this.mustChangePassword = resp.must_change_password
      this.sessionId = resp.session_id
      this.csrfToken = resp.csrf_token ?? ''
      this.restored = true
      this.restoreUnavailable = false
    },

    // refresh returns the new access token, or null after Center explicitly rejected
    // the refresh family (401/403/other 4xx), in which case the session is dropped.
    // A transient failure (status 0/408/429/5xx) rejects instead: Center did not
    // revoke anything, so the persisted CSRF proof and metadata must survive.
    async refresh(): Promise<string | null> {
      if (!this.csrfToken) return null
      try {
        const resp = await refreshBrowserSession<LoginResponse>(this.csrfToken)
        this.applyResponse(resp)
        this.persist()
        return this.token
      } catch (e) {
        if (isTransientAuthFailure(e)) {
          this.restoreUnavailable = true
          throw e
        }
        this.logout()
        return null
      }
    },

    async ensureRestored(): Promise<boolean> {
      if (this.isAuthenticated) {
        this.restored = true
        return true
      }
      if (!this.csrfToken) {
        this.restored = true
        return false
      }
      if (!restoreInFlight) {
        restoreInFlight = this.refresh()
          .then((token) => token !== null)
          .catch(() => {
            // Transient restore failure on a hard refresh: report "not authenticated"
            // so the guard can route to login, but keep the CSRF proof for a retry.
            this.restored = true
            return false
          })
          .finally(() => {
            restoreInFlight = null
          })
      }
      return restoreInFlight
    },

    async signOut(): Promise<void> {
      const proof = this.csrfToken
      // Clear the JavaScript credential before waiting on a response whose
      // completion may be unknown. The captured proof is used only for the
      // best-effort server-side revocation request below.
      this.logout()
      if (proof) {
        try {
          await logoutBrowserSession(proof)
        } catch {
          // Completion may be unknown; local credentials are still removed.
        }
      }
    },

    // logout clears in-memory + persisted session. Idempotent, so it is safe as
    // the client's onUnauthorized handler (may fire concurrently with a manual
    // logout).
    logout(): void {
      this.token = null
      this.role = ''
      this.username = ''
      this.expiresAt = null
      this.mustChangePassword = false
      this.sessionId = ''
      this.csrfToken = ''
      this.restored = true
      this.restoreUnavailable = false
      localStorage.removeItem(TOKEN_KEY)
      localStorage.removeItem(SESSION_KEY)
      localStorage.removeItem(CSRF_KEY)
    },

    persist(): void {
      if (!this.token) return
      const meta: SessionMeta = {
        role: this.role,
        username: this.username,
        expiresAt: this.expiresAt ?? '',
        mustChangePassword: this.mustChangePassword,
        sessionId: this.sessionId,
      }
      localStorage.setItem(SESSION_KEY, JSON.stringify(meta))
      if (this.csrfToken) localStorage.setItem(CSRF_KEY, this.csrfToken)
      else localStorage.removeItem(CSRF_KEY)
    },
  },
})

// wireAuthClient connects the client's token/401 hooks to this store. Called
// once from main.ts after Pinia is installed. `onUnauthorized` is given a
// redirect callback (router.push) so the store stays router-agnostic.
export function wireAuthClient(redirectToLogin: () => void): void {
  const store = useAuthStore()
  configureClient({
    getToken: () => store.token,
    refreshToken: () => store.refresh(),
    onUnauthorized: () => {
      store.logout()
      redirectToLogin()
    },
  })
}
