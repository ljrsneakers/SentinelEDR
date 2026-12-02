// Barrel for the API layer: import from '@/api' rather than reaching into
// individual modules. Re-exports the wire types, the client primitives, and the
// per-resource bindings.
export * from './types'
export * from './resources'
export {
  api,
  getText,
  getBlob,
  postBlob,
  ApiError,
  isTransientAuthFailure,
  isCurrentCredentialRejection,
  parseRetryAfter,
  TOKEN_KEY,
  configureClient,
  refreshBrowserSession,
  logoutBrowserSession,
} from './client'
export type { RequestOptions, BinaryRequestOptions, BinaryResponse, QueryValue } from './client'
