// useAsync — a tiny data-loading primitive shared by every view. It wraps a
// promise-returning loader into reactive { data, loading, error, reload }, with
// unified error-message extraction (ApiError → server message). Views bind
// these straight into <AsyncState>.
//
// Deliberately minimal (no caching/dedup) — the console's lists are small and a
// manual reload() on filter change is clear and predictable. Concurrent reloads
// are guarded by a monotonically increasing token so a slow earlier request can
// never overwrite a newer result.
import { ref, shallowRef } from 'vue'
import { ApiError } from '@/api'

export function useAsync<T>(loader: () => Promise<T>) {
  const data = shallowRef<T | null>(null)
  const loading = ref(false)
  const error = ref<string | null>(null)
  let token = 0

  async function reload(): Promise<void> {
    const current = ++token
    loading.value = true
    error.value = null
    try {
      const result = await loader()
      if (current === token) data.value = result
    } catch (e) {
      if (current === token) error.value = toMessage(e)
    } finally {
      if (current === token) loading.value = false
    }
  }

  return { data, loading, error, reload }
}

// toMessage normalizes any thrown value into a user-facing string. ApiError
// carries the server's `{error}` text; everything else (network failure,
// unexpected) gets a stable Chinese fallback.
export function toMessage(e: unknown): string {
  if (e instanceof ApiError) {
    if (e.status === 0) return '无法连接到服务端'
    return e.message || `请求失败（${e.status}）`
  }
  if (e instanceof Error && e.message) return e.message
  return '发生未知错误'
}
