import { describe, it, expect, vi } from 'vitest'
import { useAsync, toMessage } from './useAsync'
import { ApiError } from '@/api'

describe('useAsync', () => {
  it('starts idle: no data, not loading, no error', () => {
    const { data, loading, error } = useAsync(() => Promise.resolve('x'))
    expect(data.value).toBeNull()
    expect(loading.value).toBe(false)
    expect(error.value).toBeNull()
  })

  it('reload() flips loading on synchronously, then publishes the resolved data', async () => {
    let resolve!: (v: string) => void
    const loader = vi.fn(() => new Promise<string>((r) => (resolve = r)))
    const { data, loading, error, reload } = useAsync(loader)

    const p = reload()
    // Immediately after calling reload the request is in flight: loading on, error cleared.
    expect(loading.value).toBe(true)
    expect(error.value).toBeNull()

    resolve('payload')
    await p
    expect(data.value).toBe('payload')
    expect(loading.value).toBe(false)
    expect(error.value).toBeNull()
    expect(loader).toHaveBeenCalledTimes(1)
  })

  it('captures a rejection as a message and leaves previously-good data intact', async () => {
    let calls = 0
    const loader = vi.fn(() => {
      calls++
      return calls === 1
        ? Promise.resolve('first')
        : Promise.reject(new ApiError(500, '服务器内部错误', null))
    })
    const a = useAsync(loader)
    await a.reload()
    expect(a.data.value).toBe('first')

    await a.reload()
    // A failed reload surfaces the error but must NOT wipe the last good data.
    expect(a.error.value).toBe('服务器内部错误')
    expect(a.data.value).toBe('first')
    expect(a.loading.value).toBe(false)
  })

  it('clears a prior error at the start of the next reload', async () => {
    let calls = 0
    const loader = () => {
      calls++
      return calls === 1 ? Promise.reject(new ApiError(404, '未找到', null)) : Promise.resolve('ok')
    }
    const a = useAsync(loader)
    await a.reload()
    expect(a.error.value).toBe('未找到')

    await a.reload()
    expect(a.error.value).toBeNull()
    expect(a.data.value).toBe('ok')
  })

  it('stale-token guard: a slow earlier reload never overwrites a newer result', async () => {
    // Two in-flight reloads; the SECOND (newer) resolves first, the first resolves late.
    const deferreds: Array<(v: string) => void> = []
    const loader = vi.fn(() => new Promise<string>((r) => deferreds.push(r)))
    const { data, loading, reload } = useAsync(loader)

    const p1 = reload() // token 1
    const p2 = reload() // token 2 (newer — supersedes token 1)
    expect(loader).toHaveBeenCalledTimes(2)

    // Newer request settles first → its data wins and loading clears.
    deferreds[1]('newer')
    await p2
    expect(data.value).toBe('newer')
    expect(loading.value).toBe(false)

    // Older request settles later → ignored, because current !== token.
    deferreds[0]('older-stale')
    await p1
    expect(data.value).toBe('newer')
    expect(loading.value).toBe(false)
  })

  it('stale-token guard also swallows a late rejection from a superseded reload', async () => {
    const resolvers: Array<(v: string) => void> = []
    const rejecters: Array<(e: unknown) => void> = []
    const loader = vi.fn(
      () =>
        new Promise<string>((res, rej) => {
          resolvers.push(res)
          rejecters.push(rej)
        }),
    )
    const { data, error, loading, reload } = useAsync(loader)

    const p1 = reload() // token 1 (will be superseded)
    const p2 = reload() // token 2 (newer)

    resolvers[1]('newer')
    await p2
    expect(data.value).toBe('newer')

    // The superseded first reload rejects late — its error must be dropped, not shown.
    rejecters[0](new ApiError(500, 'boom', null))
    await p1
    expect(error.value).toBeNull()
    expect(data.value).toBe('newer')
    expect(loading.value).toBe(false)
  })
})

describe('toMessage', () => {
  it('maps an ApiError with status 0 to the offline message', () => {
    expect(toMessage(new ApiError(0, 'whatever', null))).toBe('无法连接到服务端')
  })

  it('uses the ApiError server message when present', () => {
    expect(toMessage(new ApiError(403, '禁止访问', null))).toBe('禁止访问')
  })

  it('falls back to a status-coded message when an ApiError carries no message', () => {
    expect(toMessage(new ApiError(502, '', null))).toBe('请求失败（502）')
  })

  it('uses a plain Error message verbatim', () => {
    expect(toMessage(new Error('kaboom'))).toBe('kaboom')
  })

  it('handles a message-less Error and non-Error throwables with the generic fallback', () => {
    expect(toMessage(new Error(''))).toBe('发生未知错误')
    expect(toMessage('a string')).toBe('发生未知错误')
    expect(toMessage(null)).toBe('发生未知错误')
    expect(toMessage(42)).toBe('发生未知错误')
  })
})
